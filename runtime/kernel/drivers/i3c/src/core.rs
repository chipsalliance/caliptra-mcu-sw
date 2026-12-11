// Licensed under the Apache-2.0 license

// I2C / I3C driver for the https://github.com/chipsalliance/i3c-core chip.

use crate::hil::I3CTargetInfo;
use crate::hil::{RxClient, TxClient};
use caliptra_mcu_registers_generated::i3c::bits::{
    InterruptEnable, InterruptStatus, QueueStatus, Status, StbyCrDeviceAddr, TtiDataBufferThldCtrl,
};
use caliptra_mcu_registers_generated::i3c::regs::I3c;
use capsules_core::virtualizers::virtual_alarm::{MuxAlarm, VirtualMuxAlarm};
use core::cell::Cell;
use kernel::hil::time::{Alarm, AlarmClient, Time};
use kernel::utilities::cells::{OptionalCell, TakeCell};
use kernel::utilities::registers::interfaces::{ReadWriteable, Readable, Writeable};
use kernel::utilities::StaticRef;
use kernel::ErrorCode;
use tock_registers::{register_bitfields, LocalRegisterCopy};

/// Largest payload after the MDB accepted by `send_ibi`, limited by the
/// storage the driver keeps to resend the IBI.
pub const MAX_IBI_PAYLOAD_LEN: usize = 4;
/// TTI RX and TX data FIFO capacity: 64 DWORD entries.
pub const MAX_READ_WRITE_SIZE: usize = 256;
#[cfg(target_arch = "riscv32")]
const WRITE_DELAY_CYCLES: usize = 100;

/// RX data threshold for [`I3CCore::enable_rx_data_threshold_drain`]: the RX data
/// threshold interrupt (`RX_DATA_THLD_STAT`) fires once this many DWORDs are queued.
///
/// The hardware field `RX_DATA_THLD` holds N for a threshold of 2^(N+1) DWORDs, so only
/// powers of two are possible; each variant's value is that N. N = 6 and 7 do not work in
/// the i3c-core (the threshold truncates to 0) and are not offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RxDataThreshold {
    Dwords2 = 0,
    Dwords4 = 1,
    Dwords8 = 2,
    Dwords16 = 3,
    Dwords32 = 4,
    /// The whole 64-DWORD RX data queue: the drain starts only once the queue is full,
    /// which leaves no margin for a write that follows back to back.
    Dwords64 = 5,
}

register_bitfields! {
    u32,
    IbiDescriptor [
        Mdb OFFSET(24) NUMBITS(8) [],
        DataLength OFFSET(0) NUMBITS(8) [],
    ],
    RxDesc [
        Error OFFSET(28) NUMBITS(4) [],
        DataLength OFFSET(0) NUMBITS(16) [],
    ],
}

pub struct I3CCore<'a, A: Alarm<'a>> {
    registers: StaticRef<I3c>,
    tx_client: OptionalCell<&'a dyn TxClient>,
    rx_client: OptionalCell<&'a dyn RxClient>,

    // buffers data to be received from the controller when it issues a write to us
    rx_buffer: TakeCell<'static, [u8]>,

    // buffers data to be sent to the controller when it issues a read to us
    tx_buffer: TakeCell<'static, [u8]>,
    tx_buffer_idx: Cell<usize>,
    tx_buffer_size: Cell<usize>,

    // alarm conditions
    alarm: VirtualMuxAlarm<'a, A>,
    retry_outgoing_read: Cell<bool>,
    retry_incoming_write: Cell<bool>,
    // outstanding IBI kept for retries: (MDB, payload buffer, payload length)
    pending_ibi: OptionalCell<(u8, [u8; MAX_IBI_PAYLOAD_LEN], usize)>,
    tx_desc_complete: Cell<bool>,
    max_read_len: Cell<usize>,
    max_write_len: Cell<usize>,

    // RX data threshold drain (opt-in, see `enable_rx_data_threshold_drain`): ring of RX
    // data pulled ahead of its descriptor, oldest word at `rx_stage_head`. Disabled while
    // `rx_stage_cap` is 0.
    rx_stage: TakeCell<'static, [u32]>,
    rx_stage_cap: Cell<usize>,
    rx_stage_head: Cell<usize>,
    rx_stage_len: Cell<usize>,
    // `RX_DATA_THLD` field value N (see `RxDataThreshold`).
    rx_data_thld: Cell<u32>,
}

impl<'a, A: Alarm<'a>> I3CCore<'a, A> {
    // how long to wait to retry
    // Setting this too low can cause the kernel to starve the user process as the kernel will be too busy
    // servicing the timers to allow the user process to make progress.
    const RETRY_WAIT_TICKS: u32 = 5000;

    pub fn new(base: StaticRef<I3c>, alarm: &'a MuxAlarm<'a, A>) -> Self {
        I3CCore {
            registers: base,
            tx_client: OptionalCell::empty(),
            rx_client: OptionalCell::empty(),
            rx_buffer: TakeCell::empty(),
            tx_buffer: TakeCell::empty(),
            tx_buffer_idx: Cell::new(0),
            tx_buffer_size: Cell::new(0),
            alarm: VirtualMuxAlarm::new(alarm),
            retry_outgoing_read: Cell::new(false),
            retry_incoming_write: Cell::new(false),
            pending_ibi: OptionalCell::empty(),
            tx_desc_complete: Cell::new(false),
            max_read_len: Cell::new(MAX_READ_WRITE_SIZE),
            max_write_len: Cell::new(MAX_READ_WRITE_SIZE),
            rx_stage: TakeCell::empty(),
            rx_stage_cap: Cell::new(0),
            rx_stage_head: Cell::new(0),
            rx_stage_len: Cell::new(0),
            rx_data_thld: Cell::new(0),
        }
    }

    /// Sets the maximum bytes returned to the controller for one private read.
    pub fn set_max_read_len(&self, max_read_len: usize) {
        assert!((1..=MAX_READ_WRITE_SIZE).contains(&max_read_len));
        self.max_read_len.set(max_read_len);
    }

    /// Sets the maximum bytes accepted from the controller for one private write.
    pub fn set_max_write_len(&self, max_write_len: usize) {
        assert!((1..=MAX_READ_WRITE_SIZE).contains(&max_write_len));
        self.max_write_len.set(max_write_len);
    }

    /// Opts in to draining the TTI RX data queue while a private write is still arriving,
    /// woken by the RX data threshold interrupt (`RX_DATA_THLD_STAT`).
    ///
    /// The i3c-core posts a private write's RX descriptor only when the write ends, but the
    /// write's data enters the shared 64-DWORD RX data queue as it arrives. By default the
    /// driver reads RX data only on the RX descriptor interrupt, so a controller that sends
    /// large writes back to back (for example MCTP with an MTU near 255) overflows the
    /// queue and the next write is truncated. With this enabled, the RX data threshold
    /// interrupt fires once `threshold` DWORDs are queued, and the driver moves queued data
    /// into the `staging` ring until each write's descriptor arrives. A lower threshold
    /// leaves more queue margin for interrupt latency, at more interrupts per write.
    /// `staging` should hold at least one largest write (`MAX_READ_WRITE_SIZE / 4` DWORDs)
    /// plus the data that can arrive while a write is handed to the client.
    ///
    /// Requires an i3c-core with TTI `QUEUE_STATUS`. May be called before or after
    /// [`Self::enable_interrupts`]. Returns `INVAL` if `staging` is empty.
    pub fn enable_rx_data_threshold_drain(
        &self,
        staging: &'static mut [u32],
        threshold: RxDataThreshold,
    ) -> Result<(), ErrorCode> {
        if staging.is_empty() {
            return Err(ErrorCode::INVAL);
        }
        self.rx_stage_cap.set(staging.len());
        self.rx_stage_head.set(0);
        self.rx_stage_len.set(0);
        self.rx_stage.replace(staging);
        self.rx_data_thld.set(threshold as u32);
        if self
            .registers
            .tti_interrupt_enable
            .is_set(InterruptEnable::RxDescStatEn)
        {
            self.arm_rx_data_threshold();
        }
        Ok(())
    }

    fn rx_data_threshold_drain(&self) -> bool {
        self.rx_stage_cap.get() != 0
    }

    /// Programs `RX_DATA_THLD` and enables its interrupt (RX data threshold drain only).
    fn arm_rx_data_threshold(&self) {
        self.registers
            .tti_tti_data_buffer_thld_ctrl
            .modify(TtiDataBufferThldCtrl::RxDataThld.val(self.rx_data_thld.get()));
        self.registers
            .tti_interrupt_enable
            .modify(InterruptEnable::RxDataThldStatEn::SET);
    }

    pub fn init(&'static self) {
        // Most of the I3C setup is done by the ROM.
        self.alarm.setup();
        self.alarm.set_alarm_client(self);
    }

    pub fn enable_interrupts(&self) {
        caliptra_mcu_romtime::println!("[mcu-runtime-i3c] Enabling I3C interrupts");
        if self.rx_data_threshold_drain() {
            self.arm_rx_data_threshold();
        }
        self.registers.tti_interrupt_enable.modify(
            InterruptEnable::RxDescStatEn::SET
                + InterruptEnable::IbiDoneEn::SET
                + InterruptEnable::TxDescCompleteEn::SET,
        );
    }

    /// RX data threshold drain only: moves every DWORD currently in the TTI RX data queue
    /// into the staging ring. A no-op when the drain is not enabled.
    ///
    /// Stops early when the ring is full; the RX data threshold interrupt is then masked
    /// (it would otherwise fire again on the next word) until descriptors free space.
    fn rx_stage_pull(&self) {
        let cap = self.rx_stage_cap.get();
        if cap == 0 {
            return;
        }
        loop {
            let len = self.rx_stage_len.get();
            if len >= cap {
                self.registers
                    .tti_interrupt_enable
                    .modify(InterruptEnable::RxDataThldStatEn::CLEAR);
                break;
            }
            if self
                .registers
                .tti_queue_status
                .is_set(QueueStatus::RxDataQueueEmpty)
            {
                break;
            }
            let word = self.registers.tti_rx_data_port.get();
            let idx = (self.rx_stage_head.get() + len) % cap;
            self.rx_stage.map(|stage| stage[idx] = word);
            self.rx_stage_len.set(len + 1);
        }
    }

    /// True while an RX descriptor waits: either the queue reports one, or the interrupt
    /// status sampled by the caller still flags RX_DESC_STAT.
    fn rx_desc_pending(&self, sampled: LocalRegisterCopy<u32, InterruptStatus::Register>) -> bool {
        !self
            .registers
            .tti_queue_status
            .is_set(QueueStatus::RxDescQueueEmpty)
            || sampled.read(InterruptStatus::RxDescStat) != 0
    }

    /// Next RX data word in arrival order: staged words first, then the RX data queue.
    /// Without the RX data threshold drain nothing is staged, so this reads the queue.
    fn rx_next_word(&self) -> u32 {
        let len = self.rx_stage_len.get();
        if len == 0 {
            return self.registers.tti_rx_data_port.get();
        }
        let head = self.rx_stage_head.get();
        let word = self.rx_stage.map(|stage| stage[head]).unwrap_or(0);
        self.rx_stage_head.set((head + 1) % self.rx_stage_cap.get());
        self.rx_stage_len.set(len - 1);
        word
    }

    pub fn disable_interrupts(&self) {
        caliptra_mcu_romtime::println!("[mcu-runtime-i3c] Disabling I3C interrupts");
        self.registers.tti_interrupt_enable.set(0);
    }

    pub fn handle_interrupt(&self) {
        let mut tti_interrupts = self.registers.tti_interrupt_status.extract();
        if tti_interrupts.get() != 0 {
            if tti_interrupts.read(InterruptStatus::IbiDone) != 0 {
                // we have to read the IBI status to clear the interrupt
                let ibi_status = self.registers.tti_status.read(Status::LastIbiStatus);
                self.ibi_done(ibi_status);
            }
            if tti_interrupts.read(InterruptStatus::TxDescComplete) != 0 {
                self.registers
                    .tti_interrupt_status
                    .write(InterruptStatus::TxDescComplete::SET);
                self.tx_desc_complete.set(true);
                self.try_complete_tx();
            }
            if self.rx_data_threshold_drain() {
                self.handle_rx_with_threshold_drain(tti_interrupts);
                return;
            }
            // There is a pending Write Transaction. Software should read data from the RX Descriptor Queue and the RX Data Queue
            while tti_interrupts.read(InterruptStatus::RxDescStat) != 0 {
                if !self.handle_incoming_write() {
                    break;
                }
                tti_interrupts = self.registers.tti_interrupt_status.extract();
            }
        }
    }

    /// RX interrupt handling with the RX data threshold drain enabled.
    fn handle_rx_with_threshold_drain(
        &self,
        mut tti_interrupts: LocalRegisterCopy<u32, InterruptStatus::Register>,
    ) {
        // Drain RX data that has arrived so far, including data of a write that is still
        // in progress (its descriptor is posted only when it ends).
        if tti_interrupts.read(InterruptStatus::RxDataThldStat) != 0 {
            self.registers
                .tti_interrupt_status
                .write(InterruptStatus::RxDataThldStat::SET);
        }
        // Draining can take milliseconds on slow targets, and a write may end (posting its
        // descriptor) while we drain; that event is not re-signalled once we are in the
        // handler. So re-check the queues themselves, not the interrupt status sampled on
        // entry, and repeat until no descriptor is left.
        loop {
            // Re-arm the RX data threshold interrupt once descriptors have freed ring space
            // (rx_stage_pull masks it when the ring fills).
            if self.rx_stage_len.get() < self.rx_stage_cap.get() {
                self.registers
                    .tti_interrupt_enable
                    .modify(InterruptEnable::RxDataThldStatEn::SET);
            }
            self.rx_stage_pull();
            if !self.rx_desc_pending(tti_interrupts) {
                return;
            }
            while self.rx_desc_pending(tti_interrupts) {
                if self.handle_incoming_write() {
                    tti_interrupts = self.registers.tti_interrupt_status.extract();
                } else if self.retry_incoming_write.get() {
                    // No receive buffer: the retry alarm calls handle_interrupt again.
                    return;
                } else {
                    // Empty descriptor, already popped. Reading it cleared RX_DESC_STAT,
                    // so a descriptor queued behind it raises no new interrupt: go on
                    // with QUEUE_STATUS alone. RX_DESC_STAT is not trusted here because a
                    // read of the empty queue returns 0 without clearing it, so a stale
                    // RX_DESC_STAT would spin.
                    tti_interrupts = LocalRegisterCopy::new(0);
                }
            }
        }
    }

    fn set_alarm(&self, ticks: u32) {
        let now = self.alarm.now();
        self.alarm.set_alarm(now, ticks.into());
    }

    // called when TTI has a private Write with data for us to grab
    // Returns false if no buffer is available (retry_incoming_write is then set) or the
    // descriptor has no data (it is still popped from the queue)
    pub fn handle_incoming_write(&self) -> bool {
        self.retry_incoming_write.set(false);
        if self.rx_buffer.is_none() {
            self.rx_client.map(|client| {
                client.write_expected();
            });
        }

        let Some(rx_buffer) = self.rx_buffer.take() else {
            // try again later
            self.retry_incoming_write.set(true);
            self.set_alarm(Self::RETRY_WAIT_TICKS);
            return false;
        };

        let desc = self.registers.tti_rx_desc_queue_port.get();
        let desc = LocalRegisterCopy::<u32, RxDesc::Register>::new(desc);
        let len = desc.read(RxDesc::DataLength) as usize;
        if len == 0 {
            // we're done
            self.rx_buffer.replace(rx_buffer);
            return false;
        }
        let valid = desc.read(RxDesc::Error) == 0
            && len <= rx_buffer.len()
            && len <= self.max_write_len.get();

        // Drain every word, including rejected packets, so the next descriptor
        // stays aligned with its data. Never deliver a truncated packet to the
        // transport: a coincidental PEC match could otherwise accept it.
        let mut output = rx_buffer.iter_mut();
        for i in (0..len).step_by(4) {
            let data = self.rx_next_word().to_le_bytes();
            if valid {
                let count = (len - i).min(4);
                for (destination, byte) in output.by_ref().take(count).zip(data) {
                    *destination = byte;
                }
            }
        }

        if !valid {
            // Keep the receive buffer armed for the next valid packet.
            self.rx_buffer.put(Some(rx_buffer));
            return true;
        }

        // RX data threshold drain: make room before the (slow) upper-layer hand-off while
        // the next write streams in. A no-op otherwise.
        self.rx_stage_pull();
        self.rx_client.map(|client| {
            client.receive_write(rx_buffer, len);
        });
        true
    }

    // called when TTI wants us to send data for a private Read
    pub fn handle_outgoing_read(&self) {
        self.retry_outgoing_read.set(false);

        let Some(buf) = self.tx_buffer.take() else {
            // we have nothing to send, retry in a little while
            self.retry_outgoing_read.set(true);
            self.set_alarm(Self::RETRY_WAIT_TICKS);
            return;
        };

        let idx = self.tx_buffer_idx.replace(0);
        let size = self.tx_buffer_size.replace(0);
        let payload = match buf.get(idx..size) {
            Some(payload) => payload,
            None => {
                caliptra_mcu_romtime::println!(
                    "[mcu-runtime-i3c] Invalid TX buffer range {}..{} for length {}",
                    idx,
                    size,
                    buf.len()
                );
                self.tx_buffer_idx.set(idx);
                self.tx_buffer_size.set(size);
                self.tx_buffer.put(Some(buf));
                return;
            }
        };
        if !payload.is_empty() {
            self.registers
                .tti_tx_desc_queue_port
                .set(payload.len() as u32);
            for chunk in payload.chunks(4) {
                let mut bytes = [0; 4];
                for (byte, source) in bytes.iter_mut().zip(chunk) {
                    *byte = *source;
                }
                let word = u32::from_le_bytes(bytes);
                self.registers.tti_tx_data_port.set(word);
            }
        }
        // Keep the buffer until both the IBI and the controller's private read
        // complete. Returning it earlier lets the client fill the target TX
        // queue with later packets before this packet is consumed.

        // Give hardware time to finish buffering. Tock's host nop is a
        // panicking stub; memory-backed host tests do not need this delay.
        #[cfg(target_arch = "riscv32")]
        for _ in 0..WRITE_DELAY_CYCLES {
            rv32i::support::nop();
        }

        self.tx_buffer.put(Some(buf));
        // TODO: if no tx_client then we just drop the buffer?
    }

    fn try_complete_tx(&self) {
        if self.pending_ibi.is_none() && self.tx_desc_complete.get() && self.tx_buffer.is_some() {
            self.tx_desc_complete.set(false);
            if let (Some(client), Some(tx_buffer)) = (self.tx_client.get(), self.tx_buffer.take()) {
                client.send_done(tx_buffer, Ok(()));
            }
        }
    }

    fn write_ibi(&self, mdb: u8, payload: &[u8]) {
        // write the descriptor first
        self.registers.tti_tti_ibi_port.set(
            (IbiDescriptor::Mdb.val(mdb as u32)
                + IbiDescriptor::DataLength.val(payload.len() as u32))
            .into(),
        );
        // The TTI sends the payload starting from the least significant byte of
        // each word, so payload[0] is the first byte on the bus after the MDB.
        for chunk in payload.chunks(4) {
            let mut word = [0u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.registers
                .tti_tti_ibi_port
                .set(u32::from_le_bytes(word));
        }
    }

    fn ibi_done(&self, ibi_status: u32) {
        if let Some((mdb, payload, payload_len)) = self.pending_ibi.get() {
            // check if IBI was successful
            if ibi_status == 0 {
                self.pending_ibi.clear();
                self.try_complete_tx();
                // schedule a callback to handle any pending private reads
                self.set_alarm(Self::RETRY_WAIT_TICKS);
            } else {
                // re-send IBI
                self.write_ibi(mdb, &payload[..payload_len]);
            }
        }
    }
}

impl<'a, A: Alarm<'a>> crate::hil::I3CTarget<'a> for I3CCore<'a, A> {
    fn set_tx_client(&self, client: &'a dyn TxClient) {
        self.tx_client.set(client)
    }

    fn set_rx_client(&self, client: &'a dyn RxClient) {
        self.rx_client.set(client)
    }

    fn set_rx_buffer(&self, rx_buf: &'static mut [u8]) {
        self.rx_buffer.replace(rx_buf);
    }

    fn transmit_read(
        &self,
        tx_buf: &'static mut [u8],
        len: usize,
    ) -> Result<(), (ErrorCode, &'static mut [u8])> {
        // The buffer remains owned until both the IBI and private read complete.
        if self.tx_buffer.is_some() || self.pending_ibi.is_some() {
            caliptra_mcu_romtime::println!("[mcu-runtime-i3c] transmit_read called but previous IBI still pending or tx_buffer in use: {} {}", self.tx_buffer.is_some(), self.pending_ibi.is_some());
            return Err((ErrorCode::BUSY, tx_buf));
        }
        if len == 0 || len > tx_buf.len() || len > self.max_read_len.get() {
            return Err((ErrorCode::SIZE, tx_buf));
        }
        self.tx_desc_complete.set(false);
        self.tx_buffer.replace(tx_buf);
        self.tx_buffer_idx.set(0);
        self.tx_buffer_size.set(len);
        // immediately send the read to the I3C target interface; the client
        // announces it to the controller with send_ibi()
        self.handle_outgoing_read();
        Ok(())
    }

    fn send_ibi(&self, mdb: u8, payload: &[u8]) -> Result<(), ErrorCode> {
        if self.pending_ibi.is_some() {
            // we can only have one IBI pending at a time
            return Err(ErrorCode::BUSY);
        }
        if payload.len() > MAX_IBI_PAYLOAD_LEN {
            return Err(ErrorCode::SIZE);
        }
        let mut saved = [0u8; MAX_IBI_PAYLOAD_LEN];
        saved[..payload.len()].copy_from_slice(payload);
        self.pending_ibi.set((mdb, saved, payload.len()));
        self.write_ibi(mdb, payload);
        Ok(())
    }

    fn enable(&self) {
        self.enable_interrupts()
    }

    fn disable(&self) {
        self.disable_interrupts()
    }

    fn get_device_info(&self) -> I3CTargetInfo {
        let dynamic_addr = if self
            .registers
            .stdby_ctrl_mode_stby_cr_device_addr
            .read(StbyCrDeviceAddr::DynamicAddrValid)
            == 1
        {
            Some(
                self.registers
                    .stdby_ctrl_mode_stby_cr_device_addr
                    .read(StbyCrDeviceAddr::DynamicAddr) as u8,
            )
        } else {
            None
        };
        let static_addr = if self
            .registers
            .stdby_ctrl_mode_stby_cr_device_addr
            .read(StbyCrDeviceAddr::StaticAddrValid)
            == 1
        {
            Some(
                self.registers
                    .stdby_ctrl_mode_stby_cr_device_addr
                    .read(StbyCrDeviceAddr::StaticAddr) as u8,
            )
        } else {
            None
        };
        I3CTargetInfo {
            static_addr,
            dynamic_addr,
            max_read_len: self.max_read_len.get(),
            max_write_len: self.max_write_len.get(),
        }
    }
}

impl<'a, A: Alarm<'a>> AlarmClient for I3CCore<'a, A> {
    fn alarm(&self) {
        if self.retry_outgoing_read.get() {
            self.handle_outgoing_read();
        }
        if self.retry_incoming_write.get() {
            self.handle_interrupt();
        }
    }
}

#[cfg(all(test, not(target_arch = "riscv32")))]
#[path = "tests.rs"]
mod tests;
