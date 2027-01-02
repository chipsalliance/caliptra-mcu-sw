/*++
Licensed under the Apache-2.0 license.
File Name:
    i3c.rs
Abstract:
    File contains I3C peripheral implementation.
--*/

use crate::i3c_protocol::{I3cController, I3cIbiOutcome, I3cIbiStatus, I3cRxBusModel};
use crate::{I3cIncomingCommandClient, I3cTarget};
use caliptra_emu_bus::{ActionHandle, Clock, ReadWriteRegister, Timer};
use caliptra_emu_bus::{Device, Event, EventData};
use caliptra_emu_cpu::Irq;
use caliptra_emu_types::RvData;
use caliptra_mcu_emulator_registers_generated::i3c::{I3cGenerated, I3cPeripheral};
use caliptra_mcu_registers_generated::i3c::bits::{
    DeviceReset, DeviceStatus0, ExtcapHeader, IndirectFifoCtrl0, IndirectFifoStatus0,
    InterruptEnable, InterruptStatus, QueueStatus, RecIntfCfg, RecoveryCtrl, Status,
    StbyCrCapabilities, StbyCrDeviceAddr, TtiDataBufferThldCtrl, TtiQueueSize,
};
use caliptra_mcu_testing_common::i3c::{
    DynamicI3cAddress, I3cTcriCommand, I3cTcriResponseXfer, IbiDescriptor, ResponseDescriptor,
};
use semver::Version;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};
use zerocopy::FromBytes;

const I3C_REC_INT_BYPASS_I3C_CORE: u32 = 0x0;
const I3C_REC_INT_BYPASS_AXI_DIRECT: u32 = 0x1;
/// Depth of the recovery indirect FIFO in dwords (i3c-core `IndirectFifoDepth`).
/// The FIFO write and read indices wrap at this value, as on hardware.
const INDIRECT_FIFO_DEPTH: u32 = 64;
/// TTI RX data queue depth in DWORDs, as TTI_QUEUE_SIZE reports (RX_DATA_BUFFER_SIZE = 5:
/// 2^(5+1)). Enforced only under an RX bus model (`I3cTarget::set_rx_bus_model`).
const RX_DATA_QUEUE_DWORDS: usize = 64;

/// RX bus model only: a private write being received byte by byte.
struct RxWrite {
    data: Vec<u8>,
    /// RX descriptor DataLength if the write is not truncated.
    len: u32,
    /// RX descriptor Error field queued through `I3cTarget::queue_rx_error`.
    error: u8,
    /// Clock tick at which the write's address header starts.
    start: u64,
    /// Bytes received so far.
    received: usize,
    /// Bytes accepted into the RX data queue.
    accepted: u32,
    /// Bytes of the DWORD being assembled.
    word: Vec<u8>,
    /// The queue was full: the rest of the write is dropped.
    truncated: bool,
}

impl RxWrite {
    /// The address header takes one byte time, and each data byte arrives one byte time
    /// after the previous one.
    fn next_byte_at(&self, ticks_per_byte: u64) -> u64 {
        self.start + (2 + self.received as u64) * ticks_per_byte
    }

    /// The write ends (and its RX descriptor is posted) when its last byte arrives.
    fn end_at(&self, ticks_per_byte: u64) -> u64 {
        self.start + (1 + self.data.len() as u64) * ticks_per_byte
    }
}

struct PollScheduler {
    pending: Arc<AtomicBool>,
    // Held while scheduling to prevent the clock from advancing mid-operation.
    step_lock: Arc<Mutex<()>>,
}

impl I3cIncomingCommandClient for PollScheduler {
    fn incoming(&self) {
        let _guard = self.step_lock.lock().unwrap();
        self.pending.store(true, Ordering::Relaxed);
    }
}

struct PendingIbi {
    mdb: u8,
    data: Vec<u8>,
    status: I3cIbiStatus,
    polls_remaining: Option<u32>,
}

pub struct I3c {
    /// Timer
    timer: Timer,
    /// I3C target abstraction
    i3c_target: I3cTarget,
    /// RX Command in u32
    tti_rx_desc_queue_raw: VecDeque<u32>,
    /// RX data queue in DWORDs. Like hardware, one queue is shared by all writes. It is
    /// bounded only under an RX bus model (`I3cTarget::set_rx_bus_model`).
    tti_rx_data_raw: VecDeque<u32>,
    /// TX Command in u32
    tti_tx_desc_queue_raw: VecDeque<u32>,
    /// TX DATA in u8
    tti_tx_data_raw: VecDeque<Vec<u8>>,
    /// Whether a TX descriptor is awaiting controller consumption.
    tx_desc_in_flight: bool,
    /// IBI buffer
    tti_ibi_buffer: Vec<u8>,
    pending_ibi: Option<PendingIbi>,
    /// interrupt
    irq: Irq,
    hw_revision: Version,

    i3c_ec_sec_fw_recovery_if_prot_cap_2: ReadWriteRegister<u32>,
    i3c_ec_sec_fw_recovery_if_device_status_0: ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::DeviceStatus0::Register,
    >,
    i3c_ec_sec_fw_recovery_if_recovery_status: ReadWriteRegister<u32>,
    i3c_ec_sec_fw_recovery_if_device_reset: ReadWriteRegister<u32, DeviceReset::Register>,
    i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0: ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::IndirectFifoCtrl0::Register,
    >,
    i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1: ReadWriteRegister<u32>,
    i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0: ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::IndirectFifoStatus0::Register,
    >,
    /// Dwords written into / read out of the indirect FIFO for the current
    /// image. INDIRECT_FIFO_STATUS_1/2 expose these modulo the FIFO depth.
    indirect_fifo_words_written: u32,
    indirect_fifo_words_read: u32,
    i3c_ec_sec_fw_recovery_if_recovery_ctrl:
        ReadWriteRegister<u32, caliptra_mcu_registers_generated::i3c::bits::RecoveryCtrl::Register>,
    i3c_ec_soc_mgmt_if_rec_intf_cfg:
        ReadWriteRegister<u32, caliptra_mcu_registers_generated::i3c::bits::RecIntfCfg::Register>,
    indirect_fifo_data: Vec<u8>,
    i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access: ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::RecIntfRegW1cAccess::Register,
    >,

    interrupt_status: ReadWriteRegister<u32, InterruptStatus::Register>,
    interrupt_enable: ReadWriteRegister<u32, InterruptEnable::Register>,
    ibi_status: Option<ReadWriteRegister<u32, Status::Register>>,
    generated: I3cGenerated,

    events_to_caliptra: Option<mpsc::Sender<Event>>,
    events_from_caliptra: Option<mpsc::Receiver<Event>>,
    events_to_mcu: Option<mpsc::Sender<Event>>,
    events_from_mcu: Option<mpsc::Receiver<Event>>,

    incoming_poll_pending: Arc<AtomicBool>,
    /// The scheduled periodic poll.
    next_poll: Option<ActionHandle>,
    /// RX bus model only: the write being received, and the poll at its next byte.
    rx_write: Option<RxWrite>,
    rx_write_poll: Option<ActionHandle>,
}

impl I3c {
    const HCI_VERSION: u32 = 0x120;
    /// Emulator poll interval for the I3C peripheral, in core clock ticks.
    /// Larger values mean fewer polling events per emulated second, which
    /// speeds up wall-clock execution of long-running tests at the cost of
    /// coarser I3C interrupt-check granularity. 5000 ticks is enough for
    /// MCTP / SPDM exchanges and roughly 5x faster than the previous value.
    const HCI_TICKS: u64 = 5000;

    /// Clock cycles between periodic polls. poll() forwards the recovery
    /// events between Caliptra and the MCU, so it runs on every cycle while
    /// the event channels are registered.
    fn poll_interval(&self) -> u64 {
        if self.events_from_caliptra.is_some() {
            1
        } else {
            Self::HCI_TICKS
        }
    }

    pub fn new(
        clock: &Clock,
        controller: &mut I3cController,
        irq: Irq,
        hw_revision: Version,
        step_lock: Arc<Mutex<()>>,
    ) -> Self {
        let mut i3c_target = I3cTarget::default();

        controller.attach_target(i3c_target.clone()).unwrap();
        let timer = Timer::new(clock);
        let next_poll = Some(timer.schedule_poll_in(Self::HCI_TICKS));
        let incoming_poll_pending = Arc::new(AtomicBool::new(false));
        let poll_scheduler = PollScheduler {
            pending: incoming_poll_pending.clone(),
            step_lock,
        };
        i3c_target.set_incoming_command_client(Arc::new(poll_scheduler));

        Self {
            i3c_target,
            timer,
            tti_rx_desc_queue_raw: VecDeque::new(),
            tti_rx_data_raw: VecDeque::new(),
            tti_tx_desc_queue_raw: VecDeque::new(),
            tti_tx_data_raw: VecDeque::new(),
            tx_desc_in_flight: false,
            tti_ibi_buffer: vec![],
            pending_ibi: None,
            irq,
            hw_revision,
            i3c_ec_sec_fw_recovery_if_prot_cap_2: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_device_status_0: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_recovery_status: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_device_reset: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1: ReadWriteRegister::new(0),
            // Initialize with Empty bit set (bit 0) to indicate FIFO can receive data
            i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0: ReadWriteRegister::new(
                1 << IndirectFifoStatus0::Empty.shift,
            ),
            indirect_fifo_words_written: 0,
            indirect_fifo_words_read: 0,
            i3c_ec_sec_fw_recovery_if_recovery_ctrl: ReadWriteRegister::new(0),
            i3c_ec_soc_mgmt_if_rec_intf_cfg: ReadWriteRegister::new(0),
            i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access: ReadWriteRegister::new(0),
            indirect_fifo_data: Vec::new(),
            interrupt_status: ReadWriteRegister::new(0),
            interrupt_enable: ReadWriteRegister::new(0),
            ibi_status: None,
            generated: I3cGenerated::default(),
            events_to_caliptra: None,
            events_from_caliptra: None,
            events_to_mcu: None,
            events_from_mcu: None,
            incoming_poll_pending,
            next_poll,
            rx_write: None,
            rx_write_poll: None,
        }
    }

    pub fn get_dynamic_address(&self) -> Option<DynamicI3cAddress> {
        self.i3c_target.get_address()
    }

    fn write_tx_data_into_target(&mut self) {
        if !self.tti_tx_desc_queue_raw.is_empty() {
            let resp_desc = ResponseDescriptor::read_from_bytes(
                &self.tti_tx_desc_queue_raw[0].to_le_bytes()[..],
            )
            .unwrap();
            let data_size: usize = resp_desc.data_length().into();
            if let Some(_data) = self.tti_tx_data_raw.front() {
                if self.tti_tx_data_raw[0].len() >= data_size {
                    self.tti_tx_desc_queue_raw.pop_front();
                    let resp = I3cTcriResponseXfer {
                        resp: resp_desc,
                        // Strip word padding before handing the packet to the
                        // controller; its descriptor counts only actual bytes.
                        data: self.tti_tx_data_raw.pop_front().unwrap()[..data_size].to_vec(),
                    };
                    self.i3c_target.set_response(resp);
                    self.tx_desc_in_flight = true;
                }
            }
        }
    }

    /// Next private write from the controller: its data, RX descriptor length and error.
    fn next_rx_write(&mut self) -> Option<(Vec<u8>, u32, u8)> {
        let xfer = self.i3c_target.read_command()?;
        let data_len = xfer.cmd.raw_data_len() as u32;
        let error = self.i3c_target.next_rx_error();
        let data = match xfer.cmd.clone() {
            I3cTcriCommand::Immediate(imm) => vec![
                imm.data_byte_1(),
                imm.data_byte_2(),
                imm.data_byte_3(),
                imm.data_byte_4(),
            ],
            _ => xfer.data,
        };
        Some((data, data_len, error))
    }

    fn read_rx_data_into_buffer(&mut self) {
        if let Some(model) = self.i3c_target.rx_bus_model() {
            self.receive_rx_writes(model);
            return;
        }
        if let Some((data, data_len, error)) = self.next_rx_write() {
            self.tti_rx_desc_queue_raw
                .push_back(data_len | ((error as u32) << 28));
            // Empty writes have a descriptor but no data words in the FIFO.
            // Each write starts on a DWORD boundary; its last word is zero-padded.
            if !data.is_empty() {
                self.tti_rx_data_raw.extend(data.chunks(4).map(|chunk| {
                    let mut word = [0; 4];
                    word[..chunk.len()].copy_from_slice(chunk);
                    u32::from_le_bytes(word)
                }));
                self.raise_rx_data_thld();
            }
        }
    }

    /// RX bus model: receives the bytes of the controller's private writes that have
    /// arrived by now, then schedules a poll for the next byte of a write in flight.
    fn receive_rx_writes(&mut self, model: I3cRxBusModel) {
        let ticks_per_byte = model.ticks_per_byte.max(1);
        let now = self.timer.now();
        // A write found while the bus is idle starts now; one already queued starts right
        // after the previous write ends.
        let mut start = now;
        loop {
            let mut write = match self.rx_write.take() {
                Some(write) => write,
                None => {
                    let Some((data, len, error)) = self.next_rx_write() else {
                        break;
                    };
                    RxWrite {
                        data,
                        len,
                        error,
                        start,
                        received: 0,
                        accepted: 0,
                        word: Vec::with_capacity(4),
                        truncated: false,
                    }
                }
            };
            while write.received < write.data.len() && write.next_byte_at(ticks_per_byte) <= now {
                let byte = write.data[write.received];
                write.received += 1;
                self.receive_rx_byte(&mut write, byte);
            }
            let end = write.end_at(ticks_per_byte);
            if end > now {
                self.rx_write = Some(write);
                break;
            }
            self.finish_rx_write(write);
            start = end;
        }

        if !self.timer.fired(&mut self.rx_write_poll) {
            if let Some(poll) = self.rx_write_poll.take() {
                self.timer.cancel(poll);
            }
        }
        if let Some(write) = &self.rx_write {
            let next = write
                .next_byte_at(ticks_per_byte)
                .min(write.end_at(ticks_per_byte));
            self.rx_write_poll = Some(self.timer.schedule_poll_at(next.max(now + 1)));
        }
    }

    /// RX bus model: one byte of `write` arrives.
    fn receive_rx_byte(&mut self, write: &mut RxWrite, byte: u8) {
        // Once the queue overflowed, the target accepts no more bytes of this write.
        if write.truncated {
            return;
        }
        // Like hardware, a received byte sets RX_DATA_THLD_STAT while the queue already
        // holds the threshold; the DWORD this byte completes is not counted yet.
        if self
            .rx_data_thld_dwords()
            .is_some_and(|thld| self.tti_rx_data_raw.len() >= thld)
        {
            self.interrupt_status
                .reg
                .modify(InterruptStatus::RxDataThldStat::SET);
        }
        write.word.push(byte);
        if write.word.len() == 4 {
            self.push_rx_word(write);
        }
    }

    /// RX bus model: moves the DWORD assembled for `write` into the RX data queue, or
    /// truncates the write if the queue is full.
    fn push_rx_word(&mut self, write: &mut RxWrite) {
        if self.tti_rx_data_raw.len() >= RX_DATA_QUEUE_DWORDS {
            write.truncated = true;
            return;
        }
        let mut word = [0; 4];
        word[..write.word.len()].copy_from_slice(&write.word);
        self.tti_rx_data_raw.push_back(u32::from_le_bytes(word));
        write.accepted += write.word.len() as u32;
        write.word.clear();
    }

    /// RX bus model: `write` ended. Flushes its last partial DWORD and posts its RX
    /// descriptor. A truncated write reports the bytes accepted and error 1, as the
    /// i3c-core was observed to do on hardware.
    fn finish_rx_write(&mut self, mut write: RxWrite) {
        if !write.truncated && !write.word.is_empty() {
            self.push_rx_word(&mut write);
        }
        let (len, error) = if write.truncated {
            (write.accepted, 1)
        } else {
            (write.len, write.error)
        };
        self.tti_rx_desc_queue_raw
            .push_back(len | ((error as u32) << 28));
    }

    /// RX data threshold in DWORDs (2^(N+1), N = RX_DATA_THLD) while RX_DATA_THLD_STAT is
    /// enabled.
    fn rx_data_thld_dwords(&mut self) -> Option<usize> {
        if !self
            .interrupt_enable
            .reg
            .is_set(InterruptEnable::RxDataThldStatEn)
        {
            return None;
        }
        let thld = self
            .generated
            .read_i3c_ec_tti_tti_data_buffer_thld_ctrl()
            .reg
            .read(TtiDataBufferThldCtrl::RxDataThld);
        Some(1usize << (thld + 1))
    }

    /// Like hardware, RX_DATA_THLD_STAT is set, if enabled, by a received byte while the
    /// RX data queue already holds 2^(N+1) complete DWORDs (N = RX_DATA_THLD). The DWORD a
    /// byte completes is not counted yet, so a write sets it only if it leaves more than
    /// 2^(N+1) DWORDs queued.
    fn raise_rx_data_thld(&mut self) {
        if self
            .rx_data_thld_dwords()
            .is_some_and(|thld| self.tti_rx_data_raw.len() > thld)
        {
            self.interrupt_status
                .reg
                .modify(InterruptStatus::RxDataThldStat::SET);
        }
    }

    fn check_interrupts(&mut self) {
        // TODO: implement the timeout interrupts

        if self.tx_desc_in_flight && !self.i3c_target.has_pending_response() {
            self.tx_desc_in_flight = false;
            self.interrupt_status
                .reg
                .modify(InterruptStatus::TxDescComplete::SET);
        }

        self.interrupt_status
            .reg
            .modify(if self.ibi_status.is_some() {
                InterruptStatus::IbiDone::SET
            } else {
                InterruptStatus::IbiDone::CLEAR
            });

        // Set RxDescStat interrupt if there is a pending write (i.e., data to read from rx registers)
        self.interrupt_status
            .reg
            .modify(if self.tti_rx_desc_queue_raw.is_empty() {
                InterruptStatus::RxDescStat::CLEAR
            } else {
                InterruptStatus::RxDescStat::SET
            });

        let status: ReadWriteRegister<u32, InterruptStatus::Register> = ReadWriteRegister::new(
            self.interrupt_enable.reg.get() & self.interrupt_status.reg.get(),
        );

        self.irq.set_level(status.reg.any_matching_bits_set(
            InterruptStatus::RxDescStat::SET
                + InterruptStatus::RxDataThldStat::SET
                + InterruptStatus::TxDescStat::SET
                + InterruptStatus::RxDescTimeout::SET
                + InterruptStatus::TxDescTimeout::SET
                + InterruptStatus::TxDescComplete::SET
                + InterruptStatus::IbiDone::SET,
        ));
    }

    /// Empty the recovery indirect FIFO and rewind its indices for a new image.
    fn reset_indirect_fifo(&mut self) {
        self.indirect_fifo_data.clear();
        self.indirect_fifo_words_written = 0;
        self.indirect_fifo_words_read = 0;
        // Set Empty bit (bit 0) to indicate FIFO can receive data
        self.i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0
            .reg
            .write(IndirectFifoStatus0::Empty::SET);
    }

    fn check_ibi_buffer(&mut self) {
        if self.pending_ibi.is_some() || self.tti_ibi_buffer.len() < 4 {
            return;
        }
        let desc = IbiDescriptor::read_from_bytes(&self.tti_ibi_buffer[..4]).unwrap();
        let len = desc.data_length() as usize;
        let padded_len = (len + 4).next_multiple_of(4);
        if self.tti_ibi_buffer.len() < padded_len {
            return;
        }
        let (status, polls_remaining) = match self.i3c_target.next_ibi_outcome() {
            I3cIbiOutcome::Complete {
                status,
                after_polls,
            } => (status, Some(after_polls.max(1))),
            I3cIbiOutcome::Missing => (I3cIbiStatus::Success, None),
        };
        self.pending_ibi = Some(PendingIbi {
            mdb: (desc.0 >> 24) as u8,
            data: self.tti_ibi_buffer[4..4 + len].to_vec(),
            status,
            polls_remaining,
        });
        self.tti_ibi_buffer.drain(..padded_len);
        // A newly queued IBI must not wait for the slow idle poll.
        if polls_remaining.is_some() {
            self.timer.schedule_poll_in(1);
        }
    }

    fn complete_pending_ibi(&mut self) {
        let Some(mut pending) = self.pending_ibi.take() else {
            return;
        };
        match pending.polls_remaining {
            Some(0 | 1) => {
                if pending.status == I3cIbiStatus::Success {
                    self.i3c_target.send_ibi(pending.mdb, pending.data);
                }
                self.ibi_status = Some(ReadWriteRegister::new(
                    Status::LastIbiStatus.val(pending.status as u32).value,
                ));
            }
            remaining => {
                pending.polls_remaining = remaining.map(|n| n - 1);
                self.pending_ibi = Some(pending);
            }
        }
    }

    pub fn incoming_caliptra_event(&mut self, event: Event) {
        match &event.event {
            EventData::MemoryRead { start_addr, len } => {
                let mut response = Vec::new();
                for _ in 0..(*len) / std::mem::size_of::<u32>() as u32 {
                    match self
                        .read_recovery_interface(caliptra_emu_types::RvSize::Word, *start_addr)
                    {
                        Ok(data) => {
                            response.extend_from_slice(&data.to_le_bytes());
                        }
                        Err(err) => {
                            println!("[I3C-Emulator] Error reading recovery interface: {:?}", err);
                            return;
                        }
                    }
                }

                self.events_to_caliptra
                    .as_ref()
                    .unwrap()
                    .send(Event::new(
                        Device::RecoveryIntf,
                        Device::CaliptraCore,
                        EventData::MemoryReadResponse {
                            start_addr: *start_addr,
                            data: response,
                        },
                    ))
                    .unwrap();
            }
            EventData::MemoryWrite { start_addr, data } => {
                self.write_recovery_interface(
                    caliptra_emu_types::RvSize::Word,
                    *start_addr,
                    caliptra_emu_types::RvData::from_le_bytes(data[0..4].try_into().unwrap()),
                )
                .unwrap();
            }
            EventData::RecoveryFifoStatusRequest => {
                // Set the FIFO status to IMAGE_AVAILABLE only if full image is uploaded to the FIFO
                let image_size = self
                    .i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1
                    .reg
                    .get()
                    * std::mem::size_of::<u32>() as u32;
                let status =
                    if image_size == 0 || self.indirect_fifo_data.len() < image_size as usize {
                        0
                    } else {
                        1
                    };

                self.events_to_caliptra
                    .as_ref()
                    .unwrap()
                    .send(Event::new(
                        Device::RecoveryIntf,
                        Device::CaliptraCore,
                        EventData::RecoveryFifoStatusResponse { status },
                    ))
                    .unwrap();
            }
            _ => {}
        }
    }

    pub fn incoming_mcu_event(&mut self, _event: Event) {
        // do nothing for now
    }

    fn read_recovery_interface(
        &mut self,
        size: caliptra_emu_types::RvSize,
        addr: caliptra_emu_types::RvAddr,
    ) -> Result<caliptra_emu_types::RvData, caliptra_emu_bus::BusError> {
        if addr & 0x3 != 0 || size != caliptra_emu_types::RvSize::Word {
            return Err(caliptra_emu_bus::BusError::LoadAddrMisaligned);
        }
        match addr {
            0x000 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_extcap_header()
                    .reg
                    .get(),
            )),
            0x004 => Ok(self.read_i3c_ec_sec_fw_recovery_if_prot_cap_0()),
            0x008 => Ok(self.read_i3c_ec_sec_fw_recovery_if_prot_cap_1()),
            0x00c => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_prot_cap_2().reg.get(),
            )),
            0x010 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_prot_cap_3().reg.get(),
            )),
            0x014 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_device_id_0().reg.get(),
            )),
            0x018 => Ok(self.read_i3c_ec_sec_fw_recovery_if_device_id_1()),
            0x01c => Ok(self.read_i3c_ec_sec_fw_recovery_if_device_id_2()),
            0x020 => Ok(self.read_i3c_ec_sec_fw_recovery_if_device_id_3()),
            0x024 => Ok(self.read_i3c_ec_sec_fw_recovery_if_device_id_4()),
            0x028 => Ok(self.read_i3c_ec_sec_fw_recovery_if_device_id_5()),
            0x02c => Ok(self.read_i3c_ec_sec_fw_recovery_if_device_id_reserved()),
            0x030 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_device_status_0()
                    .reg
                    .get(),
            )),
            0x034 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_device_status_1()
                    .reg
                    .get(),
            )),
            0x038 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_device_reset().reg.get(),
            )),
            0x03c => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_recovery_ctrl()
                    .reg
                    .get(),
            )),
            0x040 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_recovery_status()
                    .reg
                    .get(),
            )),
            0x044 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_hw_status().reg.get(),
            )),
            0x048 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0()
                    .reg
                    .get(),
            )),
            0x04c => Ok(self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1()),
            0x050 => Ok(caliptra_emu_types::RvData::from(
                self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0()
                    .reg
                    .get(),
            )),
            0x054 => Ok(self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_1()),
            0x058 => Ok(self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_2()),
            0x05c => Ok(self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_3()),
            0x060 => Ok(self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_4()),
            0x064 => Ok(self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_reserved()),
            0x068 => Ok(self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_data()),
            0x210..0x214 => Ok(self
                .read_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access()
                .reg
                .get()),

            _ => Err(caliptra_emu_bus::BusError::LoadAccessFault),
        }
    }

    fn write_recovery_interface(
        &mut self,
        size: caliptra_emu_types::RvSize,
        addr: caliptra_emu_types::RvAddr,
        val: caliptra_emu_types::RvData,
    ) -> Result<(), caliptra_emu_bus::BusError> {
        if addr & 0x3 != 0 || size != caliptra_emu_types::RvSize::Word {
            return Err(caliptra_emu_bus::BusError::StoreAddrMisaligned);
        }
        match addr {
            0x00c => {
                self.write_i3c_ec_sec_fw_recovery_if_prot_cap_2(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x010 => {
                self.write_i3c_ec_sec_fw_recovery_if_prot_cap_3(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x014 => {
                self.write_i3c_ec_sec_fw_recovery_if_device_id_0(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x018 => {
                self.write_i3c_ec_sec_fw_recovery_if_device_id_1(val);
                Ok(())
            }
            0x01c => {
                self.write_i3c_ec_sec_fw_recovery_if_device_id_2(val);
                Ok(())
            }
            0x020 => {
                self.write_i3c_ec_sec_fw_recovery_if_device_id_3(val);
                Ok(())
            }
            0x024 => {
                self.write_i3c_ec_sec_fw_recovery_if_device_id_4(val);
                Ok(())
            }
            0x028 => {
                self.write_i3c_ec_sec_fw_recovery_if_device_id_5(val);
                Ok(())
            }
            0x030 => {
                self.write_i3c_ec_sec_fw_recovery_if_device_status_0(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x034 => {
                self.write_i3c_ec_sec_fw_recovery_if_device_status_1(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x038 => {
                // Recovery-controller ingress is a hardware update, not W1C.
                self.i3c_ec_sec_fw_recovery_if_device_reset
                    .reg
                    .set(val & 0x00ff_ffff);
                Ok(())
            }
            0x03c => {
                self.write_i3c_ec_sec_fw_recovery_if_recovery_ctrl(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x040 => {
                self.write_i3c_ec_sec_fw_recovery_if_recovery_status(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x044 => {
                self.write_i3c_ec_sec_fw_recovery_if_hw_status(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x048 => {
                self.write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            0x04c => {
                self.write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1(val);
                Ok(())
            }
            0x210 => {
                self.write_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
                Ok(())
            }
            _ => Err(caliptra_emu_bus::BusError::StoreAccessFault),
        }
    }
}

impl I3cPeripheral for I3c {
    fn generated(&mut self) -> Option<&mut I3cGenerated> {
        Some(&mut self.generated)
    }

    fn register_event_channels(
        &mut self,
        events_to_caliptra: mpsc::Sender<Event>,
        events_from_caliptra: mpsc::Receiver<Event>,
        events_to_mcu: mpsc::Sender<Event>,
        events_from_mcu: mpsc::Receiver<Event>,
    ) {
        self.events_to_caliptra = Some(events_to_caliptra);
        self.events_from_caliptra = Some(events_from_caliptra);
        self.events_to_mcu = Some(events_to_mcu);
        self.events_from_mcu = Some(events_from_mcu);
        if let Some(next_poll) = self.next_poll.take() {
            self.timer.cancel(next_poll);
        }
        self.next_poll = Some(self.timer.schedule_poll_in(self.poll_interval()));
    }
    fn read_i3c_base_hci_version(&mut self) -> RvData {
        RvData::from(Self::HCI_VERSION)
    }

    fn read_i3c_ec_tti_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::Status::Register,
    > {
        self.ibi_status
            .take()
            .unwrap_or_else(|| ReadWriteRegister::new(0))
    }

    fn read_i3c_ec_tti_interrupt_enable(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::InterruptEnable::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(self.interrupt_enable.reg.get())
    }

    fn read_i3c_ec_tti_interrupt_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::InterruptStatus::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(self.interrupt_status.reg.get())
    }

    fn write_i3c_ec_tti_interrupt_status(
        &mut self,

        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::InterruptStatus::Register,
        >,
    ) {
        let current = self.interrupt_status.reg.get();
        let new = val.reg.get();
        // clear the interrupts that are set
        self.interrupt_status.reg.set(current & !new);
        self.check_interrupts();
    }

    fn write_i3c_ec_tti_interrupt_enable(
        &mut self,

        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::InterruptEnable::Register,
        >,
    ) {
        self.interrupt_enable.reg.set(val.reg.get());
    }

    fn write_i3c_ec_tti_tti_ibi_port(&mut self, val: RvData) {
        self.tti_ibi_buffer
            .extend_from_slice(val.to_le_bytes().as_ref());
        self.check_ibi_buffer();
        self.check_interrupts();
    }

    fn read_i3c_ec_stdby_ctrl_mode_stby_cr_capabilities(
        &mut self,
    ) -> ReadWriteRegister<u32, StbyCrCapabilities::Register> {
        ReadWriteRegister::new(StbyCrCapabilities::TargetXactSupport.val(1).value)
    }

    fn read_i3c_ec_stdby_ctrl_mode_stby_cr_device_addr(
        &mut self,
    ) -> ReadWriteRegister<u32, StbyCrDeviceAddr::Register> {
        let val = match self.i3c_target.get_address() {
            Some(addr) => {
                StbyCrDeviceAddr::DynamicAddr.val(addr.into())
                    + StbyCrDeviceAddr::DynamicAddrValid::SET
            }
            None => StbyCrDeviceAddr::StaticAddr.val(0x3d) + StbyCrDeviceAddr::StaticAddrValid::SET,
        };
        ReadWriteRegister::new(val.value)
    }

    fn read_i3c_ec_tti_extcap_header(&mut self) -> ReadWriteRegister<u32, ExtcapHeader::Register> {
        ReadWriteRegister::new(ExtcapHeader::CapId.val(0xc4).value)
    }

    fn read_i3c_ec_tti_queue_status(&mut self) -> ReadWriteRegister<u32, QueueStatus::Register> {
        // The RX flags follow the queues; TX and IBI keep their reset value (empty).
        ReadWriteRegister::new(
            (QueueStatus::RxDescQueueEmpty.val(self.tti_rx_desc_queue_raw.is_empty() as u32)
                + QueueStatus::RxDataQueueEmpty.val(self.tti_rx_data_raw.is_empty() as u32)
                + QueueStatus::TxDescQueueEmpty::SET
                + QueueStatus::TxDataQueueEmpty::SET
                + QueueStatus::IbiQueueEmpty::SET)
                .value,
        )
    }

    fn read_i3c_ec_tti_rx_desc_queue_port(&mut self) -> u32 {
        let desc = self.tti_rx_desc_queue_raw.pop_front().unwrap_or(0);
        self.check_interrupts();
        desc
    }

    fn read_i3c_ec_tti_rx_data_port(&mut self) -> u32 {
        // Descriptor pops must not flush unread data. Otherwise a driver that
        // fails to drain a rejected packet would appear to recover correctly.
        let Some(data) = self.tti_rx_data_raw.pop_front() else {
            return 0;
        };
        // Like hardware, popping a word from the RX data queue clears RX_DATA_THLD_STAT.
        if self
            .interrupt_status
            .reg
            .is_set(InterruptStatus::RxDataThldStat)
        {
            self.interrupt_status
                .reg
                .modify(InterruptStatus::RxDataThldStat::CLEAR);
            self.check_interrupts();
        }
        data
    }

    fn write_i3c_ec_tti_tx_desc_queue_port(&mut self, val: u32) {
        self.tti_tx_desc_queue_raw.push_back(val);
        self.tti_tx_data_raw.push_back(vec![]);
        self.write_tx_data_into_target();
    }

    fn write_i3c_ec_tti_tx_data_port(&mut self, val: u32) {
        let bypass_cfg = self
            .i3c_ec_soc_mgmt_if_rec_intf_cfg
            .reg
            .read(RecIntfCfg::RecIntfBypass);
        // The i3c-core in both HW revisions sends these writes to the
        // recovery FIFO while REC_INTF_BYPASS is set, so the 2.0.x path below,
        // which sends data to the i3c core target, is only for writes without
        // bypass.
        if self.hw_revision >= Version::new(2, 0, 0)
            && self.hw_revision < Version::new(2, 1, 0)
            && bypass_cfg != I3C_REC_INT_BYPASS_AXI_DIRECT
        {
            // for HW revision 2.0.x, data is written to i3c core target
            self.tti_tx_data_raw
                .back_mut()
                .unwrap()
                .extend_from_slice(&val.to_le_bytes());
            self.write_tx_data_into_target();
        } else {
            // for HW revision 2.1.0 and later, data can be written to i3c core or recovery interface
            if bypass_cfg == I3C_REC_INT_BYPASS_I3C_CORE || !self.tti_tx_data_raw.is_empty() {
                // Route to I3C core TTI when bypass is not set, OR when a TTI TX
                // descriptor is pending (tti_tx_data_raw non-empty). The latter case
                // handles the scenario after a FirmwareBootReset where real HW would
                // have cleared the bypass register but the emulator doesn't reset
                // peripheral state across MCU resets.
                let to_append = val.to_le_bytes();
                let idx = self.tti_tx_data_raw.len() - 1;
                self.tti_tx_data_raw[idx].extend_from_slice(&to_append);
                self.write_tx_data_into_target();
            } else if bypass_cfg == I3C_REC_INT_BYPASS_AXI_DIRECT {
                let cms = self
                    .i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0
                    .reg
                    .read(IndirectFifoCtrl0::Cms);
                if cms != 0 {
                    println!("CMS {cms} not supported");
                    return;
                }

                // The whole image is kept so Caliptra can read it once uploaded;
                // only the software-visible indices behave like a 64-dword ring.
                self.indirect_fifo_data
                    .extend_from_slice(&val.to_le_bytes());
                self.indirect_fifo_words_written += 1;
            } else {
                println!("[I3C-Emulator] Unknown bypass configuration: {bypass_cfg}");
            }
        }
    }

    fn read_i3c_ec_tti_tti_queue_size(&mut self) -> ReadWriteRegister<u32, TtiQueueSize::Register> {
        ReadWriteRegister::new(
            (TtiQueueSize::RxDataBufferSize.val(5)
                + TtiQueueSize::TxDataBufferSize.val(5)
                + TtiQueueSize::RxDescBufferSize.val(5)
                + TtiQueueSize::TxDescBufferSize.val(5))
            .value,
        )
    }

    fn write_i3c_ec_sec_fw_recovery_if_prot_cap_2(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::ProtCap2::Register,
        >,
    ) {
        self.i3c_ec_sec_fw_recovery_if_prot_cap_2
            .reg
            .set(val.reg.get());
    }

    fn read_i3c_ec_sec_fw_recovery_if_prot_cap_2(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::ProtCap2::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(
            self.i3c_ec_sec_fw_recovery_if_prot_cap_2.reg.get(),
        )
    }

    fn write_i3c_ec_sec_fw_recovery_if_device_status_0(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::DeviceStatus0::Register,
        >,
    ) {
        let current_status = self
            .i3c_ec_sec_fw_recovery_if_device_status_0
            .reg
            .read(DeviceStatus0::DevStatus);
        // DevStatus is 0x3 when the device is ready for a new image
        if val.reg.read(DeviceStatus0::DevStatus) == 0x3 && current_status != 0x3 {
            // Reset the device status, when the device is ready for a new image
            self.i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0
                .reg
                .set(0);
            self.reset_indirect_fifo();
        }
        self.i3c_ec_sec_fw_recovery_if_device_status_0
            .reg
            .set(val.reg.get());
    }

    fn read_i3c_ec_sec_fw_recovery_if_device_status_0(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::DeviceStatus0::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(
            self.i3c_ec_sec_fw_recovery_if_device_status_0.reg.get(),
        )
    }

    fn write_i3c_ec_sec_fw_recovery_if_recovery_status(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::RecoveryStatus::Register,
        >,
    ) {
        self.i3c_ec_sec_fw_recovery_if_recovery_status
            .reg
            .set(val.reg.get());
    }

    fn read_i3c_ec_sec_fw_recovery_if_recovery_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::RecoveryStatus::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(
            self.i3c_ec_sec_fw_recovery_if_recovery_status.reg.get(),
        )
    }

    fn write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::IndirectFifoCtrl0::Register,
        >,
    ) {
        self.i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0
            .reg
            .set(val.reg.get());
    }

    fn read_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1(
        &mut self,
    ) -> caliptra_emu_types::RvData {
        caliptra_emu_types::RvData::from(
            self.i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1
                .reg
                .get(),
        )
    }

    fn write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1(
        &mut self,
        val: caliptra_emu_types::RvData,
    ) {
        self.reset_indirect_fifo();
        self.i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1
            .reg
            .set(val);
    }

    fn read_i3c_ec_sec_fw_recovery_if_indirect_fifo_data(&mut self) -> caliptra_emu_types::RvData {
        let cms = self
            .i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0
            .reg
            .read(IndirectFifoCtrl0::Cms);
        if cms != 0 {
            println!("CMS {cms} not supported");
            return 0xffff_ffff;
        }

        let address = self.indirect_fifo_words_read * std::mem::size_of::<u32>() as u32;
        let image_len = self
            .i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1
            .reg
            .get()
            * std::mem::size_of::<u32>() as u32;
        if address >= image_len {
            return 0xffff_ffff;
        };
        if address >= image_len - 4 {
            self.i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0
                .reg
                .modify(IndirectFifoStatus0::Full::SET + IndirectFifoStatus0::Empty::CLEAR);
        }

        let address: usize = address.try_into().unwrap();
        let range = address..(address + 4);
        let data = &self.indirect_fifo_data.clone()[range];
        self.indirect_fifo_words_read += 1;

        u32::from_le_bytes(data.try_into().unwrap())
    }

    fn read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::IndirectFifoStatus0::Register,
    > {
        // Without Caliptra connected (streaming boot), only MCU firmware can
        // drain the FIFO, so report EMPTY and FULL from the FIFO level as the
        // i3c-core does. With Caliptra connected (flash boot), return the
        // stored register, which keeps EMPTY set: the MCU ROM waits for EMPTY
        // before writing each chunk, and the emulated Caliptra drains the
        // FIFO only after the whole image is loaded.
        if self.events_to_caliptra.is_none() {
            let used = self
                .indirect_fifo_words_written
                .saturating_sub(self.indirect_fifo_words_read);
            return caliptra_emu_bus::ReadWriteRegister::new(
                (IndirectFifoStatus0::Empty.val(u32::from(used == 0))
                    + IndirectFifoStatus0::Full.val(u32::from(used >= INDIRECT_FIFO_DEPTH)))
                .value,
            );
        }
        caliptra_emu_bus::ReadWriteRegister::new(
            self.i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0
                .reg
                .get(),
        )
    }

    fn read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_1(
        &mut self,
    ) -> caliptra_emu_types::RvData {
        self.indirect_fifo_words_written % INDIRECT_FIFO_DEPTH
    }

    fn read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_2(
        &mut self,
    ) -> caliptra_emu_types::RvData {
        self.indirect_fifo_words_read % INDIRECT_FIFO_DEPTH
    }

    fn read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_3(
        &mut self,
    ) -> caliptra_emu_types::RvData {
        INDIRECT_FIFO_DEPTH
    }

    fn read_i3c_ec_sec_fw_recovery_if_device_reset(
        &mut self,
    ) -> ReadWriteRegister<u32, DeviceReset::Register> {
        ReadWriteRegister::new(self.i3c_ec_sec_fw_recovery_if_device_reset.reg.get())
    }

    fn write_i3c_ec_sec_fw_recovery_if_device_reset(
        &mut self,
        val: ReadWriteRegister<u32, DeviceReset::Register>,
    ) {
        let value = val.reg.get();
        let reset_ctrl = self.i3c_ec_sec_fw_recovery_if_device_reset.reg.get() & 0xff & !value;
        self.i3c_ec_sec_fw_recovery_if_device_reset
            .reg
            .set(reset_ctrl | (value & 0x00ff_ff00));
    }

    fn read_i3c_ec_sec_fw_recovery_if_recovery_ctrl(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::RecoveryCtrl::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(
            self.i3c_ec_sec_fw_recovery_if_recovery_ctrl.reg.get(),
        )
    }

    fn read_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::RecIntfRegW1cAccess::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(
            self.i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access.reg.get(),
        )
    }

    fn write_i3c_ec_sec_fw_recovery_if_recovery_ctrl(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::RecoveryCtrl::Register,
        >,
    ) {
        self.i3c_ec_sec_fw_recovery_if_recovery_ctrl
            .reg
            .set(val.reg.get());
    }
    fn read_i3c_ec_soc_mgmt_if_rec_intf_cfg(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::RecIntfCfg::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(self.i3c_ec_soc_mgmt_if_rec_intf_cfg.reg.get())
    }
    fn write_i3c_ec_soc_mgmt_if_rec_intf_cfg(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::RecIntfCfg::Register,
        >,
    ) {
        self.i3c_ec_soc_mgmt_if_rec_intf_cfg.reg.set(val.reg.get());
    }

    fn write_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::RecIntfRegW1cAccess::Register,
        >,
    ) {
        self.i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access
            .reg
            .set(val.reg.get());

        // Update recovery ctrl register
        let new_activate_rec_img = self
            .i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access
            .reg
            .read(caliptra_mcu_registers_generated::i3c::bits::RecIntfRegW1cAccess::RecoveryCtrlActivateRecImg);

        let recovery_ctrl = self.read_i3c_ec_sec_fw_recovery_if_recovery_ctrl();
        recovery_ctrl
            .reg
            .modify(RecoveryCtrl::ActivateRecImg.val(new_activate_rec_img));
        self.write_i3c_ec_sec_fw_recovery_if_recovery_ctrl(recovery_ctrl);

        // Update indirect memory reset
        let new_indirect_fifo_reset = self.i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access.reg.read(
            caliptra_mcu_registers_generated::i3c::bits::RecIntfRegW1cAccess::IndirectFifoCtrlReset,
        );
        let indirect_fifo_ctrl_0 = self.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0();
        indirect_fifo_ctrl_0
            .reg
            .modify(IndirectFifoCtrl0::Reset.val(new_indirect_fifo_reset));
        self.write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0(indirect_fifo_ctrl_0);

        // Update device reset
        let new_device_reset = self.i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access.reg.read(
            caliptra_mcu_registers_generated::i3c::bits::RecIntfRegW1cAccess::DeviceResetCtrl,
        );
        if self
            .i3c_ec_soc_mgmt_if_rec_intf_cfg
            .reg
            .read(RecIntfCfg::RecIntfBypass)
            == I3C_REC_INT_BYPASS_AXI_DIRECT
        {
            self.i3c_ec_sec_fw_recovery_if_device_reset
                .reg
                .modify(DeviceReset::ResetCtrl.val(new_device_reset));
        }
    }

    fn poll(&mut self) {
        self.complete_pending_ibi();
        self.check_ibi_buffer();
        self.read_rx_data_into_buffer();
        self.write_tx_data_into_target();
        self.check_interrupts();
        if self.incoming_poll_pending.swap(false, Ordering::Relaxed) {
            self.timer.schedule_poll_in(1);
        }
        // Every peripheral's poll request polls the whole bus, so schedule
        // the periodic poll only once the previous one has fired. Scheduling
        // one on every call multiplies the pending polls until one fires on
        // every clock cycle.
        if self.timer.fired(&mut self.next_poll) {
            self.next_poll = Some(self.timer.schedule_poll_in(self.poll_interval()));
        }

        if let Some(events_from_caliptra) = &self.events_from_caliptra {
            // Collect all events first to avoid borrowing issues
            let mut events = Vec::new();
            while let Ok(event) = events_from_caliptra.try_recv() {
                events.push(event);
            }
            // Now process events
            for event in events {
                match event.dest {
                    Device::RecoveryIntf => {
                        self.incoming_caliptra_event(event);
                    }
                    // route to the MCU
                    Device::MCU => {
                        self.events_to_mcu.as_mut().unwrap().send(event).unwrap();
                    }
                    Device::ExternalTestSram => {
                        self.events_to_mcu.as_mut().unwrap().send(event).unwrap();
                    }
                    Device::McuMbox0Sram => {
                        self.events_to_mcu.as_mut().unwrap().send(event).unwrap();
                    }
                    Device::McuMbox1Sram => {
                        self.events_to_mcu.as_mut().unwrap().send(event).unwrap();
                    }
                    _ => {}
                }
            }
        }
        if let Some(events_from_mcu) = &self.events_from_mcu {
            // Collect all events first to avoid borrowing issues
            let mut events = Vec::new();
            while let Ok(event) = events_from_mcu.try_recv() {
                events.push(event);
            }
            // Now process events
            for event in events {
                match event.dest {
                    Device::RecoveryIntf => {
                        self.incoming_mcu_event(event);
                    }
                    Device::CaliptraCore => {
                        self.events_to_caliptra
                            .as_mut()
                            .unwrap()
                            .send(event)
                            .unwrap();
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "i3c_tests.rs"]
mod target_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_emu_bus::Bus;
    use caliptra_emu_cpu::Pic;
    use caliptra_emu_types::{RvAddr, RvSize};
    use caliptra_mcu_emulator_registers_generated::root_bus::AutoRootBus;
    use caliptra_mcu_testing_common::i3c::{
        DynamicI3cAddress, I3cTcriCommand, I3cTcriCommandXfer, ImmediateDataTransferCommand,
    };

    const TTI_RX_DESC_QUEUE_PORT: RvAddr = 0x270;

    #[test]
    fn device_reset_distinguishes_software_w1c_and_hardware_updates() {
        let clock = Clock::new();
        let pic = Pic::new();
        let mut controller = I3cController::default();
        let mut i3c = I3c::new(
            &clock,
            &mut controller,
            pic.register_irq(2),
            Version::new(2, 1, 0),
            Arc::new(Mutex::new(())),
        );
        let read = |i3c: &mut I3c| i3c.read_i3c_ec_sec_fw_recovery_if_device_reset().reg.get();
        assert_eq!(read(&mut i3c), 0);
        i3c.write_i3c_ec_sec_fw_recovery_if_device_reset(ReadWriteRegister::new(0x0056_3411));
        assert_eq!(read(&mut i3c), 0x0056_3400);

        // The SoC mock aperture is effective only in bypass mode.
        i3c.write_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access(ReadWriteRegister::new(0x11));
        assert_eq!(read(&mut i3c), 0x0056_3400);
        i3c.write_i3c_ec_soc_mgmt_if_rec_intf_cfg(ReadWriteRegister::new(
            I3C_REC_INT_BYPASS_AXI_DIRECT,
        ));
        i3c.write_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access(ReadWriteRegister::new(0x11));
        assert_eq!(read(&mut i3c), 0x0056_3411);
        i3c.write_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access(ReadWriteRegister::new(0x10));
        assert_eq!(read(&mut i3c), 0x0056_3410);
        i3c.write_i3c_ec_soc_mgmt_if_rec_intf_reg_w1_c_access(ReadWriteRegister::new(0x11));
        i3c.write_i3c_ec_sec_fw_recovery_if_device_reset(ReadWriteRegister::new(0x0056_3401));
        assert_eq!(read(&mut i3c), 0x0056_3410);
        i3c.write_i3c_ec_sec_fw_recovery_if_device_reset(ReadWriteRegister::new(0x0056_3410));
        assert_eq!(read(&mut i3c), 0x0056_3400);

        // Actual recovery ingress also sets bits, instead of acknowledging them.
        i3c.write_i3c_ec_soc_mgmt_if_rec_intf_cfg(ReadWriteRegister::new(
            I3C_REC_INT_BYPASS_I3C_CORE,
        ));
        i3c.write_recovery_interface(RvSize::Word, 0x38, 0xff12_3411)
            .unwrap();
        assert_eq!(read(&mut i3c), 0x0012_3411);
        i3c.write_recovery_interface(RvSize::Word, 0x38, 0x0012_3410)
            .unwrap();
        assert_eq!(read(&mut i3c), 0x0012_3410);
        i3c.write_i3c_ec_sec_fw_recovery_if_device_reset(ReadWriteRegister::new(0x0012_34ff));
        assert_eq!(read(&mut i3c), 0x0012_3400);
    }

    /// The indirect FIFO indices must wrap at the FIFO depth like hardware,
    /// so firmware cannot use them to track how much of an image was sent.
    #[test]
    fn recovery_fifo_indices_wrap_at_fifo_depth() {
        let clock = Clock::new();
        let pic = Pic::new();
        let mut i3c_controller = I3cController::default();
        let mut i3c = I3c::new(
            &clock,
            &mut i3c_controller,
            pic.register_irq(2),
            Version::new(2, 1, 0),
            Arc::new(Mutex::new(())),
        );
        i3c.write_i3c_ec_soc_mgmt_if_rec_intf_cfg(ReadWriteRegister::new(
            I3C_REC_INT_BYPASS_AXI_DIRECT,
        ));

        // More than one FIFO's worth of data, ending mid-FIFO.
        let image: Vec<u32> = (0..INDIRECT_FIFO_DEPTH * 2 + 5).collect();
        i3c.write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1(image.len() as u32);
        assert_eq!(
            i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_3(),
            INDIRECT_FIFO_DEPTH
        );

        let write_indices: Vec<u32> = image
            .iter()
            .map(|&word| {
                i3c.write_i3c_ec_tti_tx_data_port(word);
                i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_1()
            })
            .collect();
        let read_back: Vec<(u32, u32)> = image
            .iter()
            .map(|_| {
                let word = i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_data();
                (
                    word,
                    i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_2(),
                )
            })
            .collect();

        let expected_indices: Vec<u32> = (1..=image.len() as u32)
            .map(|n| n % INDIRECT_FIFO_DEPTH)
            .collect();
        assert_eq!(write_indices, expected_indices);
        assert_eq!(
            read_back.iter().map(|&(_, idx)| idx).collect::<Vec<_>>(),
            expected_indices
        );
        assert_eq!(
            read_back.iter().map(|&(word, _)| word).collect::<Vec<_>>(),
            image
        );
    }

    /// With bypass set, the i3c-core sends TTI_TX_DATA_PORT writes to the
    /// recovery FIFO in both HW revisions.
    #[test]
    fn bypass_tx_data_goes_to_recovery_fifo() {
        for version in [Version::new(2, 0, 0), Version::new(2, 1, 0)] {
            let clock = Clock::new();
            let pic = Pic::new();
            let mut i3c_controller = I3cController::default();
            let mut i3c = I3c::new(
                &clock,
                &mut i3c_controller,
                pic.register_irq(2),
                version.clone(),
                Arc::new(Mutex::new(())),
            );
            i3c.write_i3c_ec_soc_mgmt_if_rec_intf_cfg(ReadWriteRegister::new(
                I3C_REC_INT_BYPASS_AXI_DIRECT,
            ));
            i3c.write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1(2);
            i3c.write_i3c_ec_tti_tx_data_port(0x1234_5678);
            i3c.write_i3c_ec_tti_tx_data_port(0x9abc_def0);

            assert_eq!(
                i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_1(),
                2,
                "HW revision {version}"
            );
            assert_eq!(
                i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_data(),
                0x1234_5678,
                "HW revision {version}"
            );
            assert_eq!(
                i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_data(),
                0x9abc_def0,
                "HW revision {version}"
            );
        }
    }

    /// When the MCU drains the recovery FIFO (Caliptra not connected), EMPTY
    /// and FULL follow the FIFO level.
    #[test]
    fn recovery_fifo_status_follows_level() {
        for version in [Version::new(2, 0, 0), Version::new(2, 1, 0)] {
            let clock = Clock::new();
            let pic = Pic::new();
            let mut i3c_controller = I3cController::default();
            let mut i3c = I3c::new(
                &clock,
                &mut i3c_controller,
                pic.register_irq(2),
                version.clone(),
                Arc::new(Mutex::new(())),
            );
            let empty_full = |i3c: &mut I3c| {
                let status = i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0();
                (
                    status.reg.is_set(IndirectFifoStatus0::Empty),
                    status.reg.is_set(IndirectFifoStatus0::Full),
                )
            };
            i3c.write_i3c_ec_soc_mgmt_if_rec_intf_cfg(ReadWriteRegister::new(
                I3C_REC_INT_BYPASS_AXI_DIRECT,
            ));
            i3c.write_i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1(INDIRECT_FIFO_DEPTH);
            assert_eq!(empty_full(&mut i3c), (true, false), "HW revision {version}");

            for word in 0..INDIRECT_FIFO_DEPTH {
                i3c.write_i3c_ec_tti_tx_data_port(word);
            }
            assert_eq!(empty_full(&mut i3c), (false, true), "HW revision {version}");

            i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_data();
            assert_eq!(
                empty_full(&mut i3c),
                (false, false),
                "HW revision {version}"
            );

            for _ in 1..INDIRECT_FIFO_DEPTH {
                i3c.read_i3c_ec_sec_fw_recovery_if_indirect_fifo_data();
            }
            assert_eq!(empty_full(&mut i3c), (true, false), "HW revision {version}");
        }
    }

    #[test]
    fn queued_ibi_wakes_idle_peripheral() {
        let clock = Clock::new();
        let pic = Pic::new();
        let mut controller = I3cController::default();
        let mut i3c = I3c::new(
            &clock,
            &mut controller,
            pic.register_irq(2),
            Version::new(2, 0, 0),
            Arc::new(Mutex::new(())),
        );
        i3c.i3c_target
            .set_address(DynamicI3cAddress::new(8).unwrap());

        let mut descriptor = IbiDescriptor(0xae << 24);
        descriptor.set_data_length(2);
        i3c.write_i3c_ec_tti_tti_ibi_port(descriptor.0);
        i3c.write_i3c_ec_tti_tti_ibi_port(0x4400);
        assert!(i3c.ibi_status.is_none());
        assert!(clock
            .increment(1)
            .contains(&caliptra_emu_bus::TimerAction::Poll));
        i3c.poll();
        assert_eq!(i3c.ibi_status.as_ref().unwrap().reg.get(), 0);
    }

    #[test]
    fn receive_i3c_cmd() {
        let clock = Clock::new();
        let pic = Pic::new();
        let irq = pic.register_irq(2);
        let mut i3c_controller = I3cController::default();
        let step_lock = Arc::new(Mutex::new(()));
        let mut i3c = Box::new(I3c::new(
            &clock,
            &mut i3c_controller,
            irq,
            Version::new(2, 0, 0),
            step_lock,
        ));

        assert_eq!(i3c.read_i3c_base_hci_version(), I3c::HCI_VERSION);

        let cmd_bytes: [u8; 8] = [0x01, 0, 0, 0, 0, 0, 0, 0];
        let cmd = I3cTcriCommandXfer {
            cmd: I3cTcriCommand::Immediate(
                ImmediateDataTransferCommand::read_from_bytes(&cmd_bytes[..]).unwrap(),
            ),
            data: Vec::new(),
        };
        i3c_controller
            .tcri_send(DynamicI3cAddress::new(8).unwrap(), cmd)
            .unwrap();

        let mut bus = AutoRootBus::new(
            vec![],
            None,
            None,
            #[cfg(hw_rev = "latest")]
            None,
            #[cfg(hw_rev = "latest")]
            None,
            Some(i3c),
            #[cfg(hw_rev = "latest")]
            None,
            #[cfg(hw_rev = "latest")]
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        for _ in 0..10000 {
            clock.increment_and_process_timer_actions(1, &mut bus);
        }

        assert_eq!(
            bus.read(
                RvSize::Word,
                caliptra_mcu_registers_generated::i3c::I3C_CSR_ADDR + TTI_RX_DESC_QUEUE_PORT
            )
            .unwrap(),
            4
        );
    }

    #[test]
    fn tx_desc_complete_after_response_consumed() {
        let clock = Clock::new();
        let pic = Pic::new();
        let irq = pic.register_irq(2);
        let mut i3c_controller = I3cController::default();
        let step_lock = Arc::new(Mutex::new(()));
        let mut i3c = I3c::new(
            &clock,
            &mut i3c_controller,
            irq,
            Version::new(2, 0, 0),
            step_lock,
        );
        let target_addr = DynamicI3cAddress::new(8).unwrap();
        i3c.i3c_target.set_address(target_addr);

        i3c.write_i3c_ec_tti_tx_desc_queue_port(4);
        i3c.write_i3c_ec_tti_tx_data_port(u32::from_le_bytes([1, 2, 3, 4]));

        assert!(i3c.tx_desc_in_flight);
        assert!(i3c.i3c_target.has_pending_response());
        assert_eq!(
            i3c.interrupt_status
                .reg
                .read(InterruptStatus::TxDescComplete),
            0
        );

        // Consuming the queued response requires an explicit controller read.
        let mut cmd = caliptra_mcu_testing_common::i3c::ReguDataTransferCommand(0);
        cmd.set_rnw(1);
        cmd.set_data_length(4);
        i3c_controller
            .tcri_send(
                target_addr,
                I3cTcriCommandXfer {
                    cmd: I3cTcriCommand::Regular(cmd),
                    data: vec![],
                },
            )
            .unwrap();
        let response = i3c_controller.tcri_receive(target_addr).unwrap();
        assert_eq!(response.data, [1, 2, 3, 4]);

        i3c.check_interrupts();

        assert!(!i3c.tx_desc_in_flight);
        assert_eq!(
            i3c.interrupt_status
                .reg
                .read(InterruptStatus::TxDescComplete),
            1
        );
    }
}
