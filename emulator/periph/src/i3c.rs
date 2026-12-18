/*++
Licensed under the Apache-2.0 license.
File Name:
    i3c.rs
Abstract:
    File contains I3C peripheral implementation.
--*/

use crate::i3c_protocol::{I3cController, I3cIbiOutcome, I3cIbiStatus};
use crate::i3c_recovery::{self, ProtocolError, Request};
use crate::{I3cIncomingCommandClient, I3cTarget};
use caliptra_emu_bus::{ActionHandle, Clock, ReadWriteRegister, Timer};
use caliptra_emu_bus::{Device, Event, EventData};
use caliptra_emu_cpu::Irq;
use caliptra_emu_types::RvData;
use caliptra_mcu_emulator_registers_generated::i3c::{I3cGenerated, I3cPeripheral};
use caliptra_mcu_registers_generated::i3c::bits::{
    DeviceStatus0, ExtcapHeader, IndirectFifoCtrl0, IndirectFifoStatus0, InterruptEnable,
    InterruptStatus, RecIntfCfg, RecoveryCtrl, Status, StbyCrCapabilities, StbyCrDeviceAddr,
    TtiQueueSize,
};
use caliptra_mcu_testing_common::i3c::{
    DynamicI3cAddress, I3cTcriCommand, I3cTcriCommandXfer, I3cTcriResponseXfer, IbiDescriptor,
    ResponseDescriptor, RESPONSE_ERR_NACK,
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
    /// The virtual target that gives a Recovery Agent on the bus access to
    /// the recovery registers.
    recovery_target: I3cTarget,
    /// Framed answer to the last recovery command read, until a private read
    /// collects it.
    recovery_response: Option<Vec<u8>>,
    recovery_trace: i3c_recovery::Trace,
    /// RX Command in u32
    tti_rx_desc_queue_raw: VecDeque<u32>,
    /// RX DATA in u8
    tti_rx_data_raw: VecDeque<Vec<u8>>,
    /// RX DATA currently being read from driver
    tti_rx_current: VecDeque<u8>,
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
    i3c_ec_sec_fw_recovery_if_device_status_1: ReadWriteRegister<u32>,
    i3c_ec_sec_fw_recovery_if_recovery_status: ReadWriteRegister<u32>,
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
        let poll_scheduler = Arc::new(poll_scheduler);
        i3c_target.set_incoming_command_client(poll_scheduler.clone());

        let mut recovery_target = I3cTarget::new_in_order();
        controller.attach_target(recovery_target.clone()).unwrap();
        recovery_target.set_incoming_command_client(poll_scheduler);

        Self {
            i3c_target,
            recovery_target,
            recovery_response: None,
            recovery_trace: i3c_recovery::Trace::from_env(),
            timer,
            tti_rx_desc_queue_raw: VecDeque::new(),
            tti_rx_data_raw: VecDeque::new(),
            tti_rx_current: VecDeque::new(),
            tti_tx_desc_queue_raw: VecDeque::new(),
            tti_tx_data_raw: VecDeque::new(),
            tx_desc_in_flight: false,
            tti_ibi_buffer: vec![],
            pending_ibi: None,
            irq,
            hw_revision,
            i3c_ec_sec_fw_recovery_if_prot_cap_2: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_device_status_0: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_device_status_1: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_recovery_status: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_0: ReadWriteRegister::new(0),
            i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1: ReadWriteRegister::new(0),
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
        }
    }

    pub fn get_dynamic_address(&self) -> Option<DynamicI3cAddress> {
        self.i3c_target.get_address()
    }

    /// Address of the virtual target that serves the recovery registers.
    pub fn get_recovery_address(&self) -> Option<DynamicI3cAddress> {
        self.recovery_target.get_address()
    }

    fn write_tx_data_into_target(&mut self) {
        if !self.tti_tx_desc_queue_raw.is_empty() {
            let resp_desc = ResponseDescriptor::read_from_bytes(
                &self.tti_tx_desc_queue_raw[0].to_le_bytes()[..],
            )
            .unwrap();
            let data_size = resp_desc.data_length().into();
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

    fn read_rx_data_into_buffer(&mut self) {
        if let Some(xfer) = self.i3c_target.read_command() {
            let data_len = xfer.cmd.raw_data_len();
            let error = self.i3c_target.next_rx_error();
            self.tti_rx_desc_queue_raw
                .push_back(data_len as u32 | ((error as u32) << 28));
            let data = match xfer.cmd.clone() {
                I3cTcriCommand::Immediate(imm) => vec![
                    imm.data_byte_1(),
                    imm.data_byte_2(),
                    imm.data_byte_3(),
                    imm.data_byte_4(),
                ],
                _ => xfer.data,
            };
            // Empty writes have a descriptor but no data words in the FIFO.
            if !data.is_empty() {
                self.tti_rx_data_raw.push_back(data);
            }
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

    /// Size in bytes of the image announced in INDIRECT_FIFO_CTRL.
    fn indirect_fifo_image_len(&self) -> usize {
        self.i3c_ec_sec_fw_recovery_if_indirect_fifo_ctrl_1
            .reg
            .get() as usize
            * std::mem::size_of::<u32>()
    }

    /// Append a dword to the recovery indirect FIFO. The whole image is kept
    /// so Caliptra can read it once uploaded; only the software-visible
    /// indices behave like a 64-dword ring.
    fn push_indirect_fifo_word(&mut self, word: u32) {
        self.indirect_fifo_data
            .extend_from_slice(&word.to_le_bytes());
        self.indirect_fifo_words_written += 1;
    }

    /// Serve the transfers that a Recovery Agent sent to the recovery target.
    fn handle_recovery_transfers(&mut self) {
        while let Some(xfer) = self.recovery_target.read_command() {
            if xfer.cmd.is_read() {
                self.answer_recovery_read(&xfer);
                continue;
            }
            // A new command replaces an answer that was never collected.
            self.recovery_response = None;
            let address = self.recovery_target.get_address().unwrap().into();
            let frame = match xfer.cmd {
                // Immediate transfers do not say how many bytes are valid.
                I3cTcriCommand::Immediate(_) => Err(ProtocolError::Length),
                _ => Request::parse(address, &xfer.data),
            };
            let result = frame.and_then(|request| match request {
                Request::Read { command } => {
                    let payload = self.read_recovery_command(command)?;
                    self.recovery_trace.read(command, &payload);
                    self.recovery_response = Some(i3c_recovery::encode_response(address, &payload));
                    Ok(())
                }
                Request::Write { command, payload } => {
                    self.recovery_trace.write(command, payload);
                    self.write_recovery_command(command, payload)
                }
            });
            if let Err(err) = result {
                println!("[I3C-Emulator] Recovery protocol error: {err:?}");
            }
            // The outcome of each command replaces the previous one, as in the
            // i3c-core. The i3c-core reports only CRC errors; the others
            // follow the OCP Recovery specification.
            self.i3c_ec_sec_fw_recovery_if_device_status_0
                .reg
                .modify(DeviceStatus0::ProtError.val(result.err().map_or(0, |err| err as u32)));
        }
    }

    /// Complete a private read with the prepared answer, or NACK it.
    fn answer_recovery_read(&mut self, xfer: &I3cTcriCommandXfer) {
        let mut resp = ResponseDescriptor::default();
        resp.set_tid(xfer.cmd.tid());
        let data = match self.recovery_response.take() {
            Some(mut data) => {
                // As for the main target, length 0 reads the whole answer.
                let requested = xfer.cmd.raw_data_len();
                if requested != 0 {
                    data.truncate(requested);
                }
                data
            }
            None => {
                resp.set_err_status(RESPONSE_ERR_NACK);
                vec![]
            }
        };
        resp.set_data_length(data.len() as u16);
        self.recovery_target
            .set_response(I3cTcriResponseXfer { resp, data });
    }

    /// Payload of a recovery command read from the bus.
    fn read_recovery_command(&mut self, command: u8) -> Result<Vec<u8>, ProtocolError> {
        // Offset of the command's first register, and its length in bytes.
        let (offset, len) = match command {
            i3c_recovery::PROT_CAP => (0x04, 15),
            i3c_recovery::DEVICE_ID => (0x14, 24),
            i3c_recovery::DEVICE_STATUS => (0x30, 7),
            i3c_recovery::DEVICE_RESET => (0x38, 3),
            i3c_recovery::RECOVERY_CTRL => (0x3c, 3),
            i3c_recovery::RECOVERY_STATUS => (0x40, 2),
            i3c_recovery::HW_STATUS => (0x44, 4),
            i3c_recovery::INDIRECT_FIFO_CTRL => {
                // The size follows the 2 bytes of INDIRECT_FIFO_CTRL_0.
                let ctrl = self.recovery_register(0x48).to_le_bytes();
                let size = self.recovery_register(0x4c).to_le_bytes();
                return Ok([&ctrl[..2], &size].concat());
            }
            i3c_recovery::INDIRECT_FIFO_STATUS => {
                let write_index = self.recovery_register(0x54);
                let (status, read_index) = if self.events_to_caliptra.is_some() {
                    // The emulated Caliptra drains the FIFO only after the
                    // whole image is loaded, so there is always space: report
                    // an empty FIFO, with equal indices.
                    (IndirectFifoStatus0::Empty::SET.value, write_index)
                } else {
                    (self.recovery_register(0x50), self.recovery_register(0x58))
                };
                return Ok([
                    status,
                    write_index,
                    read_index,
                    self.recovery_register(0x5c),
                    self.recovery_register(0x60),
                ]
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect());
            }
            _ => return Err(ProtocolError::UnsupportedCommand),
        };
        let mut payload: Vec<u8> = (offset..offset + len)
            .step_by(4)
            .flat_map(|addr| self.recovery_register(addr).to_le_bytes())
            .collect();
        payload.truncate(len as usize);
        Ok(payload)
    }

    /// Carry out a recovery command written from the bus.
    fn write_recovery_command(&mut self, command: u8, payload: &[u8]) -> Result<(), ProtocolError> {
        match (command, payload) {
            (i3c_recovery::DEVICE_RESET, &[reset, forced_recovery, if_ctrl]) => {
                self.set_recovery_register(
                    0x38,
                    u32::from_le_bytes([reset, forced_recovery, if_ctrl, 0]),
                );
                Ok(())
            }
            (i3c_recovery::RECOVERY_CTRL, &[cms, image_selection, activate]) => {
                self.set_recovery_register(
                    0x3c,
                    u32::from_le_bytes([cms, image_selection, activate, 0]),
                );
                Ok(())
            }
            (i3c_recovery::INDIRECT_FIFO_CTRL, &[cms, reset, s0, s1, s2, s3]) => {
                if cms != 0 {
                    return Err(ProtocolError::UnsupportedParameter);
                }
                self.set_recovery_register(0x48, u32::from_le_bytes([cms, reset, 0, 0]));
                self.set_recovery_register(0x4c, u32::from_le_bytes([s0, s1, s2, s3]));
                Ok(())
            }
            (i3c_recovery::INDIRECT_FIFO_DATA, data) if !data.is_empty() => {
                // The i3c-core pads a write to whole dwords.
                for chunk in data.chunks(4) {
                    let mut word = [0; 4];
                    word[..chunk.len()].copy_from_slice(chunk);
                    self.push_indirect_fifo_word(u32::from_le_bytes(word));
                }
                Ok(())
            }
            (
                i3c_recovery::DEVICE_RESET
                | i3c_recovery::RECOVERY_CTRL
                | i3c_recovery::INDIRECT_FIFO_CTRL
                | i3c_recovery::INDIRECT_FIFO_DATA,
                _,
            ) => Err(ProtocolError::Length),
            _ => Err(ProtocolError::UnsupportedCommand),
        }
    }

    fn recovery_register(&mut self, offset: u32) -> u32 {
        self.read_recovery_interface(caliptra_emu_types::RvSize::Word, offset)
            .expect("recovery register offset")
    }

    fn set_recovery_register(&mut self, offset: u32, value: u32) {
        self.write_recovery_interface(caliptra_emu_types::RvSize::Word, offset, value)
            .expect("recovery register offset")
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
                let image_size = self.indirect_fifo_image_len();
                let status = if image_size == 0 || self.indirect_fifo_data.len() < image_size {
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
                self.write_i3c_ec_sec_fw_recovery_if_device_reset(
                    caliptra_emu_bus::ReadWriteRegister::new(val),
                );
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

    fn read_i3c_ec_tti_rx_desc_queue_port(&mut self) -> u32 {
        let desc = self.tti_rx_desc_queue_raw.pop_front().unwrap_or(0);
        self.check_interrupts();
        desc
    }

    fn read_i3c_ec_tti_rx_data_port(&mut self) -> u32 {
        // Descriptor pops must not flush unread data. Otherwise a driver that
        // fails to drain a rejected packet would appear to recover correctly.
        if self.tti_rx_current.is_empty() {
            self.tti_rx_current = self.tti_rx_data_raw.pop_front().unwrap_or_default().into();
        }
        let mut data = self.tti_rx_current.pop_front().unwrap_or(0) as u32;
        data |= (self.tti_rx_current.pop_front().unwrap_or(0) as u32) << 8;
        data |= (self.tti_rx_current.pop_front().unwrap_or(0) as u32) << 16;
        data |= (self.tti_rx_current.pop_front().unwrap_or(0) as u32) << 24;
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
            if bypass_cfg == I3C_REC_INT_BYPASS_I3C_CORE {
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

                self.push_indirect_fifo_word(val);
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

    fn write_i3c_ec_sec_fw_recovery_if_device_status_1(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::i3c::bits::DeviceStatus1::Register,
        >,
    ) {
        self.i3c_ec_sec_fw_recovery_if_device_status_1
            .reg
            .set(val.reg.get());
    }

    fn read_i3c_ec_sec_fw_recovery_if_device_status_1(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::i3c::bits::DeviceStatus1::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(
            self.i3c_ec_sec_fw_recovery_if_device_status_1.reg.get(),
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

        let address = self.indirect_fifo_words_read as usize * std::mem::size_of::<u32>();
        let image_len = self.indirect_fifo_image_len();
        if address >= image_len {
            return 0xffff_ffff;
        };
        if address >= image_len - 4 {
            self.i3c_ec_sec_fw_recovery_if_indirect_fifo_status_0
                .reg
                .modify(IndirectFifoStatus0::Full::SET + IndirectFifoStatus0::Empty::CLEAR);
        }
        // Read the 4-byte word directly from the FIFO backing store. Avoid
        // cloning the entire (up to ~200 KB) image Vec on every word read,
        // which was O(image_size) per access and O(image_size^2) overall.
        let Some(bytes) = self.indirect_fifo_data.get(address..address + 4) else {
            // A Recovery Agent can restart the image while it is being read.
            return 0xffff_ffff;
        };
        let word = u32::from_le_bytes(bytes.try_into().unwrap());
        self.indirect_fifo_words_read += 1;

        word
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
        let device_reset = self.read_i3c_ec_sec_fw_recovery_if_device_reset();
        device_reset.reg.modify(
            caliptra_mcu_registers_generated::i3c::bits::DeviceReset::ResetCtrl
                .val(new_device_reset),
        );
        self.write_i3c_ec_sec_fw_recovery_if_device_reset(device_reset);
    }

    fn poll(&mut self) {
        self.complete_pending_ibi();
        self.check_ibi_buffer();
        self.read_rx_data_into_buffer();
        self.write_tx_data_into_target();
        self.check_interrupts();
        self.handle_recovery_transfers();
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
            Some(i3c),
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
