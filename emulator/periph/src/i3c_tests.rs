// Licensed under the Apache-2.0 license

use super::*;
use caliptra_emu_cpu::Pic;
use caliptra_mcu_testing_common::i3c::{I3cTcriCommandXfer, ReguDataTransferCommand};
use std::sync::mpsc::channel;

struct Fixture {
    _clock: Clock,
    i3c: I3c,
    controller: I3cController,
    target: I3cTarget,
    responses: mpsc::Receiver<caliptra_mcu_testing_common::i3c::I3cBusResponse>,
}

impl Fixture {
    fn new() -> Self {
        let clock = Clock::new();
        let pic = Pic::new();
        let (_, rx) = channel();
        let (tx, responses) = channel();
        let mut controller = I3cController::new(rx, tx);
        let i3c = I3c::new(
            &clock,
            &mut controller,
            pic.register_irq(2),
            Version::new(2, 1, 0),
            Arc::new(Mutex::new(())),
        );
        let target = controller
            .target(i3c.get_dynamic_address().unwrap())
            .unwrap();
        Self {
            _clock: clock,
            i3c,
            controller,
            target,
            responses,
        }
    }

    fn command(&mut self, read: bool, len: u16, data: Vec<u8>) {
        let mut cmd = ReguDataTransferCommand(0);
        cmd.set_rnw(read as u8);
        cmd.set_data_length(len);
        self.target.send_command(I3cTcriCommandXfer {
            cmd: I3cTcriCommand::Regular(cmd),
            data,
        });
        self.i3c.poll();
        self.controller.run_once();
    }

    fn tx(&mut self, bytes: &[u8]) {
        self.i3c
            .write_i3c_ec_tti_tx_desc_queue_port(bytes.len() as u32);
        for chunk in bytes.chunks(4) {
            let mut word = [0; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.i3c
                .write_i3c_ec_tti_tx_data_port(u32::from_le_bytes(word));
        }
    }

    fn ibi(&mut self, data: &[u8]) {
        self.i3c
            .write_i3c_ec_tti_tti_ibi_port(0xae000000 | data.len() as u32);
        for chunk in data.chunks(4) {
            let mut word = [0; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.i3c
                .write_i3c_ec_tti_tti_ibi_port(u32::from_le_bytes(word));
        }
    }

    fn poll(&mut self) {
        self.i3c.poll();
        self.controller.run_once();
    }

    fn consume_ibi_status(&mut self) -> u32 {
        let status = self
            .i3c
            .read_i3c_ec_tti_status()
            .reg
            .read(Status::LastIbiStatus);
        self.i3c
            .write_i3c_ec_tti_interrupt_status(ReadWriteRegister::new(
                InterruptStatus::IbiDone::SET.value,
            ));
        status
    }
}

#[test]
fn tx_waits_for_explicit_read_and_strips_word_padding() {
    let mut f = Fixture::new();
    f.tx(&[1, 2, 3, 4, 5]);
    f.poll();
    assert!(f.responses.try_recv().is_err());
    f.command(true, 0, vec![]);
    let response = f.responses.try_recv().unwrap();
    assert_eq!(response.ibi, None);
    assert_eq!(response.resp.resp.data_length(), 5);
    assert_eq!(response.resp.data, [1, 2, 3, 4, 5]);
    assert!(f.i3c.tti_rx_desc_queue_raw.is_empty());
    assert!(f.i3c.tti_rx_data_raw.is_empty());
    assert!(!f
        .i3c
        .interrupt_status
        .reg
        .is_set(InterruptStatus::RxDescStat));
    f.poll();
    assert!(f.responses.try_recv().is_err());
}

#[test]
fn early_and_short_reads_are_bounded_and_consume_one_packet() {
    let mut f = Fixture::new();
    f.command(true, 3, vec![]);
    assert!(f.responses.try_recv().is_err());
    assert!(f.i3c.tti_rx_desc_queue_raw.is_empty());
    f.tx(&[1, 2, 3, 4, 5]);
    f.tx(&[6, 7]);
    f.poll();
    assert_eq!(f.responses.try_recv().unwrap().resp.data, [1, 2, 3]);
    assert!(f.responses.try_recv().is_err());
    f.command(true, 250, vec![]);
    assert_eq!(f.responses.try_recv().unwrap().resp.data, [6, 7]);
    assert!(f.i3c.tti_rx_desc_queue_raw.is_empty());
}

#[test]
fn ibi_completion_is_separate_and_preserves_payload() {
    let mut f = Fixture::new();
    f.ibi(&[0x12, 0x34, 0x56, 0x78, 0x9a]);
    assert!(f.i3c.ibi_status.is_none());
    assert!(!f.i3c.interrupt_status.reg.is_set(InterruptStatus::IbiDone));
    assert!(f.responses.try_recv().is_err());
    f.poll();
    assert!(f.i3c.interrupt_status.reg.is_set(InterruptStatus::IbiDone));
    let ibi = f.responses.try_recv().unwrap();
    assert_eq!(ibi.ibi, Some(0xae));
    assert_eq!(ibi.resp.resp.data_length(), 5);
    assert_eq!(ibi.resp.data, [0x12, 0x34, 0x56, 0x78, 0x9a]);
    assert_eq!(f.consume_ibi_status(), 0);
    assert!(!f.i3c.interrupt_status.reg.is_set(InterruptStatus::IbiDone));
}

#[test]
fn failed_then_successful_ibi_does_not_consume_queued_tx() {
    let mut f = Fixture::new();
    f.target.queue_ibi_outcome(I3cIbiOutcome::Complete {
        status: I3cIbiStatus::Nack,
        after_polls: 1,
    });
    f.tx(&[1, 2, 3, 4, 5]);
    f.ibi(&[0, 5]);
    f.poll();
    assert_eq!(f.consume_ibi_status(), I3cIbiStatus::Nack as u32);
    assert!(f.responses.try_recv().is_err());
    f.ibi(&[0, 5]);
    f.poll();
    assert_eq!(f.consume_ibi_status(), 0);
    assert_eq!(f.responses.try_recv().unwrap().resp.data, [0, 5]);
    assert!(f.responses.try_recv().is_err());
    assert_eq!(f.target.ibi_attempts(), 2);
    f.command(true, 5, vec![]);
    assert_eq!(f.responses.try_recv().unwrap().resp.data, [1, 2, 3, 4, 5]);
}

#[test]
fn delayed_and_missing_ibi_do_not_signal_early_completion() {
    let mut f = Fixture::new();
    f.target.queue_ibi_outcome(I3cIbiOutcome::Complete {
        status: I3cIbiStatus::PartialData,
        after_polls: 3,
    });
    f.ibi(&[0, 5]);
    for _ in 0..2 {
        f.poll();
        assert!(!f.i3c.interrupt_status.reg.is_set(InterruptStatus::IbiDone));
        assert!(f.responses.try_recv().is_err());
    }
    f.poll();
    assert!(f.i3c.interrupt_status.reg.is_set(InterruptStatus::IbiDone));
    assert_eq!(f.consume_ibi_status(), I3cIbiStatus::PartialData as u32);
    f.target.queue_ibi_outcome(I3cIbiOutcome::Missing);
    f.ibi(&[0, 5]);
    for _ in 0..10 {
        f.poll();
        assert!(!f.i3c.interrupt_status.reg.is_set(InterruptStatus::IbiDone));
        assert!(f.responses.try_recv().is_err());
    }
    assert!(f.i3c.pending_ibi.is_some());
}

#[test]
fn empty_write_does_not_shift_following_packet_data() {
    let mut f = Fixture::new();
    f.command(false, 0, vec![]);
    f.command(false, 5, vec![1, 2, 3, 4, 5]);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_desc_queue_port(), 0);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_desc_queue_port(), 5);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 0x04030201);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 5);
    assert!(f.i3c.tti_rx_data_raw.is_empty());
}

#[test]
fn rx_descriptor_pop_does_not_flush_unread_data() {
    let mut f = Fixture::new();
    f.command(false, 5, vec![1, 2, 3, 4, 5]);
    f.command(false, 4, vec![6, 7, 8, 9]);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_desc_queue_port(), 5);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_desc_queue_port(), 4);
    // Data is an independent FIFO. Popping the second descriptor must leave
    // the first packet's unread bytes (and final-word padding) at its head.
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 0x04030201);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 5);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 0x09080706);
}

#[test]
fn rx_error_then_oversized_then_valid_write_preserves_fifo_boundaries() {
    let mut f = Fixture::new();
    f.target.queue_rx_error(1);
    // A controller read must not consume a fault meant for an RX write.
    f.command(true, 0, vec![]);
    assert!(f.i3c.tti_rx_desc_queue_raw.is_empty());
    f.command(false, 5, vec![1, 2, 3, 4, 5]);
    f.command(false, 251, vec![0x55; 251]);
    f.command(false, 3, vec![7, 8, 9]);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_desc_queue_port(), 0x10000005);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 0x04030201);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 5);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_desc_queue_port(), 251);
    for _ in 0..62 {
        assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 0x55555555);
    }
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 0x00555555);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_desc_queue_port(), 3);
    assert_eq!(f.i3c.read_i3c_ec_tti_rx_data_port(), 0x00090807);
    assert!(!f
        .i3c
        .interrupt_status
        .reg
        .is_set(InterruptStatus::RxDescStat));
}

/// A Recovery Agent on the bus, with Caliptra connected to the recovery
/// registers.
struct RecoveryFixture {
    fixture: Fixture,
    target: I3cTarget,
    address: u8,
    to_i3c: mpsc::Sender<Event>,
    from_i3c: mpsc::Receiver<Event>,
}

impl RecoveryFixture {
    fn new() -> Self {
        let mut fixture = Fixture::new();
        let address = fixture.i3c.get_recovery_address().unwrap();
        let target = fixture.controller.target(address).unwrap();
        let (events_to_caliptra, from_i3c) = channel();
        let (to_i3c, events_from_caliptra) = channel();
        fixture.i3c.register_event_channels(
            events_to_caliptra,
            events_from_caliptra,
            channel().0,
            channel().1,
        );
        Self {
            fixture,
            target,
            address: address.into(),
            to_i3c,
            from_i3c,
        }
    }

    fn transfer(&mut self, read: bool, len: u16, data: Vec<u8>) {
        let mut cmd = ReguDataTransferCommand(0);
        cmd.set_rnw(read as u8);
        cmd.set_data_length(len);
        self.target.send_command(I3cTcriCommandXfer {
            cmd: I3cTcriCommand::Regular(cmd),
            data,
        });
    }

    fn write_frame(&mut self, mut frame: Vec<u8>) {
        let mut digest = caliptra_mcu_testing_common::i3c_socket_server::CRC8_SMBUS.digest();
        digest.update(&[self.address << 1]);
        digest.update(&frame);
        frame.push(digest.finalize());
        self.transfer(false, frame.len() as u16, frame);
    }

    fn write(&mut self, command: u8, payload: &[u8]) {
        let len = (payload.len() as u16).to_le_bytes();
        self.write_frame([&[command], &len[..], payload].concat());
        self.fixture.i3c.poll();
    }

    /// Next response on the bus: error status and data.
    fn response(&mut self) -> Option<(u8, Vec<u8>)> {
        self.fixture.i3c.poll();
        self.fixture.controller.run_once();
        let response = self.fixture.responses.try_recv().ok()?;
        assert_eq!(u8::from(response.addr), self.address);
        Some((response.resp.resp.err_status(), response.resp.data))
    }

    fn read(&mut self, command: u8) -> Option<Vec<u8>> {
        self.write_frame(vec![command]);
        self.transfer(true, 0, vec![]);
        let (err, data) = self.response().unwrap();
        if err != 0 {
            assert_eq!((err, data), (RESPONSE_ERR_NACK, vec![]));
            return None;
        }
        let (pec, frame) = data.split_last().unwrap();
        let mut digest = caliptra_mcu_testing_common::i3c_socket_server::CRC8_SMBUS.digest();
        digest.update(&[(self.address << 1) | 1]);
        digest.update(frame);
        assert_eq!(*pec, digest.finalize());
        let (len, payload) = frame.split_at(2);
        assert_eq!(
            payload.len(),
            usize::from(len[0]) | usize::from(len[1]) << 8
        );
        Some(payload.to_vec())
    }

    fn protocol_error(&mut self) -> u8 {
        self.read(i3c_recovery::DEVICE_STATUS).unwrap()[1]
    }

    fn caliptra_write(&mut self, offset: u32, value: u32) {
        self.caliptra_event(EventData::MemoryWrite {
            start_addr: offset,
            data: value.to_le_bytes().to_vec(),
        });
    }

    fn caliptra_event(&mut self, event: EventData) {
        self.to_i3c
            .send(Event::new(
                Device::CaliptraCore,
                Device::RecoveryIntf,
                event,
            ))
            .unwrap();
        self.fixture.i3c.poll();
    }

    fn payload_available(&mut self) -> bool {
        self.caliptra_event(EventData::RecoveryFifoStatusRequest);
        match self.from_i3c.try_recv().unwrap().event {
            EventData::RecoveryFifoStatusResponse { status } => status != 0,
            event => panic!("unexpected event {event:?}"),
        }
    }

    fn caliptra_read_fifo(&mut self, len: u32) -> Vec<u8> {
        self.caliptra_event(EventData::MemoryRead {
            start_addr: 0x68,
            len,
        });
        match self.from_i3c.try_recv().unwrap().event {
            EventData::MemoryReadResponse { data, .. } => data,
            event => panic!("unexpected event {event:?}"),
        }
    }
}

#[test]
fn recovery_reads_have_spec_lengths() {
    let mut bmc = RecoveryFixture::new();
    for (command, len) in [
        (i3c_recovery::PROT_CAP, 15),
        (i3c_recovery::DEVICE_ID, 24),
        (i3c_recovery::DEVICE_STATUS, 7),
        (i3c_recovery::DEVICE_RESET, 3),
        (i3c_recovery::RECOVERY_CTRL, 3),
        (i3c_recovery::RECOVERY_STATUS, 2),
        (i3c_recovery::HW_STATUS, 4),
        (i3c_recovery::INDIRECT_FIFO_CTRL, 6),
        (i3c_recovery::INDIRECT_FIFO_STATUS, 20),
    ] {
        assert_eq!(bmc.read(command).unwrap().len(), len, "{command:#04x}");
        assert_eq!(bmc.protocol_error(), 0, "{command:#04x}");
    }
    assert!(bmc
        .read(i3c_recovery::PROT_CAP)
        .unwrap()
        .starts_with(b"OCP RECV"));
}

#[test]
fn recovery_agent_sees_caliptra_status() {
    let mut bmc = RecoveryFixture::new();
    bmc.caliptra_write(0x30, 0x0012_0003);
    bmc.caliptra_write(0x40, 0x21);
    assert_eq!(
        bmc.read(i3c_recovery::DEVICE_STATUS).unwrap()[..4],
        [3, 0, 0x12, 0]
    );
    assert_eq!(bmc.read(i3c_recovery::RECOVERY_STATUS).unwrap(), [0x21, 0]);
}

#[test]
fn recovery_image_reaches_caliptra() {
    let mut bmc = RecoveryFixture::new();
    // Larger than the FIFO, and not a multiple of a chunk.
    let image: Vec<u8> = (0..1028u32).map(|i| (i * 7) as u8).collect();
    let size = (image.len() as u32 / 4).to_le_bytes();
    bmc.write(
        i3c_recovery::INDIRECT_FIFO_CTRL,
        &[&[0, 1], &size[..]].concat(),
    );
    assert_eq!(
        bmc.read(i3c_recovery::INDIRECT_FIFO_CTRL).unwrap()[2..],
        size
    );

    for chunk in image.chunks(128) {
        assert!(!bmc.payload_available());
        bmc.write(i3c_recovery::INDIRECT_FIFO_DATA, chunk);
        // An agent that waits for space must always find the FIFO empty.
        let status = bmc.read(i3c_recovery::INDIRECT_FIFO_STATUS).unwrap();
        assert_eq!(status[..4], [1, 0, 0, 0]);
        assert_eq!(status[4..8], status[8..12]);
        assert_eq!(status[12..16], INDIRECT_FIFO_DEPTH.to_le_bytes());
    }
    assert!(bmc.payload_available());
    assert_eq!(bmc.caliptra_read_fifo(image.len() as u32), image);

    bmc.write(i3c_recovery::RECOVERY_CTRL, &[0, 1, 0xf]);
    assert_eq!(bmc.read(i3c_recovery::RECOVERY_CTRL).unwrap(), [0, 1, 0xf]);
    assert_eq!(bmc.protocol_error(), 0);
}

#[test]
fn recovery_image_restarts_while_caliptra_reads() {
    let mut bmc = RecoveryFixture::new();
    bmc.write(i3c_recovery::INDIRECT_FIFO_CTRL, &[0, 1, 2, 0, 0, 0]);
    bmc.write(i3c_recovery::INDIRECT_FIFO_DATA, &[0xa5; 8]);
    assert_eq!(bmc.caliptra_read_fifo(4), [0xa5; 4]);
    bmc.write(i3c_recovery::INDIRECT_FIFO_CTRL, &[0, 1, 2, 0, 0, 0]);
    assert!(!bmc.payload_available());
    assert_eq!(bmc.caliptra_read_fifo(4), [0xff; 4]);
}

#[test]
fn recovery_protocol_errors() {
    let mut bmc = RecoveryFixture::new();
    let mut check = |expected: ProtocolError, send: &dyn Fn(&mut RecoveryFixture)| {
        send(&mut bmc);
        assert_eq!(bmc.protocol_error(), expected as u8);
        // The status reports the outcome of the previous command only.
        assert_eq!(bmc.protocol_error(), 0);
        assert_eq!(bmc.read(i3c_recovery::RECOVERY_CTRL).unwrap(), [0, 0, 0]);
    };
    check(ProtocolError::Crc, &|bmc| {
        let frame = vec![i3c_recovery::RECOVERY_CTRL, 3, 0, 0, 1, 0xf, 0];
        bmc.transfer(false, frame.len() as u16, frame);
    });
    check(ProtocolError::Length, &|bmc| {
        bmc.write(i3c_recovery::RECOVERY_CTRL, &[0, 1]);
    });
    check(ProtocolError::Length, &|bmc| {
        bmc.write_frame(vec![i3c_recovery::RECOVERY_CTRL, 4, 0, 0, 1, 0xf]);
    });
    check(ProtocolError::Length, &|bmc| {
        bmc.transfer(false, 0, vec![]);
    });
    check(ProtocolError::UnsupportedCommand, &|bmc| {
        bmc.write(i3c_recovery::PROT_CAP, &[0; 15]);
    });
    // INDIRECT_CTRL, the memory window that Caliptra does not implement.
    check(ProtocolError::UnsupportedCommand, &|bmc| {
        bmc.write(0x29, &[0; 6]);
    });
    check(ProtocolError::UnsupportedParameter, &|bmc| {
        bmc.write(i3c_recovery::INDIRECT_FIFO_CTRL, &[1, 1, 2, 0, 0, 0]);
    });
    check(ProtocolError::UnsupportedCommand, &|bmc| {
        assert_eq!(bmc.read(0x2a), None);
    });
}

/// Reads are answered in bus order even when the peripheral runs late, and
/// an answer that nobody reads does not go to a later command.
#[test]
fn recovery_reads_follow_bus_order() {
    let mut bmc = RecoveryFixture::new();
    bmc.caliptra_write(0x40, 0x21);
    bmc.write_frame(vec![i3c_recovery::PROT_CAP]);
    bmc.write_frame(vec![i3c_recovery::RECOVERY_STATUS]);
    bmc.transfer(true, 0, vec![]);
    bmc.write_frame(vec![i3c_recovery::DEVICE_ID]);
    bmc.transfer(true, 6, vec![]);
    bmc.transfer(true, 0, vec![]);

    let (err, data) = bmc.response().unwrap();
    assert_eq!((err, &data[..4]), (0, &[2, 0, 0x21, 0][..]));
    let (err, data) = bmc.response().unwrap();
    assert_eq!((err, data.len(), data[0]), (0, 6, 24));
    assert_eq!(bmc.response(), Some((RESPONSE_ERR_NACK, vec![])));
    assert_eq!(bmc.response(), None);
}

#[test]
fn recovery_image_size_does_not_overflow() {
    let mut bmc = RecoveryFixture::new();
    bmc.write(
        i3c_recovery::INDIRECT_FIFO_CTRL,
        &[0, 1, 0xff, 0xff, 0xff, 0xff],
    );
    bmc.write(i3c_recovery::INDIRECT_FIFO_DATA, &[0xa5; 4]);
    assert!(!bmc.payload_available());
    assert_eq!(bmc.caliptra_read_fifo(4), [0xa5; 4]);
}
