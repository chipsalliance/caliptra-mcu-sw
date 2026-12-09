// Licensed under the Apache-2.0 license

//! Emulator end-to-end test for DSP0283 MCTP over USB on Caliptra 2.2.

use caliptra_emu_bus::Bus;
use caliptra_emu_types::RvSize;
use caliptra_mcu_emulator_periph::{LpcipUsbError, LpcipUsbHostController, LpcipUsbSpeed};
use caliptra_mcu_hw_model::{McuHwModel, ModelEmulated};
use caliptra_mcu_testing_common::spdm_responder_validator::transport::{
    Transport, MAX_CMD_TIMEOUT_SECONDS, SOCKET_TRANSPORT_TYPE_MCTP,
};
use caliptra_mcu_testing_common::spdm_responder_validator::{
    execute_spdm_responder_validator, SpdmValidatorRunner, SERVER_LISTENING,
};
use caliptra_mcu_testing_common::{
    wait_for_runtime_start, wait_for_spdm_responder_ready, SpdmResponderTransport,
};
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::test::{
    finish_runtime_hw_model, run_imaginary_flash_controller_service, start_runtime_hw_model,
    TestParams, TEST_LOCK,
};

const STEPS: usize = 4_000_000;
const SETTLE_STEPS: usize = 2_000;

const HOST_EID: u8 = 0x08;
const DEV_EID: u8 = 0x0A;
const CONTROL: u8 = 0x00;
const TEST: u8 = 0x70;
const EP1_OUT: u8 = 0x01;
const EP1_IN: u8 = 0x81;

fn settle(model: &mut ModelEmulated) {
    for _ in 0..SETTLE_STEPS {
        model.step();
    }
}

fn wait_connected_and_reset(model: &mut ModelEmulated) {
    const DEV0_CMDSTAT: u32 = 0x2000_0000;
    const DRES_C: u32 = 1 << 26;
    let host = model.lpcip_usb_host_controller.clone();
    for _ in 0..STEPS {
        model.step();
        if host.connected() {
            host.bus_reset(LpcipUsbSpeed::High).unwrap();
            for _ in 0..STEPS {
                model.step();
                let command = model.mcu_bus_for_test().read(RvSize::Word, DEV0_CMDSTAT);
                if command.unwrap_or(DRES_C) & DRES_C == 0 {
                    return;
                }
            }
            panic!("USB device did not clear the bus-reset change");
        }
    }
    panic!("USB device did not connect");
}

fn ep_in(model: &mut ModelEmulated, addr: u8, ep: u8) -> Result<Vec<u8>, LpcipUsbError> {
    for _ in 0..STEPS {
        match model.lpcip_usb_host_controller.host_in(addr, ep) {
            Err(LpcipUsbError::Nak) => model.step(),
            result => return result,
        }
    }
    panic!("EP{ep} IN timed out");
}

fn ep_out(model: &mut ModelEmulated, addr: u8, ep: u8, data: &[u8]) -> Result<(), LpcipUsbError> {
    for _ in 0..STEPS {
        match model.lpcip_usb_host_controller.host_out(addr, ep, data) {
            Err(LpcipUsbError::Nak) => model.step(),
            result => return result,
        }
    }
    panic!("EP{ep} OUT timed out");
}

/// Run a control transfer and return its IN data (empty for no-data requests).
fn control(model: &mut ModelEmulated, addr: u8, setup: [u8; 8]) -> Vec<u8> {
    model
        .lpcip_usb_host_controller
        .host_setup(addr, &setup)
        .unwrap();
    let data = ep_in(model, addr, 0).unwrap();
    if setup[0] & 0x80 != 0 {
        ep_out(model, addr, 0, &[]).unwrap();
    }
    settle(model);
    data
}

/// Enumerate at High Speed and return the configuration descriptor tree.
fn enumerate(model: &mut ModelEmulated, addr: u8) -> Vec<u8> {
    wait_connected_and_reset(model);
    assert_eq!(control(model, 0, [0x80, 6, 0, 1, 0, 0, 18, 0]).len(), 18);
    let configuration = control(model, 0, [0x80, 6, 0, 2, 0, 0, 255, 0]);
    control(model, 0, [0, 5, addr, 0, 0, 0, 0, 0]);
    control(model, addr, [0, 9, 1, 0, 0, 0, 0, 0]);
    configuration
}

fn packet(som: bool, eom: bool, seq: u8, tag: u8, payload: &[u8]) -> Vec<u8> {
    let length = 8 + payload.len();
    let flags = (u8::from(som) << 7) | (u8::from(eom) << 6) | ((seq & 3) << 4) | 0x08 | tag;
    let mut packet = vec![0x1A, 0xB4, 0, length as u8, 0x01, DEV_EID, HOST_EID, flags];
    packet.extend_from_slice(payload);
    packet
}

/// Validate one DSP0283 + MCTP packet and return `(payload, eom)`.
fn unpack_mctp_packet(seq: u8, raw: &[u8]) -> Result<(&[u8], bool), String> {
    if raw.len() < 8 || raw[..3] != [0x1A, 0xB4, 0] || usize::from(raw[3]) != raw.len() {
        return Err(format!("invalid DSP0283 packet: len={}", raw.len()));
    }
    let flags = raw[7];
    if (flags & 0x80 != 0) != (seq == 0) || ((flags >> 4) & 3) != (seq & 3) {
        return Err(format!("MCTP framing error: seq={seq} flags=0x{flags:02x}"));
    }
    Ok((&raw[8..], flags & 0x40 != 0))
}

/// Fragment an MCTP message (starting with the message type byte) into <=255 B
/// DSP0283 packets batched into <=512 B Bulk OUT transfers.
fn batch_mctp_message(tag: u8, msg: &[u8]) -> Vec<Vec<u8>> {
    const MAX_MCTP_PAYLOAD: usize = 255 - 8;
    let total = msg.chunks(MAX_MCTP_PAYLOAD).len();
    let mut batches = Vec::new();
    let mut batch = Vec::new();
    for (idx, chunk) in msg.chunks(MAX_MCTP_PAYLOAD).enumerate() {
        let pkt = packet(idx == 0, idx + 1 == total, (idx & 3) as u8, tag, chunk);
        if !batch.is_empty() && batch.len() + pkt.len() > 512 {
            batches.push(std::mem::take(&mut batch));
        }
        batch.extend_from_slice(&pkt);
    }
    if !batch.is_empty() {
        batches.push(batch);
    }
    batches
}

/// Receive and reassemble one MCTP message from EP1 IN.
fn receive(model: &mut ModelEmulated, addr: u8) -> (u8, Vec<u8>) {
    let mut message = Vec::new();
    for seq in 0u8.. {
        let raw = ep_in(model, addr, 1).unwrap();
        let (payload, eom) = unpack_mctp_packet(seq, &raw).unwrap();
        message.extend_from_slice(payload);
        if eom {
            let message_type = message.remove(0);
            return (message_type, message);
        }
    }
    unreachable!()
}

fn echo(model: &mut ModelEmulated, addr: u8, tag: u8, data: &[u8]) {
    let mut payload = vec![TEST];
    payload.extend_from_slice(data);
    ep_out(model, addr, 1, &packet(true, true, 0, tag, &payload)).unwrap();
    assert_eq!(receive(model, addr), (TEST, data.to_vec()));
}

#[test]
fn test_mctp_over_usb() {
    let mut model = start_runtime_hw_model(TestParams {
        feature: Some("test-mctp-usb-loopback"),
        ..Default::default()
    });
    model.lpcip_usb_host_controller.set_vbus(true);
    let addr = 7;

    // Composite configuration: MCTP interface 1 (class 0x14) with two
    // 512-byte Bulk endpoints after the OCP Recovery interface.
    let configuration = enumerate(&mut model, addr);
    assert_eq!(configuration.len(), 51);
    assert_eq!(configuration[4], 2);
    assert_eq!(
        configuration[28..],
        [
            9, 4, 1, 0, 2, 0x14, 0, 1, 0, // MCTP interface
            7, 5, EP1_OUT, 2, 0x00, 0x02, 1, // Bulk OUT, 512 bytes
            7, 5, EP1_IN, 2, 0x00, 0x02, 1, // Bulk IN, 512 bytes
        ]
    );

    // MCTP Control Set Endpoint ID.
    let set_eid = [CONTROL, 0x81, 0x01, 0x00, DEV_EID];
    ep_out(&mut model, addr, 1, &packet(true, true, 0, 1, &set_eid)).unwrap();
    let (message_type, response) = receive(&mut model, addr);
    assert_eq!(
        (message_type, response[2], response[4]),
        (CONTROL, 0, DEV_EID)
    );

    // Two packets batched in one Bulk OUT transfer; the first uses the full
    // 255-byte DSP0283 length.
    let message: Vec<u8> = (0..300).map(|i| (i * 13 + 5) as u8).collect();
    let mut first = vec![TEST];
    first.extend_from_slice(&message[..246]);
    let mut transfer = packet(true, false, 0, 2, &first);
    assert_eq!(transfer.len(), 255);
    transfer.extend(packet(false, true, 1, 2, &message[246..]));
    ep_out(&mut model, addr, 1, &transfer).unwrap();
    assert_eq!(receive(&mut model, addr), (TEST, message));

    // A control request and a data message in one transfer: the mux must not
    // let the control reply and the echo share its TX buffer.
    let mut transfer = packet(true, true, 0, 3, &[CONTROL, 0x82, 0x02]);
    transfer.extend(packet(true, true, 0, 4, &[TEST, 0xDE, 0xAD]));
    ep_out(&mut model, addr, 1, &transfer).unwrap();
    let (message_type, response) = receive(&mut model, addr);
    assert_eq!((message_type, response[3]), (CONTROL, DEV_EID));
    assert_eq!(receive(&mut model, addr), (TEST, vec![0xDE, 0xAD]));

    // ENDPOINT_HALT: CLEAR_FEATURE resumes EP1 OUT, SET_INTERFACE resumes EP1 IN.
    control(&mut model, addr, [0x02, 3, 0, 0, EP1_OUT, 0, 0, 0]);
    let probe = packet(true, true, 0, 5, &[TEST, 0x55]);
    assert_eq!(
        ep_out(&mut model, addr, 1, &probe),
        Err(LpcipUsbError::Stall)
    );
    control(&mut model, addr, [0x02, 1, 0, 0, EP1_OUT, 0, 0, 0]);
    control(&mut model, addr, [0x02, 3, 0, 0, EP1_IN, 0, 0, 0]);
    assert_eq!(ep_in(&mut model, addr, 1), Err(LpcipUsbError::Stall));
    control(&mut model, addr, [0x01, 11, 0, 0, 1, 0, 0, 0]);
    echo(&mut model, addr, 6, &[0xAA, 0x55]);

    // VBUS detach and reattach: re-enumerate at a new address and resume.
    let host = model.lpcip_usb_host_controller.clone();
    host.set_vbus(false);
    settle(&mut model);
    assert!(!host.connected());
    host.set_vbus(true);
    enumerate(&mut model, 9);
    echo(&mut model, 9, 7, &[0x77]);
}

/// Send one full MCTP message (starting with the MCTP message type byte) over
/// Bulk EP1 OUT, fragmenting into <=255 B DSP0283 packets and batching up to
/// 512 B per Bulk OUT transfer.
fn send_mctp_message(model: &mut ModelEmulated, addr: u8, tag: u8, msg: &[u8]) {
    for batch in batch_mctp_message(tag, msg) {
        ep_out(model, addr, 1, &batch).unwrap();
    }
}

/// Exercise the real Tock userspace SPDM responder over USB MCTP Bulk EP1,
/// including multi-KB fragmented certificate chain retrieval.
#[test]
fn test_mctp_spdm_over_usb() {
    const SPDM: u8 = 0x05;

    let mut model = start_runtime_hw_model(TestParams {
        feature: Some("test-mctp-usb-spdm-responder-conformance"),
        use_strap_secrets: true,
        ..Default::default()
    });
    run_imaginary_flash_controller_service(&mut model);
    model
        .step_until_output_contains("SPDM_MCTP: starting spdm-lib MCTP run loop")
        .unwrap();
    model.lpcip_usb_host_controller.set_vbus(true);
    let addr = 7;
    let configuration = enumerate(&mut model, addr);
    assert_eq!(configuration.len(), 51);

    // Set Endpoint ID first.
    let set_eid = [CONTROL, 0x81, 0x01, 0x00, DEV_EID];
    ep_out(&mut model, addr, 1, &packet(true, true, 0, 1, &set_eid)).unwrap();
    let (mt, resp) = receive(&mut model, addr);
    assert_eq!((mt, resp[2], resp[4]), (CONTROL, 0, DEV_EID));

    // 1. SPDM GET_VERSION (v1.0 header, code 0x84) -> VERSION (0x04)
    send_mctp_message(&mut model, addr, 2, &[SPDM, 0x10, 0x84, 0x00, 0x00]);
    let (mt, resp) = receive(&mut model, addr);
    assert_eq!(mt, SPDM);
    assert_eq!(resp[1], 0x04, "expected SPDM VERSION, got {resp:02x?}");

    // 2. SPDM GET_CAPABILITIES (v1.2, code 0xE1) -> CAPABILITIES (0x61)
    let get_caps = [
        SPDM, 0x12, 0xE1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    ];
    send_mctp_message(&mut model, addr, 3, &get_caps);
    let (mt, resp) = receive(&mut model, addr);
    assert_eq!(mt, SPDM);
    assert_eq!(resp[1], 0x61, "expected SPDM CAPABILITIES, got {resp:02x?}");

    // 3. SPDM NEGOTIATE_ALGORITHMS (v1.2, code 0xE3, ECC P-384 + SHA-384) -> ALGORITHMS (0x63)
    let neg_alg = [
        SPDM, 0x12, 0xE3, 0x00, 0x00, 0x20, 0x00, // length = 32
        0x01, // MeasurementSpecificationSel = DMTF
        0x00, // OtherParamsSupport
        0x80, 0x00, 0x00, 0x00, // BaseAsymAlgo = TPM_ALG_ECDSA_ECC_NIST_P384
        0x02, 0x00, 0x00, 0x00, // BaseHashAlgo = TPM_ALG_SHA_384
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // Reserved (12 bytes)
        0x00, 0x00, 0x00, 0x00, // ExtAsymCount, ExtHashCount, Reserved2
    ];
    send_mctp_message(&mut model, addr, 4, &neg_alg);
    let (mt, resp) = receive(&mut model, addr);
    assert_eq!(mt, SPDM);
    assert_eq!(resp[1], 0x63, "expected SPDM ALGORITHMS, got {resp:02x?}");

    // 4. SPDM GET_DIGESTS (v1.2, code 0x81) -> DIGESTS (0x01)
    send_mctp_message(&mut model, addr, 5, &[SPDM, 0x12, 0x81, 0x00, 0x00]);
    let (mt, resp) = receive(&mut model, addr);
    assert_eq!(mt, SPDM);
    assert_eq!(resp[1], 0x01, "expected SPDM DIGESTS, got {resp:02x?}");
    assert_ne!(resp[3], 0, "expected at least one provisioned cert slot");
    let slot = resp[3].trailing_zeros() as u8;

    // 5. SPDM GET_CERTIFICATE (v1.2, code 0x82) — fetch entire multi-KB chain
    //    in 1024-byte chunks (each chunk spans >=5 USB Bulk IN packets).
    let mut cert_chain = Vec::new();
    let mut offset: u16 = 0;
    let mut tag: u8 = 6;
    loop {
        let req_len: u16 = 1024;
        let get_cert = [
            SPDM,
            0x12,
            0x82,
            slot,
            0x00,
            (offset & 0xFF) as u8,
            (offset >> 8) as u8,
            (req_len & 0xFF) as u8,
            (req_len >> 8) as u8,
        ];
        send_mctp_message(&mut model, addr, tag & 7, &get_cert);
        tag = tag.wrapping_add(1);
        let (mt, resp) = receive(&mut model, addr);
        assert_eq!(mt, SPDM);
        assert_eq!(resp[1], 0x02, "expected SPDM CERTIFICATE, got {resp:02x?}");
        let portion_len = u16::from_le_bytes([resp[4], resp[5]]) as usize;
        let remainder_len = u16::from_le_bytes([resp[6], resp[7]]) as usize;
        assert_eq!(resp.len(), 8 + portion_len);
        cert_chain.extend_from_slice(&resp[8..]);
        offset = offset.checked_add(portion_len as u16).unwrap();
        if remainder_len == 0 {
            break;
        }
    }
    assert!(
        cert_chain.len() > 512,
        "expected multi-packet cert chain (>512 B), got {} bytes",
        cert_chain.len()
    );
}

/// `SpdmValidatorRunner` transport adapter backed by `LpcipUsbHostController`
/// over DSP0283 Bulk EP1 OUT/IN.
struct UsbMctpTransport {
    host: LpcipUsbHostController,
    addr: u8,
    msg_tag: u8,
}

impl UsbMctpTransport {
    fn new(host: LpcipUsbHostController, addr: u8) -> Self {
        Self {
            host,
            addr,
            msg_tag: 0,
        }
    }

    fn host_out_retry(&self, ep: u8, data: &[u8], timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        while caliptra_mcu_testing_common::is_emulator_running() {
            match self.host.host_out(self.addr, ep, data) {
                Ok(()) => return Ok(()),
                Err(LpcipUsbError::Nak) => {
                    if Instant::now() >= deadline {
                        return Err(format!("USB EP{ep} OUT timed out"));
                    }
                    std::thread::sleep(Duration::from_micros(100));
                }
                Err(err) => return Err(format!("USB EP{ep} OUT error: {err:?}")),
            }
        }
        Err("emulator stopped".to_string())
    }

    fn host_in_retry(&self, ep: u8, timeout: Duration) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        while caliptra_mcu_testing_common::is_emulator_running() {
            match self.host.host_in(self.addr, ep) {
                Ok(data) => return Ok(data),
                Err(LpcipUsbError::Nak) => {
                    if Instant::now() >= deadline {
                        return Err(format!("USB EP{ep} IN timed out"));
                    }
                    std::thread::sleep(Duration::from_micros(100));
                }
                Err(err) => return Err(format!("USB EP{ep} IN error: {err:?}")),
            }
        }
        Err("emulator stopped".to_string())
    }

    fn send_message(&self, tag: u8, req: &[u8], timeout: Duration) -> Result<(), String> {
        for batch in batch_mctp_message(tag, req) {
            self.host_out_retry(1, &batch, timeout)?;
        }
        Ok(())
    }

    fn recv_message(&self, timeout: Duration) -> Result<Vec<u8>, String> {
        let mut msg = Vec::new();
        for seq in 0u8.. {
            let raw = self.host_in_retry(1, timeout)?;
            let (payload, eom) = unpack_mctp_packet(seq, &raw)?;
            msg.extend_from_slice(payload);
            if eom {
                return Ok(msg);
            }
        }
        unreachable!()
    }
}

impl Transport for UsbMctpTransport {
    fn target_send_and_receive(&mut self, req: &[u8], wait_for_responder: bool) -> Option<Vec<u8>> {
        let timeout = Duration::from_secs(u64::from(MAX_CMD_TIMEOUT_SECONDS));
        let attempts = if wait_for_responder { 10 } else { 2 };
        for _ in 0..attempts {
            if !caliptra_mcu_testing_common::is_emulator_running() {
                return None;
            }
            if self.send_message(self.msg_tag, req, timeout).is_err() {
                continue;
            }
            if let Ok(resp) = self.recv_message(timeout) {
                self.msg_tag = (self.msg_tag + 1) % 4;
                return Some(resp);
            }
        }
        None
    }

    fn transport_type(&self) -> u32 {
        SOCKET_TRANSPORT_TYPE_MCTP
    }
}

/// Full DMTF `libspdm` SPDM responder conformance suite over USB MCTP.
#[test]
fn test_mctp_spdm_responder_conformance_over_usb() {
    const TEST_NAME: &str = "USB-MCTP-SPDM-RESPONDER-VALIDATOR";
    if std::env::var("SPDM_VALIDATOR_DIR").is_err() {
        println!("SPDM_VALIDATOR_DIR environment variable is not set. Skipping test");
        return;
    }

    let lock = TEST_LOCK.lock().unwrap();
    lock.fetch_add(1, Ordering::Relaxed);

    let mut hw = start_runtime_hw_model(TestParams {
        feature: Some("test-mctp-usb-spdm-responder-conformance"),
        use_strap_secrets: true,
        ..Default::default()
    });
    run_imaginary_flash_controller_service(&mut hw);

    // Enumerate USB HS and assign the MCTP Endpoint ID before launching the validator.
    hw.lpcip_usb_host_controller.set_vbus(true);
    let addr = 7;
    let configuration = enumerate(&mut hw, addr);
    assert_eq!(configuration.len(), 51);
    let set_eid = [CONTROL, 0x81, 0x01, 0x00, DEV_EID];
    ep_out(&mut hw, addr, 1, &packet(true, true, 0, 1, &set_eid)).unwrap();
    let (mt, resp) = receive(&mut hw, addr);
    assert_eq!((mt, resp[2], resp[4]), (CONTROL, 0, DEV_EID));

    let transport = UsbMctpTransport::new(hw.lpcip_usb_host_controller.clone(), addr);
    let (result_tx, result_rx) = mpsc::channel();
    let (timeout_cancel_tx, timeout_cancel_rx) = mpsc::channel();

    let timeout_result_tx = result_tx.clone();
    caliptra_mcu_testing_common::spawn_with_emulator_state(move || {
        if timeout_cancel_rx
            .recv_timeout(Duration::from_secs(900))
            .is_err()
        {
            let _ = timeout_result_tx.send(Err(format!("{TEST_NAME} timed out")));
            caliptra_mcu_testing_common::stop_emulator();
        }
    });

    SERVER_LISTENING.store(false, Ordering::Relaxed);
    let validator = execute_spdm_responder_validator("MCTP");
    caliptra_mcu_testing_common::spawn_with_emulator_state(move || {
        wait_for_runtime_start();
        if !caliptra_mcu_testing_common::is_emulator_running() {
            return;
        }
        wait_for_spdm_responder_ready(SpdmResponderTransport::Mctp);
        if !caliptra_mcu_testing_common::is_emulator_running() {
            return;
        }

        let result = (|| -> Result<(), String> {
            let listener = TcpListener::bind("127.0.0.1:2323")
                .map_err(|err| format!("could not bind SPDM listener: {err}"))?;
            SERVER_LISTENING.store(true, Ordering::Relaxed);

            let (mut spdm_stream, _) = listener
                .accept()
                .map_err(|err| format!("failed to accept SPDM connection: {err}"))?;
            let mut test = SpdmValidatorRunner::new(Box::new(transport), TEST_NAME);
            test.run_test(&mut spdm_stream);

            let validator_passed = validator
                .join()
                .map_err(|_| "SPDM validator worker panicked".to_string())?;
            if !test.is_passed() {
                return Err("SPDM transport bridge failed".to_string());
            }
            if !validator_passed {
                return Err("SPDM responder validator failed".to_string());
            }
            Ok(())
        })();

        let _ = timeout_cancel_tx.send(());
        let _ = result_tx.send(result);
        caliptra_mcu_testing_common::stop_emulator();
    });

    let test = finish_runtime_hw_model(&mut hw);
    let conformance_result = result_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("SPDM conformance worker did not report a result");

    assert_eq!(0, test);
    conformance_result.expect("SPDM responder conformance over USB failed");
    lock.fetch_add(1, Ordering::Relaxed);
}
