// Licensed under the Apache-2.0 license

//! Emulator end-to-end test for DSP0283 MCTP over USB on Caliptra 2.2.

use super::mctp_loopback::{
    echo, exercise_loopback, packet, receive_message, receive_raw, set_endpoint_id, MctpBulkHost,
    CONTROL, EP1_IN, EP1_OUT, TEST,
};
use anyhow::{anyhow, bail, ensure, Result};
use caliptra_emu_bus::Bus;
use caliptra_emu_types::RvSize;
use caliptra_mcu_emulator_periph::{LpcipUsbError, LpcipUsbHostController, LpcipUsbSpeed};
use caliptra_mcu_hw_model::{McuHwModel, ModelEmulated};
use caliptra_mcu_testing_common::spdm_responder_validator::transport::{
    Transport, MAX_CMD_TIMEOUT_SECONDS, SOCKET_TRANSPORT_TYPE_MCTP,
};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::test::{
    finish_runtime_hw_model, run_imaginary_flash_controller_service, start_runtime_hw_model,
    TestParams, TEST_LOCK,
};
use crate::test_mctp_spdm_responder_conformance::test::run_spdm_conformance_test;

const STEPS: usize = 4_000_000;
const SETTLE_STEPS: usize = 2_000;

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

struct EmulatorHost<'a> {
    model: &'a mut ModelEmulated,
    addr: u8,
}

impl MctpBulkHost for EmulatorHost<'_> {
    fn bulk_out(&mut self, transfer: &[u8]) -> Result<()> {
        ep_out(self.model, self.addr, 1, transfer).map_err(|err| anyhow!("EP1 OUT: {err:?}"))
    }

    fn bulk_in(&mut self) -> Result<Vec<u8>> {
        ep_in(self.model, self.addr, 1).map_err(|err| anyhow!("EP1 IN: {err:?}"))
    }
}

fn mctp(model: &mut ModelEmulated, addr: u8) -> EmulatorHost<'_> {
    EmulatorHost { model, addr }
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

    exercise_loopback(&mut mctp(&mut model, addr)).unwrap();

    // The host reads late, so the echo is queued while the control reply still
    // occupies the mux TX buffer.
    let mut transfer = packet(true, true, 0, 1, &[CONTROL, 0x82, 0x02]);
    transfer.extend(packet(true, true, 0, 2, &[TEST, 0xBE, 0xEF]));
    ep_out(&mut model, addr, 1, &transfer).unwrap();
    for _ in 0..50 {
        settle(&mut model);
    }
    let (message_type, _) = receive_message(&mut mctp(&mut model, addr), 1).unwrap();
    assert_eq!(message_type, CONTROL);
    let response = receive_message(&mut mctp(&mut model, addr), 2).unwrap();
    assert_eq!(response, (TEST, vec![0xBE, 0xEF]));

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
    echo(&mut mctp(&mut model, addr), 6, &[0xAA, 0x55]).unwrap();

    // An EP1 IN request that arrives behind a received EP1 OUT packet must not
    // rearm EP1 OUT over it.
    let request = packet(true, true, 0, 1, &[TEST, 0x5A]);
    ep_out(&mut model, addr, 1, &request).unwrap();
    control(&mut model, addr, [0x02, 1, 0, 0, EP1_IN, 0, 0, 0]);
    let response = receive_message(&mut mctp(&mut model, addr), 1).unwrap();
    assert_eq!(response, (TEST, vec![0x5A]));

    // VBUS detach and reattach: re-enumerate at a new address and resume.
    let host = model.lpcip_usb_host_controller.clone();
    host.set_vbus(false);
    settle(&mut model);
    assert!(!host.connected());
    host.set_vbus(true);
    enumerate(&mut model, 9);
    echo(&mut mctp(&mut model, 9), 7, &[0x77]).unwrap();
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

    set_endpoint_id(&mut mctp(&mut model, addr)).unwrap();

    // 1. SPDM GET_VERSION (v1.0 header, code 0x84) -> VERSION (0x04)
    send_mctp_message(&mut model, addr, 2, &[SPDM, 0x10, 0x84, 0x00, 0x00]);
    let (mt, resp) = receive_message(&mut mctp(&mut model, addr), 2).unwrap();
    assert_eq!(mt, SPDM);
    assert_eq!(resp[1], 0x04, "expected SPDM VERSION, got {resp:02x?}");

    // 2. SPDM GET_CAPABILITIES (v1.2, code 0xE1) -> CAPABILITIES (0x61)
    let get_caps = [
        SPDM, 0x12, 0xE1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
        0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    ];
    send_mctp_message(&mut model, addr, 3, &get_caps);
    let (mt, resp) = receive_message(&mut mctp(&mut model, addr), 3).unwrap();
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
    let (mt, resp) = receive_message(&mut mctp(&mut model, addr), 4).unwrap();
    assert_eq!(mt, SPDM);
    assert_eq!(resp[1], 0x63, "expected SPDM ALGORITHMS, got {resp:02x?}");

    // 4. SPDM GET_DIGESTS (v1.2, code 0x81) -> DIGESTS (0x01)
    send_mctp_message(&mut model, addr, 5, &[SPDM, 0x12, 0x81, 0x00, 0x00]);
    let (mt, resp) = receive_message(&mut mctp(&mut model, addr), 5).unwrap();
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
        let (mt, resp) = receive_message(&mut mctp(&mut model, addr), tag & 7).unwrap();
        assert_eq!(mt, SPDM);
        assert_eq!(resp[1], 0x02, "expected SPDM CERTIFICATE, got {resp:02x?}");
        let portion_len = u16::from_le_bytes([resp[4], resp[5]]) as usize;
        let remainder_len = u16::from_le_bytes([resp[6], resp[7]]) as usize;
        assert_eq!(resp.len(), 8 + portion_len);
        tag = tag.wrapping_add(1);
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

    /// Repeat one transaction from the validator thread while the device NAKs.
    fn retry<T>(&self, mut transaction: impl FnMut() -> Result<T, LpcipUsbError>) -> Result<T> {
        let deadline = Instant::now() + Duration::from_secs(MAX_CMD_TIMEOUT_SECONDS.into());
        while caliptra_mcu_testing_common::is_emulator_running() {
            match transaction() {
                Err(LpcipUsbError::Nak) => {
                    ensure!(Instant::now() < deadline, "EP1 timed out");
                    std::thread::sleep(Duration::from_micros(100));
                }
                result => return result.map_err(|err| anyhow!("EP1: {err:?}")),
            }
        }
        bail!("emulator stopped")
    }

    fn exchange(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        // A late reply to an earlier attempt must not match this request.
        let tag = self.msg_tag;
        self.msg_tag = (tag + 1) % 8;
        for batch in batch_mctp_message(tag, req) {
            self.bulk_out(&batch)?;
        }
        receive_raw(self, tag)
    }
}

impl MctpBulkHost for UsbMctpTransport {
    fn bulk_out(&mut self, transfer: &[u8]) -> Result<()> {
        self.retry(|| self.host.host_out(self.addr, 1, transfer))
    }

    fn bulk_in(&mut self) -> Result<Vec<u8>> {
        self.retry(|| self.host.host_in(self.addr, 1))
    }
}

impl Transport for UsbMctpTransport {
    fn target_send_and_receive(&mut self, req: &[u8], wait_for_responder: bool) -> Option<Vec<u8>> {
        let attempts = if wait_for_responder { 10 } else { 1 };
        (0..attempts).find_map(|_| {
            self.exchange(req)
                .inspect_err(|err| println!("[USB-MCTP] SPDM exchange failed: {err:#}"))
                .ok()
        })
    }

    fn transport_type(&self) -> u32 {
        SOCKET_TRANSPORT_TYPE_MCTP
    }
}

/// Full DMTF `libspdm` SPDM responder conformance suite over USB MCTP.
///
/// The I3C suite is selected by the substring `test_mctp_spdm_responder_conformance`.
/// Keep this name distinct: both suites write the same validator output files.
#[test]
fn test_usb_mctp_spdm_responder_conformance() {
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
    set_endpoint_id(&mut mctp(&mut hw, addr)).unwrap();

    let conformance_result = run_spdm_conformance_test(
        "USB-MCTP-SPDM-RESPONDER-VALIDATOR",
        UsbMctpTransport::new(hw.lpcip_usb_host_controller.clone(), addr),
        Duration::from_secs(9000),
    );

    let test = finish_runtime_hw_model(&mut hw);
    let conformance_result = conformance_result
        .recv_timeout(Duration::from_secs(10))
        .expect("SPDM conformance worker did not report a result");

    assert_eq!(0, test);
    conformance_result.expect("SPDM responder conformance over USB failed");
    lock.fetch_add(1, Ordering::Relaxed);
}
