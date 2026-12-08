// Licensed under the Apache-2.0 license

//! Emulator end-to-end test for DSP0283 MCTP over USB on Caliptra 2.2.

use caliptra_emu_bus::Bus;
use caliptra_emu_types::RvSize;
use caliptra_mcu_emulator_periph::{LpcipUsbError, LpcipUsbSpeed};
use caliptra_mcu_hw_model::{McuHwModel, ModelEmulated};

use crate::test::{start_runtime_hw_model, TestParams};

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

/// Receive and reassemble one MCTP message from EP1 IN.
fn receive(model: &mut ModelEmulated, addr: u8) -> (u8, Vec<u8>) {
    let mut message = Vec::new();
    for seq in 0u8.. {
        let raw = ep_in(model, addr, 1).unwrap();
        assert_eq!(&raw[..3], &[0x1A, 0xB4, 0]);
        assert_eq!(usize::from(raw[3]), raw.len());
        let flags = raw[7];
        assert_eq!(flags & 0x80 != 0, seq == 0, "SOM");
        assert_eq!((flags >> 4) & 3, seq & 3);
        message.extend_from_slice(&raw[8..]);
        if flags & 0x40 != 0 {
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
