// Licensed under the Apache-2.0 license

//! DSP0283 framing and the loopback exchange of the MCTP-over-USB tests.

use anyhow::{ensure, Context, Result};
use caliptra_mcu_testing_common::mctp_util::base_protocol::{MCTPHdr, MCTP_HDR_SIZE};
use caliptra_mcu_testing_common::spdm_responder_validator::transport::{
    Transport, SOCKET_TRANSPORT_TYPE_MCTP,
};
use zerocopy::{FromBytes, IntoBytes};

pub(super) const HOST_EID: u8 = 0x08;
pub(super) const DEV_EID: u8 = 0x0A;
pub(super) const CONTROL: u8 = 0x00;
pub(super) const TEST: u8 = 0x70;
pub(super) const EP1_OUT: u8 = 0x01;
pub(super) const EP1_IN: u8 = 0x81;

/// Bulk EP1 of an enumerated MCTP-over-USB device.
pub(super) trait MctpBulkHost {
    fn bulk_out(&mut self, transfer: &[u8]) -> Result<()>;
    fn bulk_in(&mut self) -> Result<Vec<u8>>;
}

/// DSP0283 header: DMTF vendor ID, reserved byte and total packet length.
const USB_HDR_SIZE: usize = 4;

pub(super) fn packet(som: bool, eom: bool, seq: u8, tag: u8, payload: &[u8]) -> Vec<u8> {
    let length = USB_HDR_SIZE + MCTP_HDR_SIZE + payload.len();
    let mut header = MCTPHdr::new();
    header.set_hdr_version(1);
    header.set_dest_eid(DEV_EID);
    header.set_src_eid(HOST_EID);
    header.set_som(som.into());
    header.set_eom(eom.into());
    header.set_pkt_seq(seq & 3);
    header.set_tag_owner(1);
    header.set_msg_tag(tag);
    let mut packet = vec![0x1A, 0xB4, 0, length as u8];
    packet.extend_from_slice(header.as_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// Check that `raw` is response packet `seq` to the request sent with `tag`,
/// and return `(payload, eom)`.
fn unpack_mctp_packet(seq: u8, tag: u8, raw: &[u8]) -> Result<(&[u8], bool)> {
    ensure!(
        raw.starts_with(&[0x1A, 0xB4, 0]) && raw.get(3).map(|&n| n.into()) == Some(raw.len()),
        "invalid DSP0283 packet: {raw:02x?}"
    );
    let (header, payload) = MCTPHdr::<[u8; MCTP_HDR_SIZE]>::read_from_prefix(&raw[USB_HDR_SIZE..])
        .ok()
        .context("truncated MCTP header")?;
    ensure!(
        header.hdr_version() == 1
            && (header.dest_eid(), header.src_eid()) == (HOST_EID, DEV_EID)
            && (header.tag_owner(), header.msg_tag()) == (0, tag)
            && (header.som() == 1) == (seq == 0)
            && header.pkt_seq() == seq & 3,
        "unexpected MCTP header for tag {tag} packet {seq}: {header:?}"
    );
    Ok((payload, header.eom() == 1))
}

/// Receive and reassemble the response to `tag`, starting with its type byte.
fn receive_raw(host: &mut impl MctpBulkHost, tag: u8) -> Result<Vec<u8>> {
    let mut message = Vec::new();
    for seq in 0u8..=u8::MAX {
        let raw = host.bulk_in()?;
        let (payload, eom) = unpack_mctp_packet(seq, tag, &raw)?;
        message.extend_from_slice(payload);
        if eom {
            ensure!(!message.is_empty(), "MCTP message without a type byte");
            return Ok(message);
        }
    }
    anyhow::bail!("MCTP message has no last packet")
}

/// Receive the response to `tag` as `(message type, body)`.
pub(super) fn receive_message(host: &mut impl MctpBulkHost, tag: u8) -> Result<(u8, Vec<u8>)> {
    let mut message = receive_raw(host, tag)?;
    Ok((message.remove(0), message))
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

/// Send one MCTP message, starting with its type byte.
fn send_message(host: &mut impl MctpBulkHost, tag: u8, msg: &[u8]) -> Result<()> {
    batch_mctp_message(tag, msg)
        .iter()
        .try_for_each(|batch| host.bulk_out(batch))
}

/// Carries the SPDM validator's requests over MCTP on Bulk EP1.
pub(super) struct UsbMctpTransport<H> {
    host: H,
    msg_tag: u8,
}

impl<H: MctpBulkHost> UsbMctpTransport<H> {
    pub(super) fn new(host: H) -> Self {
        Self { host, msg_tag: 0 }
    }

    fn exchange(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        // A late reply to an earlier attempt must not match this request.
        let tag = self.msg_tag;
        self.msg_tag = (tag + 1) % 8;
        send_message(&mut self.host, tag, req)?;
        receive_raw(&mut self.host, tag)
    }
}

impl<H: MctpBulkHost> Transport for UsbMctpTransport<H> {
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

fn expect_echo(host: &mut impl MctpBulkHost, tag: u8, data: &[u8]) -> Result<()> {
    let (message_type, body) = receive_message(host, tag)?;
    ensure!(
        message_type == TEST && body == data,
        "echo of {} bytes returned type {message_type:#x} with {} bytes",
        data.len(),
        body.len()
    );
    Ok(())
}

pub(super) fn echo(host: &mut impl MctpBulkHost, tag: u8, data: &[u8]) -> Result<()> {
    let payload = [&[TEST], data].concat();
    host.bulk_out(&packet(true, true, 0, tag, &payload))?;
    expect_echo(host, tag, data)
}

/// MCTP Control Set Endpoint ID.
pub(super) fn set_endpoint_id(host: &mut impl MctpBulkHost) -> Result<()> {
    let set_eid = [CONTROL, 0x81, 0x01, 0x00, DEV_EID];
    host.bulk_out(&packet(true, true, 0, 1, &set_eid))?;
    let (message_type, response) = receive_message(host, 1)?;
    ensure!(
        message_type == CONTROL
            && response.len() >= 5
            && (response[2], response[4]) == (0, DEV_EID),
        "Set Endpoint ID failed: type {message_type:#x} {response:02x?}"
    );
    Ok(())
}

/// Assign the endpoint ID, then cover batched, maximum-size and mixed transfers.
pub(super) fn exercise_loopback(host: &mut impl MctpBulkHost) -> Result<()> {
    set_endpoint_id(host)?;

    // Two packets batched in one Bulk OUT transfer; the first uses the full
    // 255-byte DSP0283 length.
    let message: Vec<u8> = (0..300).map(|i| (i * 13 + 5) as u8).collect();
    let first = [&[TEST], &message[..246]].concat();
    let mut transfer = packet(true, false, 0, 2, &first);
    ensure!(transfer.len() == 255);
    transfer.extend(packet(false, true, 1, 2, &message[246..]));
    host.bulk_out(&transfer)?;
    expect_echo(host, 2, &message)?;

    // Three packets that fill the 512-byte Bulk packet exactly.
    let message: Vec<u8> = (0..487).map(|i| (i * 17 + 3) as u8).collect();
    let first = [&[TEST], &message[..241]].concat();
    let mut transfer = packet(true, false, 0, 3, &first);
    transfer.extend(packet(false, false, 1, 3, &message[241..483]));
    transfer.extend(packet(false, true, 2, 3, &message[483..]));
    ensure!(transfer.len() == 512);
    host.bulk_out(&transfer)?;
    expect_echo(host, 3, &message)?;

    // Control and data share the mux TX buffer. In either order, both replies
    // must arrive whole; the control reply may overtake a queued echo.
    let control = packet(true, true, 0, 4, &[CONTROL, 0x82, 0x02]);
    let data = packet(true, true, 0, 5, &[TEST, 0xDE, 0xAD]);
    host.bulk_out(&[&control[..], &data].concat())?;
    expect_endpoint_id(host, 4)?;
    expect_echo(host, 5, &[0xDE, 0xAD])?;
    host.bulk_out(&[&data[..], &control].concat())?;
    expect_endpoint_id(host, 4)?;
    expect_echo(host, 5, &[0xDE, 0xAD])
}

fn expect_endpoint_id(host: &mut impl MctpBulkHost, tag: u8) -> Result<()> {
    let (message_type, response) = receive_message(host, tag)?;
    ensure!(
        message_type == CONTROL && response.get(3) == Some(&DEV_EID),
        "Get Endpoint ID failed: type {message_type:#x} {response:02x?}"
    );
    Ok(())
}
