// Licensed under the Apache-2.0 license

//! Framing shared by the signer-context CI bridge and its requester.

use std::io::{self, Read, Write};

pub const BOOT: u8 = 1;
pub const BOOT_EKP: u8 = 2;
pub const MCU_MAILBOX: u8 = 3;
pub const CORE_MAILBOX: u8 = 4;
pub const SET_AXI_USER: u8 = 5;
pub const STOP: u8 = 6;

pub const OK: u8 = 0;
pub const FIRMWARE_ERROR: u8 = 1;
pub const BRIDGE_ERROR: u8 = 2;

const MAX_PAYLOAD: usize = 64 * 1024;

pub fn read_frame(reader: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0; 5];
    reader.read_exact(&mut header)?;
    let size = u32::from_le_bytes(header[1..].try_into().unwrap()) as usize;
    if size > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized signer frame",
        ));
    }
    let mut payload = vec![0; size];
    reader.read_exact(&mut payload)?;
    Ok((header[0], payload))
}

pub fn write_frame(writer: &mut impl Write, code: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oversized signer frame",
        ));
    }
    let mut header = [code; 5];
    header[1..].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    writer.write_all(&header)?;
    writer.write_all(payload)
}
