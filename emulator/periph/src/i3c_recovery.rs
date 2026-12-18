// Licensed under the Apache-2.0 license

//! I3C framing of the OCP Secure Firmware Recovery commands.
//!
//! A command write is `[command, length (2 bytes, LE), payload, PEC]`. A
//! command read is the private write `[command, PEC]` followed by a private
//! read that returns `[length (2 bytes, LE), payload, PEC]`. The PEC is a
//! CRC-8/SMBUS over the address byte (including the R/W bit) and the frame.

// TODO: share the command codes, lengths and framing with caliptra-sw's
// `ModelFpgaSubsystem`, whose `recovery_block_read_request` and
// `recovery_block_write_request` send the same transfers on the FPGA's I3C bus.

use caliptra_mcu_testing_common::i3c_socket_server::CRC8_SMBUS;
use std::collections::HashMap;

pub const PROT_CAP: u8 = 0x22;
pub const DEVICE_ID: u8 = 0x23;
pub const DEVICE_STATUS: u8 = 0x24;
pub const DEVICE_RESET: u8 = 0x25;
pub const RECOVERY_CTRL: u8 = 0x26;
pub const RECOVERY_STATUS: u8 = 0x27;
pub const HW_STATUS: u8 = 0x28;
pub const INDIRECT_FIFO_CTRL: u8 = 0x2d;
pub const INDIRECT_FIFO_STATUS: u8 = 0x2e;
pub const INDIRECT_FIFO_DATA: u8 = 0x2f;

/// Protocol error codes reported in byte 1 of DEVICE_STATUS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtocolError {
    /// Unsupported command, or a write to a read-only command.
    UnsupportedCommand = 1,
    UnsupportedParameter = 2,
    Length = 3,
    Crc = 4,
}

/// A private write received by the recovery target.
#[derive(Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// Selects the command that the next private read returns.
    Read {
        command: u8,
    },
    Write {
        command: u8,
        payload: &'a [u8],
    },
}

impl<'a> Request<'a> {
    /// Parses a private write sent to the target at `address`.
    pub fn parse(address: u8, frame: &'a [u8]) -> Result<Self, ProtocolError> {
        let (&received_pec, body) = frame.split_last().ok_or(ProtocolError::Length)?;
        if pec(address << 1, body) != received_pec {
            return Err(ProtocolError::Crc);
        }
        match *body {
            [command] => Ok(Self::Read { command }),
            [command, len_lsb, len_msb, ref payload @ ..]
                if payload.len() == usize::from(u16::from_le_bytes([len_lsb, len_msb])) =>
            {
                Ok(Self::Write { command, payload })
            }
            _ => Err(ProtocolError::Length),
        }
    }
}

/// Frames `payload` as the private read response of the target at `address`.
pub fn encode_response(address: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u16).to_le_bytes().to_vec();
    frame.extend_from_slice(payload);
    frame.push(pec((address << 1) | 1, &frame));
    frame
}

/// Prints the commands of a Recovery Agent when the environment variable
/// `CALIPTRA_MCU_EMULATOR_I3C_LOG` is set to anything but `0` or `false`.
///
/// An agent polls, so a read is printed only when its answer differs from
/// the last one printed for that command. The bytes of an image are counted,
/// and the FIFO status reads between its chunks are left out.
pub struct Trace {
    enabled: bool,
    /// Last printed answer of each command, since the last write.
    answers: HashMap<u8, Vec<u8>>,
    image_bytes: usize,
}

impl Trace {
    pub fn from_env() -> Self {
        let enabled = std::env::var("CALIPTRA_MCU_EMULATOR_I3C_LOG")
            .is_ok_and(|value| !matches!(value.trim(), "" | "0" | "false"));
        Self {
            enabled,
            answers: HashMap::new(),
            image_bytes: 0,
        }
    }

    pub fn read(&mut self, command: u8, payload: &[u8]) {
        if !self.enabled
            || (command == INDIRECT_FIFO_STATUS && self.image_bytes != 0)
            || self
                .answers
                .get(&command)
                .is_some_and(|last| last == payload)
        {
            return;
        }
        self.print(format!(
            "read {command:#04x} {} -> {payload:02x?}",
            command_name(command)
        ));
        self.answers.insert(command, payload.to_vec());
    }

    pub fn write(&mut self, command: u8, payload: &[u8]) {
        if !self.enabled {
            return;
        }
        if command == INDIRECT_FIFO_DATA {
            self.image_bytes += payload.len();
            return;
        }
        self.print(format!(
            "write {command:#04x} {} {payload:02x?}",
            command_name(command)
        ));
        self.answers.clear();
    }

    fn print(&mut self, line: String) {
        const PREFIX: &str = "[I3C-Emulator] recovery:";
        if self.image_bytes != 0 {
            println!(
                "{PREFIX} wrote {} bytes of INDIRECT_FIFO_DATA",
                self.image_bytes
            );
            self.image_bytes = 0;
        }
        println!("{PREFIX} {line}");
    }
}

fn command_name(command: u8) -> &'static str {
    match command {
        PROT_CAP => "PROT_CAP",
        DEVICE_ID => "DEVICE_ID",
        DEVICE_STATUS => "DEVICE_STATUS",
        DEVICE_RESET => "DEVICE_RESET",
        RECOVERY_CTRL => "RECOVERY_CTRL",
        RECOVERY_STATUS => "RECOVERY_STATUS",
        HW_STATUS => "HW_STATUS",
        INDIRECT_FIFO_CTRL => "INDIRECT_FIFO_CTRL",
        INDIRECT_FIFO_STATUS => "INDIRECT_FIFO_STATUS",
        INDIRECT_FIFO_DATA => "INDIRECT_FIFO_DATA",
        _ => "(unknown)",
    }
}

fn pec(address_byte: u8, data: &[u8]) -> u8 {
    let mut digest = CRC8_SMBUS.digest();
    digest.update(&[address_byte]);
    digest.update(data);
    digest.finalize()
}
