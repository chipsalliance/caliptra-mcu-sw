// Licensed under the Apache-2.0 license

//! EP0 control-transfer stages and USB 2.0 Chapter 9 standard requests shared by
//! the ROM and runtime drivers.

use core::cell::Cell;

use caliptra_mcu_ocp::usb::descriptors::*;
use caliptra_mcu_ocp::usb::setup::SetupPacket;
use tock_registers::interfaces::{Readable, Writeable};
use zerocopy::{Immutable, IntoBytes};

use super::hw::*;
use super::{UsbError, UsbParams};

/// Device state change committed when the Status-IN stage completes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    None,
    Address(u8),
    Configuration(u8),
}

#[derive(Clone, Copy)]
pub(super) enum Stage {
    Idle,
    Read { zlp: bool },
    StatusOut,
    StatusIn(Action),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ep0Event {
    Idle,
    Progress,
    Stalled,
    Committed(Action),
}

pub struct Reply {
    pub data: [u8; EP0_PACKET_SIZE],
    pub length: usize,
    pub requested: usize,
    pub action: Option<Action>,
}

impl Reply {
    pub fn read(data: &[u8], requested: usize) -> Result<Self, UsbError> {
        if data.len() > EP0_PACKET_SIZE {
            return Err(UsbError::InvalidDescriptor);
        }
        let length = data.len().min(requested);
        let mut reply = Self {
            data: [0; EP0_PACKET_SIZE],
            length,
            requested,
            action: None,
        };
        for (destination, source) in reply.data.iter_mut().zip(data).take(length) {
            *destination = *source;
        }
        Ok(reply)
    }

    pub fn status(action: Action) -> Self {
        Self {
            data: [0; EP0_PACKET_SIZE],
            length: 0,
            requested: 0,
            action: Some(action),
        }
    }
}

/// EP0 control-transfer stage machine.
pub struct Ep0 {
    pub(super) stage: Cell<Stage>,
}

impl Default for Ep0 {
    fn default() -> Self {
        Self::new()
    }
}

impl Ep0 {
    pub const fn new() -> Self {
        Self {
            stage: Cell::new(Stage::Idle),
        }
    }

    pub fn reset(&self) {
        self.stage.set(Stage::Idle);
    }

    pub fn cancel(&self, hw: &LpcipHw) -> Result<(), UsbError> {
        hw.cancel(EP0_OUT_INT | EP0_IN_INT)?;
        hw.write_word(EP0_OUT_WORD, 0)?;
        hw.write_word(EP0_IN_WORD, 0)
    }

    pub fn stall(&self, hw: &LpcipHw) -> Result<(), UsbError> {
        self.cancel(hw)?;
        hw.write_word(
            EP0_OUT_WORD,
            hw.descriptor(EP0_OUT_OFFSET, 0, EP0_PACKET_SIZE)? | STALL,
        )?;
        hw.write_word(
            EP0_IN_WORD,
            hw.descriptor(EP0_IN_OFFSET, 0, EP0_PACKET_SIZE)? | STALL,
        )?;
        self.stage.set(Stage::Idle);
        Ok(())
    }

    /// Start the data or status stage for `reply`. Unsupported requests stall
    /// EP0 and return `Ok(true)`.
    pub fn respond(&self, hw: &LpcipHw, reply: Result<Reply, UsbError>) -> Result<bool, UsbError> {
        let reply = match reply {
            Ok(reply) => reply,
            Err(UsbError::UnsupportedRequest) => {
                self.stall(hw)?;
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        if reply.action.is_some() || reply.requested == 0 {
            hw.arm_ep0(true, 0)?;
            self.stage
                .set(Stage::StatusIn(reply.action.unwrap_or(Action::None)));
        } else {
            let data = reply
                .data
                .get(..reply.length)
                .ok_or(UsbError::InvalidDescriptor)?;
            hw.write_bytes(EP0_IN_OFFSET, data)?;
            hw.arm_ep0(true, reply.length)?;
            self.stage.set(Stage::Read {
                zlp: needs_zlp(reply.length, reply.requested),
            });
        }
        Ok(false)
    }

    /// Advance after completed EP0 IN/OUT buffers. Only an EP0 IN completion
    /// interrupt proves that a deferred Status-IN action was acknowledged.
    pub fn service(&self, hw: &LpcipHw) -> Result<Ep0Event, UsbError> {
        let intstat = &hw.params.registers.dev0_csr_intstat;
        let stage = self.stage.get();
        match stage {
            Stage::Idle => return Ok(Ep0Event::Idle),
            Stage::StatusOut => {
                let word = hw.read_word(EP0_OUT_WORD)?;
                if word & ACTIVE != 0 {
                    return Ok(Ep0Event::Idle);
                }
                if remaining(word) != EP0_PACKET_SIZE {
                    self.stall(hw)?;
                    return Ok(Ep0Event::Stalled);
                }
                intstat.set(EP0_OUT_INT);
                self.stage.set(Stage::Idle);
                return Ok(Ep0Event::Progress);
            }
            Stage::Read { .. } | Stage::StatusIn(_) => {
                if hw.read_word(EP0_IN_WORD)? & ACTIVE != 0 || intstat.get() & EP0_IN_INT == 0 {
                    return Ok(Ep0Event::Idle);
                }
                intstat.set(EP0_IN_INT);
            }
        }
        let next = match stage {
            Stage::StatusIn(action) => {
                self.stage.set(Stage::Idle);
                return Ok(Ep0Event::Committed(action));
            }
            Stage::Read { zlp: true } => {
                hw.arm_ep0(true, 0)?;
                Stage::Read { zlp: false }
            }
            _ => {
                hw.arm_ep0(false, EP0_PACKET_SIZE)?;
                Stage::StatusOut
            }
        };
        self.stage.set(next);
        Ok(Ep0Event::Progress)
    }
}

pub fn needs_zlp(length: usize, requested: usize) -> bool {
    length < requested && length.is_multiple_of(EP0_PACKET_SIZE)
}

/// Answer the standard requests common to ROM and runtime Device 0.
///
/// `configuration_tree` builds the High-Speed configuration descriptor tree
/// (also returned as Other Speed Configuration); `interfaces` is its interface count.
pub fn request<T: IntoBytes + Immutable>(
    params: &UsbParams,
    setup: &SetupPacket,
    address: u8,
    configuration: u8,
    interfaces: u16,
    configuration_tree: impl FnOnce() -> T,
) -> Result<Reply, UsbError> {
    let value = u16::from_le_bytes(setup.w_value);
    let index = u16::from_le_bytes(setup.w_index);
    let length = usize::from(setup.data_length());
    match (setup.bm_request_type.0, setup.b_request) {
        (0x80, 6) => {
            let descriptor_type = setup.w_value[1];
            let descriptor_index = setup.w_value[0];
            if descriptor_type != 3 && (index != 0 || descriptor_index != 0) {
                return Err(UsbError::UnsupportedRequest);
            }
            match descriptor_type {
                1 => Reply::read(
                    DeviceDescriptor::ocp(
                        0x0200,
                        params.vendor_id,
                        params.product_id,
                        params.device_revision,
                        0,
                        0,
                        0,
                    )
                    .as_bytes(),
                    length,
                ),
                2 | 7 if descriptor_type == 2 || !params.force_full_speed => {
                    let mut reply = Reply::read(configuration_tree().as_bytes(), length)?;
                    reply.data[1] = descriptor_type;
                    Ok(reply)
                }
                3 if descriptor_index == 0 && index == 0 => {
                    Reply::read(StringDescriptorZero::ocp().as_bytes(), length)
                }
                3 if descriptor_index == OCP_INTERFACE_STRING_INDEX
                    && index == LANG_ID_ENGLISH_US =>
                {
                    Reply::read(OcpInterfaceStringDescriptor::ocp().as_bytes(), length)
                }
                6 if !params.force_full_speed => {
                    Reply::read(&[10, 6, 0, 2, 0, 0, 0, 64, 1, 0], length)
                }
                _ => Err(UsbError::UnsupportedRequest),
            }
        }
        (0, 5) if value <= 127 && index == 0 && length == 0 && configuration == 0 => {
            Ok(Reply::status(Action::Address(value as u8)))
        }
        (0, 9) if value <= 1 && index == 0 && length == 0 && address != 0 => {
            Ok(Reply::status(Action::Configuration(value as u8)))
        }
        (0x80, 8) if value == 0 && index == 0 && length == 1 && address != 0 => {
            Reply::read(&[configuration], length)
        }
        (0x80, 0) if value == 0 && index == 0 && length == 2 => {
            Reply::read(&[u8::from(params.self_powered), 0], length)
        }
        (0x81, 0) if value == 0 && index < interfaces && length == 2 && configuration != 0 => {
            Reply::read(&[0, 0], length)
        }
        (0x82, 0) if value == 0 && matches!(index, 0 | 0x80) && length == 2 && address != 0 => {
            Reply::read(&[0, 0], length)
        }
        (0x81, 10) if value == 0 && index < interfaces && length == 1 && configuration != 0 => {
            Reply::read(&[0], length)
        }
        (1, 11) if value == 0 && index < interfaces && length == 0 && configuration != 0 => {
            Ok(Reply::status(Action::None))
        }
        _ => Err(UsbError::UnsupportedRequest),
    }
}
