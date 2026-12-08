// Licensed under the Apache-2.0 license

//! LPCIP Device 0 hardware primitives shared by the ROM and runtime drivers.

use caliptra_mcu_ocp::usb::setup::SetupPacket;
use caliptra_mcu_registers_generated::usb_combo::bits::{
    CaliptraSetupDebug, ConfigT, Control, DevcmdstatT, UlpidebugT,
};
use caliptra_mcu_romtime::HexWord;
use tock_registers::interfaces::{Readable, Writeable};

use super::{UsbError, UsbParams};

pub const EP0_PACKET_SIZE: usize = 64;
pub const SETUP_OFFSET: usize = 0x100;
pub const EP0_OUT_OFFSET: usize = 0x140;
pub const EP0_IN_OFFSET: usize = 0x180;

/// EPLIST word indices: each endpoint direction owns two buffer words.
pub const EP0_OUT_WORD: usize = 0;
pub const EP0_SETUP_WORD: usize = 1;
pub const EP0_IN_WORD: usize = 2;
/// INTSTAT/EPSKIP bit of an EPLIST word pair: `1 << (word / 2)`.
pub const EP0_OUT_INT: u32 = 1 << (EP0_OUT_WORD / 2);
pub const EP0_IN_INT: u32 = 1 << (EP0_IN_WORD / 2);

/// EPLIST command/status word bits.
pub const ACTIVE: u32 = 1 << 31;
pub const DISABLED: u32 = 1 << 30;
pub const STALL: u32 = 1 << 29;
pub const TOGGLE_RESET: u32 = 1 << 28;
const KEEP_CLOCK: u32 = DevcmdstatT::ForceNeedclk::SET.value;

/// Bytes the hardware did not transfer for a completed EPLIST word.
pub const fn remaining(word: u32) -> usize {
    ((word >> 11) & 0x7fff) as usize
}

/// Encode an EPLIST word for a 64-byte aligned buffer offset in the DATABUF window.
pub fn encode_descriptor(offset: usize, length: usize, max: usize) -> Result<u32, UsbError> {
    if offset & 63 != 0 || offset >= 0x20000 || length > max {
        return Err(UsbError::InvalidPacketMemory);
    }
    Ok((offset as u32 >> 6) | ((length as u32) << 11))
}

/// Device 0 CSRs, EPLIST and packet SRAM, owned by one ROM or runtime driver.
pub struct LpcipHw {
    pub params: UsbParams,
}

impl LpcipHw {
    pub const fn new(params: UsbParams) -> Self {
        Self { params }
    }

    pub fn validate(&self) -> Result<(), UsbError> {
        if self.params.enable_hub && !self.params.shared_phy_owner {
            return Err(UsbError::InvalidParameters);
        }
        if self.params.poll_limit == 0 || self.params.max_power_2ma > 250 {
            return Err(UsbError::InvalidParameters);
        }
        if self.params.remote_wakeup {
            return Err(UsbError::UnsupportedRemoteWakeup);
        }
        if self.params.force_full_speed {
            return Err(UsbError::UnsupportedPhyInterface);
        }
        Ok(())
    }

    /// Program EPLIST/DATABUF for the first `sram_required` SRAM bytes, disable
    /// non-EP0 endpoints, arm SETUP reception and validate/configure the ULPI PHY.
    pub fn init(&self, sram_required: usize) -> Result<(), UsbError> {
        let registers = self.params.registers;
        if !registers.dev0_csr_config.is_set(ConfigT::Ulpi) {
            return Err(UsbError::UnsupportedPhyInterface);
        }
        let memory: u32 = self
            .buffer_base()
            .try_into()
            .map_err(|_| UsbError::InvalidPacketMemory)?;
        if memory & 0xff != 0 || memory & 0x1ffff > 0x20000 - sram_required as u32 {
            return Err(UsbError::InvalidPacketMemory);
        }
        registers.dev0_csr_epliststart.set(memory);
        registers.dev0_csr_databufstart.set(memory & !0x1ffff);
        registers.dev0_csr_epbufcfg.set(0);
        registers.dev0_csr_inten.set(0);
        registers.dev0_csr_intstat.set(u32::MAX);
        for index in 0..64 {
            self.write_word(index, if index >= 4 { DISABLED } else { 0 })?;
        }
        self.write_word(
            EP0_SETUP_WORD,
            self.descriptor(SETUP_OFFSET, 0, EP0_PACKET_SIZE)?,
        )?;
        if self.params.shared_phy_owner {
            let mut identity = [0; 4];
            for (address, value) in identity.iter_mut().enumerate() {
                *value = self.ulpi(address as u8, None)?;
            }
            if self.params.enable_logs {
                caliptra_mcu_romtime::println!(
                    "[usb] PHY VID={} PID={}",
                    HexWord(u32::from(u16::from_le_bytes([identity[0], identity[1]]))),
                    HexWord(u32::from(u16::from_le_bytes([identity[2], identity[3]])))
                );
            }
            if identity != [0x24, 0x04, 0x07, 0] {
                return Err(UsbError::PhyIdentityMismatch);
            }
            self.ulpi(4, Some(0x40))?; // HS device mode, SUSPENDM keeps the PHY awake.
            self.ulpi(0x0a, Some(0))?; // No pull-downs, VBUS drive or discharge.
            if self.ulpi(4, None)? != 0x40 || self.ulpi(0x0a, None)? != 0 {
                return Err(UsbError::PhyConfigurationMismatch);
            }
        }
        Ok(())
    }

    pub fn configure_hub(&self, connected: bool) -> Result<(), UsbError> {
        let control = Control::Enable::SET.value
            | Control::LpmSup::SET.value
            | Control::ForceNeedclk::SET.value
            | if self.params.self_powered {
                Control::SelfPowered::SET.value
            } else {
                0
            }
            | if self.params.force_full_speed {
                Control::ForceFullspeed::SET.value
            } else {
                0
            }
            | if connected {
                Control::Dcon::SET.value
            } else {
                0
            };
        let registers = self.params.registers;
        registers.hub_control.set(control);
        if !connected {
            for index in [1, 49] {
                // Checked lookup keeps ROM builds free of bounds-check panic paths.
                let attributes_register = registers
                    .hub_descriptor_high
                    .get(index)
                    .ok_or(UsbError::HubConfigurationMismatch)?;
                let power_register = registers
                    .hub_descriptor_high
                    .get(index + 1)
                    .ok_or(UsbError::HubConfigurationMismatch)?;
                let word = attributes_register.get();
                let attributes = if self.params.self_powered {
                    0xc0u32
                } else {
                    0x80
                };
                attributes_register.set((word & 0x00ff_ffff) | (attributes << 24));
                let word = power_register.get();
                power_register.set((word & !0xff) | u32::from(self.params.max_power_2ma));
            }
        }
        let mask =
            Control::Enable::SET.value | Control::Dcon::SET.value | Control::LpmSup::SET.value;
        if registers.hub_control.get() & mask != control & mask {
            return Err(UsbError::HubConfigurationMismatch);
        }
        if self.params.enable_logs {
            caliptra_mcu_romtime::println!(
                "[usb] Hub enabled, connected={}, HUB_CONTROL={}",
                connected,
                HexWord(registers.hub_control.get())
            );
        }
        Ok(())
    }

    /// Write DEVCMDSTAT with the device address, connect state and W1C `clear` bits.
    pub fn command(&self, address: u8, connected: bool, clear: u32) {
        self.params.registers.dev0_csr_devcmdstat.set(
            KEEP_CLOCK
                | u32::from(address)
                | if self.params.force_full_speed {
                    DevcmdstatT::ForceFullspeed::SET.value
                } else {
                    0
                }
                | if connected {
                    DevcmdstatT::DevEn::SET.value | DevcmdstatT::Dcon::SET.value
                } else {
                    0
                }
                | clear,
        );
    }

    pub fn wait(
        &self,
        mut condition: impl FnMut() -> bool,
        error: UsbError,
    ) -> Result<(), UsbError> {
        for _ in 0..self.params.poll_limit {
            if condition() {
                return Ok(());
            }
        }
        Err(error)
    }

    fn ulpi(&self, address: u8, write: Option<u8>) -> Result<u8, UsbError> {
        let register = &self.params.registers.hub_ulpidebug;
        let command = UlpidebugT::PhyMode::SET.value
            | UlpidebugT::PhyAddr.val(u32::from(address & 0xf)).value
            | UlpidebugT::PhyAddrHigh.val(u32::from(address >> 4)).value
            | write.map_or(0, |value| {
                UlpidebugT::PhyRw::SET.value | UlpidebugT::PhyWdata.val(u32::from(value)).value
            });
        register.set(command);
        register.set(command | UlpidebugT::PhyAccess::SET.value);
        self.wait(
            || !register.is_set(UlpidebugT::PhyAccess),
            UsbError::PhyAccessTimeout,
        )?;
        Ok(register.read(UlpidebugT::PhyRdata) as u8)
    }

    /// EPLIST word for a buffer at `offset` from the start of Device 0 SRAM.
    pub fn descriptor(&self, offset: usize, length: usize, max: usize) -> Result<u32, UsbError> {
        encode_descriptor((self.buffer_base() & 0x1ffff) + offset, length, max)
    }

    fn buffer_base(&self) -> usize {
        &*self.params.packet_memory as *const _ as usize
    }

    pub fn read_word(&self, index: usize) -> Result<u32, UsbError> {
        self.params
            .packet_memory
            .usb_dev0_mem
            .get(index)
            .map(Readable::get)
            .ok_or(UsbError::InvalidPacketMemory)
    }

    pub fn write_word(&self, index: usize, word: u32) -> Result<(), UsbError> {
        let register = self
            .params
            .packet_memory
            .usb_dev0_mem
            .get(index)
            .ok_or(UsbError::InvalidPacketMemory)?;
        register.set(word);
        Ok(())
    }

    pub fn is_active(&self, word: usize) -> Result<bool, UsbError> {
        Ok(self.read_word(word)? & ACTIVE != 0)
    }

    pub fn write_bytes(&self, offset: usize, data: &[u8]) -> Result<(), UsbError> {
        for (index, bytes) in data.chunks(4).enumerate() {
            let mut word = [0; 4];
            for (destination, source) in word.iter_mut().zip(bytes) {
                *destination = *source;
            }
            self.write_word(offset / 4 + index, u32::from_le_bytes(word))?;
        }
        Ok(())
    }

    pub fn read_bytes(&self, offset: usize, data: &mut [u8]) -> Result<(), UsbError> {
        for (index, bytes) in data.chunks_mut(4).enumerate() {
            let word = self.read_word(offset / 4 + index)?.to_le_bytes();
            for (destination, source) in bytes.iter_mut().zip(word) {
                *destination = source;
            }
        }
        Ok(())
    }

    /// Whether DEVCMDSTAT.SETUP reports a SETUP that firmware must answer.
    /// `ep0_out` tells whether EP0 OUT INTSTAT was set since the previous SETUP.
    /// Hardware-owned OCP traffic also sets SETUP but not INTSTAT. A completed
    /// Status-OUT sets the same INTSTAT bit, so check the recorded owner too.
    pub fn firmware_setup_pending(&self, ep0_out: bool) -> bool {
        let registers = self.params.registers;
        ep0_out
            && registers.dev0_csr_devcmdstat.is_set(DevcmdstatT::Setup)
            && !registers
                .recovery_caliptra_setup_debug
                .is_set(CaliptraSetupDebug::OwnerOcp)
    }

    pub fn read_setup(&self) -> Result<SetupPacket, UsbError> {
        let first = self.read_word(SETUP_OFFSET / 4)?.to_le_bytes();
        let second = self.read_word(SETUP_OFFSET / 4 + 1)?.to_le_bytes();
        Ok(zerocopy::transmute!([
            first[0], first[1], first[2], first[3], second[0], second[1], second[2], second[3],
        ]))
    }

    /// Arm EP0 OUT or IN. SETUP initializes both EP0 toggles to DATA1. With usb2#199,
    /// [`TOGGLE_RESET`] would force DATA0 instead; bit 27 is reserved for EP0.
    pub fn arm_ep0(&self, input: bool, length: usize) -> Result<(), UsbError> {
        let (word, offset) = if input {
            (EP0_IN_WORD, EP0_IN_OFFSET)
        } else {
            (EP0_OUT_WORD, EP0_OUT_OFFSET)
        };
        self.write_word(
            word,
            self.descriptor(offset, length, EP0_PACKET_SIZE)? | ACTIVE,
        )
    }

    /// Skip active buffers selected by the INTSTAT/EPSKIP `mask` and clear their
    /// INTSTAT bits. Callers then zero or rewrite the cancelled EPLIST words.
    #[inline(always)]
    pub fn cancel(&self, mask: u32) -> Result<(), UsbError> {
        let registers = self.params.registers;
        registers.dev0_csr_epskip.set(mask);
        self.wait(
            || registers.dev0_csr_epskip.get() & mask == 0,
            UsbError::CancellationTimeout,
        )?;
        registers.dev0_csr_intstat.set(mask);
        Ok(())
    }
}
