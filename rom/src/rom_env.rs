/*++

Licensed under the Apache-2.0 license.

File Name:

    rom_env.rs

Abstract:

    ROM Environment - Encapsulates all peripherals and managers used by ROM

--*/

use crate::Soc;
use caliptra_api::SocManager;
use caliptra_mcu_registers_generated::{i3c, lc_ctrl, mci, otp_ctrl, soc};
use caliptra_mcu_romtime::{Lifecycle, Otp};
use caliptra_mcu_romtime::{Mci, StaticRef};
use core::ptr::addr_of;

/// A Caliptra SoC interface for unit tests, which do not access registers.
#[cfg(test)]
pub(crate) type TestSoC = caliptra_mcu_romtime::CaliptraSoC<0, 0>;

/// The MCI peripheral at the address of the platform memory map.
///
/// For code that has no [`RomEnv`] at hand, such as fatal error handlers.
pub fn rom_mci() -> Mci {
    // Safety: MCU_MEMORY_MAP fields are linker-provided constants.
    unsafe {
        Mci::new(StaticRef::new(
            crate::MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci,
        ))
    }
}

/// ROM Environment containing all peripherals and managers.
///
/// `S` is the platform's Caliptra SoC interface. Its register addresses are
/// compile-time constants of the platform, so the platform names the type,
/// usually as an alias of [`caliptra_mcu_romtime::CaliptraSoC`].
pub struct RomEnv<S: SocManager> {
    pub mci: Mci,
    pub soc: Soc,
    pub lc: Lifecycle,
    pub otp: Otp,
    pub i3c: crate::i3c::I3c,
    pub i3c_base: StaticRef<i3c::regs::I3c>,
    pub i3c1: crate::i3c::I3c,
    pub i3c1_base: StaticRef<i3c::regs::I3c>,
    pub soc_manager: S,
    pub straps: StaticRef<caliptra_mcu_config::McuStraps>,
}

impl<S: SocManager + Default> RomEnv<S> {
    /// Create a new ROM environment with all peripherals initialized
    pub fn new() -> Self {
        // Get straps
        let straps: StaticRef<caliptra_mcu_config::McuStraps> =
            unsafe { StaticRef::new(addr_of!(crate::MCU_STRAPS)) };

        // Get base addresses from MCU memory map
        unsafe {
            let lc_base: StaticRef<lc_ctrl::regs::LcCtrl> =
                StaticRef::new(crate::MCU_MEMORY_MAP.lc_offset as *const lc_ctrl::regs::LcCtrl);
            let otp_base: StaticRef<otp_ctrl::regs::OtpCtrl> =
                StaticRef::new(crate::MCU_MEMORY_MAP.otp_offset as *const otp_ctrl::regs::OtpCtrl);
            let i3c_base: StaticRef<i3c::regs::I3c> =
                StaticRef::new(crate::MCU_MEMORY_MAP.i3c_offset as *const i3c::regs::I3c);
            let i3c1_base: StaticRef<i3c::regs::I3c> =
                StaticRef::new(crate::MCU_MEMORY_MAP.i3c1_offset as *const i3c::regs::I3c);
            let soc_base: StaticRef<soc::regs::Soc> =
                StaticRef::new(crate::MCU_MEMORY_MAP.soc_offset as *const soc::regs::Soc);
            let mci_base: StaticRef<mci::regs::Mci> =
                StaticRef::new(crate::MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci);

            // Create peripherals
            let soc = Soc::new(soc_base);
            let mci = Mci::new(mci_base);
            let lc = Lifecycle::new(lc_base);
            let otp = Otp::new(otp_base);
            let i3c = crate::i3c::I3c::new(i3c_base);
            let i3c1 = crate::i3c::I3c::new(i3c1_base);

            Self {
                mci,
                soc,
                lc,
                otp,
                i3c,
                i3c_base,
                i3c1,
                i3c1_base,
                soc_manager: S::default(),
                straps,
            }
        }
    }
}

impl<S: SocManager + Default> Default for RomEnv<S> {
    fn default() -> Self {
        Self::new()
    }
}
