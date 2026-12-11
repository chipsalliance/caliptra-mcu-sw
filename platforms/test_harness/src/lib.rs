// Licensed under the Apache-2.0 license

#![no_std]

pub use platform::*;

use caliptra_mcu_config::{McuMemoryMap, McuStraps};
use core::fmt::Write;

#[cfg(all(target_arch = "riscv32", feature = "fpga_realtime"))]
core::arch::global_asm!(include_str!("fpga-start.s"));

#[cfg(all(target_arch = "riscv32", not(feature = "fpga_realtime")))]
core::arch::global_asm!(include_str!("emulator-start.s"));

// re-export these so the common ROM can use it
#[cfg(feature = "fpga_realtime")]
mod platform {
    use super::*;
    #[no_mangle]
    #[used]
    pub static MCU_MEMORY_MAP: McuMemoryMap = caliptra_mcu_config_fpga::FPGA_MEMORY_MAP;

    /// Caliptra's SoC interface at the addresses of this platform.
    pub type PlatformCaliptraSoC = caliptra_mcu_romtime::CaliptraSoC<
        { caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.soc_offset },
        { caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.mbox_offset },
    >;

    /// The ROM environment of this platform.
    pub type RomEnv = caliptra_mcu_rom_common::RomEnv<PlatformCaliptraSoC>;

    #[no_mangle]
    #[used]
    pub static MCU_STRAPS: McuStraps = caliptra_mcu_config_fpga::FPGA_MCU_STRAPS;

    pub(crate) struct FpgaWriter {}
    pub(crate) static mut WRITER: FpgaWriter = FpgaWriter {};

    const FPGA_UART_OUTPUT: *mut u32 = 0xa401_1014 as *mut u32;

    impl Write for FpgaWriter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            print_to_console(s);
            Ok(())
        }
    }

    pub(crate) fn print_to_console(buf: &str) {
        for b in buf.bytes() {
            // Print to this address for FPGA output
            unsafe {
                core::ptr::write_volatile(FPGA_UART_OUTPUT, b as u32 | 0x100);
            }
        }
    }
}
#[cfg(not(feature = "fpga_realtime"))]
mod platform {
    use super::*;
    #[no_mangle]
    #[used]
    pub static MCU_MEMORY_MAP: McuMemoryMap = caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP;

    /// Caliptra's SoC interface at the addresses of this platform.
    pub type PlatformCaliptraSoC = caliptra_mcu_romtime::CaliptraSoC<
        { caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.soc_offset },
        { caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.mbox_offset },
    >;

    /// The ROM environment of this platform.
    pub type RomEnv = caliptra_mcu_rom_common::RomEnv<PlatformCaliptraSoC>;

    #[no_mangle]
    #[used]
    pub static MCU_STRAPS: McuStraps = caliptra_mcu_config_emulator::EMULATOR_MCU_STRAPS;

    pub(crate) struct EmulatorWriter {}
    pub(crate) static mut WRITER: EmulatorWriter = EmulatorWriter {};

    impl Write for EmulatorWriter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            print_to_console(s);
            Ok(())
        }
    }

    pub(crate) fn print_to_console(buf: &str) {
        for b in buf.bytes() {
            // Print to this address for emulator output
            unsafe {
                core::ptr::write_volatile(0x1000_1041 as *mut u8, b);
            }
        }
    }
}

/// Must be called prior to using `caliptra_mcu_romtime::println` or similar functions
pub fn set_printer() {
    unsafe {
        #[allow(static_mut_refs)]
        caliptra_mcu_romtime::set_printer(&mut WRITER);
    }
}
