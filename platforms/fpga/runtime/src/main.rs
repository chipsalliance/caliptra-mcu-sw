// Licensed under the Apache-2.0 license.

// Copyright Tock Contributors 2022.
// Copyright (c) 2024 Antmicro <www.antmicro.com>

//! Board file for VeeR EL2 emulation platform.

// Disable this attribute when documenting, as a workaround for
// https://github.com/rust-lang/rust/issues/62184.
//#![cfg_attr(not(doc), no_main)]

#![cfg_attr(target_arch = "riscv32", no_std)]
#![no_main]

#[cfg(all(target_arch = "riscv32", not(feature = "test-usb-stress-mcu1-htg940")))]
mod board;
#[cfg(all(target_arch = "riscv32", feature = "test-usb-stress-mcu1-htg940"))]
#[path = "mcu1_board.rs"]
mod board;
#[cfg(all(target_arch = "riscv32", not(feature = "test-usb-stress-mcu1-htg940")))]
mod interrupts;
#[cfg(target_arch = "riscv32")]
pub mod io;

#[cfg(target_arch = "riscv32")]
pub use board::*;

#[cfg(target_arch = "riscv32")]
mod tests;

use caliptra_mcu_config::{McuMemoryMap, McuStraps};

// re-export this so the common runtime code can use it
#[no_mangle]
#[used]
pub static MCU_MEMORY_MAP: McuMemoryMap = {
    let mut map = caliptra_mcu_config_fpga::FPGA_MEMORY_MAP;
    if cfg!(feature = "test-usb-stress-mcu1-htg940") {
        map.rom_offset = 0xb006_0000;
        map.mci_offset = 0xa900_0000;
        map.sram_offset = 0xa9c0_0000;
    }
    map
};
#[no_mangle]
#[used]
pub static MCU_STRAPS: McuStraps = caliptra_mcu_config_fpga::FPGA_MCU_STRAPS;

// Define the timer frequency for the FPGA.
#[no_mangle]
#[used]
pub static TIMER_FREQUENCY_HZ: u32 = 20_000_000;

#[cfg(target_arch = "riscv32")]
#[no_mangle]
/// # Safety
///
/// Initializing the board is inherently unsafe.
pub unsafe fn main() {
    board::main();
}

#[cfg(not(target_arch = "riscv32"))]
#[no_mangle]
pub extern "C" fn main() {
    // no-op on x86 just to keep the build clean
    println!("nop");
}
