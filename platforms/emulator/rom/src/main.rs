/*++

Licensed under the Apache-2.0 license.

File Name:

    main.rs

Abstract:

    File contains main entry point for MCU ROM

--*/

#![cfg_attr(target_arch = "riscv32", no_std)]
#![no_main]

#[cfg(all(feature = "test-lpcip-usb-enumeration", not(hw_rev = "latest")))]
compile_error!("LPCIP USB enumeration requires CALIPTRA_HW_REV=latest");

#[cfg(all(
    target_arch = "riscv32",
    hw_rev = "latest",
    any(
        feature = "test-lpcip-usb-enumeration",
        feature = "test-lpcip-usb-ocp-recovery"
    )
))]
mod usb;

#[cfg(target_arch = "riscv32")]
mod io;
#[cfg(target_arch = "riscv32")]
mod riscv;
#[cfg(all(target_arch = "riscv32", hw_capability = "rom-patching"))]
mod rom_patch;

#[cfg(target_arch = "riscv32")]
mod flash;

#[cfg(all(target_arch = "riscv32", feature = "test-network-mbox-comm"))]
mod network_mbox_test;

mod mcu_image_verifier;

#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[cfg_attr(hw_capability = "rom-patching", link_section = ".text.nonpatchable")]
pub extern "C" fn main() {
    // Populate the ROM patch SRAM from the blob, or probe a patch an earlier pass wrote, and arm
    // the redirects, on every pass before any patchable ROM code runs.
    #[cfg(hw_capability = "rom-patching")]
    rom_patch::populate_probe_and_arm();
    riscv::rom_entry();
}

#[cfg(not(target_arch = "riscv32"))]
#[no_mangle]
pub extern "C" fn main() {
    // no-op on x86 just to keep the build clean
    println!("nop");
}
