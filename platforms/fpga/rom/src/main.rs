/*++

Licensed under the Apache-2.0 license.

File Name:

    main.rs

Abstract:

    File contains main entry point for MCU ROM

--*/

#![cfg_attr(target_arch = "riscv32", no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(all(feature = "test-rom-patch-hw", not(hw_capability = "rom-patching")))]
compile_error!("ROM patch hardware probes require CALIPTRA_HW_REV=latest");

#[cfg(all(feature = "htg940", not(hw_rev = "latest")))]
compile_error!("HTG-940 USB recovery requires CALIPTRA_HW_REV=latest");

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

#[cfg(any(target_arch = "riscv32", test))]
mod flash;

#[cfg(all(target_arch = "riscv32", feature = "test-rom-patch-hw"))]
mod rom_patch_hw;

/// Address of the ROM patch blob, which stands in for the OTP read on silicon: the 4 KiB right
/// after the staging SRAM window in `FPGA_MEMORY_MAP`. The window is configured 4 KiB short of the
/// physical staging SRAM so that nothing else uses this area.
#[cfg(all(
    target_arch = "riscv32",
    hw_capability = "rom-patching",
    not(feature = "test-rom-patch-hw")
))]
const ROM_PATCH_BLOB_ADDR: usize = caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.staging_sram_offset
    as usize
    + caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.staging_sram_size as usize;
/// Size of the ROM patch blob area. The ROM reads only the size the blob's Start Header declares.
#[cfg(all(
    target_arch = "riscv32",
    hw_capability = "rom-patching",
    not(feature = "test-rom-patch-hw")
))]
const ROM_PATCH_BLOB_SIZE: usize = 4096;

#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[cfg_attr(hw_capability = "rom-patching", link_section = ".text.nonpatchable")]
pub extern "C" fn main() {
    #[cfg(feature = "test-rom-patch-hw")]
    rom_patch_hw::run();

    // Populate the ROM patch SRAM from the blob, or probe a patch an earlier pass wrote, and arm
    // the redirects, on every pass before any patchable ROM code runs.
    #[cfg(all(hw_capability = "rom-patching", not(feature = "test-rom-patch-hw")))]
    {
        // SAFETY: the blob area is `ROM_PATCH_BLOB_SIZE` bytes of staging SRAM, reserved for the
        // blob and not written while the ROM reads it.
        let blob = unsafe {
            core::slice::from_raw_parts(ROM_PATCH_BLOB_ADDR as *const u8, ROM_PATCH_BLOB_SIZE)
        };
        caliptra_mcu_rom_common::rom_patch::populate_probe_and_arm(blob);
    }
    #[cfg(not(feature = "test-rom-patch-hw"))]
    riscv::rom_entry();
}

#[cfg(all(not(target_arch = "riscv32"), not(test)))]
#[no_mangle]
pub extern "C" fn main() {
    // no-op on x86 just to keep the build clean
    println!("nop");
}
