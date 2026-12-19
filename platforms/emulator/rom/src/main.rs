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

#[cfg(target_arch = "riscv32")]
mod flash;

#[cfg(all(target_arch = "riscv32", feature = "test-network-mbox-comm"))]
mod network_mbox_test;

mod mcu_image_verifier;

/// Address of the default staging SRAM patch source: the 4 KiB right
/// after the staging SRAM window in `EMULATOR_MEMORY_MAP`. The window is configured 4 KiB short of
/// the physical staging SRAM so that nothing else uses this area.
#[cfg(all(
    target_arch = "riscv32",
    hw_capability = "rom-patching",
    not(feature = "test-rom-patch-otp")
))]
const ROM_PATCH_BLOB_ADDR: usize = caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP
    .staging_sram_offset as usize
    + caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.staging_sram_size as usize;

// Keep the platform's snapshot off the stack once rom_entry starts.
#[cfg(all(target_arch = "riscv32", hw_capability = "rom-patching"))]
#[link_section = ".text.nonpatchable"]
#[inline(never)]
fn load_rom_patch() {
    use caliptra_mcu_rom_common::rom_patch::{self, Snapshot};
    #[cfg(not(feature = "test-rom-patch-otp"))]
    let mut source = {
        const WORDS: usize = rom_patch::BLOB_AREA_SIZE / 4;
        // SAFETY: this word-aligned staging range is reserved for the patch blob.
        let reader = unsafe {
            rom_patch::source::SramPatchSource::new(ROM_PATCH_BLOB_ADDR as *const u32, WORDS)
        };
        Snapshot::<_, WORDS>::new(reader)
    };
    #[cfg(feature = "test-rom-patch-otp")]
    let otp = unsafe {
        // SAFETY: the platform map identifies the OTP controller register block.
        caliptra_mcu_romtime::StaticRef::new(
            caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.otp_offset
                as *const caliptra_mcu_registers_generated::otp_ctrl::regs::OtpCtrl,
        )
    };
    #[cfg(feature = "test-rom-patch-otp")]
    let mut source = {
        use caliptra_mcu_registers_generated::fuses::{
            OTP_CPTRA_SS_VENDOR_SPECIFIC_NON_SECRET_FUSE_11 as FIRST,
            OTP_CPTRA_SS_VENDOR_SPECIFIC_NON_SECRET_FUSE_15 as LAST,
        };
        const WORDS: usize = (LAST.byte_offset + LAST.byte_size - FIRST.byte_offset) / 4;
        let reader = rom_patch::source::OtpPatchSource::new(otp, FIRST.byte_offset / 4, WORDS);
        Snapshot::<_, WORDS>::new(reader)
    };
    rom_patch::populate_probe_and_arm(&mut source);
}

#[cfg(target_arch = "riscv32")]
#[no_mangle]
#[cfg_attr(hw_capability = "rom-patching", link_section = ".text.nonpatchable")]
pub extern "C" fn main() {
    #[cfg(hw_capability = "rom-patching")]
    load_rom_patch();
    riscv::rom_entry();
}

#[cfg(not(target_arch = "riscv32"))]
#[no_mangle]
pub extern "C" fn main() {
    // no-op on x86 just to keep the build clean
    println!("nop");
}
