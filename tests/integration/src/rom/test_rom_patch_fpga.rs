// Licensed under the Apache-2.0 license

//! FPGA tests for MCU ROM patching. Ignored by default: nightly CI has no demo ROM, so run
//! them by hand with `--ignored`.
//!
//! The FPGA ROM reads the patch blob from the 4 KiB after the staging SRAM window, as on the
//! emulator. The model writes that area before the ROM starts. The demo ROM, built with
//! `test-rom-patch-demo`, and its ELF are read from `ROM_PATCH_DEMO_ROM` and `ROM_PATCH_DEMO_ELF`
//! (default `rom_patch_demo.bin` and `.elf`): the board does not build ROMs.

use super::rom_patch_blob::demo_blob;
use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
use caliptra_mcu_config_fpga::FPGA_MEMORY_MAP;
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel};
use caliptra_mcu_romtime::McuBootMilestones;

/// MCI ROM Patch SRAM.
const PATCH_SRAM: u32 = FPGA_MEMORY_MAP.mci_offset + 0x20_0000;
/// Cap on one boot, as for the hw-model's own boot to the runtime.
const MAX_CYCLES: u64 = 100_000_000;

const ORIGINAL_BANNER: &str = "[mcu-rom] Hello from ROM";
const PATCHED_BANNER: &str = "[mcu-rom] Hello from patched ROM\n";

fn demo_rom() -> (Vec<u8>, Vec<u8>) {
    let read = |var: &str, default: &str| {
        let path = std::env::var(var).unwrap_or_else(|_| default.to_string());
        std::fs::read(&path).unwrap_or_else(|e| panic!("reading {path} ({var}): {e}"))
    };
    (
        read("ROM_PATCH_DEMO_ROM", "rom_patch_demo.bin"),
        read("ROM_PATCH_DEMO_ELF", "rom_patch_demo.elf"),
    )
}

/// Boots `rom` with `blob` to the runtime and returns the UART output.
fn boot(rom: Vec<u8>, blob: Option<Vec<u8>>) -> String {
    let mut hw: DefaultHwModel = start_runtime_hw_model(TestParams {
        custom_mcu_rom: Some(rom),
        rom_patch_blob: blob,
        rom_only: false,
        ..Default::default()
    });
    let mut out = hw.output().take(usize::MAX);
    let limit = hw.cycle_count() + MAX_CYCLES;
    hw.step_until(|m| {
        out.push_str(&m.output().take(usize::MAX));
        m.mci_fw_fatal_error().is_some()
            || m.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
            || m.cycle_count() > limit
    });
    out.push_str(&hw.output().take(usize::MAX));
    println!("[rom-patch-fpga] UART output:\n{out}");
    assert_eq!(hw.mci_fw_fatal_error(), None, "ROM fatal error");
    assert!(
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED),
        "the runtime did not boot"
    );
    out
}

/// The demo patch replaces `print_banner` on the cold and firmware boot passes.
#[test]
#[ignore = "needs the prebuilt demo ROM; run by hand"]
fn rom_patch_fpga_demo() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (rom, elf) = demo_rom();
    let blob = demo_blob(&elf, FPGA_MEMORY_MAP.rom_offset, PATCH_SRAM);
    let out = boot(rom, Some(blob));
    assert_eq!(
        out.matches(PATCHED_BANNER).count(),
        2,
        "expected the patched banner on the cold and firmware boot passes"
    );
    assert!(!out.contains(ORIGINAL_BANNER), "the original banner ran");
}

/// Without a blob the same ROM boots unpatched.
#[test]
#[ignore = "needs the prebuilt demo ROM; run by hand"]
fn rom_patch_fpga_unpatched() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (rom, _) = demo_rom();
    let out = boot(rom, None);
    assert!(
        out.contains(ORIGINAL_BANNER),
        "the original banner did not run"
    );
    assert!(!out.contains(PATCHED_BANNER), "the patched banner ran");
}
