// Licensed under the Apache-2.0 license

//! Integration tests for MCU ROM patching. They build ROMs at test time, so they are ignored on
//! FPGA, whose CI builds firmware ahead of time.
//!
//! On every pass with `mcu_rom_patch_active` clear, the ROM reads a patch blob from the reserved
//! last 4 KiB of the staging SRAM and writes it to the MCI ROM Patch SRAM; on every pass it
//! redirects the patched ROM functions with PMP entries. The tests preload the blob (or a broken
//! one) through the model's bus before the ROM starts. A patch error halts the ROM with the error
//! in `FW_ERROR_FATAL`; it does not exit the emulator.
//!
//! The patched boots run the baseline ROM, built without the demo, with a blob that the patch
//! builder makes from the baseline ELF and the ELF of the same ROM built with the demo replacement.
//!
//! The tests run in TEST_UNLOCKED0 unless they are about another lifecycle state.

use super::rom_patch_harness::{baseline_rom, memo, patch_case};
use crate::test::{start_runtime_hw_model, write_words, TestParams, TEST_LOCK};
#[cfg(not(feature = "fpga_realtime"))]
use caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP as MEMORY_MAP;
#[cfg(feature = "fpga_realtime")]
use caliptra_mcu_config_fpga::FPGA_MEMORY_MAP as MEMORY_MAP;
use caliptra_mcu_error::McuError;
use caliptra_mcu_firmware_bundler::rom_patching::elf::RomElf;
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel, McuManager};
use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_rom_patch::{
    EndHeader, StartHeader, BLOB_AREA_SIZE, PATCH_FUNCS_OFFSET, PATCH_FUNCS_OFFSET_WORDS,
};
use caliptra_mcu_romtime::{LifecycleControllerState, McuBootMilestones};
use caliptra_ureg::Mmio;
use std::collections::HashMap;
use std::mem::offset_of;
use std::sync::{LazyLock, Mutex, MutexGuard};
use zerocopy::IntoBytes;

/// Where the ROM looks for the patch blob (it stands in for the OTP read on silicon): the 4 KiB
/// right after the configured staging SRAM window, which the platform's ROM reserves for it.
pub(super) const BLOB_ADDR: u32 = MEMORY_MAP.staging_sram_offset + MEMORY_MAP.staging_sram_size;
/// The MCI registers the tests read.
const fn mci_reg(offset: usize) -> u32 {
    MEMORY_MAP.mci_offset + offset as u32
}
pub(super) const HW_FLOW_STATUS: u32 = mci_reg(offset_of!(mci::regs::Mci, mci_reg_hw_flow_status));
/// `MCU_NMI_VECTOR`, which the ROM points at its fault handler only while it populates and arms.
const MCU_NMI_VECTOR: u32 = mci_reg(offset_of!(mci::regs::Mci, mci_reg_mcu_nmi_vector));
const FW_ERROR_FATAL: u32 = mci_reg(offset_of!(mci::regs::Mci, mci_reg_fw_error_fatal));
/// `HW_FLOW_STATUS.mcu_rom_patch_active`.
pub(super) const ROM_PATCH_ACTIVE: u32 = mci::bits::HwFlowStatus::McuRomPatchActive.mask
    << mci::bits::HwFlowStatus::McuRomPatchActive.shift;

/// Cap on one boot, as for the hw-model's own boot to the runtime.
pub(super) const MAX_CYCLES: u64 = 100_000_000;
/// Cap on a boot that must stop at a fatal error.
pub(super) const FATAL_CYCLES: u64 = 20_000_000;
/// How long the runtime runs before the warm reset.
pub(super) const SETTLE_CYCLES: u64 = 2_000_000;
/// The emulator logs every register read, so poll MCI state only this often.
const POLL_STEPS: u64 = 1024;

pub(super) const ORIGINAL_BANNER: &str = "[mcu-rom] Hello from ROM";
pub(super) const PATCHED_BANNER: &str = "[mcu-rom] Hello from patched ROM\n";

pub(super) fn lock() -> MutexGuard<'static, std::sync::atomic::AtomicU32> {
    // A failed test poisons the lock; the other tests can still run.
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Loads the prepared demo patch, once per feature. The baseline is the ROM built
/// with `feature`; the modified ROM is the same with `--cfg rom_patch_demo`, which adds the
/// replacement nested in `print_banner` to `.patch_funcs` and changes nothing else. Both are pinned
/// `noinline`. Returns the baseline ROM image, its ELF and the blob.
pub(super) fn demo_patch(feature: &str) -> (Vec<u8>, RomElf, Vec<u8>) {
    type Demo = (Vec<u8>, RomElf, Vec<u8>);
    static PATCHES: LazyLock<Mutex<HashMap<String, Demo>>> = LazyLock::new(Default::default);
    memo(&PATCHES, feature.to_string(), || build_demo_patch(feature))
}

fn build_demo_patch(feature: &str) -> (Vec<u8>, RomElf, Vec<u8>) {
    let baseline = baseline_rom(feature);
    let baseline_elf = baseline.with_extension("elf");
    let patch = patch_case(&format!("demo-{feature}"));
    print!("{patch}");
    let originals: Vec<&str> = patch
        .redirects
        .iter()
        .map(|r| r.target_name.as_str())
        .collect();
    assert_eq!(originals, ["caliptra_mcu_rom_common::rom::print_banner"]);
    (
        std::fs::read(&baseline).expect("reading the baseline ROM"),
        RomElf::read(&baseline_elf).expect("reading the baseline ROM ELF"),
        patch.blob,
    )
}

/// The MCI ROM Patch SRAM base, from the default ROM's ELF.
pub(super) fn patch_sram() -> u32 {
    let elf = baseline_rom("").with_extension("elf");
    let funcs = RomElf::read(&elf)
        .and_then(|rom| rom.address_of("PATCH_FUNCS_START"))
        .expect("PATCH_FUNCS_START of the default ROM");
    funcs - PATCH_FUNCS_OFFSET as u32
}

/// Reads a 32-bit word at bus address `addr`.
pub(super) fn read_word(hw: &mut DefaultHwModel, addr: u32) -> u32 {
    let mut mcu = hw.mcu_manager();
    let mmio = mcu.mmio_mut();
    // SAFETY: the model's bus decodes the MCI and patch SRAM addresses.
    unsafe { mmio.read_volatile(addr as usize as *const u32) }
}

/// Steps until `done` returns true, the ROM reports a fatal error or exits, or the cycle count
/// reaches `limit`. Appends the UART output to `out`.
pub(super) fn run(
    hw: &mut DefaultHwModel,
    out: &mut String,
    limit: u64,
    done: impl FnMut(&mut DefaultHwModel, &str) -> bool,
) {
    run_observed(hw, out, limit, |_, _| {}, done);
}

pub(super) fn run_observed(
    hw: &mut DefaultHwModel,
    out: &mut String,
    limit: u64,
    mut observe: impl FnMut(&mut DefaultHwModel, &mut String),
    mut done: impl FnMut(&mut DefaultHwModel, &str) -> bool,
) {
    let mut steps = 0u64;
    hw.step_until(|m| {
        if m.cycle_count() > limit {
            return true;
        }
        observe(m, out);
        steps += 1;
        if !steps.is_multiple_of(POLL_STEPS) {
            return false;
        }
        out.push_str(&m.output().take(usize::MAX));
        m.mci_fw_fatal_error().is_some() || m.mcu_exit_status().is_some() || done(m, out)
    });
    out.push_str(&hw.output().take(usize::MAX));
}

/// Creates and boots the model with `rom` and the given preloaded memory. With `rom_only` the
/// model does not wait for the runtime, so the CPU is not stepped: the tests drive the passes
/// themselves and read the UART output as they go. The emulator exit is captured: the
/// platform's fatal error handler exits the emulator (the `GENERIC_EXCEPTION` tests), and
/// `run_until_fatal` checks that a patch error does not.
pub(super) fn start(rom: Option<Vec<u8>>, sram_preload: Vec<(u32, Vec<u8>)>) -> DefaultHwModel {
    start_in(
        LifecycleControllerState::TestUnlocked0,
        rom,
        sram_preload,
        None,
    )
}

/// [`start`] in lifecycle state `lc`, with the MCU runtime `runtime` if given.
pub(super) fn start_in(
    lc: LifecycleControllerState,
    rom: Option<Vec<u8>>,
    sram_preload: Vec<(u32, Vec<u8>)>,
    runtime: Option<Vec<u8>>,
) -> DefaultHwModel {
    let bundled_release = runtime.is_some() && std::env::var_os("CPTRA_FIRMWARE_BUNDLE").is_some();
    if bundled_release {
        let bundle =
            caliptra_mcu_builder::FirmwareBinaries::from_env().expect("reading supplied bundle");
        bundle
            .test_runtime("test-rom-patch-release")
            .expect("bundle lacks release runtime for patch tests");
        bundle
            .test_soc_manifest("test-rom-patch-release")
            .expect("bundle lacks matching release-runtime manifest");
    }
    start_runtime_hw_model(TestParams {
        custom_mcu_rom: rom,
        custom_mcu_runtime: if bundled_release { None } else { runtime },
        feature: bundled_release.then_some("test-rom-patch-release"),
        sram_preload,
        rom_only: true,
        capture_mcu_exit: true,
        lifecycle_controller_state: Some(lc),
        ..Default::default()
    })
}

/// Runs until the ROM reports a fatal error, and checks it is `expected`.
pub(super) fn run_to_fatal(hw: &mut DefaultHwModel, expected: McuError) -> String {
    let mut out = String::new();
    run(hw, &mut out, FATAL_CYCLES, |_, _| false);
    assert_eq!(
        hw.mci_fw_fatal_error(),
        Some(u32::from(expected)),
        "FW_ERROR_FATAL; output:\n{out}"
    );
    out
}

/// Runs the ROM, which halts on a patch error, and checks it reported `expected`, did not exit
/// the emulator (it halts in a loop), and printed nothing (the error is reported before
/// `rom_entry`).
pub(super) fn run_until_fatal(hw: &mut DefaultHwModel, expected: McuError) -> String {
    let out = run_to_fatal(hw, expected);
    assert_eq!(
        hw.mcu_exit_status(),
        None,
        "the ROM exited the emulator after a patch error:\n{out}"
    );

    // The fatal error is reported before `rom_entry`, so the ROM printed nothing.
    assert!(
        !out.contains("[mcu-rom]"),
        "the ROM printed after a fatal patch error:\n{out}"
    );
    out
}

/// A boot with the demo patch (`print_banner` replaced by a function in the patch SRAM)
/// prints the patched banner on the cold, firmware boot and warm reset passes, and never the
/// original.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_demo() {
    let _lock = lock();
    let (rom, elf, blob) = demo_patch("");

    let mut hw = start(Some(rom), vec![(BLOB_ADDR, blob)]);
    let mut out = String::new();

    // Cold pass: the patched banner is printed after the ROM populated the patch SRAM, so the
    // blob is not needed any more. Wipe it, so that later passes can only use the patch SRAM.
    run(&mut hw, &mut out, MAX_CYCLES, |_, out| {
        out.contains(PATCHED_BANNER)
    });
    assert!(
        out.contains(PATCHED_BANNER),
        "no patched banner on the cold pass:\n{out}"
    );
    // The blob is not needed any more.
    write_words(&mut hw, BLOB_ADDR, &[0u8; BLOB_AREA_SIZE]);

    // Firmware boot pass, then the runtime.
    let limit = hw.cycle_count() + MAX_CYCLES;
    run(&mut hw, &mut out, limit, |m, _| {
        m.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
    });
    assert_eq!(
        hw.mci_fw_fatal_error(),
        None,
        "ROM fatal error; output:\n{out}"
    );
    assert!(
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED),
        "the runtime did not boot; output:\n{out}"
    );
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        ROM_PATCH_ACTIVE,
        "mcu_rom_patch_active after the cold and firmware boot passes"
    );

    // The ROM points the NMI vector at its fault handler only while it populates and arms; it
    // must have restored the previous vector before `rom_entry`.
    let fault_handler = elf
        .address_of("_nonpatchable_fault_handler")
        .expect("_nonpatchable_fault_handler");
    assert_ne!(
        read_word(&mut hw, MCU_NMI_VECTOR),
        fault_handler,
        "MCU_NMI_VECTOR still points at _nonpatchable_fault_handler"
    );

    // Warm reset pass, from the patch SRAM alone.
    let settle = hw.cycle_count() + SETTLE_CYCLES;
    run(&mut hw, &mut out, settle, |_, _| false);
    hw.warm_reset();
    let limit = hw.cycle_count() + MAX_CYCLES;
    run(&mut hw, &mut out, limit, |_, out| {
        out.matches("Warm reset detected").count() >= 1 && out.matches(PATCHED_BANNER).count() >= 3
    });
    assert_eq!(
        hw.mci_fw_fatal_error(),
        None,
        "ROM fatal error; output:\n{out}"
    );
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        ROM_PATCH_ACTIVE,
        "mcu_rom_patch_active after the warm reset"
    );

    // One banner per ROM pass, each followed by its pass's reset line.
    assert!(
        !out.contains(ORIGINAL_BANNER),
        "the original banner was printed:\n{out}"
    );
    let passes: Vec<&str> = out.split("[mcu-rom] Hello from ").skip(1).collect();
    let expected = [
        "Cold boot detected",
        "Firmware boot reset detected",
        "Warm reset detected",
    ];
    assert!(
        passes.len() >= expected.len(),
        "expected {} ROM passes, saw {}:\n{out}",
        expected.len(),
        passes.len()
    );
    for (pass, expected) in passes.iter().zip(expected) {
        assert!(
            pass.starts_with("patched ROM\n"),
            "pass for {expected:?} did not print the patched banner:\n{out}"
        );
        assert!(pass.contains(expected), "missing {expected:?}:\n{out}");
    }
    println!("{out}");
}

/// A blob with too many redirects is rejected before anything is written to the patch SRAM.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_malformed_blob() {
    let _lock = lock();
    let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
    blob.extend_from_slice(EndHeader::new().as_bytes());
    let mut hw = start(None, vec![(BLOB_ADDR, blob)]);

    run_until_fatal(&mut hw, McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
    // The flag is set by the first patch SRAM write, so a clear flag proves nothing was written.
    // The patch SRAM itself is not read: the hardware fails reads of unwritten words.
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        0,
        "the patch SRAM was written"
    );
}

/// A patch SRAM that holds a partial patch (the flag is set, but `total_words` is too small) is
/// rejected on the probe.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_probe_bad_total_words() {
    let _lock = lock();
    // The write sets `mcu_rom_patch_active`.
    let mut hw = start(None, vec![(patch_sram(), 1u32.to_le_bytes().to_vec())]);

    run_until_fatal(&mut hw, McuError::ROM_PATCH_INCOMPLETE);
}

/// A patch write interrupted after its first word (a valid `total_words`) is rejected on the
/// probe: the read of the last word faults, as it is above the write pointer.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_probe_interrupted_write() {
    let _lock = lock();
    // The smallest valid patch: the table and one `.patch_funcs` word.
    let total_words = (PATCH_FUNCS_OFFSET_WORDS + 1) as u32;
    let mut hw = start(
        None,
        vec![(patch_sram(), total_words.to_le_bytes().to_vec())],
    );

    run_until_fatal(&mut hw, McuError::ROM_PATCH_INCOMPLETE);
}

/// A ROM exception with no patch still reaches `_exception_handler`: with no patch, the ROM
/// restores `mtvec` to it. The original banner is printed first, as nothing patches it.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_exception_without_patch() {
    let _lock = lock();
    let rom_path = baseline_rom("test-rom-exception");
    let rom = std::fs::read(&rom_path).expect("reading the exception ROM");
    let mut hw = start(Some(rom), vec![]);

    let out = run_to_fatal(&mut hw, McuError::GENERIC_EXCEPTION);
    assert!(out.contains(ORIGINAL_BANNER), "no original banner:\n{out}");
    assert!(out.contains("EXCEPTION"), "no EXCEPTION line:\n{out}");
    assert_eq!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);
}

/// With a patch armed, a ROM exception that is not a redirect is forwarded by the redirect
/// handler to `_exception_handler`.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_exception_with_patch() {
    let _lock = lock();
    let (rom, _, blob) = demo_patch("test-rom-exception");
    let mut hw = start(Some(rom), vec![(BLOB_ADDR, blob)]);

    let out = run_to_fatal(&mut hw, McuError::GENERIC_EXCEPTION);
    assert!(out.contains(PATCHED_BANNER), "no patched banner:\n{out}");
    assert!(!out.contains(ORIGINAL_BANNER), "original banner:\n{out}");
    assert!(out.contains("EXCEPTION"), "no EXCEPTION line:\n{out}");
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        ROM_PATCH_ACTIVE
    );
}

/// The blob stands in for OTP, which does not change: a malformed blob is rejected the same way
/// on every ROM pass, including after a warm reset.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_malformed_blob_after_warm_reset() {
    let _lock = lock();
    let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
    blob.extend_from_slice(EndHeader::new().as_bytes());
    let mut hw = start(None, vec![(BLOB_ADDR, blob)]);

    run_until_fatal(&mut hw, McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
    assert_eq!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);

    // Clear the error, so that the second pass is the one that reports it, then reset.
    write_words(&mut hw, FW_ERROR_FATAL, &0u32.to_le_bytes());
    assert_eq!(hw.mci_fw_fatal_error(), None, "FW_ERROR_FATAL not cleared");
    hw.warm_reset();

    run_until_fatal(&mut hw, McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
    // As above: a clear flag proves the patch SRAM was not written, and it is not read.
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        0,
        "the patch SRAM was written"
    );
}

/// In a lifecycle state that refuses the patch SRAM, the ROM ignores the blob and boots unpatched.
fn boots_unpatched(lc: LifecycleControllerState) {
    let _lock = lock();
    let (rom, _, blob) = demo_patch("");
    let mut hw = start_in(lc, Some(rom), vec![(BLOB_ADDR, blob)], None);

    let mut out = String::new();
    run(&mut hw, &mut out, MAX_CYCLES, |m, _| {
        m.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
    });
    assert_eq!(hw.mci_fw_fatal_error(), None, "fatal error; output:\n{out}");
    assert!(
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED),
        "the runtime did not boot; output:\n{out}"
    );
    assert_eq!(
        out.matches(ORIGINAL_BANNER).count(),
        2,
        "expected the original banner on the cold and firmware boot passes:\n{out}"
    );
    assert!(
        !out.contains(PATCHED_BANNER),
        "the patched banner was printed:\n{out}"
    );
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        0,
        "the patch SRAM was written"
    );
}

#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_prod_part_boots_unpatched() {
    boots_unpatched(LifecycleControllerState::Prod);
}

#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_raw_part_boots_unpatched() {
    boots_unpatched(LifecycleControllerState::Raw);
}

/// Moves the lifecycle state to `target` from the host; it takes effect at the next reset.
fn lc_transition(hw: &mut DefaultHwModel, target: LifecycleControllerState) {
    /// The model's default token for conditional transitions.
    const TOKEN: u128 = 0x05edb8c608fcc830de181732cfd65e57;
    const CLAIM: u32 = 0x96;
    let mut mcu = hw.mcu_manager();
    let lc = mcu.lc_ctrl();
    lc.claim_transition_if().write(|w| w.mutex(CLAIM));
    assert_eq!(
        lc.claim_transition_if().read().mutex(),
        CLAIM,
        "lifecycle transition interface not claimed"
    );
    lc.transition_target().write(|w| w.state(target.mnemonic()));
    lc.transition_token_0().write(|_| TOKEN as u32);
    lc.transition_token_1().write(|_| (TOKEN >> 32) as u32);
    lc.transition_token_2().write(|_| (TOKEN >> 64) as u32);
    lc.transition_token_3().write(|_| (TOKEN >> 96) as u32);
    lc.transition_cmd().write(|w| w.start(true));
    assert!(
        lc.status().read().transition_successful(),
        "lifecycle transition to {target} failed"
    );
}

/// After DEV to PROD and a warm reset the flag is still set, and the ROM boots unpatched.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_dev_to_prod_boots_unpatched_after_warm_reset() {
    let _lock = lock();
    let (rom, _, blob) = demo_patch("");
    let mut hw = start_in(
        LifecycleControllerState::Dev,
        Some(rom),
        vec![(BLOB_ADDR, blob)],
        None,
    );

    // Patched cold and firmware boot passes, then the runtime.
    let mut out = String::new();
    run(&mut hw, &mut out, MAX_CYCLES, |m, _| {
        m.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
    });
    assert_eq!(hw.mci_fw_fatal_error(), None, "fatal error; output:\n{out}");
    assert!(
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED),
        "the runtime did not boot; output:\n{out}"
    );
    assert_eq!(
        out.matches(PATCHED_BANNER).count(),
        2,
        "expected the patched banner on the cold and firmware boot passes:\n{out}"
    );
    assert!(
        !out.contains(ORIGINAL_BANNER),
        "the original banner was printed:\n{out}"
    );
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        ROM_PATCH_ACTIVE
    );

    // DEV to PROD, then a warm reset, which reloads the lifecycle state.
    let settle = hw.cycle_count() + SETTLE_CYCLES;
    run(&mut hw, &mut out, settle, |_, _| false);
    lc_transition(&mut hw, LifecycleControllerState::Prod);
    hw.warm_reset();
    assert_eq!(
        hw.mcu_manager().lc_ctrl().lc_state().read().state(),
        LifecycleControllerState::Prod.mnemonic(),
        "the lifecycle state after the warm reset"
    );

    let mut out = String::new();
    let limit = hw.cycle_count() + MAX_CYCLES;
    run(&mut hw, &mut out, limit, |m, out| {
        out.matches(ORIGINAL_BANNER).count() >= 2
            && m.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
    });
    assert_eq!(hw.mci_fw_fatal_error(), None, "fatal error; output:\n{out}");
    assert_eq!(
        out.matches(ORIGINAL_BANNER).count(),
        2,
        "warm and firmware boot banners:\n{out}"
    );
    assert!(
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED),
        "runtime did not initialize after DEV-to-PROD reset:\n{out}"
    );
    assert!(
        !out.contains(PATCHED_BANNER),
        "the patched banner was printed after the warm reset:\n{out}"
    );
    assert!(
        out.contains("Warm reset detected"),
        "missing the warm reset pass:\n{out}"
    );
    // The flag survives the warm reset; the ROM ignores it in PROD.
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        ROM_PATCH_ACTIVE,
        "mcu_rom_patch_active after the warm reset"
    );
}
