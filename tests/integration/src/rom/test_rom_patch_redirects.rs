// Licensed under the Apache-2.0 license

//! A patch that redirects eight ROM functions at once, of the kinds a patch can replace: a method,
//! a free function, a trait method that never returns, a closure, functions whose arguments or
//! return value LTO changed, and a replacement that calls another patched function.
//!
//! The replacements, in `tests/integration/rom_patches/redirects/`, are also the reference for how
//! to write one; each says which rule it shows. Each keeps its original's behaviour and output, and
//! is observed through a UART helper when its original permits writes, or through
//! emulator-side entry/return tracing when its original's memory contract forbids them.
//!
//! Also: the demo patch on the firmware hitless update pass.

use super::rom_patch_harness::{baseline_rom, rom_with_replacements};
use super::test_rom_patch::{
    demo_patch, lock, read_word, run, run_observed, start, start_in, BLOB_ADDR, HW_FLOW_STATUS,
    MAX_CYCLES, ORIGINAL_BANNER, PATCHED_BANNER, ROM_PATCH_ACTIVE, SETTLE_CYCLES,
};
use crate::test::{build_lock, build_runtime, write_words};
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel};
use caliptra_mcu_rom_patch::BLOB_AREA_SIZE;
use caliptra_mcu_romtime::{LifecycleControllerState, McuBootMilestones};

/// The start of each replacement's marker line, followed by its name.
const MARKER: &str = "[mcu-rom-patch] ";

/// The ROM passes of the test, in order.
const PASSES: [&str; 4] = ["cold", "firmware boot", "warm", "firmware boot after warm"];

/// Each replacement: its original, its UART/host trace marker, and how many times it runs on each of
/// [`PASSES`].
const REPLACEMENTS: [(&str, &str, [usize; 4]); 8] = [
    (
        "caliptra_mcu_romtime::mci::Mci::configure_wdt",
        "configure_wdt",
        [1, 0, 1, 0],
    ),
    (
        "caliptra_mcu_romtime::lifecycle::Lifecycle::init",
        "lifecycle_init",
        [1, 0, 0, 0],
    ),
    (
        "caliptra_mcu_rom_common::rom::verify_mcu_mbox_axi_users",
        "verify_mcu_mbox_axi_users",
        [1, 0, 1, 0],
    ),
    (
        "caliptra_mcu_romtime::mci::Mci::read_mbox0_valid_axi_user",
        "read_mbox0_valid_axi_user",
        [2, 0, 2, 0],
    ),
    (
        "caliptra_mcu_rom_common::fw_boot::{impl#0}::run",
        "fw_boot_run",
        [0, 1, 0, 1],
    ),
    (
        "caliptra_mcu_rom_common::rom::{impl#0}::write_and_lock_owner_pk_hash_csrs::{closure#0}",
        "owner_pk_hash_matches",
        [2, 0, 0, 0],
    ),
    (
        "caliptra_mcu_rom_common::rom::Soc::pk_hash_volatile_lock",
        "pk_hash_volatile_lock",
        [1, 0, 0, 0],
    ),
    (
        "caliptra_mcu_romtime::mci::Mci::reset_reason_enum",
        "reset_reason_enum",
        [1, 1, 1, 1],
    ),
];

/// Lines of the originals that the replacements print too, by pass.
const ORIGINAL_LINES: [&[&str]; 4] = [
    &[
        "[mcu-lcc] Initializing Lifecycle controller...",
        "Lifecycle controller initialization done",
        "[mcu-fuse-write] Locking vendor PK hash slots from index 0",
        "[mcu-rom] MCU mailbox AXI user verification passed",
    ],
    &[
        "[mcu-rom] Starting fw boot reset flow",
        "[mcu-rom] Jumping to firmware",
    ],
    &["[mcu-rom] MCU mailbox AXI user verification passed"],
    &[
        "[mcu-rom] Starting fw boot reset flow",
        "[mcu-rom] Jumping to firmware",
    ],
];

/// The values on each marker line of `name` in `pass`.
fn marker_values(pass: &str, name: &str) -> Vec<Vec<u32>> {
    let start = format!("{MARKER}{name} ");
    pass.lines()
        .filter_map(|line| line.strip_prefix(&start))
        .map(|values| {
            values
                .split_whitespace()
                .map(|v| u32::from_str_radix(v, 16).expect("a marker value"))
                .collect()
        })
        .collect()
}

/// Runs until `passes` ROM passes have started and the runtime has booted after the last.
fn boot_to_runtime(
    hw: &mut DefaultHwModel,
    out: &mut String,
    passes: usize,
    observe: &mut impl FnMut(&mut DefaultHwModel, &mut String),
) {
    let booted = |m: &mut DefaultHwModel| {
        m.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
    };
    let limit = hw.cycle_count() + MAX_CYCLES;
    run_observed(hw, out, limit, observe, |m, out| {
        out.matches(ORIGINAL_BANNER).count() >= passes && booted(m)
    });
    assert_eq!(hw.mci_fw_fatal_error(), None, "fatal error; output:\n{out}");
    assert!(
        out.matches(ORIGINAL_BANNER).count() >= passes && booted(hw),
        "the runtime did not boot after {passes} ROM passes; output:\n{out}"
    );
}

/// Eight redirects at once, run on every ROM pass from the patch SRAM alone, boot the runtime both
/// times. Two of them nest: the replacement of `verify_mcu_mbox_axi_users` calls
/// `Mci::read_mbox0_valid_axi_user`, which redirects to its replacement.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_eight_redirects() {
    let _lock = lock();
    let baseline = baseline_rom("");
    let modified = rom_with_replacements(&["redirects"]);
    let patch = caliptra_mcu_builder::rom_patch_build(
        &baseline.with_extension("elf"),
        &modified.with_extension("elf"),
    )
    .expect("building the patch");
    print!("{patch}");
    let mut redirects: Vec<&str> = (patch.redirects.iter())
        .map(|r| r.target_name.as_str())
        .collect();
    redirects.sort();
    let mut expected: Vec<&str> = REPLACEMENTS
        .iter()
        .map(|(original, ..)| *original)
        .collect();
    expected.sort();
    assert_eq!(redirects, expected, "redirects");

    #[cfg(not(feature = "fpga_realtime"))]
    let traced: Vec<_> = patch
        .redirects
        .iter()
        .filter_map(|redirect| {
            let marker = REPLACEMENTS
                .iter()
                .find(|(original, _, _)| *original == redirect.target_name)?
                .1;
            matches!(
                marker,
                "read_mbox0_valid_axi_user" | "reset_reason_enum" | "owner_pk_hash_matches"
            )
            .then_some((redirect.replacement_addr, marker))
        })
        .collect();
    #[cfg(not(feature = "fpga_realtime"))]
    let mut pending: Vec<(u32, &str, u32)> = Vec::new();
    #[cfg(not(feature = "fpga_realtime"))]
    let mut observe = |hw: &mut DefaultHwModel, out: &mut String| {
        let (pc, [a0, a1, ra]) = hw.mcu_execution_state();
        if let Some(index) = pending
            .iter()
            .rposition(|(return_pc, _, _)| *return_pc == pc)
        {
            out.push_str(&hw.output().take(usize::MAX));
            let (_, marker, input) = pending.remove(index);
            let value = if marker == "read_mbox0_valid_axi_user" {
                a1
            } else {
                a0
            };
            out.push_str(&format!("{MARKER}{marker} {input:08x} {value:08x}\n"));
        }
        if let Some((_, marker)) = traced.iter().find(|(entry, _)| *entry == pc) {
            out.push_str(&hw.output().take(usize::MAX));
            match *marker {
                "owner_pk_hash_matches" => out.push_str(&format!("{MARKER}{marker} \n")),
                "read_mbox0_valid_axi_user" => pending.push((ra, marker, a1)),
                "reset_reason_enum" => {
                    let raw = read_word(hw, HW_FLOW_STATUS + 4);
                    pending.push((ra, marker, raw));
                }
                _ => unreachable!(),
            }
        }
    };
    #[cfg(feature = "fpga_realtime")]
    let mut observe = |_: &mut DefaultHwModel, _: &mut String| {};

    // The release runtime boots faster, as it prints nothing.
    let runtime = {
        let lock = build_lock();
        let path = build_runtime(&lock, None, false, Some("release"));
        std::fs::read(path).expect("reading the release runtime")
    };
    let rom = std::fs::read(&baseline).expect("reading the baseline ROM");
    let mut hw = start_in(
        LifecycleControllerState::TestUnlocked0,
        Some(rom),
        vec![(BLOB_ADDR, patch.blob)],
        Some(runtime),
    );

    // Once a replacement runs, the cold pass has written the patch SRAM: wipe the blob, so that the
    // later passes can only use the patch SRAM.
    let mut out = String::new();
    run_observed(&mut hw, &mut out, MAX_CYCLES, &mut observe, |_, out| {
        out.contains(MARKER)
    });
    assert!(out.contains(MARKER), "no replacement ran:\n{out}");
    write_words(&mut hw, BLOB_ADDR, &[0u8; BLOB_AREA_SIZE]);
    boot_to_runtime(&mut hw, &mut out, 2, &mut observe);

    let settle = hw.cycle_count() + SETTLE_CYCLES;
    run_observed(&mut hw, &mut out, settle, &mut observe, |_, _| false);
    hw.warm_reset();
    boot_to_runtime(&mut hw, &mut out, 4, &mut observe);
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        ROM_PATCH_ACTIVE,
        "mcu_rom_patch_active"
    );
    println!("{out}");

    let passes: Vec<&str> = out.split(ORIGINAL_BANNER).skip(1).collect();
    assert_eq!(passes.len(), PASSES.len(), "ROM passes:\n{out}");
    for (p, (pass, name)) in passes.iter().zip(PASSES).enumerate() {
        for (_, marker, runs) in REPLACEMENTS {
            assert_eq!(
                marker_values(pass, marker).len(),
                runs[p],
                "runs of the {marker} replacement on the {name} pass:\n{pass}"
            );
        }
        for line in ORIGINAL_LINES[p] {
            assert!(
                pass.contains(line),
                "no {line:?} on the {name} pass:\n{pass}"
            );
        }
    }

    // The arguments arrive in the registers the originals take them in.
    let cold = passes[0];
    assert_eq!(
        marker_values(cold, "configure_wdt")[0],
        [0, 800_000_000, 0, 1],
        "configure_wdt(800_000_000, 1) for a streaming boot"
    );
    let reasons: Vec<u32> = (passes.iter())
        .map(|pass| marker_values(pass, "reset_reason_enum")[0][1])
        .collect();
    assert_eq!(reasons, [0, 2, 1, 2], "reset reasons returned");
    // The nested calls read the users that the verification expects.
    let expected_user = marker_values(cold, "verify_mcu_mbox_axi_users")[0][0];
    assert_eq!(
        marker_values(cold, "read_mbox0_valid_axi_user")[0],
        [0, expected_user],
        "mailbox 0 user 0"
    );
    let state = marker_values(cold, "lifecycle_init")[0][0];
    assert!(
        cold.contains(&format!("[mcu-lcc] Lifecycle state: {state:08X} ")),
        "the lifecycle state the replacement read:\n{cold}"
    );
    assert_eq!(
        marker_values(cold, "pk_hash_volatile_lock")[0][0],
        0,
        "pk_hash_volatile_lock selected_index"
    );
}

/// The ROM built to come back from the cold pass as a firmware hitless update runs the demo
/// patch on both passes, and the hitless update flow jumps to the firmware.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_hitless_update_pass() {
    const HITLESS: &str = "[mcu-rom] Starting fw hitless update flow";
    let _lock = lock();
    let (rom, _, blob) = demo_patch("test-fw-manifest-dot-hitless");
    let mut hw = start(Some(rom), vec![(BLOB_ADDR, blob)]);

    let mut out = String::new();
    run(&mut hw, &mut out, MAX_CYCLES, |m, _| {
        m.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
    });
    println!("{out}");
    assert_eq!(hw.mci_fw_fatal_error(), None, "fatal error; output:\n{out}");
    assert!(
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE),
        "the hitless update flow did not complete; output:\n{out}"
    );
    assert!(
        !out.contains(ORIGINAL_BANNER),
        "the original banner was printed:\n{out}"
    );
    let passes: Vec<&str> = out.split(PATCHED_BANNER).skip(1).collect();
    assert_eq!(passes.len(), 2, "patched ROM passes:\n{out}");
    assert!(
        passes[0].contains("Cold boot detected"),
        "no cold pass:\n{out}"
    );
    assert!(
        passes[1].contains(HITLESS),
        "no hitless update flow after the second patched banner:\n{out}"
    );
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
        ROM_PATCH_ACTIVE,
        "mcu_rom_patch_active"
    );
}
