// Licensed under the Apache-2.0 license

//! The patch builder refuses replacements that cannot stand in for their originals, and ROMs it
//! cannot patch, on real ROM builds. The bad replacements are in
//! `tests/integration/rom_patches/refusals/` and `ninth_redirect/`. No test boots the ROM.

use super::rom_patch_harness::{baseline_rom, rom_with_replacements};
use super::test_rom_patch::lock;
use std::path::Path;

/// The builder's error for the patch from `baseline` to `modified`.
fn refusal(baseline: &Path, modified: &Path) -> String {
    let err = caliptra_mcu_builder::rom_patch_build(
        &baseline.with_extension("elf"),
        &modified.with_extension("elf"),
    )
    .expect_err("the patch builder accepted the patch");
    let err = format!("{err:#}");
    println!("{err}");
    err
}

/// Checks that one line of `err` contains all of `needles`.
fn assert_line(err: &str, needles: &[&str]) {
    assert!(
        err.lines()
            .any(|line| needles.iter().all(|n| line.contains(n))),
        "no line with {needles:?} in:\n{err}"
    );
}

/// One build with eight bad replacements: the builder reports each of them in one error.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_refuses_bad_replacements() {
    let _lock = lock();
    let err = refusal(&baseline_rom(""), &rom_with_replacements(&["refusals"]));
    assert!(err.starts_with("refused:\n"), "{err}");
    assert_eq!(
        err.lines().count(),
        1 + 8,
        "one finding per bad replacement:\n{err}"
    );
    for needles in [
        // A replacement nested in a generic function.
        &[
            "wait_for_firmware_ready_with::__rom_patch",
            "no function <caliptra_mcu_rom_common::rom::Soc>::wait_for_firmware_ready_with in the \
             baseline ROM",
        ][..],
        // An original outside the patchable code.
        &[
            "caliptra_mcu_rom_common::rom_patch::fatal ",
            "the target is outside the patchable code",
        ],
        // An original shorter than the word a redirect arms.
        &[
            "caliptra_mcu_rom_common::fatal_error ",
            "the target is 2 bytes, shorter than the 4-byte word a redirect arms",
        ],
        // Two replacements of one original.
        &[
            "caliptra_mcu_romtime::mci::Mci::set_fw_fatal_error ",
            "set_fw_fatal_error::__rom_patch replaces it too",
        ],
        &[
            "caliptra_mcu_rom_common::exception_handler ",
            "exception_handler runs with the trap state live and cannot be redirected",
        ],
        // A replacement taking the receiver where LTO passes the original a field of it.
        &[
            "caliptra_mcu_rom_common::rom::Soc::set_cptra_wdt_cfg ",
            "take self_0: ptr instead of `self_`: LTO passes the fields it is read for",
        ],
        // Originals that `fastcc` passes more than 8 argument words, or an `i128`.
        &[
            "caliptra_mcu_rom_common::cold_boot::recover_locked_dot_or_fail ",
            "the original is `fastcc` after LTO and the copy `ccc`",
            "the original is not patchable",
        ],
        &[
            "caliptra_mcu_romtime::lifecycle::Lifecycle::transition_flow ",
            "the original is `fastcc` after LTO and the copy `ccc`",
            "the original is not patchable",
        ],
    ] {
        assert_line(&err, needles);
    }
}

/// Nine good replacements: one more redirect than the ROM has PMP entries for.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_refuses_nine_redirects() {
    let _lock = lock();
    let err = refusal(
        &baseline_rom(""),
        &rom_with_replacements(&["redirects", "ninth_redirect"]),
    );
    assert!(
        err.starts_with("9 redirects, more than the 8 the ROM has PMP entries for"),
        "{err}"
    );
}

/// ROMs built with different Cargo features differ outside `.patch_funcs`. Reuses the ROMs that
/// the other tests build.
#[test]
#[cfg_attr(
    feature = "fpga_realtime",
    ignore = "builds ROMs while the test runs; FPGA CI only has prebuilt firmware"
)]
fn rom_patch_refuses_roms_with_different_features() {
    let _lock = lock();
    let err = refusal(&baseline_rom(""), &baseline_rom("test-rom-exception"));
    assert!(
        err.starts_with("the modified ROM differs from the baseline outside .patch_funcs"),
        "{err}"
    );
    assert!(
        err.contains("were the two ROMs built with different features?"),
        "{err}"
    );
}
