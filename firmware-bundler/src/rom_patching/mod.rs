// Licensed under the Apache-2.0 license

//! The ROM patching build configuration: how a ROM is built when its hardware revision has the
//! `rom-patching` capability and its platform manifest has a `rom_patch_funcs` window
//! ([`enabled`]). Other ROMs, such as test ROMs, are plain release builds.
//!
//! A patch copy is linked against a second build of the same source, so adding it must change
//! nothing outside `.patch_funcs`. Each part of the configuration removes one cause of change:
//! - 4-byte function alignment (`-align-all-functions=2`): one NA4 PMP entry covers exactly a
//!   function's first word. The precompiled `compiler_builtins` `mem*` functions stay 2-byte
//!   aligned, and are not patchable.
//! - `noinline` pins on workspace functions: a copy adds callers to the original's callees, which
//!   flips inlining decisions elsewhere. Pins also keep every function a symbol with an entry, and
//!   leave no inlined copy that a redirect would miss. `core` and dependencies are not pinned: that
//!   grows `.text` by over half, and makes pre-arm code call `core` helpers.
//! - Closures are not pinned: pinned, the hot ones cost boot time, called out of line per item.
//!   - A closure is called only from its parent function, or from generic code instantiated for
//!     its unique type. A copy has its own closures, so it adds no callers to the original's.
//!   - A closure inlined everywhere has no symbol, and the patch builder refuses it as a target.
//! - Patchable `.text` sorted by section name, which is the mangled name (`rom_layout`): fat LTO
//!   emits functions in an order that changes with the source.
//! - Machine outliner off: a copy refills and renumbers the `OUTLINED_FUNCTION_<n>` functions.
//! - `--icf=none`: folded functions share one address, so one redirect would hit both. It comes
//!   after `.cargo/config.toml`'s `-icf=all`, and lld takes the last.
//!
//! A pinned ROM ([`pinned`]) is built twice:
//! - pass 1, in its own target directory with almost no inlining, gives the pins from its DWARF;
//! - pass 2, in the normal target directory with the pins, gives the ROM;
//! - separate directories keep both passes cached.
//!
//! The final ELF of every ROM built for ROM patching must pass the post-link checks (`checks`).

pub(crate) mod checks;
pub(crate) mod decoder;
pub mod elf;

use std::collections::BTreeSet;

use anyhow::{bail, Result};

use caliptra_mcu_hw_revision::{Capability, HardwareRevision};

use self::elf::{Definition, RomElf};
use crate::manifest::Platform;

/// Rustc flags for every ROM built for ROM patching (see the module doc).
pub(crate) const ROM_PATCHING_RUSTFLAGS: &str = "-Cllvm-args=-align-all-functions=2 \
    -Cllvm-args=-enable-machine-outliner=never -Clink-arg=--icf=none";

/// Pass 1's target directory, under the target directory.
pub(crate) const PASS1_TARGET_SUBDIR: &str = "rom-patching-pass1";

/// Extra rustc flags for pass 1, so that its DWARF has every workspace function pass 2 can have:
/// - `-inline-threshold=-20000`: a function inlined into every caller has no DWARF entry, yet
///   once pinned it can come back;
/// - `-mergefunc-*`: merged duplicates stay thunks with their own DWARF entry, not aliases.
pub(crate) const PASS1_RUSTFLAGS: &str =
    "-Cllvm-args=-inline-threshold=-20000 -Cllvm-args=-mergefunc-use-aliases=false \
     -Cllvm-args=-mergefunc-preserve-debug-info";

/// The placeholder for the patchable `.text` input rule in the base ROM layout.
pub(crate) const PATCHABLE_TEXT_INPUT: &str = "$PATCHABLE_TEXT_INPUT";

/// The workspace's crates linked into the ROMs all have names with this prefix.
const WORKSPACE_CRATE_PREFIX: &str = "caliptra_mcu_";

/// Workspace code that runs before the redirects are armed, as path prefixes: it must stay
/// inlined, as a pinned copy would be in patchable `.text`.
const PRE_ARM_PATHS: &[&[&str]] = &[
    &["caliptra_mcu_rom_patch"],
    &["caliptra_mcu_rom_common", "rom_patch"],
];

/// Linux caps one environment string at 128 KiB (`MAX_ARG_STRLEN`); the ROM rustflags are one.
const MAX_RUSTFLAGS_ENV_LEN: usize = 96 * 1024;

/// Returns true if a ROM for `platform` built for `revision` is built for ROM patching (see the
/// module doc).
pub fn enabled(revision: HardwareRevision, platform: &Platform) -> bool {
    revision.supports(Capability::RomPatching) && platform.rom_patch_funcs().size > 0
}

/// Returns true if a ROM built for ROM patching is also pinned `noinline`: the default ROM (no
/// Cargo features), or one built with `--rom-patchable`.
///
/// - Patches are built for the default ROM, and the tests pin the ROMs they patch.
/// - Pins differ with the features: pinning every variant would rebuild all of the ROM's
///   dependencies on each switch between variants.
/// - A `--cfg` does not count: the default ROM with the demo cfg must match the one without.
pub fn pinned(features: Option<&str>, patchable: bool) -> bool {
    patchable || features.is_none_or(str::is_empty)
}

/// Fills the patchable `.text` placeholder of a base ROM layout: sorted by section name for a ROM
/// built for ROM patching. Fails if such a ROM's layout has no placeholder.
pub(crate) fn rom_layout(layout: &str, rom_patching: bool) -> Result<String> {
    if !rom_patching {
        return Ok(layout.replace(PATCHABLE_TEXT_INPUT, "*(.text*)"));
    }
    if !layout.contains(PATCHABLE_TEXT_INPUT) {
        bail!(
            "the ROM layout has no {PATCHABLE_TEXT_INPUT} line, which a ROM built for ROM \
             patching needs to sort its patchable .text"
        );
    }
    Ok(layout.replace(PATCHABLE_TEXT_INPUT, "*(SORT_BY_NAME(.text*))"))
}

/// Returns the extra rustc flags for a ROM build: one `--cfg` per entry of `cfgs`, then, for a ROM
/// built for ROM patching, [`ROM_PATCHING_RUSTFLAGS`].
pub(crate) fn rom_rustflags(cfgs: &[String], rom_patching: bool) -> String {
    let cfgs = cfgs.iter().map(|cfg| format!("--cfg {cfg}"));
    let patching = rom_patching.then(|| ROM_PATCHING_RUSTFLAGS.to_string());
    cfgs.chain(patching).collect::<Vec<_>>().join(" ")
}

/// Returns the rustc flags that pin each function in `names` (LLVM symbol names) `noinline`.
pub(crate) fn noinline_flags<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    names
        .into_iter()
        .map(|name| format!("-Cllvm-args=-force-attribute={name}:noinline"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Fails if the environment variable `var=value` is too long for Linux to start a process with.
pub(crate) fn check_rustflags_len(var: &str, value: &str) -> Result<()> {
    let len = var.len() + 1 + value.len();
    if len > MAX_RUSTFLAGS_ENV_LEN {
        bail!(
            "{var} is {len} bytes, over the {MAX_RUSTFLAGS_ENV_LEN}-byte limit for ROM rustflags \
             (Linux limits one environment string to 128 KiB); too many functions to pin noinline"
        );
    }
    Ok(())
}

/// Returns true if the function `definition` is pinned `noinline`: it is defined in a workspace
/// crate, and is neither a closure nor pre-arm code.
fn is_pinned(definition: &Definition) -> bool {
    definition.is_workspace()
        && !definition.is_closure()
        && !PRE_ARM_PATHS.iter().any(|prefix| {
            definition
                .path
                .iter()
                .map(String::as_str)
                .take(prefix.len())
                .eq(prefix.iter().copied())
        })
}

/// Returns the functions of the ROM ELF `rom` that should be pinned but are not in `pins`, as
/// their symbol names with their definitions: pass 1 did not have them.
///
/// The bundler only warns about them: an unpinned function cannot make a wrong patch, only a
/// refused one.
/// - Inlined into every caller: no symbol, so the patch builder has no target.
/// - Has a symbol but is inlined somewhere: refused as inlined.
/// - A copy changes how it is inlined: its callers' bytes change, and the shift guard refuses.
pub(crate) fn unpinned_functions(rom: &RomElf, pins: &BTreeSet<String>) -> Vec<String> {
    rom.functions
        .iter()
        .filter(|(name, definition)| is_pinned(definition) && !pins.contains(*name))
        .map(|(name, definition)| format!("{name} ({definition})"))
        .collect()
}

/// Returns the symbol names of the functions to pin from the DWARF of `rom`, which includes
/// functions inlined into every caller and workspace `#[no_mangle]` functions. Fails if there are
/// none, as in an ELF without debug info.
pub(crate) fn noinline_functions(rom: &RomElf) -> Result<BTreeSet<String>> {
    let names: BTreeSet<String> = rom
        .functions
        .iter()
        .filter(|(_, definition)| is_pinned(definition))
        .map(|(name, _)| name.clone())
        .collect();
    if names.is_empty() {
        bail!("no workspace functions in the DWARF of the ROM: ROM patching needs debug info");
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ld::tests::test_platform, manifest::Memory};

    fn definition(path: &[&str]) -> Definition {
        Definition {
            path: path.iter().map(|part| part.to_string()).collect(),
            name: "f".to_string(),
        }
    }

    #[test]
    fn pins_only_workspace_functions_outside_pre_arm_code() {
        let pinned = |path: &[&str]| is_pinned(&definition(path));
        assert!(pinned(&["caliptra_mcu_rom_common", "rom", "{impl#3}"]));
        assert!(pinned(&["caliptra_mcu_romtime"]));
        assert!(pinned(&["caliptra_mcu_rom_common", "rom_patching"]));
        // Closures.
        let closure = Definition {
            name: "{closure#0}".to_string(),
            ..definition(&["caliptra_mcu_rom_common", "rom", "{impl#3}", "f"])
        };
        assert!(!is_pinned(&closure));
        // `core` and dependency generics, wherever they are instantiated.
        assert!(!pinned(&["core", "result", "{impl#27}"]));
        assert!(!pinned(&["caliptra_drivers", "soc_ifc"]));
        // Pre-arm code.
        assert!(!pinned(&["caliptra_mcu_rom_patch", "{impl#0}"]));
        assert!(!pinned(&["caliptra_mcu_rom_common", "rom_patch"]));
        assert!(!pinned(&[
            "caliptra_mcu_rom_common",
            "rom_patch",
            "{impl#0}"
        ]));
        // A function with no namespace.
        assert!(!pinned(&[]));
    }

    #[test]
    fn patching_needs_the_capability_and_a_patch_funcs_window() {
        let platform = |size: u64| Platform {
            rom_patch_funcs: Some(Memory {
                offset: 0x2120_0048,
                size,
            }),
            ..test_platform(0x1000, 0x1000, 0x1000, 0x1000)
        };
        assert!(enabled(HardwareRevision::Latest, &platform(0x400)));
        assert!(!enabled(HardwareRevision::Latest, &platform(0)));
        assert!(!enabled(
            HardwareRevision::Latest,
            &test_platform(0x1000, 0x1000, 0x1000, 0x1000)
        ));
        assert!(!enabled(HardwareRevision::V2_1, &platform(0x400)));
    }

    #[test]
    fn pins_only_the_default_rom_and_patchable_builds() {
        assert!(pinned(None, false));
        assert!(pinned(Some(""), false));
        assert!(!pinned(Some("test-rom-exception"), false));
        assert!(!pinned(Some("hw-2-1,test-rom-hooks"), false));
        assert!(pinned(Some("test-rom-exception"), true));
        assert!(pinned(None, true));
    }

    #[test]
    fn finds_functions_that_are_not_pinned() {
        let rom = RomElf {
            functions: [
                ("_Rf", definition(&["caliptra_mcu_rom_common", "rom"])),
                ("_Rg", definition(&["caliptra_mcu_romtime"])),
                (
                    "_RNCg",
                    Definition {
                        name: "{closure#0}".to_string(),
                        ..definition(&["caliptra_mcu_romtime", "f"])
                    },
                ),
                ("_Rcore", definition(&["core", "option"])),
                (
                    "_Rarm",
                    definition(&["caliptra_mcu_rom_common", "rom_patch"]),
                ),
            ]
            .into_iter()
            .map(|(name, definition)| (name.to_string(), definition))
            .collect(),
            ..Default::default()
        };
        assert_eq!(
            noinline_functions(&rom).unwrap(),
            BTreeSet::from(["_Rf".to_string(), "_Rg".to_string()])
        );
        let pins = BTreeSet::from(["_Rf".to_string(), "_Rgone".to_string()]);
        assert_eq!(
            unpinned_functions(&rom, &pins),
            ["_Rg (caliptra_mcu_romtime::f)"]
        );
        assert!(unpinned_functions(&rom, &noinline_functions(&rom).unwrap()).is_empty());
    }

    #[test]
    fn rom_flags() {
        let cfgs = ["rom_patch_demo".to_string(), "x".to_string()];
        assert_eq!(rom_rustflags(&[], false), "");
        assert_eq!(rom_rustflags(&cfgs, false), "--cfg rom_patch_demo --cfg x");
        assert_eq!(rom_rustflags(&[], true), ROM_PATCHING_RUSTFLAGS);
        assert_eq!(
            rom_rustflags(&cfgs[..1], true),
            format!("--cfg rom_patch_demo {ROM_PATCHING_RUSTFLAGS}")
        );
        assert_eq!(
            ROM_PATCHING_RUSTFLAGS
                .split_whitespace()
                .collect::<Vec<_>>(),
            [
                "-Cllvm-args=-align-all-functions=2",
                "-Cllvm-args=-enable-machine-outliner=never",
                "-Clink-arg=--icf=none"
            ]
        );
    }

    #[test]
    fn noinline_flag_per_function() {
        assert_eq!(noinline_flags(&[] as &[String]), "");
        assert_eq!(
            noinline_flags(&["_RNvCs1_3foo1f".to_string(), "_RNvCs1_3foo1g".to_string()]),
            "-Cllvm-args=-force-attribute=_RNvCs1_3foo1f:noinline \
             -Cllvm-args=-force-attribute=_RNvCs1_3foo1g:noinline"
        );
    }

    #[test]
    fn rustflags_length_limit() {
        assert!(check_rustflags_len("RUSTFLAGS", &"x".repeat(1000)).is_ok());
        assert!(check_rustflags_len("RUSTFLAGS", &"x".repeat(MAX_RUSTFLAGS_ENV_LEN)).is_err());
    }

    #[test]
    fn rom_patching_needs_the_layout_placeholder() {
        assert_eq!(rom_layout("*(.text*)", false).unwrap(), "*(.text*)");
        let err = rom_layout("*(.text*)", true).unwrap_err().to_string();
        assert!(err.contains("has no $PATCHABLE_TEXT_INPUT line"), "{err}");
    }
}
