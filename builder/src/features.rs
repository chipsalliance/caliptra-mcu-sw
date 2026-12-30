// Licensed under the Apache-2.0 license

use caliptra_mcu_hw_revision::{Capability, HardwareRevision};

pub const EMULATOR_RUNTIME_TEST_FEATURES: &[&str] = &[
    "active-i3c1",
    "test-i3c-simple",
    "test-i3c-constant-writes",
    "test-i3c-echo",
    "test-mctp-capsule-loopback",
    "test-firmware-update-streaming",
    "test-streaming-boot-flash-write-back",
    "test-firmware-update-flash",
    "test-flash-based-boot",
    "test-pldm-streaming-boot",
    "test-pldm-fw-update-e2e",
    "test-do-nothing",
    "test-caliptra-certs",
    "test-caliptra-crypto",
    "test-caliptra-mailbox",
    "test-dma",
    "test-doe-transport-loopback",
    "test-doe-user-loopback",
    "test-doe-discovery",
    "test-get-device-state",
    "test-flash-ctrl-init",
    "test-flash-ctrl-read-write-page",
    "test-flash-ctrl-erase-page",
    "test-flash-storage-read-write",
    "test-flash-storage-erase",
    "test-flash-usermode",
    "test-log-flash-circular",
    "test-log-flash-linear",
    "test-log-flash-usermode",
    "test-logging-driver",
    "test-log-ram-usermode",
    "test-log-ram-linear",
    "test-defmt-logging-mailbox",
    "test-defmt-logging-panic",
    "test-defmt-logging-panic-ram",
    "test-defmt-logging-release",
    "test-defmt-logging-vdm",
    "test-defmt-logging-vdm-ram",
    "test-mctp-ctrl-cmds",
    "test-mctp-user-loopback",
    "test-mctp-vdm-cmds",
    "test-mctp-vdm-cmds-ram",
    "test-mctp-vdm-production",
    "test-pldm-discovery",
    "test-pldm-fw-update",
    "test-mci",
    "test-mcu-mbox-driver",
    "test-mcu-mbox-soc-requester-loopback",
    "test-mcu-mbox-cmds",
    "test-mcu-mbox-cmds-ram",
    "test-mbox-sram",
    "test-external-otp",
    "test-handoff",
    "test-pmp-rom-patching",
    "test-dpe-handle-store",
    "test-sw-pcr-store",
    "test-warm-reset",
    "test-ocp-lock",
    "test-exit-immediately",
    "test-mcu-rom-flash-access",
    "test-mcu-svn-gt-fuse",
    "test-mcu-svn-lt-fuse",
    "test-ekp",
    "test-network-boot",
];

pub const LATEST_EMULATOR_RUNTIME_TEST_FEATURES: &[&str] = &[
    "test-mctp-usb-loopback",
    "test-mctp-usb-spdm-responder-conformance",
];

pub const LATEST_FPGA_RUNTIME_TEST_FEATURES: &[&str] =
    &["test-usb-stress-dev0", "test-mctp-usb-loopback"];

// Order balances the three index-based FPGA build shards.
pub const FPGA_RUNTIME_TEST_FEATURES: &[&str] = &[
    "test-mctp-capsule-loopback-warm-reset",
    "test-log-ram-linear",
    "test-i3c-simple",
    "test-i3c-constant-writes",
    "test-caliptra-certs",
    "test-mctp-capsule-loopback",
    "test-fpga-flash-ctrl",
    "test-pldm-fw-update-e2e",
    "test-firmware-update-streaming",
    "test-firmware-activate",
    "test-firmware-v2",
    "test-mcu-mbox-usermode",
    "test-mcu-mbox-cmds",
    "test-mcu-mbox-cmds-ram",
    "test-mctp-vdm-cmds",
    "test-mctp-vdm-cmds-ram",
    "test-mctp-vdm-production",
    "test-mcu-mbox-fips-self-test",
    "test-mcu-mbox-fips-periodic",
    "test-defmt-logging-vdm",
    "test-defmt-logging-vdm-ram",
    "test-exit-immediately",
    "test-mctp-spdm-attestation",
    "test-mctp-spdm-attestation-tcb",
    "test-mctp-spdm-attestation-mixed",
    "test-mctp-spdm-attestation-pcr-quote",
    "test-mctp-spdm-responder-conformance",
    "test-do-nothing",
    "test-log-flash-usermode",
    "test-get-alarm-expired",
    "test-ocp-lock",
    "test-log-ram-usermode",
];

/// Release-profile runtime test features (emulator).
/// These are the subset of tests we run against the release (512 KB SRAM)
/// firmware to verify it boots and keeps release userspace defmt logs working.
pub const RELEASE_RUNTIME_TEST_FEATURES: &[&str] = &[
    "test-flash-based-boot",
    "test-defmt-logging-release",
    "test-defmt-logging-release-ram",
    "test-defmt-logging-release-ram-roundtrip",
];

/// ROM-only test features that need a prebuilt ROM but no custom runtime.
/// Filter these by hardware revision before building their fixtures.
pub const ROM_ONLY_TEST_FEATURES: &[&str] = &[
    "ocp-lock",
    "stable-owner-key",
    "test-dot-recovery",
    "test-fw-manifest-dot",
    "test-fw-manifest-dot-hitless",
    "test-i3c-services",
    "test-dot-recovery-reset-flow",
    "test-rom-hooks",
    "test-stash-rom-digest",
    "test-force-hitless-update",
    "test-svn-manifest",
    "test-usb-ocp-recovery",
];

pub const LATEST_ROM_ONLY_TEST_FEATURES: &[&str] =
    &["test-lpcip-usb-enumeration", "test-lpcip-usb-ocp-recovery"];

// `test-rom-exception` is listed so that precheckin builds, size-checks, lints and panic-checks
// it. The ROM patching integration tests do not use this build: they compile their own copy from
// source, because they need the matching `.elf`.
pub const LATEST_EMULATOR_ROM_ONLY_TEST_FEATURES: &[&str] =
    &["test-lpcip-usb-host", "test-rom-exception"];

pub const LATEST_FPGA_ROM_ONLY_TEST_FEATURES: &[&str] = &["htg940"];

pub(crate) fn rom_test_features_supported(revision: HardwareRevision, features: &str) -> bool {
    revision.supports(Capability::RomI3cDotRecovery)
        || !features
            .split(',')
            .any(|feature| feature == "test-i3c-services")
}

pub fn latest_rom_only_test_features(
    revision: caliptra_mcu_hw_revision::HardwareRevision,
    platform: &str,
) -> Vec<&'static str> {
    if revision != caliptra_mcu_hw_revision::HardwareRevision::Latest {
        return vec![];
    }
    let mut features = LATEST_ROM_ONLY_TEST_FEATURES.to_vec();
    if platform == "emulator" {
        features.extend_from_slice(LATEST_EMULATOR_ROM_ONLY_TEST_FEATURES);
    } else if platform == "fpga" {
        features.extend_from_slice(LATEST_FPGA_ROM_ONLY_TEST_FEATURES);
    }
    features
}

pub const BARE_METAL_BINARIES: &[&str] = &[
    "caliptra-mcu-bare-metal",
    "caliptra-mcu-provisioning-test-unlocked-fw",
    "caliptra-mcu-provisioning-manuf-fw",
];

/// A single ROM build target (platform + feature combo). Shared between
/// `cargo xtask sizes` (size reporting), `test_panic_missing` (panic-free
/// audit), and any other per-variant build check.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RomVariant {
    /// Platform name passed to `--platform`. `None` defaults to `"emulator"`.
    pub platform: Option<&'static str>,
    /// Feature list passed to `--features`. `None` builds with no extra
    /// features (the crate's default feature set).
    pub features: Option<&'static str>,
    /// A `--cfg` option passed to `--cfg` (the ROM's rustflags), if any.
    pub cfg: Option<&'static str>,
}

impl RomVariant {
    pub const fn new(platform: Option<&'static str>, features: Option<&'static str>) -> Self {
        Self {
            platform,
            features,
            cfg: None,
        }
    }

    /// This variant built with the `--cfg` option `cfg`.
    pub const fn with_cfg(self, cfg: &'static str) -> Self {
        Self {
            cfg: Some(cfg),
            ..self
        }
    }

    /// The `--cfg` options to build the variant with.
    pub fn rom_cfgs(&self) -> Vec<String> {
        self.cfg.iter().map(|cfg| cfg.to_string()).collect()
    }

    /// Pretty display name suitable for tables, logs, and error messages.
    pub fn display(&self) -> String {
        let platform = self.platform.unwrap_or("emulator");
        let name = match self.features {
            Some(f) if !f.is_empty() => format!("{platform} [{f}]"),
            _ => format!("{platform} (default)"),
        };
        match self.cfg {
            Some(cfg) => format!("{name} --cfg {cfg}"),
            None => name,
        }
    }
}

/// ROM variants exercised by per-variant checks when supported by the revision.
///
/// Mirrors what `cargo xtask all-build` builds for CI, so any size
/// regression or panic introduction in a feature ROM is caught by
/// `cargo xtask precheckin`.
pub const ROM_VARIANTS: &[RomVariant] = &[
    // === emulator ===
    RomVariant::new(None, None),
    RomVariant::new(None, Some("hw-2-1")),
    // ROM_ONLY_TEST_FEATURES — kept in sync with builder/src/all.rs.
    RomVariant::new(None, Some("test-i3c-services")),
    RomVariant::new(None, Some("test-fw-manifest-dot")),
    RomVariant::new(None, Some("test-fw-manifest-dot-hitless")),
    RomVariant::new(None, Some("test-dot-recovery")),
    RomVariant::new(None, Some("test-dot-recovery-reset-flow")),
    RomVariant::new(None, Some("test-rom-hooks")),
    RomVariant::new(None, Some("test-stash-rom-digest")),
    RomVariant::new(None, Some("test-usb-ocp-recovery")),
    // Explicit-feature ROMs tested by precheckin / all-build.
    RomVariant::new(None, Some("test-flash-based-boot")),
    RomVariant::new(None, Some("test-network-boot")),
    RomVariant::new(None, Some("test-flash-network-fallback")),
    // === fpga ===
    RomVariant::new(Some("fpga"), None),
    RomVariant::new(Some("fpga"), Some("hw-2-1")),
    RomVariant::new(Some("fpga"), Some("hw-2-1,test-rom-hooks")),
    RomVariant::new(Some("fpga"), Some("hw-2-1,test-stash-rom-digest")),
];

/// Select ROMs for size, lint, and panic checks for the chosen revision.
pub fn default_rom_variants(
    revision: caliptra_mcu_hw_revision::HardwareRevision,
) -> Vec<RomVariant> {
    let mut variants: Vec<_> = ROM_VARIANTS
        .iter()
        .copied()
        .filter(|variant| {
            variant
                .features
                .is_none_or(|features| rom_test_features_supported(revision, features))
        })
        .collect();
    for platform in [None, Some("fpga")] {
        for feature in latest_rom_only_test_features(revision, platform.unwrap_or("emulator")) {
            variants.push(RomVariant::new(platform, Some(feature)));
        }
    }
    // Precheckin builds, size-checks, lints and panic-checks the ROM patching demo, a cfg and not
    // a feature (see the patch builder).
    if revision.supports(Capability::RomPatching) {
        variants.push(RomVariant::new(None, None).with_cfg("rom_patch_demo"));
    }
    variants
}

/// Parse a `--variants` CLI value into a list of [`RomVariant`].
///
/// Syntax: comma-separated list of `platform:features` items, where
/// `features` is itself a `+`-separated list (we can't use `,` as a
/// nested separator since it already separates list items). Examples:
///
/// - `emulator:` or `emulator` — emulator with no features
/// - `emulator:hw-2-1` — emulator with `hw-2-1`
/// - `emulator:hw-2-1+test-rom-hooks` — emulator with both
/// - `fpga:hw-2-1,emulator:test-i3c-services` — two variants
///
/// CLI-supplied strings are leaked via [`String::leak`] so the
/// resulting `RomVariant`s satisfy the `'static` lifetime used by
/// the const [`ROM_VARIANTS`] list (the alternative would be a
/// parallel owned variant type or `Cow`-style plumbing throughout).
/// CLI args live for the entire process anyway, so the leak is
/// inconsequential.
pub fn parse_variants(s: &str) -> Result<Vec<RomVariant>, String> {
    let mut out = Vec::new();
    for item in s.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (platform_raw, features_raw) = match item.split_once(':') {
            Some((p, f)) => (p, f),
            None => (item, ""),
        };
        let platform: Option<&'static str> = match platform_raw.trim() {
            "" | "emulator" => None,
            other => Some(other.to_string().leak()),
        };
        let features_normalized = features_raw.trim().replace('+', ",");
        let features: Option<&'static str> = if features_normalized.is_empty() {
            None
        } else {
            Some(features_normalized.leak())
        };
        out.push(RomVariant::new(platform, features));
    }
    if out.is_empty() {
        return Err(format!("no variants parsed from {s:?}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_i3c_service_fixture_is_only_built_on_2_1() {
        let variant = RomVariant::new(None, Some("test-i3c-services"));
        assert!(default_rom_variants(HardwareRevision::V2_1).contains(&variant));
        assert!(!default_rom_variants(HardwareRevision::Latest).contains(&variant));
        assert!(rom_test_features_supported(
            HardwareRevision::V2_1,
            "hw-2-1,test-i3c-services"
        ));
        assert!(!rom_test_features_supported(
            HardwareRevision::Latest,
            "test-rom-hooks,test-i3c-services"
        ));
    }

    #[test]
    fn latest_usb_roms_are_checked_only_on_latest_hardware() {
        assert_eq!(default_rom_variants(HardwareRevision::V2_1), ROM_VARIANTS);
        let latest = default_rom_variants(HardwareRevision::Latest);
        for platform in [None, Some("fpga")] {
            assert!(latest.contains(&RomVariant::new(
                platform,
                Some("test-lpcip-usb-enumeration")
            )));
            assert!(latest.contains(&RomVariant::new(
                platform,
                Some("test-lpcip-usb-ocp-recovery")
            )));
        }
        assert!(latest.contains(&RomVariant::new(None, Some("test-lpcip-usb-host"))));
        assert!(!latest.contains(&RomVariant::new(Some("fpga"), Some("test-lpcip-usb-host"))));
        assert!(latest.contains(&RomVariant::new(Some("fpga"), Some("htg940"))));
        assert!(!latest.contains(&RomVariant::new(None, Some("htg940"))));
    }

    #[test]
    fn rom_patching_demo_is_checked_only_with_rom_patching() {
        let demo = RomVariant::new(None, None).with_cfg("rom_patch_demo");
        assert!(default_rom_variants(HardwareRevision::Latest).contains(&demo));
        assert!(!default_rom_variants(HardwareRevision::V2_1).contains(&demo));
        assert_eq!(demo.display(), "emulator (default) --cfg rom_patch_demo");
        assert_eq!(demo.rom_cfgs(), ["rom_patch_demo"]);
        assert!(RomVariant::new(None, None).rom_cfgs().is_empty());
    }

    #[test]
    fn platform_fixtures_are_prebuilt_only_for_latest() {
        for revision in [HardwareRevision::V2_1, HardwareRevision::Latest] {
            for platform in ["emulator", "fpga"] {
                let features = latest_rom_only_test_features(revision, platform);
                assert_eq!(
                    features.contains(&"test-lpcip-usb-host"),
                    revision == HardwareRevision::Latest && platform == "emulator"
                );
                assert_eq!(
                    features.contains(&"htg940"),
                    revision == HardwareRevision::Latest && platform == "fpga"
                );
                assert_eq!(
                    features.contains(&"test-lpcip-usb-enumeration"),
                    revision == HardwareRevision::Latest
                );
                assert_eq!(
                    features.contains(&"test-lpcip-usb-ocp-recovery"),
                    revision == HardwareRevision::Latest
                );
            }
        }
    }
}
