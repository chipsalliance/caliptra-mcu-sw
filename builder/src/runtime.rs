// Licensed under the Apache-2.0 license

//! Build the Runtime Tock kernel image for VeeR RISC-V.
// Based on the tock board Makefile.common.
// Licensed under the Apache License, Version 2.0 or the MIT License.
// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright Tock Contributors 2022.

use crate::utils::{bare_metal_manifest_file, manifest_file_for_profile};
use crate::CaliptraBuildArgs;
use anyhow::Result;
use caliptra_mcu_firmware_bundler::args::{
    BuildArgs, BundleArgs, Commands as BundleCommands, Common, LdArgs,
};
use std::io::Write;
use std::path::PathBuf;

fn runtime_features(
    features: Option<&str>,
    platform: &str,
    no_default_features: bool,
    example_app: bool,
) -> Option<String> {
    let mut runtime_features = features.filter(|s| !s.is_empty()).map(str::to_string);

    // The user app is shared by emulator and FPGA, but DOT Runtime storage is
    // currently implemented only by the emulator kernel. Keep DOT out of the
    // app's platform-neutral default feature set and add it for emulator builds.
    if platform == "emulator" && !no_default_features && !example_app {
        for feature in ["dot-mci-mailbox", "dot-spdm-vdm"] {
            let features = runtime_features.get_or_insert_with(String::new);
            if !features.split(',').any(|enabled| enabled == feature) {
                if !features.is_empty() {
                    features.push(',');
                }
                features.push_str(feature);
            }
        }
    }

    if platform == "fpga" {
        let features = runtime_features.get_or_insert_with(String::new);
        for feature in ["disable-lms-sig-verify"]
            .into_iter()
            .chain(example_app.then_some("fpga"))
        {
            if !features.split(',').any(|enabled| enabled == feature) {
                if !features.is_empty() {
                    features.push(',');
                }
                features.push_str(feature);
            }
        }
    }

    runtime_features
}

pub fn runtime_build_with_apps(args: &CaliptraBuildArgs) -> Result<PathBuf> {
    let features = args.features;
    let output_name = args.output_name.clone();
    let example_app = args.example_app;
    let platform = args.platform;
    let svn = args.svn;
    let target_dir = args.target_dir.clone();
    let profile = args.profile.unwrap_or("devel").to_string();
    let config_target_dir = target_dir.clone().unwrap_or_else(crate::target_dir);
    let user_app_config_fingerprint = if args.user_app_config_fingerprint.is_some() {
        args.user_app_config_fingerprint.clone()
    } else {
        if !["attestation_manifest.toml", "soc_image_descriptors.toml"]
            .iter()
            .all(|name| config_target_dir.join("generated").join(name).exists())
        {
            crate::attestation_manifest::write_config_to_target_dir(
                &config_target_dir,
                args.vendor.as_deref().unwrap_or("ChipsAlliance"),
                args.model.as_deref().unwrap_or("Caliptra-SS"),
                args.soc_images.as_deref().unwrap_or(&[]),
                "runtime_build_with_apps",
                "Pre-generated",
            )?;
        }
        Some(crate::all::generated_user_app_config_fingerprint(
            &config_target_dir,
        )?)
    };

    let manifest = manifest_file_for_profile(platform, example_app, args.profile)?;
    let platform_str = platform.unwrap_or("emulator");
    let manifest = if platform_str == "emulator"
        && features.is_some_and(|list| list.split(',').any(|f| f == "test-logging-driver"))
    {
        manifest.with_file_name(if args.profile == Some("release") {
            "logging-driver-test.toml"
        } else {
            "logging-driver-test-devel.toml"
        })
    } else {
        manifest
    };
    let output_name = match output_name {
        Some(name) => name,
        None => crate::revisioned_name(&format!("runtime-{}.bin", platform_str))?,
    };

    let common = Common {
        manifest,
        svn,
        target_dir,
        profile,
        ..Default::default()
    };
    let release_dir = common.release_dir()?;
    let runtime_bin = release_dir.join(&output_name);

    let runtime_features = runtime_features(
        features,
        platform_str,
        args.no_default_features,
        example_app,
    );
    let bundle_cmd = BundleCommands::Bundle {
        common,
        ld: LdArgs::default(),
        build: BuildArgs {
            runtime_features,
            no_default_features: args.no_default_features,
            skip_rom: true,
            user_app_config_fingerprint,
            concise_evidence_measurement_count: args.concise_evidence_measurement_count,
            ..Default::default()
        },
        bundle: BundleArgs {
            bundle_name: Some(output_name),
        },
    };

    caliptra_mcu_firmware_bundler::execute(bundle_cmd)?;
    crate::write_hardware_provenance(&runtime_bin)?;

    Ok(runtime_bin)
}

pub fn bare_metal_build(platform: Option<&str>, package_name: &str) -> Result<PathBuf> {
    let base_manifest_path = bare_metal_manifest_file(platform)?;
    let platform_str = platform.unwrap_or("emulator");
    let output_name = format!("{}-{}.bin", package_name, platform_str);

    let manifest_content = std::fs::read_to_string(&base_manifest_path)?;
    let new_manifest_content = manifest_content.replace("{{BARE_METAL_NAME}}", package_name);

    if new_manifest_content == manifest_content {
        anyhow::bail!(
            "Failed to find {{BARE_METAL_NAME}} placeholder in manifest template {:?}",
            base_manifest_path
        );
    }

    let mut temp_manifest = tempfile::NamedTempFile::new()?;
    temp_manifest.write_all(new_manifest_content.as_bytes())?;
    temp_manifest.flush()?;

    let common = Common {
        manifest: temp_manifest.path().to_path_buf(),
        ..Default::default()
    };
    let runtime_bin = common.release_dir()?.join(&output_name);

    let runtime_features = if platform == Some("fpga") {
        Some("fpga".to_string())
    } else {
        None
    };

    let bundle_cmd = BundleCommands::Bundle {
        common,
        ld: LdArgs::default(),
        build: BuildArgs {
            runtime_features,
            ..Default::default()
        },
        bundle: BundleArgs {
            bundle_name: Some(output_name),
        },
    };

    caliptra_mcu_firmware_bundler::execute(bundle_cmd)?;
    Ok(runtime_bin)
}

#[cfg(test)]
mod tests {
    use super::runtime_features;

    #[test]
    fn fpga_example_app_receives_platform_configuration() {
        assert_eq!(
            runtime_features(Some("test-log-ram-usermode"), "fpga", true, true).as_deref(),
            Some("test-log-ram-usermode,disable-lms-sig-verify,fpga")
        );
    }

    #[test]
    fn emulator_defaults_enable_dot() {
        assert_eq!(
            runtime_features(Some("release,all-features"), "emulator", false, false).as_deref(),
            Some("release,all-features,dot-mci-mailbox,dot-spdm-vdm")
        );
    }

    #[test]
    fn emulator_example_app_does_not_receive_user_app_dot_features() {
        assert_eq!(
            runtime_features(Some("test-mcu-svn-gt-fuse"), "emulator", false, true).as_deref(),
            Some("test-mcu-svn-gt-fuse")
        );
    }

    #[test]
    fn explicit_emulator_features_are_unchanged_without_defaults() {
        assert_eq!(
            runtime_features(
                Some("test-caliptra-util-host-spdm-vdm-validator"),
                "emulator",
                true,
                false,
            )
            .as_deref(),
            Some("test-caliptra-util-host-spdm-vdm-validator")
        );
    }

    #[test]
    fn fpga_defaults_exclude_dot() {
        assert_eq!(
            runtime_features(Some("release,all-features"), "fpga", false, false).as_deref(),
            Some("release,all-features,disable-lms-sig-verify")
        );
    }
}
