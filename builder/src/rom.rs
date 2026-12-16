// Licensed under the Apache-2.0 license

use std::io::Write;
use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::utils::manifest_file;
use crate::PROJECT_ROOT;
use caliptra_image_crypto::RustCrypto as Crypto;
use caliptra_image_gen::{from_hw_format, ImageGeneratorCrypto};
use caliptra_mcu_firmware_bundler::{
    args::{BuildArgs, Commands, Common, LdArgs},
    rom_patching,
};

pub fn rom_build(args: &crate::CaliptraBuildArgs) -> Result<PathBuf> {
    rom_build_inner(
        args.platform.map(String::from),
        args.features.map(String::from),
        args.rom_cfgs.clone(),
        args.rom_patchable,
        args.target_dir.clone(),
    )
}

fn rom_build_inner(
    platform: Option<String>,
    features: Option<String>,
    cfgs: Vec<String>,
    patchable: bool,
    target_dir: Option<PathBuf>,
) -> Result<PathBuf> {
    let manifest = manifest_file(platform.as_deref(), false)?;
    let common = Common {
        manifest,
        target_dir,
        ..Default::default()
    };
    let rom_patching =
        rom_patching::enabled(crate::hardware_revision()?, &common.manifest()?.platform);
    let suffix = rom_suffix(features.as_deref(), &cfgs, patchable, rom_patching);

    let target_name = format!(
        "caliptra-mcu-rom-{}",
        platform.clone().unwrap_or_else(|| "emulator".to_string())
    );
    let rom = crate::revisioned_name(&format!("{target_name}{suffix}"))?;
    let rom_size = rom_size_for_platform(platform.as_deref().unwrap_or("emulator"));
    let rom_binary = common.release_dir().map(|t| t.join(format!("{rom}.bin")))?;
    // The bundler leaves the ROM ELF under the target name, and the next ROM build overwrites it.
    let bundler_elf = common.release_dir().map(|t| t.join(&target_name))?;
    let build_cmd = Commands::Build {
        common,
        ld: LdArgs::default(),
        build: BuildArgs {
            binary_output: Some(rom_binary.clone()),
            rom_features: features.filter(|s| !s.is_empty()).map(|s| s.to_string()),
            rom_cfg: cfgs,
            rom_patchable: patchable,
            no_default_features: true,
            ..Default::default()
        },
        target: Some(target_name),
    };

    caliptra_mcu_firmware_bundler::execute(build_cmd)?;
    assert!(rom_binary.exists(), "{rom_binary:?} does not exist");
    // Keep this build's ELF next to the `.bin`, as `<rom>.elf`, for tools that need its symbols and
    // sections (e.g. to build a ROM patch for exactly this ROM).
    std::fs::copy(&bundler_elf, rom_binary.with_extension("elf"))?;
    append_rom_digest(&rom_binary, rom_size)?;
    write_legacy_rom_alias(&rom_binary)?;
    crate::write_hardware_provenance(&rom_binary)?;
    Ok(rom_binary)
}

/// The output name suffix of a ROM: builds with different features, cfgs or pins get different
/// names. A ROM pinned only because of `patchable` gets `-patchable`, so that it is not mistaken
/// for the unpinned ROM with the same features.
fn rom_suffix(
    features: Option<&str>,
    cfgs: &[String],
    patchable: bool,
    rom_patching: bool,
) -> String {
    let mut suffix = features.map(|f| format!("-{f}")).unwrap_or_default();
    if !cfgs.is_empty() {
        suffix += &format!("-cfg-{}", cfgs.join(","));
    }
    if rom_patching
        && !rom_patching::pinned(features, false)
        && rom_patching::pinned(features, patchable)
    {
        suffix += "-patchable";
    }
    suffix
}

fn write_legacy_rom_alias(rom_binary: &PathBuf) -> Result<()> {
    let Some(file_name) = rom_binary.file_name().and_then(|name| name.to_str()) else {
        return Ok(());
    };
    let Some(suffix) = file_name.strip_prefix("caliptra-mcu-rom-") else {
        return Ok(());
    };

    let legacy_binary = rom_binary.with_file_name(format!("mcu-rom-{suffix}"));
    std::fs::copy(rom_binary, legacy_binary)?;
    Ok(())
}

/// Pad the ROM binary to its full size and append a SHA384 digest of its contents to the end.
pub fn append_rom_digest(binary: &PathBuf, rom_size: usize) -> Result<()> {
    let mut data = std::fs::read(binary)?;
    const DIGEST_SIZE: usize = 48;
    let digest_offset = rom_size - DIGEST_SIZE;
    if data.len() > digest_offset {
        bail!(
            "ROM binary {:?} is {} bytes, which does not leave room for the {}-byte SHA-384 digest within the {}-byte ROM region. Reduce ROM size or increase the platform's rom_size.",
            binary,
            data.len(),
            DIGEST_SIZE,
            rom_size,
        );
    }
    data.resize(rom_size, 0);
    let crypto = Crypto::default();
    let digest = from_hw_format(&crypto.sha384_digest(&data[0..digest_offset])?);
    data[digest_offset..].copy_from_slice(&digest);
    std::fs::write(binary, data)?;
    Ok(())
}

pub fn test_rom_build(args: &crate::CaliptraBuildArgs) -> Result<String> {
    let platform = args.platform.unwrap_or("emulator");
    let fwid = args.fwid.expect("fwid required for test_rom_build");
    let target_dir = args.target_dir.clone();

    let template_name = if platform == "fpga" {
        "fpga.toml"
    } else {
        "emulator.toml"
    };
    let template_path = PROJECT_ROOT
        .join("hw/model/test-fw/data")
        .join(template_name);
    let template = std::fs::read_to_string(&template_path)?;
    let manifest_contents = template.replace("{{ROM_NAME}}", fwid.crate_name);

    let mut manifest_file = tempfile::NamedTempFile::new()?;
    manifest_file.write_all(manifest_contents.as_bytes())?;
    manifest_file.flush()?;

    let common = Common {
        manifest: manifest_file.path().to_path_buf(),
        target_dir,
        ..Default::default()
    };

    let platform_bin = crate::revisioned_name(&format!(
        "mcu-test-rom-{}-{}.bin",
        fwid.crate_name, fwid.bin_name
    ))?;
    let rom_binary = common.release_dir().map(|t| t.join(&platform_bin))?;

    let mut features = fwid.features().to_vec();
    if !features.contains(&"riscv") {
        features.push("riscv");
    }
    if platform != "emulator" {
        features.push("fpga_realtime");
    }

    let build_cmd = Commands::Build {
        common,
        ld: LdArgs::default(),
        build: BuildArgs {
            rom_features: Some(features.join(",")),
            no_default_features: true,
            ..Default::default()
        },
        target: Some(fwid.crate_name.to_string()),
    };

    caliptra_mcu_firmware_bundler::execute(build_cmd)?;

    // The firmware bundler outputs <crate_name>.bin; rename to our expected convention.
    let bundler_output = rom_binary.with_file_name(format!("{}.bin", fwid.crate_name));
    std::fs::rename(&bundler_output, &rom_binary)?;

    assert!(rom_binary.exists(), "{rom_binary:?} does not exist");
    println!(
        "ROM binary ({}) is at {:?} ({} bytes)",
        platform,
        &rom_binary,
        std::fs::metadata(&rom_binary)?.len()
    );
    let rom_size = rom_size_for_platform(platform);
    append_rom_digest(&rom_binary, rom_size)?;
    Ok(rom_binary.to_string_lossy().to_string())
}

pub fn rom_size_for_platform(platform: &str) -> usize {
    match platform {
        "fpga" => caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.rom_size as usize,
        _ => caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.rom_size as usize,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_rom_pinned_by_patchable_is_named_patchable() {
        let cfgs = ["rom_patch_demo".to_string()];
        assert_eq!(rom_suffix(None, &[], true, true), "");
        assert_eq!(rom_suffix(None, &cfgs, false, true), "-cfg-rom_patch_demo");
        assert_eq!(rom_suffix(Some("x"), &[], false, true), "-x");
        assert_eq!(
            rom_suffix(Some("x"), &cfgs, true, true),
            "-x-cfg-rom_patch_demo-patchable"
        );
        // Without ROM patching (as on 2.1) nothing is pinned.
        assert_eq!(rom_suffix(Some("hw-2-1,x"), &[], true, false), "-hw-2-1,x");
    }
}
