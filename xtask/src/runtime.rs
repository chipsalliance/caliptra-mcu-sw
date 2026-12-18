// Licensed under the Apache-2.0 license

use crate::{openbmc, Commands};
use anyhow::{anyhow, Result};
use caliptra_api_types::DeviceLifecycle;
use caliptra_mcu_builder::{runtime_build_with_apps, CaliptraBuilder, PROJECT_ROOT};
use std::process::Command;

/// I3C socket port for the boot modes that need one, if none is given.
const DEFAULT_I3C_PORT: u16 = 65534;

/// Run the Runtime Tock kernel image for RISC-V in the emulator.
pub(crate) fn runtime_run(args: Commands) -> Result<()> {
    let Commands::Runtime {
        hw_revision,
        trace,
        i3c_port,
        external_recovery_agent,
        openbmc,
        features,
        no_stdin,
        caliptra_rom,
        caliptra_firmware,
        soc_manifest,
        device_security_state,
        vendor_pk_hash,
        streaming_boot,
        soc_images,
        flash_image,
        dccm_offset,
        dccm_size,
    } = args
    else {
        panic!("Must call runtime_run with Commands::Runtime");
    };

    // Built first, because the firmware takes longer.
    let recovery_tool = openbmc.then(openbmc::build).transpose()?;
    let needs_i3c_port = openbmc || streaming_boot.is_some();
    let i3c_port = i3c_port.or(needs_i3c_port.then_some(DEFAULT_I3C_PORT));

    let mut features: Vec<&str> = features.iter().map(|x| x.as_str()).collect();
    if hw_revision >= semver::Version::new(2, 1, 0) && !features.contains(&"hw-2-1") {
        features.push("hw-2-1");
    }
    // NOTE: interactive `xtask runtime` runs default-feature builds (without the `release` cargo feature),
    // so DebugWriter / Console / LowLevelDebug / ProcessConsole / kernel
    // `debug!()` / romtime `println!` are all available for live debugging.
    let features_str = features.join(",");
    let rom_binary =
        caliptra_mcu_builder::rom_build(&caliptra_mcu_builder::CaliptraBuildArgs::default())?;
    CaliptraBuilder::new(&caliptra_mcu_builder::CaliptraBuildArgs::default())
        .write_attestation_manifest_config(soc_images.as_deref().unwrap_or(&[]))?;
    let tock_binary = runtime_build_with_apps(&caliptra_mcu_builder::CaliptraBuildArgs {
        features: Some(&features_str),
        ..Default::default()
    })?;

    let mut caliptra_builder = CaliptraBuilder::new(&caliptra_mcu_builder::CaliptraBuildArgs {
        caliptra_rom,
        caliptra_firmware,
        soc_manifest,
        vendor_pk_hash,
        mcu_firmware: Some(tock_binary.clone()),
        soc_images,
        ..Default::default()
    });

    let caliptra_rom = caliptra_builder.get_caliptra_rom()?;
    let caliptra_firmware = caliptra_builder.get_caliptra_fw()?;
    let soc_manifest = caliptra_builder.get_soc_manifest(None)?;
    let vendor_pk_hash = caliptra_builder.get_vendor_pk_hash()?;
    let hw_revision = hw_revision.to_string();
    let mut cargo_run_args = vec![
        "run",
        "-p",
        "caliptra-mcu-emulator",
        "--profile",
        "test",
        "--",
        "--rom",
        rom_binary.to_str().unwrap(),
        "--firmware",
        tock_binary.to_str().unwrap(),
        "--caliptra-rom",
        caliptra_rom.to_str().unwrap(),
        "--caliptra-firmware",
        caliptra_firmware.to_str().unwrap(),
        "--soc-manifest",
        soc_manifest.to_str().unwrap(),
        "--vendor-pk-hash",
        vendor_pk_hash,
        "--hw-revision",
        &hw_revision,
    ];
    // map the memory map to the emulator
    let rom_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.rom_offset
    );
    cargo_run_args.extend(["--rom-offset", &rom_offset]);
    let rom_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.rom_size
    );
    cargo_run_args.extend(["--rom-size", &rom_size]);
    let dccm_offset = format!(
        "0x{:x}",
        dccm_offset.unwrap_or(caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.dccm_offset),
    );
    cargo_run_args.extend(["--dccm-offset", &dccm_offset]);
    let dccm_size = format!(
        "0x{:x}",
        dccm_size.unwrap_or(caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.dccm_size)
    );
    cargo_run_args.extend(["--dccm-size", &dccm_size]);
    let sram_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.sram_offset
    );
    cargo_run_args.extend(["--sram-offset", &sram_offset]);
    let sram_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.sram_size
    );
    cargo_run_args.extend(["--sram-size", &sram_size]);
    let pic_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.pic_offset
    );
    cargo_run_args.extend(["--pic-offset", &pic_offset]);
    let i3c_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.i3c_offset
    );
    cargo_run_args.extend(["--i3c-offset", &i3c_offset]);
    let i3c_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.i3c_size
    );
    cargo_run_args.extend(["--i3c-size", &i3c_size]);
    let mci_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.mci_offset
    );
    cargo_run_args.extend(["--mci-offset", &mci_offset]);
    let mci_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.mci_size
    );
    cargo_run_args.extend(["--mci-size", &mci_size]);
    let mbox_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.mbox_offset
    );
    cargo_run_args.extend(["--mbox-offset", &mbox_offset]);
    let mbox_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.mbox_size
    );
    cargo_run_args.extend(["--mbox-size", &mbox_size]);
    let soc_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.soc_offset
    );
    cargo_run_args.extend(["--soc-offset", &soc_offset]);
    let soc_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.soc_size
    );
    cargo_run_args.extend(["--soc-size", &soc_size]);
    let otp_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.otp_offset
    );
    cargo_run_args.extend(["--otp-offset", &otp_offset]);
    let otp_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.otp_size
    );
    cargo_run_args.extend(["--otp-size", &otp_size]);
    let lc_offset = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.lc_offset
    );
    cargo_run_args.extend(["--lc-offset", &lc_offset]);
    let lc_size = format!(
        "0x{:x}",
        caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP.lc_size
    );
    cargo_run_args.extend(["--lc-size", &lc_size]);

    if no_stdin {
        cargo_run_args.push("--no-stdin-uart");
    }
    let port = format!("{}", i3c_port.unwrap_or(0));
    if i3c_port.is_some() {
        cargo_run_args.extend(["--i3c-port", &port]);
    }
    let recovery_images = [
        caliptra_firmware.as_path(),
        soc_manifest.as_path(),
        tock_binary.as_path(),
    ];
    if external_recovery_agent || openbmc {
        cargo_run_args.push("--external-recovery-agent");
    }
    if external_recovery_agent {
        println!("Images for the Recovery Agent to send, in order:");
        for image in recovery_images {
            println!("  {}", image.display());
        }
    }
    if trace {
        cargo_run_args.extend(["-t", "-l", PROJECT_ROOT.to_str().unwrap()]);
    }

    let device_lifecycle = DeviceLifecycle::try_from(device_security_state)
        .map_err(|_| anyhow!("Invalid device lifecycle {device_security_state}"))?;
    let lifecycle_arg = format!("{}", device_lifecycle as u32);
    cargo_run_args.extend(["--device-security-state", &lifecycle_arg]);
    if streaming_boot.as_ref().is_some() {
        cargo_run_args.extend([
            "--streaming-boot",
            streaming_boot.as_ref().unwrap().to_str().unwrap(),
        ]);
    }
    if flash_image.as_ref().is_some() {
        cargo_run_args.extend([
            "--primary-flash-image",
            flash_image.as_ref().unwrap().to_str().unwrap(),
        ]);
    }
    let mut emulator = Command::new("cargo");
    emulator.args(cargo_run_args).current_dir(&*PROJECT_ROOT);
    let status = match (recovery_tool, i3c_port) {
        (Some(tool), Some(port)) => openbmc::boot(&tool, &mut emulator, port, &recovery_images)?,
        _ => emulator.status()?,
    };
    if !status.success() {
        return Err(anyhow!("runtime emulator exited with status {status}"));
    }
    Ok(())
}
