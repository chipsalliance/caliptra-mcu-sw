// Licensed under the Apache-2.0 license

use anyhow::{anyhow, bail, Context, Result};
use caliptra_mcu_builder::{rom_build, CaliptraBuilder, ImageCfg, PROJECT_ROOT, TARGET};
use std::process::Command;

use crate::{emulator_cbinding, Commands};

pub(crate) struct TestArgs<'a> {
    pub archive: Option<&'a str>,
    pub shard: Option<&'a str>,
    pub workspace_remap: Option<&'a str>,
    pub firmware_bundle: Option<&'a str>,
    pub emulator_bundle: Option<&'a str>,
    pub test_filter: Option<&'a str>,
    pub nextest_profile: Option<&'a str>,
}

const EXCLUDED_PACKAGES: &[&str] = &[
    "caliptra-mcu-bare-metal",
    "caliptra-mcu-rom-emulator",
    "caliptra-mcu-rom-fpga",
    "caliptra-mcu-runtime-emulator",
    "caliptra-mcu-runtime-fpga",
    "caliptra-mcu-emulator",
    "caliptra-mcu-test-hello",
    "user-app",
    "caliptra-mcu-example-app",
    "caliptra-mcu-libtock_unittest",
    "caliptra-mcu-syscalls_tests",
    "caliptra-mcu-network-rom",
    "caliptra-mcu-provisioning-test-unlocked-fw",
    "caliptra-mcu-provisioning-manuf-fw",
];

pub(crate) fn test(args: TestArgs) -> Result<()> {
    if let Some(firmware_bundle) = args.firmware_bundle {
        std::env::set_var("CPTRA_FIRMWARE_BUNDLE", firmware_bundle);
    }
    if let Some(emulator_bundle) = args.emulator_bundle {
        std::env::set_var("CPTRA_EMULATOR_BUNDLE", emulator_bundle);
    }

    cargo_test(
        args.shard,
        args.workspace_remap,
        args.archive,
        args.test_filter,
        args.nextest_profile,
    )
}

pub(crate) fn test_archive(archive_file: String) -> Result<()> {
    cargo_test_archive(&archive_file)
}

fn cargo_test(
    shard: Option<&str>,
    workspace_remap: Option<&str>,
    archive: Option<&str>,
    test_filter: Option<&str>,
    nextest_profile: Option<&str>,
) -> Result<()> {
    // Run all tests with nextest for proper sequencing, excluding ROM packages that don't have tests
    let profile = nextest_profile.unwrap_or("emulator");
    let profile_arg = format!("--profile={}", profile);
    println!("Running: cargo nextest run (profile={})", profile);
    let mut args = vec![
        "nextest",
        "run",
        "--test-threads=1",
        "--no-fail-fast",
        &profile_arg,
    ];

    if let Some(archive_path) = archive {
        args.push("--archive-file");
        args.push(archive_path);
    } else {
        // These arguments cannot be used with `--archive-file`
        args.push("--workspace");
        for exclude in EXCLUDED_PACKAGES {
            args.push("--exclude");
            args.push(exclude);
        }
    }

    if let Some(shard) = shard {
        args.push("--partition");
        args.push(shard);
    }

    if let Some(remap) = workspace_remap {
        args.push("--workspace-remap");
        args.push(remap);
    }

    if let Some(filter) = test_filter {
        args.push("-E");
        args.push(filter);
    }

    let nextest_status = Command::new("cargo")
        .current_dir(&*PROJECT_ROOT)
        .args(&args)
        .status()?;

    if !nextest_status.success() {
        bail!("Tests with nextest failed");
    }

    Ok(())
}

fn cargo_test_archive(archive_file: &str) -> Result<()> {
    println!(
        "Running: cargo nextest archive --archive-file {}",
        archive_file
    );
    let mut args = vec![
        "nextest",
        "archive",
        "--workspace",
        "--archive-file",
        archive_file,
    ];

    for exclude in EXCLUDED_PACKAGES {
        args.push("--exclude");
        args.push(exclude);
    }

    let status = Command::new("cargo")
        .current_dir(&*PROJECT_ROOT)
        .args(&args)
        .status()?;

    if !status.success() {
        bail!("cargo nextest archive failed");
    }

    Ok(())
}

/// A `cargo nextest run` pass over `packages` with `features` enabled.
struct FeatureVariantTest {
    packages: &'static [&'static str],
    features: &'static str,
    latest_only: bool,
}

/// Host unit tests gated behind non-default crate features. The main
/// `--workspace` nextest run/archive passes no `--features`, so these tests
/// would otherwise never be compiled in CI. Each entry runs as its own
/// `cargo nextest run` pass.
const FEATURE_VARIANT_TESTS: &[FeatureVariantTest] = &[
    FeatureVariantTest {
        packages: &["caliptra-mcu-libsyscall-caliptra", "caliptra-mcu-userlog"],
        features: "caliptra-mcu-userlog/defmt-transport",
        latest_only: false,
    },
    FeatureVariantTest {
        packages: &["caliptra-mcu-usb-common"],
        features: "caliptra-mcu-usb-common/test-stress",
        latest_only: true,
    },
    FeatureVariantTest {
        packages: &["caliptra-mcu-mbox-lib", "caliptra-mcu-spdm-vdm-handler"],
        features: "caliptra-mcu-mbox-lib/attested-csr,caliptra-mcu-mbox-lib/unsafe-allow-mcu-signing-oracle,caliptra-mcu-spdm-vdm-handler/attested-csr",
        latest_only: false,
    },
    FeatureVariantTest {
        packages: &["mcu-caliptra-api"],
        features: "mcu-caliptra-api/ocp-lock",
        latest_only: false,
    },
    FeatureVariantTest {
        packages: &["caliptra-mcu-rom-common"],
        features: "caliptra-mcu-rom-common/network-boot",
        latest_only: false,
    },
];

pub(crate) fn feature_variant_tests() -> Result<()> {
    let revision =
        caliptra_mcu_hw_revision::HardwareRevision::from_env().map_err(|error| anyhow!(error))?;
    for FeatureVariantTest {
        packages,
        features,
        latest_only,
    } in FEATURE_VARIANT_TESTS
    {
        if *latest_only && revision != caliptra_mcu_hw_revision::HardwareRevision::Latest {
            continue;
        }
        println!("Running: cargo nextest run --features {features}");
        let mut args = vec!["nextest", "run", "--no-fail-fast"];
        for package in *packages {
            args.push("-p");
            args.push(package);
        }
        args.push("--features");
        args.push(features);

        let status = Command::new("cargo")
            .current_dir(&*PROJECT_ROOT)
            .args(&args)
            .status()?;

        if !status.success() {
            bail!("Feature-variant tests failed (features: {features})");
        }
    }
    Ok(())
}

pub(crate) fn e2e_tests() -> Result<()> {
    println!("Running: e2e tests");

    test_hello()
}

pub(crate) fn test_xtask_runtime() -> Result<()> {
    println!("Running: xtask runtime smoke test");

    CaliptraBuilder::new(&caliptra_mcu_builder::CaliptraBuildArgs::default())
        .write_attestation_manifest_config(&[ImageCfg {
            image_id: 0x1000,
            ..Default::default()
        }])?;

    crate::runtime::runtime_run(Commands::Runtime {
        hw_revision: caliptra_mcu_hw_revision::HardwareRevision::from_env()
            .map_err(anyhow::Error::msg)?
            .emulator_version()
            .parse()?,
        trace: false,
        i3c_port: None,
        features: vec!["test-xtask-runtime".to_string()],
        no_stdin: true,
        caliptra_rom: None,
        caliptra_firmware: None,
        device_security_state: caliptra_api_types::DeviceLifecycle::Production as u32,
        soc_manifest: None,
        vendor_pk_hash: None,
        streaming_boot: None,
        soc_images: None,
        flash_image: None,
        dccm_offset: None,
        dccm_size: None,
    })
}

fn build_hello_binary() -> Result<()> {
    let status = Command::new("cargo")
        .current_dir(&*PROJECT_ROOT)
        .env("RUSTFLAGS", "-C link-arg=-Ttests/hello/link.ld")
        .args(["b", "-p", "caliptra-mcu-test-hello", "--target", TARGET])
        .status()?;

    if !status.success() {
        bail!("build hello binary failed");
    }
    Ok(())
}

fn get_emulator_args() -> [String; 10] {
    [
        "--caliptra-rom".to_string(),
        "/dev/null".to_string(),
        "--caliptra-firmware".to_string(),
        "/dev/null".to_string(),
        "--soc-manifest".to_string(),
        "/dev/null".to_string(),
        "--firmware".to_string(),
        "/dev/null".to_string(),
        "--rom".to_string(),
        format!("target/{}/debug/hello", TARGET),
    ]
}

fn check_emulator_output(output: std::process::Output, emulator_name: &str) -> Result<()> {
    if !output.status.success() {
        bail!(
            "{} failed to run hello binary: {}",
            emulator_name,
            String::from_utf8(output.stderr.clone())?
        );
    }
    if !String::from_utf8(output.stderr.clone())?.contains("Hello Caliptra") {
        bail!(
            "{} output did not match expected. Got: '{}' but expected to contain '{}'",
            emulator_name,
            String::from_utf8(output.stderr)?,
            "Hello Caliptra"
        );
    }
    Ok(())
}

fn test_hello() -> Result<()> {
    build_hello_binary()?;

    let args = get_emulator_args();
    let output = Command::new("cargo")
        .current_dir(&*PROJECT_ROOT)
        .args(["run", "-p", "caliptra-mcu-emulator", "--"])
        .args(&args)
        .output()?;

    check_emulator_output(output, "Emulator")?;
    Ok(())
}

pub(crate) fn test_hello_c_emulator() -> Result<()> {
    // First build the hello test binary (same as test_hello)
    build_hello_binary()?;

    // Build the C emulator binary
    emulator_cbinding::build_emulator(false)?; // false for debug build

    // Path to the C emulator binary
    let c_emulator_path = PROJECT_ROOT
        .join("target")
        .join("debug")
        .join("emulator_cbinding")
        .join("caliptra-mcu-emulator");

    // Get the common emulator arguments
    let args = get_emulator_args();
    println!(
        "Running C emulator: {} {}",
        c_emulator_path.display(),
        args.join(" ")
    );

    // Run the C emulator with the same arguments as the Rust emulator
    let output = Command::new(&c_emulator_path)
        .current_dir(&*PROJECT_ROOT)
        .args(&args)
        .output()?;

    check_emulator_output(output, "C Emulator")?;
    Ok(())
}

pub(crate) fn test_panic_missing(
    variants: &[caliptra_mcu_builder::features::RomVariant],
) -> Result<()> {
    for variant in variants {
        let display = variant.display();
        println!("Checking ROM panic-freeness for {display}...");
        let rom_binary = rom_build(&caliptra_mcu_builder::CaliptraBuildArgs {
            platform: variant.platform,
            features: variant.features,
            rom_cfgs: variant.rom_cfgs(),
            ..Default::default()
        })
        .with_context(|| format!("building ROM variant {display}"))?;
        // rom_build returns the `.bin`; the bare ELF lives alongside it
        // under `caliptra-mcu-rom-<platform>` with no extension.
        let platform = variant.platform.unwrap_or("emulator");
        let rom_elf_path = rom_binary
            .with_file_name(format!("caliptra-mcu-rom-{platform}"))
            .with_extension("");
        check_no_panic(&rom_elf_path, &display)?;
    }
    Ok(())
}

fn check_no_panic(rom_elf_path: &std::path::Path, label: &str) -> Result<()> {
    let rom_elf = std::fs::read(rom_elf_path)?;
    let symbols = elf_symbols(&rom_elf)?;
    if symbols.iter().any(|s| s.contains("panic_is_possible")) {
        bail!(
            "The MCU ROM ({label}) contains the panic_is_possible symbol, which is not allowed. \
                Please remove any code that might panic."
        );
    }
    Ok(())
}

pub fn elf_symbols(elf_bytes: &[u8]) -> Result<Vec<String>> {
    let elf = elf::ElfBytes::<elf::endian::LittleEndian>::minimal_parse(elf_bytes)?;
    let Some((symbols, strings)) = elf.symbol_table()? else {
        return Ok(vec![]);
    };
    let mut result = vec![];
    for sym in symbols.iter() {
        let sym_name = strings.get(sym.st_name as usize).map_err(|e| {
            anyhow!(
                "Could not parse symbol string at index {}: {e}",
                sym.st_name
            )
        })?;
        result.push(sym_name.to_string());
    }
    Ok(result)
}
