// Licensed under the Apache-2.0 license

use caliptra_api_types::DeviceLifecycle;
use caliptra_mcu_builder::{CaliptraBuildArgs, ImageCfg};
use caliptra_mcu_firmware_bundler::args::Commands as BundleCommands;
use clap::{Parser, Subcommand};
use clap_num::maybe_hex;
use std::path::PathBuf;

mod auth_manifest;
mod cargo_lock;
mod ci;
mod clippy;
mod corim;
mod coverage;
mod deps;
mod docs;
mod emulator_cbinding;
mod format;
#[cfg(feature = "fpga_realtime")]
mod fpga;
mod fuses;
mod header;
mod network;
mod owner_manifest;
mod pldm_fw_pkg;
mod precheckin;
mod registers;
mod rom;
mod runtime;
mod sizes;
mod switch_version;
mod test;
#[cfg(feature = "cherry-picker")]
mod vertex_ai;

#[cfg(feature = "fpga_realtime")]
use fpga::Fpga;

use auth_manifest::AuthManifestCommands;
use owner_manifest::OwnerManifestCommands;

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Xtask {
    #[command(subcommand)]
    xtask: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Explicitly check out a pinned Caliptra software version (does not set CALIPTRA_HW_REV).
    SwitchVersion {
        #[arg(value_parser = ["2.1", "latest"])]
        version: String,
    },
    /// Build and Run Runtime image
    Runtime {
        /// Runtime HW contract; must match the selected register snapshot (currently 2.1.0).
        #[arg(long, value_parser = semver::Version::parse, default_value = "2.1.0")]
        hw_revision: semver::Version,

        /// Run with tracing options
        #[arg(short, long, default_value_t = false)]
        trace: bool,

        /// TCP port to listen on for communication I3C socket
        #[arg(long)]
        i3c_port: Option<u16>,

        /// Features to build runtime with
        #[arg(long)]
        features: Vec<String>,

        #[arg(long, default_value_t = false)]
        no_stdin: bool,

        #[arg(long)]
        caliptra_rom: Option<PathBuf>,

        #[arg(long)]
        caliptra_firmware: Option<PathBuf>,

        #[arg(
            long,
            value_parser = maybe_hex::<u32>,
            default_value_t = DeviceLifecycle::Production as u32
        )]
        device_security_state: u32,

        #[arg(long)]
        soc_manifest: Option<PathBuf>,

        #[arg(long)]
        vendor_pk_hash: Option<String>,

        /// Path to the PLDM Firmware package to be used in streaming boot
        #[arg(long)]
        streaming_boot: Option<PathBuf>,

        /// List of SoC images with format: <path>,<load_addr>,<staging_addr>,<image_id>,<exec_bit>,<component_id>,<feature>[,<is_tcb>[,<is_ak_target>[,<network_filename>]]]
        /// Example: --soc_image image1.bin,0x80000000,0x60000000,2,2,2,test-flash-based-boot
        #[arg(long = "soc_image", value_name = "SOC_IMAGE", num_args = 1.., required = false)]
        soc_images: Option<Vec<ImageCfg>>,

        /// Path to the Flash image to be used in streaming boot
        #[arg(long)]
        flash_image: Option<PathBuf>,

        #[arg(long, value_parser=maybe_hex::<u32>)]
        dccm_offset: Option<u32>,

        #[arg(long, value_parser=maybe_hex::<u32>)]
        dccm_size: Option<u32>,
    },
    /// Build Runtime image
    RuntimeBuild {
        /// Features to build runtime with
        #[arg(long)]
        features: Vec<String>,

        #[arg(long)]
        output: Option<String>,

        /// Platform to build for. Default: emulator
        #[arg(long)]
        platform: Option<String>,

        /// Build bare metal runtime instead of TockOS runtime
        #[arg(long, default_missing_value = "caliptra-mcu-bare-metal", num_args = 0..=1)]
        bare_metal: Option<String>,

        /// Cargo profile to build with.  Default: `devel` (1 MB SRAM, all
        /// debug components present, `release` cargo feature OFF — suitable for
        /// live debugging and dev-time iteration).  Use `--profile release`
        /// for the constrained 512 KB SRAM layout that mirrors the real
        /// device, with the `release` cargo feature auto-enabled (strips kernel
        /// `debug!()`, romtime `println!()`, DebugWriter, Console,
        /// LowLevelDebug, ProcessConsole).
        #[arg(long, default_value = "devel")]
        profile: String,
    },
    /// Build ROM
    RomBuild {
        /// Platform to build for. Default: emulator
        #[arg(long)]
        platform: Option<String>,

        /// Features to build ROM with.
        #[arg(long)]
        features: Option<String>,

        /// A `--cfg` option to build the ROM with, for example `rom_patch_demo`. Can be given
        /// more than once.
        #[arg(long)]
        cfg: Vec<String>,

        /// Pin a ROM with features noinline for ROM patching, as the default ROM always is, so
        /// that a patch can be built for it
        #[arg(long)]
        patchable: bool,
    },
    /// Build a ROM patch: redirect each function of the baseline ROM that the modified ROM has a
    /// copy of (a `fn __rom_patch` nested in it, in `.patch_funcs`)
    RomPatchBuild {
        /// ELF of the ROM as shipped (`<rom>.elf`, next to the `.bin`), with its LLVM IR
        /// `<rom>.ll` next to it
        #[arg(long)]
        baseline: PathBuf,

        /// ELF of the same ROM built with the copies, with its `<rom>.ll` next to it
        #[arg(long)]
        modified: PathBuf,

        /// Path to write the patch blob to
        #[arg(long)]
        out: PathBuf,
    },
    /// Build and Run ROM image
    Rom {
        /// Run with tracing options
        #[arg(short, long, default_value_t = false)]
        trace: bool,
    },
    /// Report binary `.text` sizes vs. ROM size budgets across all
    /// ROM variants (per platform / feature combo).
    Sizes {
        /// Output CSV instead of a Unicode table.
        #[arg(long, default_value_t = false)]
        csv: bool,
        /// Override the default ROM variant list. See `precheckin
        /// --variants` for the syntax.
        #[arg(long)]
        variants: Option<String>,
    },
    /// Build emulator binary and package it in emulators.zip
    EmulatorBuild {
        #[arg(long)]
        output: Option<String>,
    },
    /// Build Caliptra ROM, firmware bundle, MCU ROM, runtime, and SoC manifest and package them together
    AllBuild {
        #[arg(long)]
        output: Option<String>,

        /// Platform to build for. Default: emulator
        #[arg(long)]
        platform: Option<String>,

        #[arg(long)]
        rom_features: Option<String>,

        /// Comma-separated list of feature-specific MCU ROMs to package for tests
        #[arg(long)]
        test_rom_features: Option<String>,

        /// Comma-separated list of feature flags to build Network ROMs with; also packages the default Network ROM
        #[arg(long)]
        network_rom_features: Option<String>,

        #[arg(long)]
        runtime_features: Option<String>,

        #[arg(long, default_value_t = false)]
        separate_runtimes: bool,

        /// List of SoC images with format: <path>,<load_addr>,<staging_addr>,<image_id>,<exec_bit>,<component_id>,<feature>[,<is_tcb>[,<is_ak_target>[,<network_filename>]]]
        /// Example: --soc_image image1.bin,0x80000000,0x60000000,2,2,2,test-flash-based-boot
        #[arg(long = "soc_image", value_name = "SOC_IMAGE", num_args = 1.., required = false)]
        soc_images: Option<Vec<ImageCfg>>,

        /// Owner-only SoC images, using the same format as --soc_image.
        #[arg(long = "owner_soc_image", value_name = "OWNER_SOC_IMAGE", num_args = 1.., required = false)]
        owner_soc_images: Option<Vec<ImageCfg>>,

        // MCU configuration to include in the SoC manifest
        // format: mcu,<load_addr>,<staging_addr>,<image_id>,<exec_bit>,<component_id>,<feature>[,<is_tcb>[,<is_ak_target>[,<network_filename>]]]
        // Example: --mcu_cfg mcu,0x10000000,0x10000000,1,1,test-dma
        #[arg(
            long = "mcu_cfg",
            value_name = "MCU_CFG",
            num_args = 1..,
            required = false
        )]
        mcu_cfgs: Option<Vec<ImageCfg>>,

        /// TFTP filename for the Caliptra FMC/RT image.
        #[arg(long)]
        caliptra_firmware_network_filename: Option<String>,

        /// TFTP filename for the SoC manifest image.
        #[arg(long)]
        soc_manifest_network_filename: Option<String>,

        /// Path to the PLDM manifest TOML file
        #[arg(short, long, value_name = "MANIFEST", required = false)]
        pldm_manifest: Option<String>,

        /// Vendor string for firmware components (e.g. "ACME Corp")
        #[arg(long, value_name = "VENDOR")]
        vendor: Option<String>,

        /// Device model string for firmware components (e.g. "DeviceX")
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,

        /// Cargo profile to build with.  Default: `devel`.
        #[arg(long, default_value = "devel")]
        profile: String,

        /// Shard index for parallel build sharding (0-indexed)
        #[arg(long, default_value_t = 0)]
        shard_index: usize,

        /// Total number of parallel build shards
        #[arg(long, default_value_t = 1)]
        total_shards: usize,
    },
    /// Generate CoRIM (Concise Reference Integrity Manifest) from build artifacts
    Corim {
        #[command(subcommand)]
        subcommand: CorimCommands,
    },
    /// Commands related to flash images
    FlashImage {
        #[command(subcommand)]
        subcommand: FlashImageCommands,
    },
    /// Run clippy on all targets
    Clippy {
        /// Override the default ROM variant list. See `precheckin
        /// --variants` for the syntax.
        #[arg(long)]
        variants: Option<String>,
    },
    /// On-demand per-variant clippy pass against
    /// `mcu-rom-{emulator,fpga}`.
    ClippyRomVariants {
        /// Override the default ROM variant list. See `precheckin
        /// --variants` for the syntax.
        #[arg(long)]
        variants: Option<String>,
    },
    /// Build docs
    Docs,
    /// Check that all files are formatted
    Format,
    /// Run pre-check-in checks
    Precheckin {
        /// Override the default ROM variant list used by clippy,
        /// build-all, etc. Format: comma-separated
        /// `platform:features` items, where features uses `+` as the
        /// inner separator (e.g.,
        /// `emulator:hw-2-1+test-rom-hooks,fpga:hw-2-1`). Pass
        /// `emulator:` for the default emulator build.
        #[arg(long)]
        variants: Option<String>,
    },
    /// Check cargo lock
    CargoLock,
    /// Run code coverage analysis
    Coverage {
        /// Only analyze existing coverage data (skip test run)
        #[arg(long, default_value_t = false)]
        analyze_only: bool,
    },
    /// Check files for Apache license header
    HeaderCheck,
    /// Add Apache license header to files where it is missing
    HeaderFix,
    /// Build each ROM variant and verify it doesn't panic.
    PanicCheck {
        /// Override the default ROM variant list. See `precheckin
        /// --variants` for the syntax.
        #[arg(long)]
        variants: Option<String>,
    },
    /// Run tests (or from an archive)
    Test {
        /// File path to a pre-built test archive
        #[arg(long)]
        archive: Option<PathBuf>,

        /// Run tests in a shard (e.g., "hash:1/4")
        #[arg(long)]
        shard: Option<String>,

        /// Remap workspace path for archived tests
        #[arg(long)]
        workspace_remap: Option<PathBuf>,

        /// Path to the firmware bundle ZIP
        #[arg(long)]
        firmware_bundle: Option<PathBuf>,

        /// Path to the emulator bundle ZIP
        #[arg(long)]
        emulator_bundle: Option<PathBuf>,

        /// A specific test filter to apply (e.g., "test(my_test)")
        #[arg(long)]
        test_filter: Option<String>,

        /// Nextest profile to use (default: emulator)
        #[arg(long)]
        nextest_profile: Option<String>,
    },
    /// Check that the ROM builds do not contain any panic symbols
    RomCheckPanic,
    /// Archive tests to a file
    TestArchive {
        /// Archive tests to a file
        #[arg(long)]
        archive: String,
    },
    /// Autogenerate register files, fuse files and emulator bus from RDL
    RegistersAutogen {
        /// Check output only
        #[arg(short, long, default_value_t = false)]
        check: bool,

        /// Extra RDL files to parse
        #[arg(short, long)]
        files: Vec<PathBuf>,

        /// Extra addrmap entries to add
        /// Must be in the format of "type@addr"
        #[arg(short, long)]
        addrmap: Vec<String>,

        /// Path to fuses.hjson. Defaults to the CALIPTRA_HW_REV-selected hardware inputs.
        #[arg(long)]
        fuses_hjson: Option<PathBuf>,

        /// Path to otp_ctrl_mmap.hjson. Defaults to the CALIPTRA_HW_REV-selected subsystem.
        #[arg(long)]
        otp_mmap_hjson: Option<PathBuf>,
    },
    /// Check dependencies
    Deps,
    /// Manage FPGA Life cycle
    #[cfg(feature = "fpga_realtime")]
    Fpga {
        #[command(subcommand)]
        subcommand: Fpga,
    },
    // TODO(clundin): Refactor into FPGA module.
    /// Run firmware on the FPGA
    #[cfg(feature = "fpga_realtime")]
    FpgaRun {
        /// ZIP with all images.
        #[arg(long)]
        zip: Option<PathBuf>,

        /// Where to load the MCU ROM from.
        #[arg(long)]
        mcu_rom: Option<PathBuf>,

        /// Where to load the Caliptra ROM from.
        #[arg(long)]
        caliptra_rom: Option<PathBuf>,

        /// Where to load and save OTP memory.
        #[arg(long)]
        otp: Option<PathBuf>,

        /// Save OTP memory to a file after running.
        #[arg(long, default_value_t = false)]
        save_otp: bool,

        /// Run UDS provisioning flow
        #[arg(long, default_value_t = false)]
        uds: bool,

        /// Number of "steps" to run the FPGA before stopping
        #[arg(long, default_value_t = 1_000_000)]
        steps: u64,

        /// Whether to disable the recovery interface and I3C
        #[arg(long, default_value_t = false)]
        no_recovery: bool,

        /// Lifecycle controller state to set (raw, test_unlocked0, manufacturing, prod, etc.).
        #[arg(long)]
        lifecycle: Option<String>,
    },
    /// Utility to create and parse PLDM firmware packages
    PldmFirmware {
        #[command(subcommand)]
        subcommand: PldmFirmwareCommands,
    },
    /// Emulator C binding utilities
    EmulatorCbinding {
        #[command(subcommand)]
        subcommand: EmulatorCbindingCommands,
    },
    /// Auth Manifest generation and parsing
    AuthManifest {
        #[command(subcommand)]
        subcommand: AuthManifestCommands,
    },
    /// Owner Authorization Manifest generation and parsing
    OwnerManifest {
        #[command(subcommand)]
        subcommand: OwnerManifestCommands,
    },
    /// Commands related to firmware bundling.
    FirmwareBundler {
        #[command(subcommand)]
        cmd: BundleCommands,
    },
    /// Network stack development tools (TAP, DHCP/TFTP server, lwip-rs)
    Network {
        #[command(subcommand)]
        cmd: network::NetworkCommands,
    },
    /// Run CI tools
    CI {
        #[command(subcommand)]
        command: CICommands,
    },
    #[cfg(feature = "cherry-picker")]
    /// Call Vertex AI Gemini API
    VertexPrompt {
        /// The prompt to send to the model
        prompt: String,

        /// Model to use
        #[arg(long, default_value = "gemini-2.5-flash")]
        model: String,

        /// GCP Project ID. If not specified, will try to detect.
        #[arg(long)]
        project: Option<String>,

        /// GCP Location
        #[arg(long, default_value = "us-central1")]
        location: String,
    },
}

#[derive(Subcommand)]
pub enum CICommands {
    /// Run size-history tool.
    SizeHistory,
}

#[derive(Subcommand)]
enum FlashImageCommands {
    /// Create a new flash image
    Create {
        /// Flash container format; legacy ROMs require v1 or v2
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u16).range(1..=3))]
        format_version: u16,
        /// Path to the Caliptra firmware file
        #[arg(long, value_name = "CALIPTRA_FW", required = true)]
        caliptra_fw: Option<String>,

        /// Path to the SoC manifest file
        #[arg(long, value_name = "SOC_MANIFEST", required = true)]
        soc_manifest: Option<String>,

        /// Path to the MCU runtime file
        #[arg(long, value_name = "MCU_RUNTIME", required = true)]
        mcu_runtime: Option<String>,

        /// Path to the optional Owner Authorization Manifest file
        #[arg(long, value_name = "OWNER_AUTH_MANIFEST")]
        owner_auth_manifest: Option<String>,

        /// List of SoC images
        /// Example: --soc-images /tmp/a.bin --soc-images /tmp/b.bin
        #[arg(long, value_name = "SOC_IMAGE", num_args=1.., required = false)]
        soc_images: Option<Vec<String>>,

        /// Paths to the output image file
        #[arg(long, value_name = "OUTPUT", required = true)]
        output: String,
    },
    /// Verify an existing flash image
    Verify {
        /// Path to the flash image file
        #[arg(value_name = "FILE")]
        file: String,

        /// Offset of the flash image in the file
        #[arg(long, value_name = "OFFSET", default_value_t = 0)]
        offset: u32,
    },
}

#[derive(Subcommand)]
enum PldmFirmwareCommands {
    /// Encode a manifest TOML file to a firmware package
    Create {
        /// Path to the manifest TOML file
        #[arg(short, long, value_name = "MANIFEST", required = true)]
        manifest: String,

        /// Output file for the firmware package
        #[arg(short, long, value_name = "FILE", required = true)]
        file: String,
    },
    /// Decode a firmware package to a manifest and components
    Decode {
        /// Path to the firmware package file
        #[arg(short, long, value_name = "PACKAGE", required = true)]
        package: String,

        /// Output directory for manifest and components
        #[arg(short, long, value_name = "DIRECTORY", required = true)]
        dir: String,
    },
}

#[derive(Subcommand)]
enum EmulatorCbindingCommands {
    /// Build all emulator C binding components (library, header, and binary)
    Build {
        /// Build in release mode (optimized)
        #[arg(long, default_value_t = false)]
        release: bool,
    },
    /// Build only the Rust static library and generate C header
    BuildLib {
        /// Build in release mode (optimized)
        #[arg(long, default_value_t = false)]
        release: bool,
    },
    /// Build only the C emulator binary
    BuildEmulator {
        /// Build in release mode (optimized)
        #[arg(long, default_value_t = false)]
        release: bool,
    },
    /// Clean all build artifacts
    Clean {
        /// Clean release mode artifacts (otherwise cleans debug artifacts)
        #[arg(long, default_value_t = false)]
        release: bool,
    },
}

#[derive(Subcommand)]
enum CorimCommands {
    /// Generate separate Vendor and Owner reference-value CoRIMs from a firmware bundle
    #[command(long_about = "\
Generate separate Vendor and Owner reference-value CoRIMs from a firmware bundle.

Reads the all-build ZIP bundle (from `cargo xtask all-build`) and produces
CoMID/CoRIM CBOR files with reference value digests for each firmware component.

Components are auto-discovered from image metadata entries in the bundle's Base
and optional Owner SoC manifests, including MCU runtime. Each measurement is
identified by its firmware class ID; measurement keys are omitted.

Manifest preambles are not included. References may include components absent
from EAT evidence; missing evidence does not pass appraisal.

The Vendor references are written to signed-corim-refval-vendor.cbor.
When an Owner manifest is present, its image references are written separately
to signed-corim-refval-owner.cbor.
Both CoRIMs use the configured signing key and certificate.

CONFIG FILE (--config):
  Optional JSON file controlling vendor/model, hash algorithm, output
  directory, and signing. Run `cargo xtask corim sample-config` to see
  a fully annotated sample. All fields are optional with defaults:

    vendor      \"ChipsAlliance\"    Vendor string for SoC components
    model       \"Caliptra-SS\"      Model string for SoC components
    hash_algo   \"sha-384\"          Digest algorithm (sha-256 or sha-384)
    output_dir  \"target/corim\"     Output directory
    signing     (default test key)  Always signs; uses deterministic P-384 test key by default

  Signing modes (mutually exclusive):
    test_key    Seed string for deterministic P-384 test key generation (default if omitted)
    key + cert  Paths to external JWK (RFC 7517) key and DER certificate

EXAMPLES:
  # Signed with default test key, all defaults:
  cargo xtask corim gen-refval --bundle target/all-fw.zip

  # With custom config (signing, vendor, etc.):
  cargo xtask corim gen-refval --bundle target/all-fw.zip --config config.json")]
    GenRefval {
        /// Path to the firmware bundle ZIP (from `cargo xtask all-build`)
        #[arg(long, value_name = "BUNDLE", required = true)]
        bundle: String,

        /// Path to JSON config file (vendor, model, hash_algo, signing, etc.)
        #[arg(long, value_name = "CONFIG")]
        config: Option<String>,

        /// Feature name to select per-feature entries from the bundle
        /// (e.g. "test-mctp-spdm-attestation").
        /// When set, reads mcu-test-soc-manifest-<feature>.bin and the optional
        /// mcu-test-owner-soc-manifest-<feature>.bin instead of the generic entries.
        #[arg(long, value_name = "FEATURE")]
        feature: Option<String>,

        /// Generate reference values for the payload shipped in the hitless
        /// update package instead of the cold-boot payload. Reads
        /// mcu-test-soc-manifest-update-<feature>.bin and the optional
        /// mcu-test-owner-soc-manifest-update-<feature>.bin from the bundle.
        #[arg(long)]
        post_update: bool,
    },
    /// Print a sample JSON config file with all fields documented
    SampleConfig,
}

/// Resolve a `--variants` CLI value to a `Vec<RomVariant>`. `None`
/// returns the revision-aware project-wide default list.
fn resolve_variants(
    raw: Option<&str>,
) -> Result<Vec<caliptra_mcu_builder::features::RomVariant>, anyhow::Error> {
    use caliptra_mcu_builder::features::{default_rom_variants, parse_variants};
    match raw {
        Some(s) => parse_variants(s).map_err(|e| anyhow::anyhow!("invalid --variants: {e}")),
        None => Ok(default_rom_variants(
            caliptra_mcu_builder::hardware_revision()?,
        )),
    }
}

fn main() {
    if std::env::var_os("CALIPTRA_HW_REV").is_none() {
        std::env::set_var("CALIPTRA_HW_REV", "2.1");
    }
    let cli = Xtask::parse();
    if !matches!(cli.xtask, Commands::SwitchVersion { .. }) {
        if let Err(error) = caliptra_mcu_builder::caliptra_source_revision() {
            eprintln!("{error:#}");
            std::process::exit(1);
        }
    }
    let revision = caliptra_mcu_hw_revision::HardwareRevision::from_env().unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(1);
    });
    println!(
        "MCU hardware revision: {revision} ({})",
        revision.hardware_path()
    );
    let result = match &cli.xtask {
        Commands::SwitchVersion { version } => switch_version::switch_version(version),
        Commands::AllBuild {
            output,
            platform,
            rom_features,
            test_rom_features: _,
            network_rom_features,
            runtime_features,
            separate_runtimes,
            soc_images,
            owner_soc_images,
            mcu_cfgs,
            caliptra_firmware_network_filename,
            soc_manifest_network_filename,
            pldm_manifest,
            vendor,
            model,
            profile,
            shard_index,
            total_shards,
        } => caliptra_mcu_builder::all_build(caliptra_mcu_builder::AllBuildArgs {
            output: output.as_deref(),
            platform: platform.as_deref(),
            rom_features: rom_features.as_deref(),
            network_rom_features: network_rom_features.as_deref(),
            runtime_features: runtime_features.as_deref(),
            separate_runtimes: *separate_runtimes,
            soc_images: soc_images.clone(),
            owner_soc_images: owner_soc_images.clone(),
            mcu_cfgs: mcu_cfgs.clone(),
            caliptra_firmware_network_filename: caliptra_firmware_network_filename.as_deref(),
            soc_manifest_network_filename: soc_manifest_network_filename.as_deref(),
            pldm_manifest: pldm_manifest.as_deref(),
            vendor: vendor.as_deref(),
            model: model.as_deref(),
            profile: Some(profile.as_str()),
            shard_index: *shard_index,
            total_shards: *total_shards,
        }),
        Commands::EmulatorBuild { output } => {
            caliptra_mcu_builder::emulator_build(caliptra_mcu_builder::EmulatorBuildArgs {
                output: output.as_deref(),
            })
        }
        Commands::Runtime { .. } => runtime::runtime_run(cli.xtask),
        Commands::RuntimeBuild {
            features,
            output,
            platform,
            bare_metal,
            profile,
        } => {
            if let Some(bare_metal_pkg) = bare_metal {
                caliptra_mcu_builder::bare_metal_build(platform.as_deref(), bare_metal_pkg)
                    .map(|_| ())
            } else {
                // The opt-in `release` cargo profile auto-enables the `release` cargo
                // feature, which strips the kernel `debug!()` macro, romtime
                // `println!`, DebugWriter, Console, LowLevelDebug, and
                // ProcessConsole.  The bundler also uses the default 512 KB SRAM
                // platform manifest.  The default `devel` profile keeps all of
                // those for live-debugging-friendly builds with the 1 MB SRAM
                // layout.
                let mut features: Vec<&str> = features.iter().map(|x| x.as_str()).collect();
                if profile == "release" && !features.contains(&"release") {
                    features.push("release");
                }
                let features_str = features.join(",");
                // When building with the `release` profile, suppress the crate's
                // default features (currently `all-features`) so only the
                // explicitly requested features (plus the auto-added `release`
                // feature above) are compiled in.  Without this, `all-features`
                // pulls in every service (SPDM, streaming-boot, …) and the binary
                // overflows the constrained 512 KB FPGA SRAM budget.
                let no_default_features = profile == "release";
                caliptra_mcu_builder::runtime_build_with_apps(
                    &caliptra_mcu_builder::CaliptraBuildArgs {
                        features: Some(&features_str),
                        output_name: output.clone(),
                        platform: platform.as_deref(),
                        profile: Some(profile.as_str()),
                        no_default_features,
                        ..Default::default()
                    },
                )
                .map(|_| ())
            }
        }
        Commands::Rom { trace } => rom::rom_run(*trace),
        Commands::RomBuild {
            platform,
            features,
            cfg,
            patchable,
        } => caliptra_mcu_builder::rom_build(&CaliptraBuildArgs {
            platform: platform.as_deref(),
            features: features.as_deref(),
            rom_cfgs: cfg.clone(),
            rom_patchable: *patchable,
            ..Default::default()
        })
        .map(|_| ()),
        Commands::RomPatchBuild {
            baseline,
            modified,
            out,
        } => caliptra_mcu_builder::rom_patch_build(baseline, modified).and_then(|patch| {
            std::fs::write(out, &patch.blob)?;
            print!("{patch}");
            println!("Blob written to {}", out.display());
            Ok(())
        }),
        Commands::Sizes { csv, variants } => {
            resolve_variants(variants.as_deref()).and_then(|resolved| {
                sizes::run(
                    if *csv {
                        sizes::Format::Csv
                    } else {
                        sizes::Format::Table
                    },
                    &resolved,
                )
            })
        }
        Commands::FlashImage { subcommand } => match subcommand {
            FlashImageCommands::Create {
                format_version,
                caliptra_fw,
                soc_manifest,
                mcu_runtime,
                owner_auth_manifest,
                soc_images,
                output,
            } => caliptra_mcu_builder::flash_image::flash_image_create(&CaliptraBuildArgs {
                flash_image_version: Some(*format_version),
                caliptra_firmware: caliptra_fw.as_ref().map(PathBuf::from),
                soc_manifest: soc_manifest.as_ref().map(PathBuf::from),
                mcu_firmware: mcu_runtime.as_ref().map(PathBuf::from),
                owner_auth_manifest: owner_auth_manifest.as_ref().map(PathBuf::from),
                soc_image_paths: soc_images.clone(),
                output_path: Some(output.clone()),
                ..Default::default()
            }),
            FlashImageCommands::Verify { file, offset } => {
                caliptra_mcu_builder::flash_image::flash_image_verify(file, *offset)
            }
        },
        Commands::Clippy { variants } => {
            resolve_variants(variants.as_deref()).and_then(|v| clippy::clippy(&v))
        }
        Commands::ClippyRomVariants { variants } => {
            resolve_variants(variants.as_deref()).and_then(|v| clippy::rom_variants(&v))
        }
        Commands::Docs => docs::docs(),
        Commands::Precheckin { variants } => {
            resolve_variants(variants.as_deref()).and_then(|v| precheckin::precheckin(&v))
        }
        Commands::Format => format::format(),
        Commands::CargoLock => cargo_lock::cargo_lock(),
        Commands::Coverage { analyze_only } => coverage::coverage(*analyze_only),
        Commands::HeaderFix => header::fix(),
        Commands::HeaderCheck => header::check(),
        Commands::PanicCheck { variants } => {
            resolve_variants(variants.as_deref()).and_then(|v| test::test_panic_missing(&v))
        }
        Commands::Test {
            archive,
            shard,
            workspace_remap,
            firmware_bundle,
            emulator_bundle,
            test_filter,
            nextest_profile,
        } => test::test(test::TestArgs {
            archive: archive.as_deref().and_then(|p| p.to_str()),
            shard: shard.as_deref(),
            workspace_remap: workspace_remap.as_deref().and_then(|p| p.to_str()),
            firmware_bundle: firmware_bundle.as_deref().and_then(|p| p.to_str()),
            emulator_bundle: emulator_bundle.as_deref().and_then(|p| p.to_str()),
            test_filter: test_filter.as_deref(),
            nextest_profile: nextest_profile.as_deref(),
        }),
        Commands::RomCheckPanic => {
            resolve_variants(None).and_then(|v| test::test_panic_missing(&v))
        }
        Commands::TestArchive { archive } => test::test_archive(archive.clone()),
        Commands::RegistersAutogen {
            check,
            files,
            addrmap,
            fuses_hjson,
            otp_mmap_hjson,
        } => registers::autogen(
            *check,
            files,
            addrmap,
            fuses_hjson.as_deref(),
            otp_mmap_hjson.as_deref(),
        ),
        Commands::Deps => deps::check(),
        #[cfg(feature = "fpga_realtime")]
        Commands::Fpga { subcommand } => fpga::fpga_entry(subcommand),
        // TODO(clundin): Refactor into FPGA module.
        #[cfg(feature = "fpga_realtime")]
        Commands::FpgaRun { .. } => fpga::fpga_run(cli.xtask),
        Commands::PldmFirmware { subcommand } => match subcommand {
            PldmFirmwareCommands::Create { manifest, file } => pldm_fw_pkg::create(manifest, file),
            PldmFirmwareCommands::Decode { package, dir } => pldm_fw_pkg::decode(package, dir),
        },
        Commands::EmulatorCbinding { subcommand } => match subcommand {
            EmulatorCbindingCommands::Build { release } => emulator_cbinding::build_all(*release),
            EmulatorCbindingCommands::BuildLib { release } => {
                emulator_cbinding::build_lib(*release)
            }
            EmulatorCbindingCommands::BuildEmulator { release } => {
                emulator_cbinding::build_emulator(*release)
            }
            EmulatorCbindingCommands::Clean { release } => emulator_cbinding::clean(*release),
        },
        Commands::AuthManifest { subcommand } => match subcommand {
            AuthManifestCommands::Create {
                images,
                mcu_image,
                output,
                signing_request,
                key_paths,
                svn,
                mcu_runtime_svn,
            } => auth_manifest::create(
                images,
                mcu_image,
                output,
                signing_request.as_deref(),
                key_paths,
                *svn,
                *mcu_runtime_svn,
            ),
            AuthManifestCommands::AttachSignatures {
                unsigned_manifest,
                signatures,
                vendor_fw_pub_key,
                owner_fw_pub_key,
                output,
            } => auth_manifest::attach_signatures(
                unsigned_manifest,
                signatures,
                vendor_fw_pub_key.as_deref(),
                owner_fw_pub_key.as_deref(),
                output,
            ),
            AuthManifestCommands::Parse { file } => auth_manifest::parse(file),
        },
        Commands::OwnerManifest { subcommand } => match subcommand {
            OwnerManifestCommands::Create {
                images,
                output,
                svn,
                command_auth_key_digest,
            } => owner_manifest::create(images, output, *svn, command_auth_key_digest.as_deref()),
            OwnerManifestCommands::Parse { file } => owner_manifest::parse(file),
        },
        Commands::Corim { subcommand } => match subcommand {
            CorimCommands::GenRefval {
                bundle,
                config,
                feature,
                post_update,
            } => corim::CorimConfig::load(config.as_deref())
                .and_then(|cfg| corim::generate(bundle, cfg, feature.as_deref(), *post_update)),
            CorimCommands::SampleConfig => {
                corim::CorimConfig::print_sample();
                Ok(())
            }
        },
        Commands::FirmwareBundler { cmd } => caliptra_mcu_firmware_bundler::execute(cmd.clone()),
        Commands::Network { cmd } => network::run(cmd.clone()),
        Commands::CI { command } => match command {
            CICommands::SizeHistory => ci::size_history(),
        },
        #[cfg(feature = "cherry-picker")]
        Commands::VertexPrompt {
            prompt,
            model,
            project,
            location,
        } => vertex_ai::prompt(prompt, model, project.clone(), location),
    };
    result.unwrap_or_else(|e| {
        eprintln!("Error: {:?}", e);
        std::process::exit(1);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_build_accepts_separate_owner_images() {
        let cli = Xtask::try_parse_from([
            "xtask",
            "all-build",
            "--owner_soc_image",
            "tcb.bin,0xA8801000,0x0,65536,7,65536,test-mctp-spdm-attestation-mixed,true,false",
            "non-tcb.bin,0xA8801200,0x0,65537,8,65537,test-mctp-spdm-attestation-mixed,false,false",
        ])
        .unwrap();
        match cli.xtask {
            Commands::AllBuild {
                soc_images,
                owner_soc_images: Some(images),
                ..
            } => {
                assert!(soc_images.is_none());
                assert_eq!(images.len(), 2);
                assert_eq!(images[0].image_id, 0x10000);
                assert!(images[0].is_tcb);
                assert_eq!(images[1].image_id, 0x10001);
                assert!(!images[1].is_tcb);
                assert!(images.iter().all(|image| !image.is_ak_target));
            }
            _ => panic!("Expected all-build with Owner images"),
        }
    }
}
