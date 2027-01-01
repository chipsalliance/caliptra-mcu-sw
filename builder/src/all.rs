// Licensed under the Apache-2.0 license

use anyhow::{bail, Result};
use caliptra_builder::FwId;
use caliptra_image_types::ImageManifest;
use caliptra_mcu_config::boot::{PartitionId, PartitionStatus, RollbackEnable};
use caliptra_mcu_config_emulator::flash::{
    PartitionTable, StandAloneChecksumCalculator, IMAGE_A_PARTITION,
};
use caliptra_mcu_flash_image::{
    MCU_RT_IDENTIFIER, OWNER_MEASUREMENT_POLICY_IDENTIFIER, O_AUTH_KEY_ID,
};
use caliptra_mcu_pldm_fw_pkg::{
    manifest::{
        ComponentImageInformation, Descriptor, DescriptorType, FirmwareDeviceIdRecord,
        PackageHeaderInformation, StringType,
    },
    FirmwareManifest,
};
use chrono::{TimeZone, Utc};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zerocopy::FromBytes;
use zip::{
    write::{FileOptions, SimpleFileOptions},
    ZipWriter,
};

use crate::PROJECT_ROOT;
use crate::TARGET;
use crate::{firmware, ImageCfg};
use crate::{CaliptraBuildArgs, CaliptraBuilder};

use std::{env::var, sync::OnceLock};

struct FeatureTestResource {
    feature: String,
    runtime_file: tempfile::NamedTempFile,
    soc_manifest_file: tempfile::NamedTempFile,
    owner_auth_manifest_file: Option<tempfile::NamedTempFile>,
    flash_image: PathBuf,
    pldm_fw_pkg: tempfile::NamedTempFile,
    update_flash_image: Option<PathBuf>,
    /// SoC manifest that authorizes the payload shipped in the hitless update
    /// package. Only set for the hitless attestation features, where the update
    /// carries a different SoC payload than cold boot.
    update_soc_manifest_file: Option<tempfile::NamedTempFile>,
    /// Raw bytes of the user-app ELF for this feature build. Carries the
    /// `.defmt` table needed by host-side defmt decoders.
    user_app_elf: Option<Vec<u8>>,
}

cfg_if::cfg_if! {
    if #[cfg(feature = "parallel-build")] {
        use rayon::prelude::*;
        fn maybe_par_iter<'a, T: Sync + 'a>(slice: &'a [T]) -> impl ParallelIterator<Item = &'a T> { slice.par_iter() }
        fn maybe_into_par_iter<T: Send + 'static>(v: Vec<T>) -> impl ParallelIterator<Item = T> { v.into_par_iter() }
    } else {
        fn maybe_par_iter<'a, T: 'a>(slice: &'a [T]) -> impl Iterator<Item = &'a T> { slice.iter() }
        fn maybe_into_par_iter<T: 'static>(v: Vec<T>) -> impl Iterator<Item = T> { v.into_iter() }
    }
}

/// Features that require the example app to be included
/// These are determined by which tests use `run_test!(test_name, example_app)` in tests/integration/src/lib.rs
const FEATURES_WITH_EXAMPLE_APP: &[&str] = &[
    "test-caliptra-certs",
    "test-get-caliptra-idev-csr",
    "test-caliptra-crypto",
    "test-caliptra-mailbox",
    "test-dma",
    "test-doe-discovery",
    "test-doe-transport-loopback",
    "test-doe-user-loopback",
    "test-external-otp",
    "test-firmware-v2",
    "test-dpe-handle-store",
    "test-sw-pcr-store",
    "test-flash-usermode",
    "test-fpga-flash-ctrl",
    "test-get-device-state",
    "test-log-flash-usermode",
    "test-logging-driver",
    "test-log-ram-usermode",
    "test-log-ram-linear",
    "test-mbox-sram",
    "test-mci",
    "test-mctp-user-loopback",
    "test-mcu-mbox-soc-requester-loopback",
    "test-mcu-mbox-usermode",
    "test-ocp-lock",
    "test-warm-reset",
];

/// Features that require SoC images to be included in the flash image
const FEATURES_REQUIRING_SOC_IMAGES: &[&str] = &[
    "test-flash-based-boot",
    "test-pldm-streaming-boot",
    "test-firmware-activate",
    "test-firmware-update-flash",
    "test-firmware-update-streaming",
    "test-streaming-boot-flash-write-back",
    "test-mctp-spdm-attestation",
    "test-mctp-spdm-attestation-tcb",
    "test-mctp-spdm-attestation-mixed",
    "test-mctp-spdm-attestation-hitless",
    "test-mctp-spdm-attestation-hitless-tcb",
    "test-mctp-spdm-attestation-hitless-mixed",
    "test-mctp-spdm-attestation-pcr-quote",
    "test-firmware-v2",
    "test-mctp-capsule-loopback",
    "test-mctp-capsule-loopback-warm-reset",
];

/// Features that require flash-based boot (partition table at offset 0)
const FEATURES_REQUIRING_FLASH_BOOT: &[&str] =
    &["test-flash-based-boot", "test-firmware-update-flash"];

/// Runtime features whose corresponding ROM feature enables `hw-2-1`.
/// Keep the runtime in sync so large Caliptra mailbox commands use staging SRAM.
const FEATURES_REQUIRING_HW_2_1_RUNTIME: &[&str] = &[
    "test-flash-based-boot",
    "test-firmware-activate",
    "test-firmware-update-flash",
    "test-mctp-spdm-attestation-hitless",
    "test-mctp-spdm-attestation-hitless-tcb",
    "test-mctp-spdm-attestation-hitless-mixed",
    "test-usb-ocp-recovery",
];

/// MCI base address for SoC image load addresses.
/// Uses FPGA memory map since the emulator's AXI simulation uses FPGA-like addresses.
const MCI_BASE_AXI_ADDRESS: u64 = caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.mci_offset as u64;

/// Build the emulator with a specific feature flag.
/// Returns the path to the built emulator binary, or None if the feature is not supported by the emulator.
pub fn build_emulator_with_feature(feature: &str) -> Result<Option<PathBuf>> {
    use std::process::Command;

    let mut cmd = Command::new("cargo");
    cmd.env(
        caliptra_mcu_hw_revision::ENV,
        crate::hardware_revision()?.as_str(),
    );
    cmd.current_dir(&*PROJECT_ROOT).args([
        "build",
        "-p",
        "caliptra-mcu-emulator",
        "--profile",
        "test",
    ]);

    if !feature.is_empty() {
        cmd.args(["--features", feature]);
    }

    let output = cmd.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Check if the error is due to missing feature
        if stderr.contains("does not contain this feature") {
            println!(
                "Skipping emulator build for feature '{}' (feature not supported by emulator)",
                feature
            );
            return Ok(None);
        }
        bail!(
            "Failed to build emulator with feature {}: {}",
            feature,
            stderr
        );
    }

    // The emulator binary is at target/debug/caliptra-mcu-emulator (profile "test" uses the debug directory)
    let emulator_path = PROJECT_ROOT
        .join("target")
        .join("debug")
        .join("caliptra-mcu-emulator");

    if !emulator_path.exists() {
        bail!("Emulator binary not found at {:?}", emulator_path);
    }

    Ok(Some(emulator_path))
}

/// MCU MBOX SRAM1 offset from MCI base.
/// Matches caliptra_mcu_mbox_driver::MCU_MBOX1_SRAM_OFFSET (0x80_0000).
const MCU_MBOX_SRAM1_OFFSET: u64 = 0x80_0000;

/// MCU SRAM offset from MCI base.
const MCU_SRAM_OFFSET: u64 = 0xC0_0000;

const ATTESTATION_SOC_FW_ID: u32 = 0x2000;
const ATTESTATION_SOC_FW_ID_2: u32 = 0x2001;

/// Creates default SoC images for tests that require them.
/// Returns (soc_images_config, soc_images_paths).
fn create_default_soc_images() -> (Vec<ImageCfg>, Vec<PathBuf>) {
    let soc_image_fw_1 = vec![0x55u8; 512];
    let soc_image_fw_2 = vec![0xAAu8; 256];

    let soc_image_path_1 = std::env::temp_dir().join("default-soc-image-1.bin");
    let soc_image_path_2 = std::env::temp_dir().join("default-soc-image-2.bin");

    std::fs::write(&soc_image_path_1, &soc_image_fw_1).expect("Failed to write SoC image 1");
    std::fs::write(&soc_image_path_2, &soc_image_fw_2).expect("Failed to write SoC image 2");

    let soc_images = vec![
        ImageCfg {
            path: soc_image_path_1.clone(),
            load_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET,
            image_id: 4096,
            component_id: 4096,
            exec_bit: 5,
            ..Default::default()
        },
        ImageCfg {
            path: soc_image_path_2.clone(),
            load_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET + soc_image_fw_1.len() as u64,
            image_id: 4097,
            component_id: 4097,
            exec_bit: 6,
            ..Default::default()
        },
    ];

    let soc_images_paths = vec![soc_image_path_1, soc_image_path_2];

    (soc_images, soc_images_paths)
}

fn create_default_owner_soc_images(soc_images: &[ImageCfg]) -> Vec<ImageCfg> {
    let owner_soc_image_path = std::env::temp_dir().join("default-owner-soc-image.bin");
    std::fs::write(&owner_soc_image_path, vec![0xCCu8; 128])
        .expect("Failed to write owner SoC image");
    let load_addr = soc_images
        .iter()
        .map(|image| {
            image.load_addr
                + std::fs::metadata(&image.path)
                    .expect("Failed to read SoC image metadata")
                    .len()
        })
        .max()
        .unwrap_or(MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET);

    vec![ImageCfg {
        path: owner_soc_image_path.clone(),
        load_addr,
        image_id: 0x10000,
        component_id: 0x10000,
        exec_bit: 7,
        ..Default::default()
    }]
}

/// Creates dummy SoC images for attestation integration tests.
///
/// The test features intentionally leave `is_ak_target = false` so MCU Runtime
/// remains the attestation node. The TCB/non-TCB flags exercise both
/// Measurement API evidence read paths.
fn create_attestation_soc_images(feature: Option<&str>) -> (Vec<ImageCfg>, Vec<PathBuf>) {
    create_attestation_soc_images_variant(feature, false)
}

/// Same as [`create_attestation_soc_images`], but `post_update` selects the
/// payload shipped in the hitless update package.
///
/// The post-update images keep the same `fw_id`/`component_id`/TCB flags and
/// load addresses, and only differ in content. That makes the SoC component
/// digests in the post-update evidence differ from the cold-boot ones, so the
/// two appraisals are distinguishable instead of being byte-identical.
fn create_attestation_soc_images_variant(
    feature: Option<&str>,
    post_update: bool,
) -> (Vec<ImageCfg>, Vec<PathBuf>) {
    // The default OCP EAT attestation scenario uses only non-TCB SoC
    // components; dedicated features opt in to TCB-only or mixed coverage.
    let specs: &[(u8, u32, bool)] = match feature {
        Some("test-mctp-spdm-attestation-tcb") | Some("test-mctp-spdm-attestation-hitless-tcb") => {
            &[(0xde, ATTESTATION_SOC_FW_ID, true)]
        }
        Some("test-mctp-spdm-attestation-mixed")
        | Some("test-mctp-spdm-attestation-hitless-mixed") => &[
            (0xde, ATTESTATION_SOC_FW_ID, true),
            (0xad, ATTESTATION_SOC_FW_ID_2, false),
        ],
        _ => &[(0xde, ATTESTATION_SOC_FW_ID, false)],
    };

    let mut soc_images = Vec::with_capacity(specs.len());
    let mut soc_image_paths = Vec::with_capacity(specs.len());
    let mut load_addr = MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET;

    for (idx, (fill, fw_id, is_tcb)) in specs.iter().enumerate() {
        // Invert the fill byte for the update payload so the SHA-384 of the
        // component changes while its size and placement stay identical.
        let fill = if post_update { !*fill } else { *fill };
        let suffix = if post_update { "-update" } else { "" };
        let soc_image_fw = vec![fill; 512];
        let soc_image_path =
            std::env::temp_dir().join(format!("attestation-soc-image-{fw_id:08x}{suffix}.bin"));
        std::fs::write(&soc_image_path, &soc_image_fw)
            .expect("Failed to write attestation SoC image");
        soc_images.push(ImageCfg {
            path: soc_image_path.clone(),
            load_addr,
            image_id: *fw_id,
            component_id: *fw_id,
            exec_bit: 5 + idx as u32,
            is_tcb: *is_tcb,
            is_ak_target: false,
            ..Default::default()
        });
        soc_image_paths.push(soc_image_path);
        load_addr += soc_image_fw.len() as u64;
    }

    (soc_images, soc_image_paths)
}

/// Evidence budget for a runtime that loads `soc_images` and `owner_soc_images`.
///
/// Returns `None` when the runtime loads no images, leaving the SDK default (the
/// vendor auth key, OWSM, owner measurement policy, and owner auth key) in place.
fn concise_evidence_measurement_count(
    soc_images: &[ImageCfg],
    owner_soc_images: &[ImageCfg],
) -> Option<usize> {
    const ALWAYS_PRESENT: usize = 4;
    let images = soc_images.len()
        + owner_soc_images
            .iter()
            .filter(|image| {
                image.image_id != OWNER_MEASUREMENT_POLICY_IDENTIFIER
                    && image.image_id != O_AUTH_KEY_ID
            })
            .count();
    (images > 0).then_some(ALWAYS_PRESENT + images)
}

fn hitless_attestation_update_feature(feature: &str) -> Option<&'static str> {
    match feature {
        "test-mctp-spdm-attestation-hitless" => Some("test-mctp-spdm-attestation"),
        "test-mctp-spdm-attestation-hitless-tcb" => Some("test-mctp-spdm-attestation-tcb"),
        "test-mctp-spdm-attestation-hitless-mixed" => Some("test-mctp-spdm-attestation-mixed"),
        _ => None,
    }
}

/// Pre-generate the target-dir `generated/` configs so the runtime build can
/// embed the integrator-owned static attestation configuration.
fn pre_generate_attestation_manifest_config(
    vendor: &str,
    model: &str,
    soc_images: &[ImageCfg],
) -> Result<()> {
    pre_generate_attestation_manifest_config_to_target_dir(
        &crate::target_dir(),
        vendor,
        model,
        soc_images,
    )
}

fn pre_generate_attestation_manifest_config_to_target_dir(
    target_dir: &Path,
    vendor: &str,
    model: &str,
    soc_images: &[ImageCfg],
) -> Result<()> {
    crate::attestation_manifest::write_config_to_target_dir(
        target_dir,
        vendor,
        model,
        soc_images,
        "pre_generate_attestation_manifest_config",
        "Pre-generated",
    )
}

pub(crate) fn generated_user_app_config_fingerprint(target_dir: &Path) -> Result<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut fingerprint = String::new();
    for file_name in ["attestation_manifest.toml", "soc_image_descriptors.toml"] {
        let bytes = std::fs::read(target_dir.join("generated").join(file_name))?;
        for byte in bytes {
            fingerprint.push(HEX[(byte >> 4) as usize] as char);
            fingerprint.push(HEX[(byte & 0x0f) as usize] as char);
        }
        fingerprint.push('-');
    }
    Ok(fingerprint)
}

#[derive(Default)]
pub struct FirmwareBinaries {
    pub caliptra_rom: Vec<u8>,
    pub caliptra_fw: Vec<u8>,
    pub caliptra_fw_svn7: Vec<u8>,
    pub caliptra_fw_svn128: Vec<u8>,
    pub caliptra_fw_key2: Vec<u8>,
    pub caliptra_fw_ocp_lock: Vec<u8>,
    pub mcu_rom: Vec<u8>,
    pub mcu_runtime: Vec<u8>,
    pub soc_manifest: Vec<u8>,
    pub test_roms: Vec<(String, Vec<u8>)>,
    pub rom_patch_artifacts: Vec<(String, Vec<u8>)>,
    pub network_roms: Vec<(String, Vec<u8>)>,
    pub caliptra_test_roms: Vec<(String, Vec<u8>)>,
    pub test_soc_manifests: Vec<(String, Vec<u8>)>,
    pub test_runtimes: Vec<(String, Vec<u8>)>,
    pub test_pldm_fw_pkgs: Vec<(String, Vec<u8>)>,
    pub test_flash_images: Vec<(String, Vec<u8>)>,
    /// Update flash images without partition table (for PLDM update packages)
    pub test_update_flash_images: Vec<(String, Vec<u8>)>,
    pub bare_metal_images: Vec<(String, Vec<u8>)>,
    /// User-app ELFs. Carry the `.defmt` table that host-side defmt decoders
    /// need to render frames retrieved from the device.
    pub test_user_app_elfs: Vec<(String, Vec<u8>)>,
}

impl FirmwareBinaries {
    /// Fetch a prepared patch-test input. An explicitly supplied bundle must
    /// contain every requested input; missing entries never trigger compilation.
    pub fn rom_patch_artifact(&self, name: &str) -> Result<&[u8]> {
        let path = format!("rom-patch-tests/{name}");
        self.rom_patch_artifacts
            .iter()
            .find(|(entry, _)| entry == &path)
            .map(|(_, bytes)| bytes.as_slice())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "firmware bundle is missing {path}; rebuild all-fw.zip for this platform"
                )
            })
    }

    pub fn rom_patch_test_case(&self, name: &str) -> Result<crate::RomPatch> {
        Ok(serde_json::from_slice(
            self.rom_patch_artifact(&format!("{name}/patch.json"))?,
        )?)
    }

    const CALIPTRA_ROM_NAME: &'static str = "caliptra_rom.bin";
    const CALIPTRA_FW_NAME: &'static str = "caliptra_fw.bin";
    const CALIPTRA_FW_SVN7_NAME: &'static str = "caliptra_fw_svn7.bin";
    const CALIPTRA_FW_SVN128_NAME: &'static str = "caliptra_fw_svn128.bin";
    const CALIPTRA_FW_KEY2_NAME: &'static str = "caliptra_fw_key2.bin";
    const CALIPTRA_FW_OCP_LOCK_NAME: &'static str = "caliptra_fw_ocp_lock.bin";
    const MCU_ROM_NAME: &'static str = "mcu_rom.bin";
    const MCU_RUNTIME_NAME: &'static str = "mcu_runtime.bin";
    const USER_APP_ELF_NAME: &'static str = "user_app_elf.bin";
    const SOC_MANIFEST_NAME: &'static str = "soc_manifest.bin";
    const OWNER_SOC_MANIFEST_NAME: &'static str = "owner_soc_manifest.bin";
    const FLASH_IMAGE_NAME: &'static str = "flash_image.bin";
    const PLDM_FW_PKG_NAME: &'static str = "pldm_fw_pkg.bin";

    /// Reads the environment variable `CPTRA_FIRMWARE_BUNDLE`.
    ///
    /// returns `FirmwareBinaries` if `CPTRA_FIRMWARE_BUNDLE` points to a valid zip file.
    ///
    /// This function is safe to call multiple times. The returned `FirmwareBinaries` is cached
    /// after the first invocation to avoid multiple decompressions.
    pub fn from_env() -> Result<&'static Self> {
        // TODO: Consider falling back to building the firmware if CPTRA_FIRMWARE_BUNDLE is unset.
        let bundle_path = var("CPTRA_FIRMWARE_BUNDLE")
            .map_err(|_| anyhow::anyhow!("Set the environment variable CPTRA_FIRMWARE_BUNDLE"))?;

        static BINARIES: OnceLock<FirmwareBinaries> = OnceLock::new();
        let binaries = BINARIES.get_or_init(|| {
            Self::read_from_zip(&bundle_path.clone().into()).expect("failed to unzip archive")
        });

        Ok(binaries)
    }

    pub fn read_from_zip(path: &PathBuf) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let mut zip = zip::ZipArchive::new(file)?;
        let mut binaries = FirmwareBinaries::default();

        for i in 0..zip.len() {
            let mut file = zip.by_index(i)?;
            let name = file.name().to_string();
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;

            match name.as_str() {
                name if name.starts_with("rom-patch-tests/") => {
                    binaries.rom_patch_artifacts.push((name.to_string(), data));
                }
                Self::CALIPTRA_ROM_NAME => binaries.caliptra_rom = data,
                Self::CALIPTRA_FW_NAME => binaries.caliptra_fw = data,
                Self::CALIPTRA_FW_SVN7_NAME => binaries.caliptra_fw_svn7 = data,
                Self::CALIPTRA_FW_SVN128_NAME => binaries.caliptra_fw_svn128 = data,
                Self::CALIPTRA_FW_KEY2_NAME => binaries.caliptra_fw_key2 = data,
                Self::CALIPTRA_FW_OCP_LOCK_NAME => binaries.caliptra_fw_ocp_lock = data,
                Self::MCU_ROM_NAME => binaries.mcu_rom = data,
                Self::MCU_RUNTIME_NAME => binaries.mcu_runtime = data,
                Self::USER_APP_ELF_NAME => {
                    binaries.test_user_app_elfs.push((name.to_string(), data));
                }
                Self::SOC_MANIFEST_NAME => binaries.soc_manifest = data,
                name if name.contains("mcu-test-soc-manifest") => {
                    binaries.test_soc_manifests.push((name.to_string(), data));
                }
                name if name.contains("mcu-test-runtime") => {
                    binaries.test_runtimes.push((name.to_string(), data));
                }
                name if name.contains("mcu-test-rom") => {
                    binaries.test_roms.push((name.to_string(), data));
                }
                name if name == "network-rom.bin" || name.starts_with("network-rom-feature-") => {
                    binaries.network_roms.push((name.to_string(), data));
                }
                name if name.contains("cptra-test-rom") => {
                    binaries.caliptra_test_roms.push((name.to_string(), data));
                }
                name if name.contains("mcu-test-pldm-fw-pkg") => {
                    binaries.test_pldm_fw_pkgs.push((name.to_string(), data));
                }
                name if name.contains("mcu-test-user-app-elf") => {
                    binaries.test_user_app_elfs.push((name.to_string(), data));
                }
                name if name.contains("mcu-test-update-flash-image") => {
                    binaries
                        .test_update_flash_images
                        .push((name.to_string(), data));
                }
                name if name.contains("mcu-test-flash-image") => {
                    binaries.test_flash_images.push((name.to_string(), data));
                }
                name if name.starts_with("bare_metal/") => {
                    let stripped_name = name.strip_prefix("bare_metal/").unwrap();
                    let stripped_name = stripped_name
                        .strip_suffix(".bin")
                        .unwrap_or(stripped_name)
                        .to_string();
                    binaries.bare_metal_images.push((stripped_name, data));
                }
                _ => continue,
            }
        }

        Ok(binaries)
    }

    pub fn get_bare_metal(&self, name: &str) -> Result<Vec<u8>> {
        for (bin_name, data) in self.bare_metal_images.iter() {
            if bin_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "Bare-metal binary {name} not found in bundle"
        ))
    }

    pub fn vendor_pk_hash(&self) -> Option<[u8; 48]> {
        if let Ok((manifest, _)) = ImageManifest::ref_from_prefix(&self.caliptra_fw) {
            CaliptraBuilder::vendor_pk_hash(manifest).ok()
        } else {
            None
        }
    }

    /// Returns the owner public key hash from the Caliptra firmware bundle.
    pub fn owner_pk_hash(&self) -> Option<[u8; 48]> {
        if let Ok((manifest, _)) = ImageManifest::ref_from_prefix(&self.caliptra_fw) {
            CaliptraBuilder::owner_pk_hash(manifest).ok()
        } else {
            None
        }
    }

    /// Get the base user-app ELF archived with the firmware bundle, if present.
    /// The ELF carries the `.defmt` table needed to decode release-profile
    /// userspace log frames.
    pub fn user_app_elf(&self) -> Option<&[u8]> {
        self.test_user_app_elfs
            .iter()
            .find(|(name, _)| name.as_str() == Self::USER_APP_ELF_NAME)
            .map(|(_, data)| data.as_slice())
    }

    pub fn test_rom(&self, fwid: &FwId) -> Result<Vec<u8>> {
        let expected_name = format!("mcu-test-rom-{}-{}.bin", fwid.crate_name, fwid.bin_name);
        for (name, data) in self.test_roms.iter() {
            if &expected_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "FwId not found. File name: {expected_name}, FwId: {:?}",
            fwid
        ))
    }

    pub fn caliptra_test_rom(&self, fwid: &FwId) -> Result<Vec<u8>> {
        let expected_name = format!("cptra-test-rom-{}-{}.bin", fwid.crate_name, fwid.bin_name);
        println!("expected name: {expected_name}");
        for (name, data) in self.caliptra_test_roms.iter() {
            println!("checking: {name}");
            if &expected_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "FwId not found. File name: {expected_name}, FwId: {:?}",
            fwid
        ))
    }

    pub fn test_soc_manifest(&self, feature: &str) -> Result<Vec<u8>> {
        let expected_name = format!("mcu-test-soc-manifest-{}.bin", feature);
        for (name, data) in self.test_soc_manifests.iter() {
            if &expected_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "SoC Manifest not found. File name: {expected_name}, feature: {feature}"
        ))
    }

    pub fn test_runtime(&self, feature: &str) -> Result<Vec<u8>> {
        let expected_name = format!("mcu-test-runtime-{}.bin", feature);
        for (name, data) in self.test_runtimes.iter() {
            if &expected_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "Runtime not found. File name: {expected_name}, feature: {feature}"
        ))
    }

    pub fn test_pldm_fw_pkg(&self, feature: &str) -> Result<Vec<u8>> {
        let expected_name = format!("mcu-test-pldm-fw-pkg-{}.bin", feature);
        for (name, data) in self.test_pldm_fw_pkgs.iter() {
            if &expected_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "PLDM FW Package not found. File name: {expected_name}, feature: {feature}"
        ))
    }

    pub fn test_flash_image(&self, feature: &str) -> Result<Vec<u8>> {
        let expected_name = format!("mcu-test-flash-image-{}.bin", feature);
        for (name, data) in self.test_flash_images.iter() {
            if &expected_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "Flash image not found. File name: {expected_name}, feature: {feature}"
        ))
    }

    /// Get the update flash image (without partition table) for a test feature.
    /// This is used for PLDM update packages in firmware update tests.
    pub fn test_update_flash_image(&self, feature: &str) -> Result<Vec<u8>> {
        let expected_name = format!("mcu-test-update-flash-image-{}.bin", feature);
        for (name, data) in self.test_update_flash_images.iter() {
            if &expected_name == name {
                return Ok(data.clone());
            }
        }
        Err(anyhow::anyhow!(
            "Update flash image not found. File name: {expected_name}, feature: {feature}"
        ))
    }

    /// Get a feature-specific MCU ROM. Falls back to the generic MCU ROM
    /// if no feature-specific ROM was built.
    pub fn test_feature_rom(&self, feature: &str) -> Vec<u8> {
        let expected_name = format!("mcu-test-rom-feature-{}.bin", feature);
        for (name, data) in self.test_roms.iter() {
            if &expected_name == name {
                return data.clone();
            }
        }
        self.mcu_rom.clone()
    }

    pub fn has_test_feature_rom(&self, feature: &str) -> bool {
        let expected_name = format!("mcu-test-rom-feature-{}.bin", feature);
        self.test_roms
            .iter()
            .any(|(name, _)| name == &expected_name)
    }

    pub fn network_rom(&self, feature: Option<&str>) -> Result<Vec<u8>> {
        let expected_name = match feature {
            Some(feature) => format!("network-rom-feature-{feature}.bin"),
            None => "network-rom.bin".to_string(),
        };
        self.network_roms
            .iter()
            .find(|(name, _)| name == &expected_name)
            .map(|(_, data)| data.clone())
            .ok_or_else(|| anyhow::anyhow!("Network ROM not found. File name: {expected_name}"))
    }

    /// Get the user-app ELF for a specific test feature, if archived in the
    /// firmware bundle. The ELF carries the `.defmt` table needed to decode
    /// frames retrieved from the device via the debug-log command.
    pub fn test_user_app_elf(&self, feature: &str) -> Option<&[u8]> {
        let expected_name = format!("mcu-test-user-app-elf-{}.bin", feature);
        self.test_user_app_elfs
            .iter()
            .find(|(name, _)| name == &expected_name)
            .map(|(_, data)| data.as_slice())
    }
}

/// Prebuilt emulator binaries stored in a separate ZIP file (emulators.zip).
/// This is kept separate from FirmwareBinaries to avoid bloating the firmware bundle.
#[derive(Default)]
pub struct EmulatorBinaries {
    /// Prebuilt emulator binaries for each test feature: (feature_name, binary_data)
    pub emulators: Vec<(String, Vec<u8>)>,
}

impl EmulatorBinaries {
    /// Reads the environment variable `CPTRA_EMULATOR_BUNDLE`.
    ///
    /// Returns `EmulatorBinaries` if `CPTRA_EMULATOR_BUNDLE` points to a valid zip file.
    ///
    /// This function is safe to call multiple times. The returned `EmulatorBinaries` is cached
    /// after the first invocation to avoid multiple decompressions.
    pub fn from_env() -> Result<&'static Self> {
        let bundle_path = var("CPTRA_EMULATOR_BUNDLE")
            .map_err(|_| anyhow::anyhow!("Set the environment variable CPTRA_EMULATOR_BUNDLE"))?;

        static BINARIES: OnceLock<EmulatorBinaries> = OnceLock::new();
        let binaries = BINARIES.get_or_init(|| {
            Self::read_from_zip(&bundle_path.clone().into())
                .expect("failed to unzip emulator archive")
        });

        Ok(binaries)
    }

    pub fn read_from_zip(path: &PathBuf) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let mut zip = zip::ZipArchive::new(file)?;
        let mut binaries = EmulatorBinaries::default();

        for i in 0..zip.len() {
            let mut file = zip.by_index(i)?;
            let name = file.name().to_string();
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;

            if name == "emulator" {
                binaries.emulators.push((name, data));
            }
        }

        Ok(binaries)
    }

    /// Get the prebuilt emulator binary.
    pub fn emulator(&self) -> Result<Vec<u8>> {
        for (name, data) in self.emulators.iter() {
            if name == "emulator" {
                return Ok(data.clone());
            }
        }

        Err(anyhow::anyhow!("Emulator binary not found in bundle"))
    }
}

#[derive(Default)]
pub struct AllBuildArgs<'a> {
    pub output: Option<&'a str>,
    pub platform: Option<&'a str>,
    pub rom_features: Option<&'a str>,
    pub network_rom_features: Option<&'a str>,
    pub runtime_features: Option<&'a str>,
    pub separate_runtimes: bool,
    pub soc_images: Option<Vec<ImageCfg>>,
    pub owner_soc_images: Option<Vec<ImageCfg>>,
    pub mcu_cfgs: Option<Vec<ImageCfg>>,
    pub caliptra_firmware_network_filename: Option<&'a str>,
    pub soc_manifest_network_filename: Option<&'a str>,
    pub pldm_manifest: Option<&'a str>,
    pub vendor: Option<&'a str>,
    pub model: Option<&'a str>,
    pub profile: Option<&'a str>,
    pub shard_index: usize,
    pub total_shards: usize,
}

/// Build Caliptra ROM and firmware bundle, MCU ROM and runtime, and SoC manifest, and package them all together in a ZIP file.
pub fn all_build(args: AllBuildArgs) -> Result<()> {
    let AllBuildArgs {
        output,
        platform,
        rom_features,
        network_rom_features,
        runtime_features,
        separate_runtimes,
        soc_images,
        owner_soc_images: configured_owner_soc_images,
        mcu_cfgs,
        caliptra_firmware_network_filename,
        soc_manifest_network_filename,
        pldm_manifest,
        vendor,
        model,
        profile,
        shard_index,
        total_shards,
    } = args;

    // TODO: use temp files
    let platform = platform.unwrap_or("emulator");
    let rom_features = rom_features.unwrap_or_default();
    let mcu_rom = crate::rom_build(&CaliptraBuildArgs {
        platform: Some(platform),
        features: Some(rom_features),
        ..Default::default()
    })?;

    let test_roms: Result<Vec<(PathBuf, String)>> =
        maybe_into_par_iter(firmware::REGISTERED_FW.to_vec())
            .map(|fwid| {
                let target_dir = if cfg!(feature = "parallel-build") {
                    Some(
                        crate::target_dir()
                            .join(format!("target-rom-{}-{}", fwid.crate_name, fwid.bin_name)),
                    )
                } else {
                    None
                };
                let bin_path = PathBuf::from(crate::test_rom_build(&CaliptraBuildArgs {
                    platform: Some(platform),
                    fwid: Some(fwid),
                    target_dir,
                    ..Default::default()
                })?);

                let filename = format!("mcu-test-rom-{}-{}.bin", fwid.crate_name, fwid.bin_name);
                Ok((bin_path, filename))
            })
            .collect();
    let mut test_roms = test_roms?;

    let cptra_test_roms: Result<Vec<(PathBuf, String)>> =
        maybe_into_par_iter(firmware::CPTRA_REGISTERED_FW.to_vec())
            .map(|fwid| {
                let filename = format!("cptra-test-rom-{}-{}.bin", fwid.crate_name, fwid.bin_name);
                let target_dir = if cfg!(feature = "parallel-build") {
                    crate::target_dir().join(format!("target-cptra-rom-{}", filename))
                } else {
                    crate::target_dir()
                };
                let release_dir = target_dir.join(TARGET).join("release");

                std::fs::create_dir_all(&release_dir)?;
                let bin_path = release_dir.join(crate::revisioned_name(&filename)?);
                CaliptraBuilder::build_core_rom(*fwid, &bin_path)?;
                Ok((bin_path, filename))
            })
            .collect();
    test_roms.extend(cptra_test_roms?);

    // Auto-enable the `release` cargo feature when building with the `release`
    // profile, mirroring the same logic in `xtask runtime-build`.  This strips
    // kernel `debug!()`, romtime `println!()`, Console, DebugWriter, etc.
    let is_release = matches!(profile, Some("release"));

    let mut runtime_features = match runtime_features {
        Some(r) if !r.is_empty() => r.split(",").collect::<Vec<&str>>(),
        _ => {
            if separate_runtimes {
                if is_release {
                    crate::features::RELEASE_RUNTIME_TEST_FEATURES.to_vec()
                } else if platform == "fpga" {
                    let mut features = crate::features::FPGA_RUNTIME_TEST_FEATURES.to_vec();
                    if crate::hardware_revision()?
                        == caliptra_mcu_hw_revision::HardwareRevision::Latest
                    {
                        features
                            .extend_from_slice(crate::features::LATEST_FPGA_RUNTIME_TEST_FEATURES);
                    }
                    features
                } else {
                    crate::features::EMULATOR_RUNTIME_TEST_FEATURES.to_vec()
                }
            } else {
                vec![]
            }
        }
    };

    // Propagate hw-2-1 from rom_features to runtime builds so that
    // staging SRAM is enabled (required when ImageManifest > 16 KB).
    let propagate_hw_2_1 = rom_features.contains("hw-2-1");
    if propagate_hw_2_1 && !runtime_features.contains(&"hw-2-1") {
        runtime_features.push("hw-2-1");
    }

    let mut base_runtime_features = vec![];
    let mut separate_features = vec![];
    if separate_runtimes {
        // build a separate runtime for each feature flag, since they are used as tests
        if total_shards > 1 {
            separate_features = runtime_features
                .into_iter()
                .enumerate()
                .filter(|(idx, _)| idx % total_shards == shard_index)
                .map(|(_, feature)| feature)
                .collect();
        } else {
            separate_features = runtime_features;
        }
    } else {
        // build one runtime with all feature flags
        base_runtime_features = runtime_features;
    }

    if is_release && !base_runtime_features.contains(&"release") {
        base_runtime_features.push("release");
    }

    // Determine effective SoC images for base runtime features.
    // When the caller didn't supply --soc_image args, auto-create them for
    // features that need SoC images (e.g. attestation).
    let base_needs_soc = soc_images.is_none()
        && base_runtime_features
            .iter()
            .any(|f| FEATURES_REQUIRING_SOC_IMAGES.contains(f));
    let effective_soc_images = if soc_images.is_none() {
        if base_needs_soc {
            let attestation_feature = base_runtime_features.iter().find_map(|f| {
                if f.starts_with("test-mctp-spdm-attestation") {
                    Some(*f)
                } else {
                    None
                }
            });
            let (images, _paths) = if let Some(feature) = attestation_feature {
                create_attestation_soc_images(Some(feature))
            } else {
                create_default_soc_images()
            };
            Some(images)
        } else {
            None
        }
    } else {
        soc_images.clone()
    };

    let effective_vendor = vendor.unwrap_or("ChipsAlliance");
    let effective_model = model.unwrap_or("Caliptra-SS");
    pre_generate_attestation_manifest_config(
        effective_vendor,
        effective_model,
        effective_soc_images.as_deref().unwrap_or(&[]),
    )?;
    let base_user_app_config_fingerprint =
        generated_user_app_config_fingerprint(&crate::target_dir())?;

    let base_runtime_file = tempfile::NamedTempFile::new().unwrap();
    let base_runtime_path = base_runtime_file.path().to_str().unwrap();

    let base_runtime_features_str = if base_runtime_features.is_empty() {
        if propagate_hw_2_1 {
            Some("hw-2-1".to_string())
        } else {
            None
        }
    } else {
        Some(base_runtime_features.join(","))
    };

    // For FPGA devel builds with no explicit base-runtime features (i.e.
    // separate-runtimes mode where every test gets its own runtime), suppress
    // the crate's `default = ["all-features"]` because that would include
    // streaming-boot, flash-boot, firmware-update, etc. and overflow the
    // FPGA's 512 KB SRAM. Tests that need services such as SPDM should use an
    // explicit test feature so the corresponding separate runtime enables it.
    // Release builds (any platform) also suppress defaults: `all-features`
    // pulls in SPDM, streaming-boot, firmware-update, etc. on top of `release`
    // and overflows both the 512 KB FPGA and emulator release SRAM budgets.
    // Feature-specific release test runtimes below use `--no-default-features`
    // too, so `release` must not pull in unrelated services such as
    // firmware-update.
    let base_no_default = is_release || (platform == "fpga" && base_runtime_features.is_empty());
    let effective_features = base_runtime_features_str.as_deref();
    // Only test SoC images get a companion test owner image.
    let owner_soc_images = configured_owner_soc_images.clone().or_else(|| {
        base_needs_soc.then(|| {
            create_default_owner_soc_images(effective_soc_images.as_deref().unwrap_or(&[]))
        })
    });

    let mcu_runtime = &crate::runtime_build_with_apps(&CaliptraBuildArgs {
        features: effective_features,
        output_name: Some(base_runtime_path.to_string()),
        example_app: false,
        platform: Some(platform),
        profile,
        no_default_features: base_no_default,
        user_app_config_fingerprint: Some(base_user_app_config_fingerprint),
        concise_evidence_measurement_count: concise_evidence_measurement_count(
            effective_soc_images.as_deref().unwrap_or(&[]),
            owner_soc_images.as_deref().unwrap_or(&[]),
        ),
        ..Default::default()
    })?;
    let user_app_profile = profile.unwrap_or("devel");
    let user_app_elf_path = crate::target_dir()
        .join(TARGET)
        .join(user_app_profile)
        .join("user-app");
    let user_app_elf = std::fs::read(&user_app_elf_path)?;

    let mut bare_metal_paths = vec![];
    for package in crate::features::BARE_METAL_BINARIES {
        let path = crate::bare_metal_build(Some(platform), package)?;
        bare_metal_paths.push((package.to_string(), path));
    }

    let mcu_image_cfg = get_image_cfg_feature(&mcu_cfgs.clone().unwrap_or_default(), "none");
    let mut caliptra_builder = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
        fpga: platform == "fpga",
        mcu_firmware: Some(mcu_runtime.into()),
        soc_images: effective_soc_images.clone(),
        owner_soc_images: owner_soc_images.clone(),
        mcu_image_cfg: mcu_image_cfg.clone(),
        vendor: vendor.map(|s| s.to_string()),
        model: model.map(|s| s.to_string()),
        ..Default::default()
    });
    let caliptra_rom = caliptra_builder.get_caliptra_rom()?;
    let caliptra_fw = caliptra_builder.get_caliptra_fw()?;
    let vendor_pk_hash = caliptra_builder.get_vendor_pk_hash()?.to_string();
    println!("Vendor PK hash: {:x?}", vendor_pk_hash);
    // A standalone test can replace target/soc-manifest before the ZIP is written.
    // Keep this manifest private to the build, just like its runtime.
    let manifest_file = tempfile::NamedTempFile::new()?;
    let manifest_path = manifest_file
        .path()
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("SoC manifest path is not UTF-8"))?;
    let soc_manifest = caliptra_builder.get_soc_manifest(Some(manifest_path))?;
    let owner_auth_manifest = caliptra_builder.get_owner_auth_manifest(None)?;
    let owner_measurement_policy = caliptra_builder.get_owner_measurement_policy(None)?;

    let mut builder_svn7 = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
        fpga: platform == "fpga",
        svn: Some(7),
        ..Default::default()
    });
    let caliptra_fw_svn7 = builder_svn7.get_caliptra_fw()?;

    let mut builder_svn128 = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
        fpga: platform == "fpga",
        svn: Some(128),
        ..Default::default()
    });
    let caliptra_fw_svn128 = builder_svn128.get_caliptra_fw()?;
    let mut builder_key2 = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
        fpga: platform == "fpga",
        use_second_key: true,
        ..Default::default()
    });
    let caliptra_fw_key2 = builder_key2.get_caliptra_fw()?;

    let mut builder_ocp_lock = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
        fpga: platform == "fpga",
        ocp_lock: true,
        ..Default::default()
    });
    let caliptra_fw_ocp_lock = builder_ocp_lock.get_caliptra_fw()?;
    let flash_image = create_flash_image(FlashImageBuildArgs {
        caliptra_fw_path: Some(caliptra_fw.clone()),
        soc_manifest_path: Some(soc_manifest.clone()),
        owner_auth_manifest_path: Some(owner_auth_manifest.clone()),
        owner_measurement_policy_path: Some(owner_measurement_policy),
        owner_soc_images,
        mcu_runtime_path: Some(mcu_runtime.into()),
        mcu_image_cfg: mcu_image_cfg.clone(),
        caliptra_firmware_network_filename,
        soc_manifest_network_filename,
        soc_images_paths: effective_soc_images
            .clone()
            .unwrap_or_default()
            .iter()
            .map(|img| img.path.clone())
            .collect(),
        soc_images: effective_soc_images.clone(),
        is_flash_based_boot: false,
    })?;
    let pldm_manifest_decoded = match pldm_manifest {
        Some(path) => {
            let mut file = std::fs::File::open(path)?;
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;
            FirmwareManifest::decode_firmware_package(&path.to_string(), None)?
        }
        None => {
            let dev_uuid = get_device_uuid();
            let mut file = std::fs::File::open(flash_image.clone())?;
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;
            get_default_pldm_fw_manifest(&dev_uuid, &data)
        }
    };
    let pldm_fw_pkg = tempfile::NamedTempFile::new().unwrap();
    let pldm_fw_pkg_path = pldm_fw_pkg
        .path()
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("Invalid path"))?
        .to_string();
    pldm_manifest_decoded.generate_firmware_package(&pldm_fw_pkg_path)?;

    // Build feature-specific MCU ROMs so tests don't need to compile at runtime.
    // Only builds for features that the ROM crate supports; tests using other features
    // will fall back to the generic MCU ROM.
    // Include both runtime features (which may have matching ROM features) and
    // ROM-only test features that don't have a corresponding runtime feature.
    //
    // Preserve the base ROM binary: feature ROM builds reuse the same bundler
    // output path (`mcu-rom-<platform>.bin`) and rename it to the feature-specific
    // name, which would delete the base ROM that `mcu_rom` still references.
    let mcu_rom_preserved = tempfile::NamedTempFile::new()?;
    std::fs::copy(&mcu_rom, mcu_rom_preserved.path())?;
    let mcu_rom = mcu_rom_preserved.path().to_path_buf();

    let revision = crate::hardware_revision()?;
    let latest_rom_features = crate::features::latest_rom_only_test_features(revision, platform);
    let rom_features_to_build: Vec<&str> = separate_features
        .iter()
        .copied()
        .chain(crate::features::ROM_ONLY_TEST_FEATURES.iter().copied())
        .chain(latest_rom_features.iter().copied())
        .filter(|feature| crate::features::rom_test_features_supported(revision, feature))
        .collect();
    let feature_roms: Result<Vec<(PathBuf, String)>> = maybe_par_iter(&rom_features_to_build)
        .filter_map(|feature| {
            let target_dir = if cfg!(feature = "parallel-build") {
                Some(crate::target_dir().join(format!("target-feature-rom-{}", feature)))
            } else {
                None
            };
            match crate::rom_build(&CaliptraBuildArgs {
                platform: Some(platform),
                features: Some(feature),
                target_dir,
                ..Default::default()
            }) {
                Ok(rom_path) => {
                    let rom_name = format!("mcu-test-rom-feature-{}.bin", feature);
                    println!("Built feature ROM: {rom_path:?} -> {}", rom_name);
                    Some(Ok((rom_path, rom_name)))
                }
                Err(e) if latest_rom_features.contains(feature) => Some(Err(e)),
                Err(e) => {
                    println!(
                        "Skipping feature ROM for {}: {} (will use generic ROM)",
                        feature, e
                    );
                    None
                }
            }
        })
        .collect();
    test_roms.extend(feature_roms?);

    let test_runtimes: Result<Vec<FeatureTestResource>> = maybe_par_iter(&separate_features)
        .map(|feature| {
            let target_dir = if cfg!(feature = "parallel-build")
                || FEATURES_REQUIRING_SOC_IMAGES.contains(feature)
            {
                Some(crate::target_dir().join(format!("target-runtime-{}", feature)))
            } else {
                None
            };
            let feature_runtime_file = tempfile::NamedTempFile::new().unwrap();
            let feature_runtime_path = feature_runtime_file.path().to_str().unwrap().to_string();
            let include_example_app = FEATURES_WITH_EXAMPLE_APP.contains(feature);

            // Generate the descriptor files before compiling this runtime so
            // user-app build.rs embeds the same SoC image IDs that will be put
            // in the feature-specific SoC manifest below.
            let (feature_soc_images, feature_soc_images_paths) =
                if FEATURES_REQUIRING_SOC_IMAGES.contains(feature) && soc_images.is_none() {
                    let (images, paths) = if feature.starts_with("test-mctp-spdm-attestation") {
                        create_attestation_soc_images(Some(feature))
                    } else {
                        create_default_soc_images()
                    };
                    (Some(images), paths)
                } else {
                    (
                        soc_images.clone(),
                        soc_images
                            .clone()
                            .unwrap_or_default()
                            .iter()
                            .map(|img| img.path.clone())
                            .collect(),
                    )
                };
            let feature_owner_soc_images = if let Some(images) = &configured_owner_soc_images {
                Some(images.clone())
            } else if FEATURES_REQUIRING_SOC_IMAGES.contains(feature) {
                Some(create_default_owner_soc_images(
                    feature_soc_images.as_deref().unwrap_or(&[]),
                ))
            } else {
                None
            };
            let feature_image_load_list = feature_soc_images.clone().unwrap_or_default();
            let feature_measurement_count = concise_evidence_measurement_count(
                &feature_image_load_list,
                feature_owner_soc_images.as_deref().unwrap_or(&[]),
            );
            let generated_target_dir = target_dir.clone().unwrap_or_else(crate::target_dir);
            pre_generate_attestation_manifest_config_to_target_dir(
                &generated_target_dir,
                effective_vendor,
                effective_model,
                &feature_image_load_list,
            )?;
            let user_app_config_fingerprint =
                generated_user_app_config_fingerprint(&generated_target_dir)?;

            // When the matching ROM feature enables hw-2-1, combine it with
            // the separate runtime feature so the staging SRAM path is enabled.
            let needs_hw_2_1 = propagate_hw_2_1 || feature_requires_hw_2_1(feature);
            let mut combined_features = if needs_hw_2_1 && *feature != "hw-2-1" {
                format!("{},hw-2-1", feature)
            } else {
                feature.to_string()
            };

            if is_release && !combined_features.contains("release") {
                combined_features = format!("{},release", combined_features);
            }

            crate::runtime_build_with_apps(&CaliptraBuildArgs {
                features: Some(&combined_features),
                output_name: Some(feature_runtime_path),
                example_app: include_example_app,
                platform: Some(platform),
                profile,
                target_dir: target_dir.clone(),
                no_default_features: true,
                user_app_config_fingerprint: Some(user_app_config_fingerprint),
                concise_evidence_measurement_count: feature_measurement_count,
                ..Default::default()
            })?;

            // Capture the user-app ELF bytes for this feature so host-side
            // defmt decoders can read them out of the firmware bundle. Without
            // `parallel-build`, all features share `target/<TARGET>/<profile>/`
            // and overwrite each other, so we must read immediately.
            let user_app_profile = profile.unwrap_or("devel");
            let user_app_target_dir = target_dir.unwrap_or_else(crate::target_dir);
            let user_app_elf_path = user_app_target_dir
                .join(TARGET)
                .join(user_app_profile)
                .join("user-app");
            let user_app_elf = std::fs::read(&user_app_elf_path).ok();

            let mcu_image_cfg =
                get_image_cfg_feature(&mcu_cfgs.clone().unwrap_or_default(), feature).or_else(
                    || default_mcu_image_cfg_for_feature(feature, feature_runtime_file.path()),
                );

            let mut caliptra_builder = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
                fpga: platform == "fpga",
                caliptra_rom: Some(caliptra_rom.clone()),
                caliptra_firmware: Some(caliptra_fw.clone()),
                vendor_pk_hash: Some(vendor_pk_hash.clone()),
                mcu_firmware: Some(feature_runtime_file.path().to_path_buf()),
                soc_images: feature_soc_images.clone(),
                owner_soc_images: feature_owner_soc_images.clone(),
                mcu_image_cfg: mcu_image_cfg.clone(),
                vendor: vendor.map(|s| s.to_string()),
                model: model.map(|s| s.to_string()),
                ..Default::default()
            });
            let feature_soc_manifest_file = tempfile::NamedTempFile::new().unwrap();
            caliptra_builder.get_soc_manifest(feature_soc_manifest_file.path().to_str())?;
            let feature_owner_auth_manifest_file = if feature_owner_soc_images.is_some() {
                let file = tempfile::NamedTempFile::new().unwrap();
                let path = caliptra_builder.get_owner_auth_manifest(file.path().to_str())?;
                Some((file, path))
            } else {
                None
            };
            let feature_owner_auth_manifest_path = feature_owner_auth_manifest_file
                .as_ref()
                .map(|(_, path)| path.clone());

            let feature_owner_measurement_policy_file = if feature_owner_soc_images.is_some() {
                let file = tempfile::NamedTempFile::new().unwrap();
                let path = caliptra_builder.get_owner_measurement_policy(file.path().to_str())?;
                Some((file, path))
            } else {
                None
            };
            let feature_owner_measurement_policy_path = feature_owner_measurement_policy_file
                .as_ref()
                .map(|(_, path)| path.clone());

            // Flash-based boot features require partition table at offset 0
            let is_flash_based_boot = FEATURES_REQUIRING_FLASH_BOOT.contains(feature);

            // Clone paths for potential second use
            let feature_image_paths = feature_soc_images_paths;
            let feature_image_paths_clone = feature_image_paths.clone();

            let feature_flash_image = create_flash_image(FlashImageBuildArgs {
                caliptra_fw_path: Some(caliptra_fw.clone()),
                soc_manifest_path: Some(feature_soc_manifest_file.path().to_path_buf()),
                owner_auth_manifest_path: feature_owner_auth_manifest_path.clone(),
                owner_measurement_policy_path: feature_owner_measurement_policy_path.clone(),
                owner_soc_images: feature_owner_soc_images.clone(),
                mcu_runtime_path: Some(feature_runtime_file.path().to_path_buf()),
                mcu_image_cfg: mcu_image_cfg.clone(),
                caliptra_firmware_network_filename,
                soc_manifest_network_filename,
                soc_images_paths: feature_image_paths,
                soc_images: Some(feature_image_load_list.clone()),
                is_flash_based_boot,
            })?;

            // For firmware update tests, create a separate "update" flash image WITHOUT partition table
            // This is used for the PLDM update package (the downloaded firmware)
            let is_firmware_update_feature = *feature == "test-firmware-update-flash"
                || *feature == "test-firmware-update-streaming"
                || *feature == "test-streaming-boot-flash-write-back"
                || *feature == "test-firmware-activate"
                || *feature == "test-mctp-spdm-attestation-hitless"
                || *feature == "test-mctp-spdm-attestation-hitless-tcb"
                || *feature == "test-mctp-spdm-attestation-hitless-mixed";
            let mut feature_update_soc_manifest_file: Option<tempfile::NamedTempFile> = None;
            let feature_update_flash_image = if is_firmware_update_feature {
                if let Some(update_feature) = hitless_attestation_update_feature(feature) {
                    let update_target_dir =
                        crate::target_dir().join(format!("target-runtime-update-{}", feature));
                    let update_runtime_file = tempfile::NamedTempFile::new().unwrap();
                    let update_runtime_path =
                        update_runtime_file.path().to_str().unwrap().to_string();
                    let update_features = format!("{update_feature},hw-2-1");
                    // Ship a different SoC payload in the update package so the
                    // post-update evidence carries different component digests.
                    let (update_soc_images, update_soc_images_paths) =
                        create_attestation_soc_images_variant(Some(feature), true);
                    pre_generate_attestation_manifest_config_to_target_dir(
                        &update_target_dir,
                        effective_vendor,
                        effective_model,
                        &update_soc_images,
                    )?;
                    crate::runtime_build_with_apps(&CaliptraBuildArgs {
                        features: Some(&update_features),
                        output_name: Some(update_runtime_path),
                        example_app: FEATURES_WITH_EXAMPLE_APP.contains(&update_feature),
                        platform: Some(platform),
                        profile,
                        target_dir: Some(update_target_dir),
                        no_default_features: true,
                        concise_evidence_measurement_count: feature_measurement_count,
                        ..Default::default()
                    })?;

                    let mut update_builder = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
                        fpga: platform == "fpga",
                        caliptra_rom: Some(caliptra_rom.clone()),
                        caliptra_firmware: Some(caliptra_fw.clone()),
                        vendor_pk_hash: Some(vendor_pk_hash.clone()),
                        mcu_firmware: Some(update_runtime_file.path().to_path_buf()),
                        soc_images: Some(update_soc_images.clone()),
                        mcu_image_cfg: mcu_image_cfg.clone(),
                        vendor: vendor.map(|s| s.to_string()),
                        model: model.map(|s| s.to_string()),
                        ..Default::default()
                    });
                    let update_soc_manifest_file = tempfile::NamedTempFile::new().unwrap();
                    update_builder.get_soc_manifest(update_soc_manifest_file.path().to_str())?;
                    let update_flash = create_flash_image(FlashImageBuildArgs {
                        caliptra_fw_path: Some(caliptra_fw.clone()),
                        soc_manifest_path: Some(update_soc_manifest_file.path().to_path_buf()),
                        owner_auth_manifest_path: feature_owner_auth_manifest_path.clone(),
                        owner_measurement_policy_path: feature_owner_measurement_policy_path
                            .clone(),
                        owner_soc_images: feature_owner_soc_images.clone(),
                        mcu_runtime_path: Some(update_runtime_file.path().to_path_buf()),
                        mcu_image_cfg: mcu_image_cfg.clone(),
                        caliptra_firmware_network_filename,
                        soc_manifest_network_filename,
                        soc_images_paths: update_soc_images_paths,
                        soc_images: Some(update_soc_images),
                        is_flash_based_boot: false,
                    })?;
                    // Retain the manifest so `corim gen-refval --post-update`
                    // can derive post-update reference values from it.
                    feature_update_soc_manifest_file = Some(update_soc_manifest_file);
                    Some(update_flash)
                } else {
                    Some(create_flash_image(FlashImageBuildArgs {
                        caliptra_fw_path: Some(caliptra_fw.clone()),
                        soc_manifest_path: Some(feature_soc_manifest_file.path().to_path_buf()),
                        owner_auth_manifest_path: feature_owner_auth_manifest_path.clone(),
                        owner_measurement_policy_path: feature_owner_measurement_policy_path
                            .clone(),
                        owner_soc_images: feature_owner_soc_images.clone(),
                        mcu_runtime_path: Some(feature_runtime_file.path().to_path_buf()),
                        mcu_image_cfg: mcu_image_cfg.clone(),
                        caliptra_firmware_network_filename,
                        soc_manifest_network_filename,
                        soc_images_paths: feature_image_paths_clone,
                        soc_images: Some(feature_image_load_list.clone()),
                        is_flash_based_boot: false, // No partition table for update image
                    })?)
                }
            } else {
                None
            };

            // For PLDM package, use the update flash image (without partition table) if available
            let pldm_source_image = feature_update_flash_image
                .as_ref()
                .unwrap_or(&feature_flash_image);

            let feature_pldm_manifest = match pldm_manifest {
                Some(path) => {
                    let mut file = std::fs::File::open(path)?;
                    let mut data = Vec::new();
                    file.read_to_end(&mut data)?;
                    FirmwareManifest::decode_firmware_package(&path.to_string(), None)?
                }
                None => {
                    let dev_uuid = get_device_uuid();
                    let mut file = std::fs::File::open(pldm_source_image.clone())?;
                    let mut data = Vec::new();
                    file.read_to_end(&mut data)?;
                    get_default_pldm_fw_manifest(&dev_uuid, &data)
                }
            };
            let feature_pldm_fw_pkg = tempfile::NamedTempFile::new().unwrap();
            let pldm_fw_pkg_path = feature_pldm_fw_pkg
                .path()
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("Invalid path"))?
                .to_string();
            feature_pldm_manifest.generate_firmware_package(&pldm_fw_pkg_path)?;

            Ok(FeatureTestResource {
                feature: feature.to_string(),
                runtime_file: feature_runtime_file,
                soc_manifest_file: feature_soc_manifest_file,
                owner_auth_manifest_file: feature_owner_auth_manifest_file.map(|(file, _)| file),
                flash_image: feature_flash_image,
                pldm_fw_pkg: feature_pldm_fw_pkg,
                update_flash_image: feature_update_flash_image,
                update_soc_manifest_file: feature_update_soc_manifest_file,
                user_app_elf,
            })
        })
        .collect();
    let test_runtimes = test_runtimes?;

    let network_roms: Result<Vec<(PathBuf, String)>> = network_rom_features
        .unwrap_or_default()
        .split(',')
        .filter(|feature| !feature.is_empty())
        .enumerate()
        .filter(|(idx, _)| idx % total_shards == shard_index)
        .map(|(_, feature)| {
            let path = PathBuf::from(crate::network_rom_build(Some(feature))?);
            let name = format!("network-rom-feature-{feature}.bin");
            Ok((path, name))
        })
        .collect();
    let mut network_roms = network_roms?;
    if network_rom_features.is_some() && shard_index == 0 {
        network_roms.push((
            PathBuf::from(crate::network_rom_build(None)?),
            "network-rom.bin".to_string(),
        ));
    }

    let rom_patch_files = if !is_release
        && shard_index == 0
        && crate::hardware_revision()?.supports(caliptra_mcu_hw_revision::Capability::RomPatching)
    {
        crate::rom_patch_tests::build_rom_patch_test_artifacts(platform)?
    } else {
        Vec::new()
    };

    let default_name = match (is_release, total_shards > 1) {
        (true, true) => format!("all-fw-release-shard-{}.zip", shard_index),
        (true, false) => "all-fw-release.zip".to_string(),
        (false, true) => format!("all-fw-shard-{}.zip", shard_index),
        (false, false) => "all-fw.zip".to_string(),
    };
    let default_path = crate::target_dir().join(crate::revisioned_name(&default_name)?);
    let path = output.map(Path::new).unwrap_or(&default_path);
    println!("Creating ZIP file: {}", path.display());
    let file = std::fs::File::create(path)?;
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644)
        .last_modified_time(zip::DateTime::try_from(chrono::Local::now().naive_local())?);

    add_bytes_to_zip(
        crate::hardware_provenance()?.as_bytes(),
        "hardware-provenance.txt",
        &mut zip,
        options,
    )?;
    add_to_zip(
        &caliptra_rom,
        FirmwareBinaries::CALIPTRA_ROM_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &caliptra_fw,
        FirmwareBinaries::CALIPTRA_FW_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &caliptra_fw_svn7,
        FirmwareBinaries::CALIPTRA_FW_SVN7_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &caliptra_fw_svn128,
        FirmwareBinaries::CALIPTRA_FW_SVN128_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &caliptra_fw_key2,
        FirmwareBinaries::CALIPTRA_FW_KEY2_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &caliptra_fw_ocp_lock,
        FirmwareBinaries::CALIPTRA_FW_OCP_LOCK_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(&mcu_rom, FirmwareBinaries::MCU_ROM_NAME, &mut zip, options)?;
    add_to_zip(
        &PathBuf::from(mcu_runtime),
        FirmwareBinaries::MCU_RUNTIME_NAME,
        &mut zip,
        options,
    )?;
    add_bytes_to_zip(
        &user_app_elf,
        FirmwareBinaries::USER_APP_ELF_NAME,
        &mut zip,
        options,
    )?;
    for (package, path) in bare_metal_paths {
        let zip_name = format!("bare_metal/{}.bin", package);
        add_to_zip(&path, &zip_name, &mut zip, options)?;
    }
    add_to_zip(
        &soc_manifest,
        FirmwareBinaries::SOC_MANIFEST_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &owner_auth_manifest,
        FirmwareBinaries::OWNER_SOC_MANIFEST_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &flash_image,
        FirmwareBinaries::FLASH_IMAGE_NAME,
        &mut zip,
        options,
    )?;
    add_to_zip(
        &PathBuf::from(pldm_fw_pkg_path),
        FirmwareBinaries::PLDM_FW_PKG_NAME,
        &mut zip,
        options,
    )?;
    for (test_rom, name) in test_roms {
        add_to_zip(&test_rom, &name, &mut zip, options)?;
    }
    for (name, data) in rom_patch_files {
        add_bytes_to_zip(&data, &name, &mut zip, options)?;
    }

    for (network_rom, name) in network_roms {
        add_to_zip(&network_rom, &name, &mut zip, options)?;
    }

    for FeatureTestResource {
        feature,
        runtime_file: runtime,
        soc_manifest_file: soc_manifest,
        owner_auth_manifest_file: owner_auth_manifest,
        flash_image,
        pldm_fw_pkg,
        update_flash_image,
        update_soc_manifest_file: update_soc_manifest,
        user_app_elf,
    } in test_runtimes
    {
        let runtime_name = format!("mcu-test-runtime-{}.bin", feature);
        println!("Adding {} -> {}", runtime.path().display(), runtime_name);
        add_to_zip(
            &runtime.path().to_path_buf(),
            &runtime_name,
            &mut zip,
            options,
        )?;

        let soc_manifest_name = format!("mcu-test-soc-manifest-{}.bin", feature);
        println!(
            "Adding {} -> {}",
            soc_manifest.path().display(),
            soc_manifest_name
        );
        add_to_zip(
            &soc_manifest.path().to_path_buf(),
            &soc_manifest_name,
            &mut zip,
            options,
        )?;

        if let Some(owner_auth_manifest) = owner_auth_manifest.as_ref() {
            add_to_zip(
                &owner_auth_manifest.path().to_path_buf(),
                &format!("mcu-test-owner-soc-manifest-{}.bin", feature),
                &mut zip,
                options,
            )?;
            if update_soc_manifest.is_some() {
                // Hitless update flash images reuse the cold-boot Owner manifest.
                add_to_zip(
                    &owner_auth_manifest.path().to_path_buf(),
                    &format!("mcu-test-owner-soc-manifest-update-{}.bin", feature),
                    &mut zip,
                    options,
                )?;
            }
        }

        if let Some(update_soc_manifest) = update_soc_manifest.as_ref() {
            let update_soc_manifest_name = format!("mcu-test-soc-manifest-update-{}.bin", feature);
            println!(
                "Adding {} -> {}",
                update_soc_manifest.path().display(),
                update_soc_manifest_name
            );
            add_to_zip(
                &update_soc_manifest.path().to_path_buf(),
                &update_soc_manifest_name,
                &mut zip,
                options,
            )?;
        }

        if let Some(elf_bytes) = user_app_elf.as_ref() {
            let elf_name = format!("mcu-test-user-app-elf-{}.bin", feature);
            add_bytes_to_zip(elf_bytes, &elf_name, &mut zip, options)?;
        }

        println!(
            "Adding {} -> mcu-test-flash-image-{}.bin",
            flash_image.display(),
            feature
        );
        add_to_zip(
            &flash_image,
            &format!("mcu-test-flash-image-{}.bin", feature),
            &mut zip,
            options,
        )?;

        // Add update flash image (without partition table) for firmware update tests
        if let Some(update_flash) = update_flash_image {
            let update_flash_name = format!("mcu-test-update-flash-image-{}.bin", feature);
            println!("Adding {} -> {}", update_flash.display(), update_flash_name);
            add_to_zip(&update_flash, &update_flash_name, &mut zip, options)?;
        }

        let pldm_fw_pkg_name = format!("mcu-test-pldm-fw-pkg-{}.bin", feature);
        println!(
            "Adding {} -> {}",
            pldm_fw_pkg.path().display(),
            pldm_fw_pkg_name
        );
        add_to_zip(
            &pldm_fw_pkg.path().to_path_buf(),
            &pldm_fw_pkg_name,
            &mut zip,
            options,
        )?;
    }

    zip.finish()?;

    Ok(())
}

#[derive(Default)]
pub struct EmulatorBuildArgs<'a> {
    pub output: Option<&'a str>,
}

/// Build the emulator binary and package it in emulators.zip.
pub fn emulator_build(args: EmulatorBuildArgs) -> Result<()> {
    let EmulatorBuildArgs { output } = args;

    // Build the emulator (no features needed anymore)
    let emulator_path = build_emulator_with_feature("")?
        .ok_or_else(|| anyhow::anyhow!("Failed to build emulator"))?;

    let default_path = crate::target_dir().join(crate::revisioned_name("emulators.zip")?);
    let path = output.map(Path::new).unwrap_or(&default_path);
    println!("Creating emulator ZIP file: {}", path.display());
    let file = std::fs::File::create(path)?;
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o755) // Make emulator executable
        .last_modified_time(zip::DateTime::try_from(chrono::Local::now().naive_local())?);

    println!("Adding {} -> emulator", emulator_path.display());
    add_bytes_to_zip(
        crate::hardware_provenance()?.as_bytes(),
        "hardware-provenance.txt",
        &mut zip,
        options,
    )?;
    add_to_zip(&emulator_path, "emulator", &mut zip, options)?;

    zip.finish()?;
    println!("Emulator build complete: {}", path.display());

    Ok(())
}

fn get_image_cfg_feature(image_cfg: &[ImageCfg], feature: &str) -> Option<ImageCfg> {
    for img in image_cfg {
        if img.feature == feature {
            return Some(img.clone());
        }
    }
    if hitless_attestation_update_feature(feature).is_some() {
        return Some(default_hitless_attestation_mcu_cfg(feature));
    }
    None
}

fn feature_requires_hw_2_1(feature: &str) -> bool {
    FEATURES_REQUIRING_HW_2_1_RUNTIME.contains(&feature)
}

fn default_mcu_image_cfg_for_feature(feature: &str, runtime_path: &Path) -> Option<ImageCfg> {
    if feature != "test-firmware-update-flash" {
        return None;
    }

    Some(ImageCfg {
        path: runtime_path.to_path_buf(),
        load_addr: MCI_BASE_AXI_ADDRESS + MCU_SRAM_OFFSET,
        staging_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET + (512 * 1024),
        image_id: MCU_RT_IDENTIFIER,
        component_id: MCU_RT_IDENTIFIER,
        exec_bit: 2,
        feature: feature.to_string(),
        ..Default::default()
    })
}

fn default_hitless_attestation_mcu_cfg(feature: &str) -> ImageCfg {
    ImageCfg {
        path: "mcu".into(),
        load_addr: MCI_BASE_AXI_ADDRESS + MCU_SRAM_OFFSET,
        staging_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET + (512 * 1024),
        image_id: MCU_RT_IDENTIFIER,
        component_id: MCU_RT_IDENTIFIER,
        exec_bit: 2,
        feature: feature.to_string(),
        ..Default::default()
    }
}

fn add_to_zip(
    input_file: &PathBuf,
    name: &str,
    zip: &mut ZipWriter<std::fs::File>,
    options: FileOptions<'_, ()>,
) -> Result<()> {
    let data = std::fs::read(input_file)?;
    println!("Adding {}: {} bytes", name, data.len());
    zip.start_file(name, options)?;
    zip.write_all(&data)?;
    Ok(())
}

fn add_bytes_to_zip(
    data: &[u8],
    name: &str,
    zip: &mut ZipWriter<std::fs::File>,
    options: FileOptions<'_, ()>,
) -> Result<()> {
    println!("Adding {}: {} bytes", name, data.len());
    zip.start_file(name, options)?;
    zip.write_all(data)?;
    Ok(())
}

struct FlashImageBuildArgs<'a> {
    caliptra_fw_path: Option<PathBuf>,
    soc_manifest_path: Option<PathBuf>,
    owner_auth_manifest_path: Option<PathBuf>,
    owner_measurement_policy_path: Option<PathBuf>,
    owner_soc_images: Option<Vec<ImageCfg>>,
    mcu_runtime_path: Option<PathBuf>,
    mcu_image_cfg: Option<ImageCfg>,
    caliptra_firmware_network_filename: Option<&'a str>,
    soc_manifest_network_filename: Option<&'a str>,
    soc_images_paths: Vec<PathBuf>,
    soc_images: Option<Vec<ImageCfg>>,
    is_flash_based_boot: bool,
}

fn create_flash_image(args: FlashImageBuildArgs<'_>) -> Result<PathBuf> {
    let FlashImageBuildArgs {
        caliptra_fw_path,
        soc_manifest_path,
        owner_auth_manifest_path,
        owner_measurement_policy_path,
        owner_soc_images,
        mcu_runtime_path,
        mcu_image_cfg,
        caliptra_firmware_network_filename,
        soc_manifest_network_filename,
        soc_images_paths,
        soc_images,
        is_flash_based_boot,
    } = args;

    let flash_image_path = tempfile::NamedTempFile::new()
        .expect("Failed to create flash image file")
        .path()
        .to_path_buf();

    // For flash-based boot, we need to:
    // 1. Write flash content at the partition offset (not 0)
    // 2. Write a valid partition table at offset 0
    let flash_offset = if is_flash_based_boot {
        IMAGE_A_PARTITION.offset
    } else {
        0
    };

    crate::flash_image::flash_image_create(&CaliptraBuildArgs {
        caliptra_firmware: caliptra_fw_path,
        caliptra_firmware_network_filename: caliptra_firmware_network_filename.map(str::to_string),
        soc_manifest: soc_manifest_path,
        soc_manifest_network_filename: soc_manifest_network_filename.map(str::to_string),
        owner_auth_manifest: owner_auth_manifest_path,
        owner_measurement_policy: owner_measurement_policy_path,
        owner_soc_images,
        mcu_firmware: mcu_runtime_path,
        mcu_image_cfg,
        soc_image_paths: Some(
            soc_images_paths
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect(),
        ),
        soc_images,
        offset: flash_offset,
        output_path: Some(flash_image_path.to_string_lossy().to_string()),
        ..Default::default()
    })?;

    // For flash-based boot, write a valid partition table at offset 0
    if is_flash_based_boot {
        let mut partition_table = PartitionTable {
            active_partition: PartitionId::A as u32,
            partition_a_status: PartitionStatus::Valid as u16,
            partition_b_status: PartitionStatus::Invalid as u16,
            rollback_enable: RollbackEnable::Enabled as u32,
            ..Default::default()
        };
        let checksum_calculator = StandAloneChecksumCalculator::new();
        partition_table.populate_checksum(&checksum_calculator);

        crate::flash_image::write_partition_table(
            &partition_table,
            0,
            flash_image_path.to_str().unwrap(),
        )?;
    }

    Ok(flash_image_path)
}

// Helper function to retrieve a default sample PLDM firmware manifest, if one is not provided
// Identifier and classification should match the device's component image information
fn get_default_pldm_fw_manifest(dev_uuid: &[u8], image: &[u8]) -> FirmwareManifest {
    FirmwareManifest {
        package_header_information: PackageHeaderInformation {
            package_header_identifier: uuid::Uuid::parse_str("7B291C996DB64208801B02026E463C78")
                .unwrap(),
            package_header_format_revision: 1,
            package_release_date_time: Utc.with_ymd_and_hms(2025, 3, 1, 0, 0, 0).unwrap(),
            package_version_string_type: StringType::Utf8,
            package_version_string: Some("0.0.0-release".to_string()),
            package_header_size: 0, // This will be computed during encoding
        },

        firmware_device_id_records: vec![FirmwareDeviceIdRecord {
            firmware_device_package_data: None,
            device_update_option_flags: 0x0,
            component_image_set_version_string_type: StringType::Utf8,
            component_image_set_version_string: Some("1.2.0".to_string()),
            applicable_components: Some(vec![0]),
            // The descriptor should match the device's ID record found in runtime/apps/pldm/pldm-lib/src/config.rs
            initial_descriptor: Descriptor {
                descriptor_type: DescriptorType::Uuid,
                descriptor_data: dev_uuid.to_vec(),
            },
            additional_descriptors: None,
            reference_manifest_data: None,
        }],
        downstream_device_id_records: None,
        component_image_information: vec![ComponentImageInformation {
            // Classification and identifier should match the device's component image information found in runtime/apps/pldm/pldm-lib/src/config.rs
            classification: 0x000A, // Firmware
            identifier: 0xffff,

            // Comparison stamp should be greater than the device's comparison stamp
            comparison_stamp: Some(0xffffffff),
            options: 0x0,
            requested_activation_method: 0x0002,
            version_string_type: StringType::Utf8,
            version_string: Some("soc-fw-1.2".to_string()),

            size: image.len() as u32,
            image_data: Some(image.to_vec()),
            ..Default::default()
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_runtimes_are_named_cargo_features() {
        for (contents, runtime_features) in [
            (
                include_str!("../../platforms/emulator/runtime/Cargo.toml"),
                crate::features::EMULATOR_RUNTIME_TEST_FEATURES,
            ),
            (
                include_str!("../../platforms/emulator/runtime/Cargo.toml"),
                crate::features::RELEASE_RUNTIME_TEST_FEATURES,
            ),
            (
                include_str!("../../platforms/fpga/runtime/Cargo.toml"),
                crate::features::FPGA_RUNTIME_TEST_FEATURES,
            ),
        ] {
            let manifest: toml::Value = toml::from_str(contents).unwrap();
            let features = manifest["features"].as_table().unwrap();
            for feature in runtime_features {
                assert!(
                    features.contains_key(*feature),
                    "runtime registration must name a Cargo feature: {feature}"
                );
            }
        }
    }

    #[test]
    fn reads_prepared_rom_patch_inputs_without_losing_case_metadata() {
        let bundle = tempfile::NamedTempFile::new().unwrap();
        let mut zip = ZipWriter::new(std::fs::File::create(bundle.path()).unwrap());
        let options = SimpleFileOptions::default();
        let patch = crate::RomPatch {
            blob: vec![0xa1, 1, 0, 0],
            redirects: vec![],
            helpers: vec![],
            patch_funcs_size: 8,
            patch_funcs_padding: 0,
            patch_funcs_capacity: 4024,
        };
        for (name, data) in [
            ("rom-patch-tests/platform.txt", b"emulator".to_vec()),
            ("rom-patch-tests/baseline-/rom.bin", vec![1, 2, 3, 4]),
            (
                "rom-patch-tests/demo-/patch.json",
                serde_json::to_vec(&patch).unwrap(),
            ),
            (
                "rom-patch-tests/refusals/refusal.txt",
                b"refused: incompatible".to_vec(),
            ),
        ] {
            zip.start_file(name, options).unwrap();
            zip.write_all(&data).unwrap();
        }
        zip.finish().unwrap();
        let binaries = FirmwareBinaries::read_from_zip(&bundle.path().to_path_buf()).unwrap();
        assert_eq!(
            binaries.rom_patch_artifact("baseline-/rom.bin").unwrap(),
            [1, 2, 3, 4]
        );
        let loaded = binaries.rom_patch_test_case("demo-").unwrap();
        assert_eq!(loaded.blob, patch.blob);
        assert_eq!(loaded.patch_funcs_capacity, patch.patch_funcs_capacity);
        assert_eq!(
            binaries.rom_patch_artifact("refusals/refusal.txt").unwrap(),
            b"refused: incompatible"
        );
        assert!(binaries
            .rom_patch_artifact("missing/patch.bin")
            .unwrap_err()
            .to_string()
            .contains("rebuild all-fw.zip"));
        assert!(binaries.rom_patch_test_case("missing").is_err());
    }

    #[test]
    fn attestation_soc_image_ids_use_distinct_vendor_namespace() {
        let (base_images, _) = create_default_soc_images();
        let (attestation_images, _) =
            create_attestation_soc_images(Some("test-mctp-spdm-attestation-mixed"));
        let owner_images = create_default_owner_soc_images(&attestation_images);

        let mut image_ids = base_images
            .iter()
            .chain(attestation_images.iter())
            .map(|image| image.image_id)
            .collect::<Vec<_>>();
        image_ids.sort_unstable();
        image_ids.dedup();

        assert_eq!(
            image_ids.len(),
            base_images.len() + attestation_images.len()
        );
        assert!(attestation_images
            .iter()
            .all(|image| (0x1000..0x1_0000).contains(&image.image_id)));
        assert!(owner_images.iter().all(|image| image.image_id >= 0x1_0000));
    }
}

// Helper function to retrieve the device UUID
fn get_device_uuid() -> [u8; 16] {
    // This an arbitrary UUID that should match the one used in the device's ID record
    [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10,
    ]
}

#[cfg(test)]
mod network_rom_tests {
    use super::*;

    #[test]
    fn reads_network_roms_from_bundle() {
        let bundle = tempfile::NamedTempFile::new().unwrap();
        let file = std::fs::File::create(bundle.path()).unwrap();
        let mut zip = ZipWriter::new(file);
        let options = SimpleFileOptions::default();
        zip.start_file("network-rom.bin", options).unwrap();
        zip.write_all(&[1, 2, 3]).unwrap();
        zip.start_file("network-rom-feature-test-network-boot-ipv6.bin", options)
            .unwrap();
        zip.write_all(&[4, 5, 6]).unwrap();
        zip.finish().unwrap();

        let binaries = FirmwareBinaries::read_from_zip(&bundle.path().to_path_buf()).unwrap();

        assert_eq!(binaries.network_rom(None).unwrap(), [1, 2, 3]);
        assert_eq!(
            binaries
                .network_rom(Some("test-network-boot-ipv6"))
                .unwrap(),
            [4, 5, 6]
        );
    }

    #[test]
    fn reports_missing_network_rom_variant() {
        let binaries = FirmwareBinaries::default();

        assert!(binaries.network_rom(Some("missing")).is_err());
    }
}
