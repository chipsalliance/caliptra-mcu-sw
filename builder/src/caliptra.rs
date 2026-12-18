// Licensed under the Apache-2.0 license

//! Wrappers around the Caliptra builder library to make it easier to build
//! the ROM, firwmare, and SoC manifest.

use crate::offline_signing::{create_signing_request, SigningRequestJson};
use crate::target_dir;
use crate::utils::write_if_changed;
use anyhow::{bail, Context, Result};
use caliptra_auth_man_gen::{
    AuthManifestGenerator, AuthManifestGeneratorConfig, AuthManifestGeneratorKeyConfig,
    OwnerAuthManifestGeneratorConfig,
};
use caliptra_auth_man_types::{
    Addr64, AuthManifestFlags, AuthManifestImageMetadata, AuthManifestPrivKeysConfig,
    AuthManifestPubKeysConfig, AuthorizationManifest, ImageMetadataFlags,
    OwnerAuthorizationManifest,
};
use caliptra_image_crypto::RustCrypto as Crypto;
use caliptra_image_fake_keys::*;
use caliptra_image_gen::{
    from_hw_format, ImageGenerator, ImageGeneratorConfig, ImageGeneratorCrypto,
    ImageGeneratorExecutable, ImageGeneratorOwnerConfig,
};
use caliptra_image_types::{
    FwVerificationPqcKeyType, ImageBundle, ImageManifest, ImageRevision, IMAGE_MANIFEST_BYTE_SIZE,
};
pub use caliptra_mcu_flash_image::MCU_RT_IDENTIFIER;
use caliptra_mcu_flash_image::{OWNER_MEASUREMENT_POLICY_IDENTIFIER, O_AUTH_KEY_ID, V_AUTH_KEY_ID};
use hex::ToHex;
use std::{
    collections::HashSet,
    num::ParseIntError,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};
use zerocopy::{transmute, FromBytes, IntoBytes};

const DEFAULT_PQC_KEY_TYPE: FwVerificationPqcKeyType = FwVerificationPqcKeyType::LMS;

/// The largest MCU runtime image the default FPGA configuration stages.
const FPGA_MAX_MCU_FW_SIZE: u64 = 0x3EC00;

/// The default FPGA MCU staging address: the end of the external staging SRAM window, less
/// `FPGA_MAX_MCU_FW_SIZE`. The window excludes the ROM patch blob at the end of the SRAM, so a
/// staged image cannot overwrite it.
const FPGA_MCU_STAGING_ADDR: u64 = {
    let map = &caliptra_mcu_config_fpga::FPGA_MEMORY_MAP;
    let start = map.staging_sram_offset as u64;
    let end = start + map.staging_sram_size as u64;
    assert!(end - start >= FPGA_MAX_MCU_FW_SIZE);
    end - FPGA_MAX_MCU_FW_SIZE
};

/// Maximum valid MCU Runtime SVN encoded in the MCU Runtime IME `flags[23:16]`.
pub const MAX_MCU_RUNTIME_SVN: u32 = 128;
const MCU_RUNTIME_SVN_SHIFT: u32 = 16;
const MCU_RUNTIME_SVN_MASK: u32 = 0xFF;

/// Extracts the MCU Runtime SVN encoded in `ImageMetadataFlags` bits `[23:16]`.
pub const fn mcu_runtime_svn_from_flags(flags: u32) -> u32 {
    (flags >> MCU_RUNTIME_SVN_SHIFT) & MCU_RUNTIME_SVN_MASK
}

/// Default SHA-384 test vendor authorization-key digest, derived from
/// label "caliptra-mcu-test-vendor-authorization-keys".
/// The original SoC Manifest authorizes this vendor key under Vendor+Owner
/// authority.
/// Explicit command-key digest configuration overrides this default.
pub const VENDOR_AUTH_KEY_ANCHOR: [u8; 48] = [
    0xa2, 0x68, 0x7c, 0xf2, 0x45, 0x99, 0xb8, 0xf0, 0xf8, 0x26, 0x81, 0xd9, 0xbf, 0x6d, 0x77, 0xac,
    0x22, 0x47, 0x09, 0x4d, 0x1e, 0x9a, 0x2d, 0x81, 0x41, 0x55, 0x5f, 0xc6, 0x0d, 0x05, 0xc3, 0x0a,
    0x9f, 0xbd, 0x23, 0x46, 0x18, 0x09, 0xbf, 0xa5, 0x7d, 0xc7, 0x28, 0xd7, 0xbc, 0xc1, 0x7d, 0xea,
];

/// Default SHA-384 test Owner authorization-key digest.
/// An explicit owner key image or command-key digest overrides this default.
pub const OWNER_AUTH_KEY_ANCHOR: [u8; 48] = [
    0x29, 0x04, 0x41, 0x6e, 0xf2, 0x71, 0x31, 0x40, 0xd4, 0xa2, 0x21, 0x14, 0x48, 0xa3, 0xa8, 0x42,
    0x73, 0x7b, 0xf1, 0x8c, 0x6f, 0x84, 0x3f, 0x56, 0x5b, 0x5c, 0xe5, 0x35, 0xea, 0x69, 0xef, 0x2a,
    0x8c, 0xc1, 0x14, 0xb1, 0xbe, 0xb2, 0xe6, 0x5f, 0x5f, 0x0f, 0x35, 0x4b, 0x30, 0x9b, 0xed, 0x17,
];

/// A wrapper for raw firmware bytes that implements ImageGeneratorExecutable.
/// Used to re-sign existing FW bundles without recompiling.
struct RawExecutable {
    version: u32,
    rev: ImageRevision,
    load_addr: u32,
    entry_point: u32,
    content: Vec<u8>,
}

impl ImageGeneratorExecutable for RawExecutable {
    fn version(&self) -> u32 {
        self.version
    }
    fn rev(&self) -> &ImageRevision {
        &self.rev
    }
    fn load_addr(&self) -> u32 {
        self.load_addr
    }
    fn entry_point(&self) -> u32 {
        self.entry_point
    }
    fn content(&self) -> &Vec<u8> {
        &self.content
    }
    fn size(&self) -> u32 {
        self.content.len() as u32
    }
}

/// Configuration for owner keys used in auth manifest (SoC manifest) signing.
/// This parallels `ImageGeneratorOwnerConfig` but uses the auth manifest key types.
#[derive(Clone)]
pub struct AuthManifestOwnerConfig {
    pub pub_keys: AuthManifestPubKeysConfig,
    pub priv_keys: Option<AuthManifestPrivKeysConfig>,
}

/// Paths to public key files used for generating unsigned authorization manifests.
#[derive(Default, Clone, Debug)]
pub struct AuthManifestPubKeysPaths<'a> {
    pub vendor_fw_ecc_pub_key: Option<&'a Path>,
    pub vendor_fw_lms_pub_key: Option<&'a Path>,
    pub vendor_fw_mldsa_pub_key: Option<&'a Path>,
    pub vendor_man_ecc_pub_key: Option<&'a Path>,
    pub vendor_man_lms_pub_key: Option<&'a Path>,
    pub vendor_man_mldsa_pub_key: Option<&'a Path>,
    pub owner_fw_ecc_pub_key: Option<&'a Path>,
    pub owner_fw_lms_pub_key: Option<&'a Path>,
    pub owner_fw_mldsa_pub_key: Option<&'a Path>,
    pub owner_man_ecc_pub_key: Option<&'a Path>,
    pub owner_man_lms_pub_key: Option<&'a Path>,
    pub owner_man_mldsa_pub_key: Option<&'a Path>,
    /// Optional PQC key type for the manifest (defaults to LMS if not specified).
    pub pqc_key_type: Option<FwVerificationPqcKeyType>,
}

#[derive(Clone)]
pub struct CaliptraBuilder {
    fpga: bool,
    ocp_lock: bool,
    caliptra_rom: Option<PathBuf>,
    caliptra_firmware: Option<PathBuf>,
    soc_manifest: Option<PathBuf>,
    owner_auth_manifest: Option<PathBuf>,
    owner_measurement_policy: Option<PathBuf>,
    vendor_pk_hash: Option<String>,
    owner_pk_hash: Option<String>,
    mcu_firmware: Option<PathBuf>,
    soc_images: Option<Vec<ImageCfg>>,
    owner_soc_images: Option<Vec<ImageCfg>>,
    mcu_image_cfg: Option<ImageCfg>,
    soc_manifest_svn: Option<u32>,
    mcu_runtime_svn: Option<u32>,
    owner_manifest_svn: Option<u32>,
    target_dir: Option<PathBuf>,
    vendor: String,
    model: String,
    /// Optional custom owner configuration for re-signing FW bundles.
    /// If provided, the FW bundle will be re-signed with these owner keys.
    owner_config: Option<ImageGeneratorOwnerConfig>,
    /// Optional custom owner configuration for re-signing auth manifests (SoC manifest).
    /// If provided, the auth manifest will be signed with these owner keys.
    auth_manifest_owner_config: Option<AuthManifestOwnerConfig>,
    svn: Option<u16>,
    pqc_key_type: FwVerificationPqcKeyType,
    use_second_key: bool,
    command_auth_vendor_owner_digest: Option<[u8; 48]>,
    command_auth_owner_digest: Option<[u8; 48]>,
}

impl CaliptraBuilder {
    #[allow(clippy::too_many_arguments)]
    pub fn new(args: &crate::CaliptraBuildArgs) -> Self {
        Self {
            fpga: args.fpga,
            ocp_lock: args.ocp_lock,
            caliptra_rom: args.caliptra_rom.clone(),
            caliptra_firmware: args.caliptra_firmware.clone(),
            soc_manifest: args.soc_manifest.clone(),
            owner_auth_manifest: args.owner_auth_manifest.clone(),
            owner_measurement_policy: args.owner_measurement_policy.clone(),
            vendor_pk_hash: args.vendor_pk_hash.clone(),
            owner_pk_hash: None,
            mcu_firmware: args.mcu_firmware.clone(),
            soc_images: args.soc_images.clone(),
            owner_soc_images: args.owner_soc_images.clone(),
            mcu_image_cfg: args.mcu_image_cfg.clone(),
            soc_manifest_svn: args.soc_manifest_svn,
            mcu_runtime_svn: args.mcu_runtime_svn,
            owner_manifest_svn: args.owner_manifest_svn,
            target_dir: args.target_dir.clone(),
            vendor: args
                .vendor
                .clone()
                .unwrap_or_else(|| "ChipsAlliance".to_string()),
            model: args
                .model
                .clone()
                .unwrap_or_else(|| "Caliptra-SS".to_string()),
            owner_config: None,
            auth_manifest_owner_config: None,
            svn: args.svn,
            pqc_key_type: args.pqc_key_type.unwrap_or(DEFAULT_PQC_KEY_TYPE),
            use_second_key: args.use_second_key,
            command_auth_vendor_owner_digest: None,
            command_auth_owner_digest: None,
        }
    }

    pub fn from_args(args: &crate::CaliptraBuildArgs) -> Self {
        Self::new(args)
    }

    pub fn with_target_dir(mut self, target_dir: impl Into<PathBuf>) -> Self {
        self.target_dir = Some(target_dir.into());
        self
    }

    fn target_dir(&self) -> PathBuf {
        self.target_dir.clone().unwrap_or_else(crate::target_dir)
    }

    /// Sets a custom owner configuration for re-signing the FW bundle.
    /// When set, the FW bundle will be re-signed with the specified owner keys.
    pub fn with_owner_config(mut self, owner_config: ImageGeneratorOwnerConfig) -> Self {
        self.owner_config = Some(owner_config);
        self
    }

    /// Sets a custom owner configuration for signing the auth manifest (SoC manifest).
    /// When set, the auth manifest will be signed with the specified owner keys.
    pub fn with_auth_manifest_owner_config(
        mut self,
        auth_manifest_owner_config: AuthManifestOwnerConfig,
    ) -> Self {
        self.auth_manifest_owner_config = Some(auth_manifest_owner_config);
        self
    }

    /// Configure the existing auth-key IME digests before generating signed manifests.
    pub fn with_command_auth_key_digests(
        mut self,
        vendor_owner: Option<[u8; 48]>,
        owner: Option<[u8; 48]>,
    ) -> Result<Self> {
        if self.soc_manifest.is_some() && vendor_owner != self.command_auth_vendor_owner_digest {
            bail!("Cannot change command-key metadata in an existing original SoC Manifest");
        }
        if self.owner_auth_manifest.is_some() && owner != self.command_auth_owner_digest {
            bail!("Cannot change command-key metadata in an existing Owner SoC Manifest");
        }
        self.command_auth_vendor_owner_digest = vendor_owner;
        self.command_auth_owner_digest = owner;
        Ok(self)
    }

    /// Returns the owner public key hash if available.
    pub fn get_owner_pk_hash(&self) -> Option<&str> {
        self.owner_pk_hash.as_deref()
    }

    pub fn get_caliptra_rom(&self) -> Result<PathBuf> {
        if let Some(caliptra_rom) = &self.caliptra_rom {
            if !caliptra_rom.exists() {
                bail!("Caliptra ROM file not found: {:?}", caliptra_rom);
            }
            Ok(caliptra_rom.clone())
        } else {
            Self::compile_caliptra_rom_cached(self.fpga)
        }
    }

    pub fn get_caliptra_fw(&mut self) -> Result<PathBuf> {
        // First, get the base FW bundle (cached/prebuilt or compiled)
        let base_bundle_path = if let Some(caliptra_firmware) = self.caliptra_firmware.as_ref() {
            if !caliptra_firmware.exists() {
                bail!("Caliptra runtime bundle not found: {:?}", caliptra_firmware);
            }
            caliptra_firmware.clone()
        } else {
            let (path, vendor_pk_hash) = Self::compile_caliptra_fw_cached(
                self.fpga,
                self.ocp_lock,
                self.svn,
                self.pqc_key_type,
                self.use_second_key,
            )?;
            self.vendor_pk_hash = Some(vendor_pk_hash);
            self.caliptra_firmware = Some(path.clone());
            path
        };

        if self.owner_config.is_none() {
            Self::validate_fw_pqc_key_type(&std::fs::read(&base_bundle_path)?, self.pqc_key_type)?;
        }

        // If we have a custom owner_config, re-sign the bundle
        if let Some(owner_config) = self.owner_config.take() {
            let existing_bundle = std::fs::read(&base_bundle_path)?;
            let (new_bundle, vendor_hash, owner_hash) = Self::resign_fw_bundle(
                &existing_bundle,
                owner_config,
                self.pqc_key_type,
                self.fpga,
            )?;

            // Write the re-signed bundle to a new path
            let path = self.target_dir().join("caliptra-fw-bundle-resigned.bin");
            let fw_bytes = new_bundle.to_bytes()?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, fw_bytes)?;

            self.vendor_pk_hash = Some(vendor_hash);
            self.owner_pk_hash = Some(owner_hash);
            self.caliptra_firmware = Some(path.clone());

            println!(
                "Re-signed Caliptra FW bundle with custom owner config, owner_pk_hash: {}",
                self.owner_pk_hash.as_ref().unwrap()
            );

            return Ok(path);
        }

        // No custom owner config - compute owner_pk_hash from existing bundle if needed
        if self.owner_pk_hash.is_none() {
            let bundle_bytes = std::fs::read(&base_bundle_path)?;
            let (manifest, _) = ImageManifest::ref_from_prefix(&bundle_bytes)
                .map_err(|_| anyhow::anyhow!("Failed to parse manifest"))?;
            self.owner_pk_hash = Some(Self::owner_pk_hash_str(manifest)?);
        }

        if self.vendor_pk_hash.is_none() {
            bail!("Vendor public key hash is required for active mode if Caliptra FW is passed as an argument");
        }

        Ok(base_bundle_path)
    }

    fn validate_fw_pqc_key_type(bundle: &[u8], expected: FwVerificationPqcKeyType) -> Result<()> {
        let (manifest, _) = ImageManifest::ref_from_prefix(bundle)
            .map_err(|_| anyhow::anyhow!("Failed to parse Caliptra firmware manifest"))?;
        let actual = FwVerificationPqcKeyType::from_u8(manifest.pqc_key_type).ok_or_else(|| {
            anyhow::anyhow!(
                "Unsupported Caliptra firmware PQC key type {}",
                manifest.pqc_key_type
            )
        })?;
        if actual != expected {
            bail!(
                "Caliptra firmware PQC key type {:?} does not match configured {:?}",
                actual,
                expected
            );
        }
        Ok(())
    }

    fn get_soc_images_metadata(&self) -> Result<Vec<AuthManifestImageMetadata>> {
        if self.soc_images.is_none() {
            return Ok(vec![]);
        }
        let mut metadata = Vec::new();
        if let Some(soc_images) = &self.soc_images {
            for soc_image in soc_images {
                let soc_metadata = Self::get_soc_manifest_metadata(soc_image)?;
                metadata.push(soc_metadata);
            }
        }
        Ok(metadata)
    }

    fn configured_vendor_auth_key_metadata(&self) -> AuthManifestImageMetadata {
        let mut metadata = Self::get_vendor_auth_key_metadata();
        if let Some(digest) = self.command_auth_vendor_owner_digest {
            metadata.digest = digest;
        }
        metadata
    }

    pub fn get_vendor_auth_key_metadata() -> AuthManifestImageMetadata {
        AuthManifestImageMetadata {
            fw_id: V_AUTH_KEY_ID,
            flags: 0,
            component_id: V_AUTH_KEY_ID,
            digest: VENDOR_AUTH_KEY_ANCHOR,
            ..Default::default()
        }
    }

    pub fn get_owner_auth_key_metadata() -> AuthManifestImageMetadata {
        AuthManifestImageMetadata {
            fw_id: O_AUTH_KEY_ID,
            flags: 0,
            component_id: O_AUTH_KEY_ID,
            digest: OWNER_AUTH_KEY_ANCHOR,
            ..Default::default()
        }
    }

    pub fn generate_owner_measurement_policy(owner_soc_images: &[ImageCfg]) -> Result<Vec<u8>> {
        const OWNER_ATTESTATION_MANIFEST_MARKER: u32 = 0x4D41_4F4D; // MOAM
        const OWNER_ATTESTATION_MANIFEST_FIXED_HEADER_SIZE: usize = 28;
        const ATTESTATION_FLAG_SOC_TCB_DPE: u32 = 1 << 0;

        let mut tcb_entries = vec![
            (
                OWNER_MEASUREMENT_POLICY_IDENTIFIER,
                ATTESTATION_FLAG_SOC_TCB_DPE,
            ),
            (O_AUTH_KEY_ID, ATTESTATION_FLAG_SOC_TCB_DPE),
        ];
        let mut non_tcb_entries = Vec::new();
        let mut fw_load_list = Vec::new();

        for img in owner_soc_images {
            if img.image_id == OWNER_MEASUREMENT_POLICY_IDENTIFIER || img.image_id == O_AUTH_KEY_ID
            {
                continue;
            }
            if img.is_ak_target {
                bail!("Owner firmware components cannot be attestation key targets");
            }
            if img.is_export_cdi_target {
                bail!("Owner firmware components cannot be exported-CDI targets");
            }
            if img.is_tcb {
                tcb_entries.push((img.image_id, ATTESTATION_FLAG_SOC_TCB_DPE));
            } else {
                non_tcb_entries.push((img.image_id, 0u32));
            }
            fw_load_list.push(img.image_id);
        }

        let entry_count = (tcb_entries.len() + non_tcb_entries.len()) as u32;
        let tcb_entry_count = tcb_entries.len() as u32;
        let manifest_size =
            (OWNER_ATTESTATION_MANIFEST_FIXED_HEADER_SIZE + (entry_count as usize * 8)) as u32;

        const OWNER_FW_LOAD_LIST_MARKER: u32 = 0x4C4C_4F4D; // MOLL
        const OWNER_FW_LOAD_LIST_HEADER_SIZE: usize = 16;
        let load_list_entry_count = fw_load_list.len() as u32;
        let load_list_size =
            (OWNER_FW_LOAD_LIST_HEADER_SIZE + (load_list_entry_count as usize * 4)) as u32;

        let total_size = manifest_size as usize + load_list_size as usize;
        let mut policy_bytes = Vec::with_capacity(total_size);

        policy_bytes.extend_from_slice(&OWNER_ATTESTATION_MANIFEST_MARKER.to_le_bytes());
        policy_bytes.extend_from_slice(&manifest_size.to_le_bytes());
        policy_bytes.extend_from_slice(&1u32.to_le_bytes());
        policy_bytes.extend_from_slice(
            &(OWNER_ATTESTATION_MANIFEST_FIXED_HEADER_SIZE as u32).to_le_bytes(),
        );
        policy_bytes.extend_from_slice(&entry_count.to_le_bytes());
        policy_bytes.extend_from_slice(&tcb_entry_count.to_le_bytes());
        policy_bytes.extend_from_slice(&0u16.to_le_bytes());
        policy_bytes.extend_from_slice(&0u16.to_le_bytes());

        for (fw_id, flags) in &tcb_entries {
            policy_bytes.extend_from_slice(&fw_id.to_le_bytes());
            policy_bytes.extend_from_slice(&flags.to_le_bytes());
        }

        for (fw_id, flags) in &non_tcb_entries {
            policy_bytes.extend_from_slice(&fw_id.to_le_bytes());
            policy_bytes.extend_from_slice(&flags.to_le_bytes());
        }

        // Owner FW load list section: 16-byte MOLL header followed by the ordered
        // sequence of little-endian u32 firmware IDs for runtime image loading.
        policy_bytes.extend_from_slice(&OWNER_FW_LOAD_LIST_MARKER.to_le_bytes());
        policy_bytes.extend_from_slice(&load_list_size.to_le_bytes());
        policy_bytes.extend_from_slice(&1u32.to_le_bytes());
        policy_bytes.extend_from_slice(&load_list_entry_count.to_le_bytes());

        for fw_id in &fw_load_list {
            policy_bytes.extend_from_slice(&fw_id.to_le_bytes());
        }

        Ok(policy_bytes)
    }

    pub fn get_owner_measurement_policy(&mut self, name: Option<&str>) -> Result<PathBuf> {
        if self.owner_measurement_policy.is_none() {
            let policy_bytes = Self::generate_owner_measurement_policy(
                self.owner_soc_images.as_deref().unwrap_or(&[]),
            )?;
            let path = name
                .map(PathBuf::from)
                .unwrap_or_else(|| self.target_dir().join("owner-measurement-policy.bin"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // user-app's build script tracks this file by mtime; don't touch
            // it unless the policy changed.
            write_if_changed(&path, &policy_bytes)?;
            self.owner_measurement_policy = Some(path);
        } else if let Some(target) = name {
            let target_path = PathBuf::from(target);
            if let Some(ref cached) = self.owner_measurement_policy {
                if target_path != *cached {
                    if let Some(parent) = target_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::copy(cached, &target_path)?;
                    return Ok(target_path);
                }
            }
        }
        Ok(self.owner_measurement_policy.clone().unwrap())
    }

    fn get_owner_soc_images_metadata(&mut self) -> Result<Vec<AuthManifestImageMetadata>> {
        let mut metadata = Vec::new();

        let has_policy = self
            .owner_soc_images
            .as_ref()
            .map(|imgs| {
                imgs.iter()
                    .any(|img| img.image_id == OWNER_MEASUREMENT_POLICY_IDENTIFIER)
            })
            .unwrap_or(false);

        if has_policy {
            let policy_img = self
                .owner_soc_images
                .as_ref()
                .unwrap()
                .iter()
                .find(|img| img.image_id == OWNER_MEASUREMENT_POLICY_IDENTIFIER)
                .unwrap();
            metadata.push(Self::get_soc_manifest_metadata(policy_img)?);
        } else {
            let policy_path = self.get_owner_measurement_policy(None)?;
            let policy_data = std::fs::read(&policy_path)?;
            let crypto = Crypto::default();
            let digest = from_hw_format(&crypto.sha384_digest(&policy_data)?);
            metadata.push(AuthManifestImageMetadata {
                fw_id: OWNER_MEASUREMENT_POLICY_IDENTIFIER,
                flags: 0,
                component_id: OWNER_MEASUREMENT_POLICY_IDENTIFIER,
                digest,
                ..Default::default()
            });
        }

        let has_owner_auth_key = self
            .owner_soc_images
            .as_ref()
            .map(|imgs| imgs.iter().any(|img| img.image_id == O_AUTH_KEY_ID))
            .unwrap_or(false);

        let mut owner_key = if has_owner_auth_key {
            let key_img = self
                .owner_soc_images
                .as_ref()
                .unwrap()
                .iter()
                .find(|img| img.image_id == O_AUTH_KEY_ID)
                .unwrap();
            Self::get_soc_manifest_metadata(key_img)?
        } else {
            Self::get_owner_auth_key_metadata()
        };

        if let Some(digest) = self.command_auth_owner_digest {
            if has_owner_auth_key && owner_key.digest != digest {
                bail!(
                    "Owner auth-key IME 0x6 has conflicting digests in owner_soc_images and command-auth-key-digest"
                );
            }
            owner_key.digest = digest;
        }
        metadata.push(owner_key);

        if let Some(owner_soc_images) = &self.owner_soc_images {
            Self::validate_owner_soc_images(owner_soc_images)?;
            for owner_soc_image in owner_soc_images {
                if owner_soc_image.image_id != OWNER_MEASUREMENT_POLICY_IDENTIFIER
                    && owner_soc_image.image_id != O_AUTH_KEY_ID
                {
                    metadata.push(Self::get_soc_manifest_metadata(owner_soc_image)?);
                }
            }
        }

        if metadata.len() > 32 {
            bail!(
                "Owner authorization manifest exceeds maximum capacity of 32 entries (has {})",
                metadata.len()
            );
        }

        Ok(metadata)
    }

    fn validate_owner_soc_images(owner_soc_images: &[ImageCfg]) -> Result<()> {
        const OWNER_FW_ID_MIN: u32 = 0x0001_0000;

        let mut fw_ids = HashSet::new();
        for image in owner_soc_images {
            if image.image_id < OWNER_FW_ID_MIN
                && image.image_id != OWNER_MEASUREMENT_POLICY_IDENTIFIER
                && image.image_id != O_AUTH_KEY_ID
            {
                bail!(
                    "Owner firmware ID {:#010x} is outside the owner-only range {:#010x}..={:#010x}",
                    image.image_id,
                    OWNER_FW_ID_MIN,
                    u32::MAX
                );
            }
            if !fw_ids.insert(image.image_id) {
                bail!("Duplicate owner firmware ID {:#010x}", image.image_id);
            }
        }
        Ok(())
    }

    pub fn get_soc_manifest(&mut self, name: Option<&str>) -> Result<PathBuf> {
        if self.soc_manifest.is_none() {
            let _ = self.get_caliptra_fw()?;
        }
        // check if we wrote it already when compiling the firmware
        if self.soc_manifest.is_none() {
            if self.mcu_firmware.is_none() {
                bail!("MCU firmware is required to build SoC manifest");
            }
            let mcu_fw_metadata =
                self.get_mcu_manifest_metadata(self.mcu_firmware.as_ref().unwrap())?;
            let soc_images_metadata = self.get_soc_images_metadata()?;
            let mut metadata = vec![mcu_fw_metadata, self.configured_vendor_auth_key_metadata()];
            metadata.extend(soc_images_metadata);

            let path = self.write_soc_manifest(
                metadata,
                self.soc_manifest_svn.unwrap_or(0),
                name,
                self.auth_manifest_owner_config.as_ref(),
                self.pqc_key_type,
            )?;
            self.write_attestation_manifest_config(self.soc_images.as_deref().unwrap_or(&[]))?;
            self.soc_manifest = Some(path);
        } else if let Some(target) = name {
            let target_path = PathBuf::from(target);
            if let Some(ref cached) = self.soc_manifest {
                if target_path != *cached {
                    if let Some(parent) = target_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::copy(cached, &target_path)?;
                    return Ok(target_path);
                }
            }
        }
        Ok(self.soc_manifest.clone().unwrap())
    }

    /// Builds an Owner Authorization Manifest from `owner_soc_images`.
    pub fn get_owner_auth_manifest(&mut self, name: Option<&str>) -> Result<PathBuf> {
        if self.owner_auth_manifest.is_none() {
            let metadata = self.get_owner_soc_images_metadata()?;
            let manifest = Self::create_owner_auth_manifest_with_metadata_and_owner(
                metadata,
                self.owner_manifest_svn.unwrap_or(0),
                self.auth_manifest_owner_config.as_ref(),
                self.pqc_key_type,
            )?;
            let path = name
                .map(PathBuf::from)
                .unwrap_or_else(|| self.target_dir().join("owner-auth-manifest"));
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, manifest.as_bytes())?;
            self.owner_auth_manifest = Some(path);
        } else if let Some(target) = name {
            let target_path = PathBuf::from(target);
            if let Some(ref cached) = self.owner_auth_manifest {
                if target_path != *cached {
                    if let Some(parent) = target_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::copy(cached, &target_path)?;
                    return Ok(target_path);
                }
            }
        }
        Ok(self.owner_auth_manifest.clone().unwrap())
    }

    pub fn set_mcu_runtime_svn(&mut self, svn: Option<u32>) {
        self.mcu_runtime_svn = svn;
        self.soc_manifest = None;
    }

    pub fn replace_manifest_config(
        &mut self,
        metadata: Vec<ImageCfg>,
        svn: Option<u32>,
    ) -> Result<PathBuf> {
        println!("Replacing SoC manifest metadata with: {:?}", metadata);
        // Replace the current metadata
        self.soc_images = Some(metadata);
        self.soc_manifest_svn = svn;

        let previous_path = self.soc_manifest.take();

        // Rebuild the SoC manifest
        println!("Rebuilding SoC manifest with new metadata");
        self.get_soc_manifest(previous_path.as_deref().and_then(|p| p.to_str()))
    }

    pub fn get_vendor_pk_hash(&mut self) -> Result<&str> {
        if self.vendor_pk_hash.is_none() {
            let _ = self.get_caliptra_fw()?;
        }
        Ok(self.vendor_pk_hash.as_ref().unwrap())
    }

    fn encode_mcu_runtime_svn_for_revision(
        flags: &mut ImageMetadataFlags,
        svn: Option<u32>,
        revision: caliptra_mcu_hw_revision::HardwareRevision,
    ) -> Result<()> {
        if let Some(svn) = svn {
            if !revision.supports(caliptra_mcu_hw_revision::Capability::McuRtSvnFuse) {
                bail!(
                    "MCU runtime SVN is not supported on hardware revision {}",
                    revision
                );
            }
            if svn > MAX_MCU_RUNTIME_SVN {
                bail!(
                    "MCU runtime SVN {} exceeds maximum {}",
                    svn,
                    MAX_MCU_RUNTIME_SVN
                );
            }
            flags.0 = (flags.0 & !(MCU_RUNTIME_SVN_MASK << MCU_RUNTIME_SVN_SHIFT))
                | ((svn & MCU_RUNTIME_SVN_MASK) << MCU_RUNTIME_SVN_SHIFT);
        }
        Ok(())
    }

    fn get_mcu_manifest_metadata(
        &self,
        runtime_path: &PathBuf,
    ) -> Result<AuthManifestImageMetadata> {
        const IMAGE_SOURCE_IN_REQUEST: u32 = 1;
        let data = std::fs::read(runtime_path).unwrap();
        let mut flags = ImageMetadataFlags(0);
        flags.set_image_source(IMAGE_SOURCE_IN_REQUEST);
        let crypto = Crypto::default();
        let digest = from_hw_format(&crypto.sha384_digest(&data)?);
        let d: String = digest.clone().encode_hex();
        println!("MCU len {} digest: {}", data.len(), d);

        let cfg = if self.mcu_image_cfg.is_some() {
            self.mcu_image_cfg.clone().unwrap()
        } else {
            // Default MCU image configuration with valid addresses and exec_bit
            // exec_bit must be >= 2 (bits 0 and 1 are reserved by Caliptra)
            let (staging_addr, load_addr) = if self.fpga {
                let load = caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.sram_offset as u64;
                (FPGA_MCU_STAGING_ADDR, load)
            } else {
                // Emulator: staging uses Caliptra's External Test SRAM (0x8000_0000)
                // which is shared with the MCU's External SRAM (0xB00C_0000) via events.
                // The DMAMapping::cptra_axi_to_mcu_axi converts 0x8000_xxxx -> 0xB00C_xxxx
                // so the MCU's AXI CDMA writes to the same backing store.
                // Load address uses Caliptra's mcu_sram (SS_MCI_OFFSET + 0xC0_0000)
                // which is only accessed by Caliptra's DMA.
                const CPTRA_EXTERNAL_TEST_SRAM: u64 = 0x8000_0000;
                const MCI_BASE_AXI_ADDRESS: u64 = 0xA800_0000;
                const MCU_SRAM_OFFSET: u64 = 0xC0_0000;
                let staging = CPTRA_EXTERNAL_TEST_SRAM;
                let load = MCI_BASE_AXI_ADDRESS + MCU_SRAM_OFFSET; // 0xA8C0_0000
                (staging, load)
            };
            ImageCfg {
                image_id: MCU_RT_IDENTIFIER,
                component_id: MCU_RT_IDENTIFIER,
                exec_bit: 2,
                staging_addr,
                load_addr,
                ..Default::default()
            }
        };
        flags.set_exec_bit(cfg.exec_bit);
        Self::encode_mcu_runtime_svn_for_revision(
            &mut flags,
            self.mcu_runtime_svn,
            crate::hardware_revision()?,
        )?;

        Ok(AuthManifestImageMetadata {
            fw_id: cfg.image_id,
            flags: flags.0,
            digest,
            image_load_address: Addr64 {
                lo: cfg.load_addr as u32,
                hi: (cfg.load_addr >> 32) as u32,
            },
            image_staging_address: Addr64 {
                lo: cfg.staging_addr as u32,
                hi: (cfg.staging_addr >> 32) as u32,
            },
            component_id: cfg.component_id,
            ..Default::default()
        })
    }

    fn get_soc_manifest_metadata(image_cfg: &ImageCfg) -> Result<AuthManifestImageMetadata> {
        const IMAGE_SOURCE_LOAD_ADDRESS: u32 = 2;
        let data = std::fs::read(&image_cfg.path).unwrap();
        let mut flags = ImageMetadataFlags(0);
        flags.set_ignore_auth_check(false);
        flags.set_image_source(IMAGE_SOURCE_LOAD_ADDRESS);
        flags.set_exec_bit(image_cfg.exec_bit);
        let crypto = Crypto::default();
        let digest = from_hw_format(&crypto.sha384_digest(&data)?);

        Ok(AuthManifestImageMetadata {
            fw_id: image_cfg.image_id,
            flags: flags.0,
            component_id: image_cfg.component_id,
            digest,
            image_staging_address: Addr64 {
                lo: image_cfg.staging_addr as u32,
                hi: (image_cfg.staging_addr >> 32) as u32,
            },
            image_load_address: Addr64 {
                lo: image_cfg.load_addr as u32,
                hi: (image_cfg.load_addr >> 32) as u32,
            },
            ..Default::default()
        })
    }

    fn write_soc_manifest(
        &self,
        metadata: Vec<AuthManifestImageMetadata>,
        svn: u32,
        name: Option<&str>,
        owner_config: Option<&AuthManifestOwnerConfig>,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> Result<PathBuf> {
        let manifest = Self::create_auth_manifest_with_metadata_and_owner(
            metadata,
            svn,
            owner_config,
            pqc_key_type,
        );

        let path = name
            .map(PathBuf::from)
            .unwrap_or_else(|| self.target_dir().join("soc-manifest"));
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, manifest.as_bytes())?;
        Ok(path)
    }

    pub fn write_attestation_manifest_config(&self, soc_images: &[ImageCfg]) -> Result<()> {
        crate::attestation_manifest::write_config_to_target_dir(
            &self.target_dir(),
            &self.vendor,
            &self.model,
            soc_images,
            "CaliptraBuilder::write_attestation_manifest_config",
            "Generated",
        )
    }

    fn caliptra_version() -> Result<Option<String>> {
        let revision = crate::caliptra_source_revision()?;
        if !crate::caliptra_source_changes()?.is_empty() {
            println!("Caliptra checkout has local changes; disabling firmware caches");
            return Ok(None);
        }
        Ok(Some(revision))
    }

    fn compile_caliptra_rom_cached(fpga: bool) -> Result<PathBuf> {
        if let Ok(rom_ref) = std::env::var("CALIPTRA_ROM_REF") {
            return Self::compile_caliptra_rom_ref_cached(&rom_ref, fpga);
        }

        let platform = if fpga { "fpga" } else { "emulator" };
        if let Some(version) = Self::caliptra_version()? {
            let path =
                Self::hardware_cache_path(&format!("caliptra-rom-{}-{}.bin", version, platform))?;
            if path.exists() {
                println!("Using cached Caliptra ROM at {:?}", path);
                return Ok(path);
            }
            println!(
                "Caliptra version {} not found in cache, compiling ROM...",
                version
            );
            let compiled_rom = Self::compile_caliptra_rom_current_uncached(fpga)?;
            std::fs::copy(compiled_rom, &path)?;
            Ok(path)
        } else {
            println!("Caliptra version not found so cannot use cached ROM");
            Self::compile_caliptra_rom_current_uncached(fpga)
        }
    }

    fn compile_caliptra_rom_current_uncached(fpga: bool) -> Result<PathBuf> {
        let path = Self::hardware_cache_path("caliptra-rom.bin")?;
        if fpga {
            Self::build_core_rom(caliptra_builder::firmware::ROM_FPGA_WITH_UART, &path)?;
        } else if matches!(
            caliptra_builder::get_ci_rom_version(),
            caliptra_builder::CiRomVersion::Latest
        ) {
            Self::build_core_rom(*caliptra_builder::firmware::rom_from_env(), &path)?;
        } else {
            std::fs::write(&path, caliptra_builder::rom_for_fw_integration_tests()?)?;
            // TODO: use caliptra_builder::ss_rom_for_fw_integration_tests()?.to_vec()
        }
        Ok(path)
    }

    fn compile_caliptra_rom_ref_cached(rom_ref: &str, fpga: bool) -> Result<PathBuf> {
        let platform = if fpga { "fpga" } else { "emulator" };
        let cache_key = rom_ref.replace(
            |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_',
            "_",
        );
        let path =
            Self::hardware_cache_path(&format!("caliptra-rom-{}-{}.bin", cache_key, platform))?;
        if path.exists() {
            println!("Using cached Caliptra ROM at {:?}", path);
            return Ok(path);
        }

        println!("Compiling Caliptra ROM from {}...", rom_ref);
        Self::compile_caliptra_rom_uncached(rom_ref, fpga, &path)?;
        Ok(path)
    }

    fn compile_caliptra_rom_uncached(rom_ref: &str, fpga: bool, path: &Path) -> Result<()> {
        let cache_key = rom_ref.replace(
            |c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_',
            "_",
        );
        let build_dir = target_dir()
            .join("caliptra-rom-build")
            .join(crate::hardware_revision()?.directory())
            .join(cache_key)
            .join(if fpga { "fpga" } else { "emulator" });
        let src_dir = build_dir.join("src");
        std::fs::create_dir_all(&src_dir)?;
        std::fs::write(
            build_dir.join("Cargo.toml"),
            format!(
                r#"[package]
name = "caliptra-rom-build"
version = "0.1.0"
edition = "2021"

[workspace]

[dependencies]
anyhow = "1"
caliptra-builder = {{ git = "https://github.com/chipsalliance/caliptra-sw", {ref_key} = "{rom_ref}" }}

# Required, not a nicety: caliptra-image-crypto in these ROM releases uses the
# ML-DSA bindings (openssl::pkey_ml_dsa / signature / *_message_init) that only
# exist in this fork. Released openssl (0.10.81) lacks them and fails to build.
# Drop this patch once ML-DSA support lands upstream.
[patch.crates-io]
openssl = {{ git = "https://github.com/clundin25/rust-openssl.git", rev = "4ada1c1d7c264e052e7bb71ecddbd196a5c2a0c7" }}
"#,
                ref_key = if rom_ref.len() == 40 && rom_ref.chars().all(|c| c.is_ascii_hexdigit()) {
                    "rev"
                } else {
                    "tag"
                }
            ),
        )?;
        std::fs::write(
            src_dir.join("main.rs"),
            r#"use anyhow::Result;

fn main() -> Result<()> {
    let path = std::env::args().nth(1).expect("missing output path");
    let fpga = std::env::args().nth(2).as_deref() == Some("fpga");
    let rom = if fpga {
        caliptra_builder::build_firmware_rom(&caliptra_builder::firmware::ROM_FPGA_WITH_UART)?
    } else {
        caliptra_builder::rom_for_fw_integration_tests()?.to_vec()
    };
    std::fs::write(path, rom)?;
    Ok(())
}
"#,
        )?;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // The nix devshell exports RUSTFLAGS (-L native=.../openssl/lib) so the
        // host build finds OpenSSL. Cargo encodes that into
        // CARGO_ENCODED_RUSTFLAGS for build scripts, and old ROM releases that
        // build vendored OpenSSL leak it to cc as a bogus -D flag. Strip both
        // here so the helper build starts from a clean flag environment.
        let status = Command::new("cargo")
            .env(
                caliptra_mcu_hw_revision::ENV,
                crate::hardware_revision()?.as_str(),
            )
            .args([
                "run",
                "--quiet",
                "--manifest-path",
                build_dir.join("Cargo.toml").to_str().unwrap(),
                "--",
                path.to_str().unwrap(),
                if fpga { "fpga" } else { "emulator" },
            ])
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTFLAGS")
            // caliptra-builder denies warnings when it is compiled with
            // GITHUB_ACTIONS set. A released ROM ref is pinned third-party
            // source we cannot patch, so lints added by a newer toolchain would
            // fail the build. Drop the variable so the helper builds without
            // -Dwarnings; our own crates are still linted by the clippy job.
            .env_remove("GITHUB_ACTIONS")
            .status()
            .context("Failed to run Caliptra ROM helper build")?;
        if !status.success() {
            bail!("Caliptra ROM helper build failed");
        }
        Ok(())
    }

    fn compile_caliptra_fw_cached(
        fpga: bool,
        ocp_lock: bool,
        svn: Option<u16>,
        pqc_key_type: FwVerificationPqcKeyType,
        use_second_key: bool,
    ) -> Result<(PathBuf, String)> {
        let platform = if fpga { "fpga" } else { "emulator" };
        let ocp_lock_suffix = if ocp_lock { "-ocp-lock" } else { "" };
        if let Some(version) = Self::caliptra_version()? {
            let svn_or_default = svn.unwrap_or_default();
            let key_str = if use_second_key { "key2" } else { "key1" };
            let pqc_key_str = match pqc_key_type {
                FwVerificationPqcKeyType::LMS => "lms",
                FwVerificationPqcKeyType::MLDSA => "mldsa",
            };
            let path = Self::hardware_cache_path(&format!(
                "caliptra-fw-bundle-{}-{}{}-{}-{}-{}.bin",
                version, platform, ocp_lock_suffix, svn_or_default, key_str, pqc_key_str
            ))?;
            if path.exists() {
                println!("Using cached Caliptra FW bundle at {:?}", path);
                return Self::parse_fw_bundle(path);
            }
            println!(
                "Caliptra FW bundle version {} not found in cache, compiling...",
                version
            );
            let compiled_fw_bundle = Self::compile_caliptra_fw_uncached(
                fpga,
                ocp_lock,
                svn,
                pqc_key_type,
                use_second_key,
            )?
            .0;
            // std::fs::copy truncates the file to 0 bytes if both paths are the same
            if compiled_fw_bundle != path {
                std::fs::copy(compiled_fw_bundle, &path)?;
            }
            Self::parse_fw_bundle(path)
        } else {
            println!("Caliptra version not found so cannot use cached FW bundle");
            Self::compile_caliptra_fw_uncached(fpga, ocp_lock, svn, pqc_key_type, use_second_key)
        }
    }

    fn parse_fw_bundle(path: PathBuf) -> Result<(PathBuf, String)> {
        let manifest = {
            let bundle: [u8; core::mem::size_of::<ImageManifest>()] = std::fs::read(&path)?
                [..core::mem::size_of::<ImageManifest>()]
                .try_into()
                .unwrap();
            transmute!(bundle)
        };
        Ok((path, Self::vendor_pk_hash_str(manifest)?))
    }

    pub fn vendor_pk_hash(manifest: &ImageManifest) -> Result<[u8; 48]> {
        let crypto = Crypto::default();
        Ok(from_hw_format(&crypto.sha384_digest(
            manifest.preamble.vendor_pub_key_info.as_bytes(),
        )?))
    }

    fn vendor_pk_hash_str(manifest: ImageManifest) -> Result<String> {
        Ok(Self::vendor_pk_hash(&manifest)?.encode_hex())
    }

    /// Computes the SHA384 hash of the owner public keys from the firmware bundle manifest.
    pub fn owner_pk_hash(manifest: &ImageManifest) -> Result<[u8; 48]> {
        let crypto = Crypto::default();
        Ok(from_hw_format(&crypto.sha384_digest(
            manifest.preamble.owner_pub_keys.as_bytes(),
        )?))
    }

    fn owner_pk_hash_str(manifest: &ImageManifest) -> Result<String> {
        Ok(Self::owner_pk_hash(manifest)?.encode_hex())
    }

    /// Re-signs an existing FW bundle with a custom owner configuration.
    /// This extracts the FMC and runtime binaries from the existing bundle
    /// and generates a new bundle with the specified owner keys.
    ///
    /// # Arguments
    /// * `existing_bundle` - Path to the existing FW bundle to re-sign
    /// * `owner_config` - Custom owner configuration with keys for signing
    /// * `fpga` - Whether this is for FPGA or emulator
    ///
    /// # Returns
    /// A tuple of (new bundle, vendor_pk_hash, owner_pk_hash)
    fn resign_fw_bundle(
        existing_bundle: &[u8],
        owner_config: ImageGeneratorOwnerConfig,
        pqc_key_type: FwVerificationPqcKeyType,
        _fpga: bool,
    ) -> Result<(ImageBundle, String, String)> {
        // Parse the existing manifest
        let manifest_size = IMAGE_MANIFEST_BYTE_SIZE;
        if existing_bundle.len() < manifest_size {
            bail!("FW bundle too small to contain manifest");
        }

        let manifest: ImageManifest = {
            let bytes: [u8; IMAGE_MANIFEST_BYTE_SIZE] = existing_bundle[..manifest_size]
                .try_into()
                .map_err(|_| anyhow::anyhow!("Failed to read manifest bytes"))?;
            transmute!(bytes)
        };

        // Extract FMC and runtime from the bundle
        let fmc_offset = manifest.fmc.offset as usize;
        let fmc_size = manifest.fmc.size as usize;
        let rt_offset = manifest.runtime.offset as usize;
        let rt_size = manifest.runtime.size as usize;

        if fmc_offset + fmc_size > existing_bundle.len()
            || rt_offset + rt_size > existing_bundle.len()
        {
            bail!("FW bundle truncated - FMC or runtime extends beyond bundle size");
        }

        let fmc_content = existing_bundle[fmc_offset..fmc_offset + fmc_size].to_vec();
        let rt_content = existing_bundle[rt_offset..rt_offset + rt_size].to_vec();

        // Create RawExecutable wrappers
        let fmc_exe = RawExecutable {
            version: manifest.fmc.version,
            rev: manifest.fmc.revision,
            load_addr: manifest.fmc.load_addr,
            entry_point: manifest.fmc.entry_point,
            content: fmc_content,
        };

        let rt_exe = RawExecutable {
            version: manifest.runtime.version,
            rev: manifest.runtime.revision,
            load_addr: manifest.runtime.load_addr,
            entry_point: manifest.runtime.entry_point,
            content: rt_content,
        };

        // Generate new bundle with custom owner config
        let gen = ImageGenerator::new(Crypto::default());
        let new_bundle = gen.generate(&ImageGeneratorConfig {
            fmc: fmc_exe,
            runtime: rt_exe,
            fw_svn: manifest.header.svn,
            vendor_config: caliptra_image_fake_keys::VENDOR_CONFIG_KEY_0,
            owner_config: Some(owner_config),
            pqc_key_type,
        })?;

        let vendor_hash = Self::vendor_pk_hash_str(new_bundle.manifest)?;
        let owner_hash = Self::owner_pk_hash_str(&new_bundle.manifest)?;

        Ok((new_bundle, vendor_hash, owner_hash))
    }

    fn compile_caliptra_fw_uncached(
        fpga: bool,
        ocp_lock: bool,
        svn: Option<u16>,
        pqc_key_type: FwVerificationPqcKeyType,
        use_second_key: bool,
    ) -> Result<(PathBuf, String)> {
        let platform = if fpga { "fpga" } else { "emulator" };
        let ocp_lock_suffix = if ocp_lock { "-ocp-lock" } else { "" };
        let version = Self::caliptra_version()?.unwrap_or("no_version".to_string());
        let svn_or_default = svn.unwrap_or_default();
        let key_str = if use_second_key { "key2" } else { "key1" };
        let pqc_key_str = match pqc_key_type {
            FwVerificationPqcKeyType::LMS => "lms",
            FwVerificationPqcKeyType::MLDSA => "mldsa",
        };
        let path = Self::hardware_cache_path(&format!(
            "caliptra-fw-bundle-{}-{}{}-{}-{}-{}.bin",
            version, platform, ocp_lock_suffix, svn_or_default, key_str, pqc_key_str
        ))?;
        Self::core_build_command()?
            .arg("firmware")
            .arg(&path)
            .args([
                fpga.to_string(),
                ocp_lock.to_string(),
                svn_or_default.to_string(),
                pqc_key_str.to_string(),
                use_second_key.to_string(),
            ])
            .status()
            .context("Failed to run Caliptra firmware helper")
            .and_then(|status| {
                if status.success() {
                    Ok(())
                } else {
                    bail!("Caliptra firmware helper failed: {status}")
                }
            })?;
        let fw_bytes = std::fs::read(&path)?;
        let (manifest, _) = ImageManifest::ref_from_prefix(&fw_bytes)
            .map_err(|error| anyhow::anyhow!("Invalid Caliptra firmware manifest: {error}"))?;
        Ok((path, Self::vendor_pk_hash_str(*manifest)?))
    }

    fn core_build_command() -> Result<Command> {
        crate::caliptra_source_revision()?;
        Ok(Self::core_build_command_for_revision(
            crate::hardware_revision()?,
        ))
    }

    fn core_build_command_for_revision(
        revision: caliptra_mcu_hw_revision::HardwareRevision,
    ) -> Command {
        let mut command = Command::new("cargo");
        command
            .current_dir(&*crate::PROJECT_ROOT)
            .env(caliptra_mcu_hw_revision::ENV, revision.as_str())
            .args([
                "run",
                "--quiet",
                "-p",
                "caliptra-mcu-builder",
                "--bin",
                "caliptra-mcu-core-build",
                "--",
            ]);
        command
    }

    pub(crate) fn build_core_rom(id: caliptra_builder::FwId<'static>, path: &Path) -> Result<()> {
        let index = caliptra_builder::firmware::REGISTERED_FW
            .iter()
            .position(|registered| **registered == id)
            .ok_or_else(|| anyhow::anyhow!("Unregistered core firmware ID: {id:?}"))?;
        let status = Self::core_build_command()?
            .arg("rom")
            .arg(path)
            .arg(index.to_string())
            .status()
            .context("Failed to run Caliptra ROM helper")?;
        if !status.success() {
            bail!("Caliptra ROM helper failed: {status}");
        }
        Ok(())
    }

    fn hardware_cache_path(name: &str) -> Result<PathBuf> {
        Ok(Self::cache_path_for_revision(
            crate::hardware_revision()?,
            name,
        ))
    }

    fn cache_path_for_revision(
        revision: caliptra_mcu_hw_revision::HardwareRevision,
        name: &str,
    ) -> PathBuf {
        target_dir().join(revision.cache_name(name))
    }

    pub fn create_auth_manifest_with_metadata(
        image_metadata_list: Vec<AuthManifestImageMetadata>,
        svn: u32,
    ) -> AuthorizationManifest {
        let vendor_fw_key_info: AuthManifestGeneratorKeyConfig = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: VENDOR_ECC_KEY_0_PUBLIC,
                lms_pub_key: VENDOR_LMS_KEY_0_PUBLIC,
                mldsa_pub_key: VENDOR_MLDSA_KEY_0_PUBLIC,
            },
            priv_keys: Some(AuthManifestPrivKeysConfig {
                ecc_priv_key: VENDOR_ECC_KEY_0_PRIVATE,
                lms_priv_key: VENDOR_LMS_KEY_0_PRIVATE,
                mldsa_priv_key: VENDOR_MLDSA_KEY_0_PRIVATE,
            }),
        };

        let vendor_man_key_info: AuthManifestGeneratorKeyConfig = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: VENDOR_ECC_KEY_1_PUBLIC,
                lms_pub_key: VENDOR_LMS_KEY_1_PUBLIC,
                mldsa_pub_key: VENDOR_MLDSA_KEY_0_PUBLIC,
            },
            priv_keys: Some(AuthManifestPrivKeysConfig {
                ecc_priv_key: VENDOR_ECC_KEY_1_PRIVATE,
                lms_priv_key: VENDOR_LMS_KEY_1_PRIVATE,
                mldsa_priv_key: VENDOR_MLDSA_KEY_0_PRIVATE,
            }),
        };

        let owner_fw_key_info: Option<AuthManifestGeneratorKeyConfig> =
            Some(AuthManifestGeneratorKeyConfig {
                pub_keys: AuthManifestPubKeysConfig {
                    ecc_pub_key: OWNER_ECC_KEY_PUBLIC,
                    lms_pub_key: OWNER_LMS_KEY_PUBLIC,
                    mldsa_pub_key: OWNER_MLDSA_KEY_PUBLIC,
                },
                priv_keys: Some(AuthManifestPrivKeysConfig {
                    ecc_priv_key: OWNER_ECC_KEY_PRIVATE,
                    lms_priv_key: OWNER_LMS_KEY_PRIVATE,
                    mldsa_priv_key: OWNER_MLDSA_KEY_PRIVATE,
                }),
            });

        let owner_man_key_info: Option<AuthManifestGeneratorKeyConfig> =
            Some(AuthManifestGeneratorKeyConfig {
                pub_keys: AuthManifestPubKeysConfig {
                    ecc_pub_key: OWNER_ECC_KEY_PUBLIC,
                    lms_pub_key: OWNER_LMS_KEY_PUBLIC,
                    mldsa_pub_key: OWNER_MLDSA_KEY_PUBLIC,
                },
                priv_keys: Some(AuthManifestPrivKeysConfig {
                    ecc_priv_key: OWNER_ECC_KEY_PRIVATE,
                    lms_priv_key: OWNER_LMS_KEY_PRIVATE,
                    mldsa_priv_key: OWNER_MLDSA_KEY_PRIVATE,
                }),
            });

        let gen_config: AuthManifestGeneratorConfig = AuthManifestGeneratorConfig {
            vendor_fw_key_info: Some(vendor_fw_key_info),
            vendor_man_key_info: Some(vendor_man_key_info),
            owner_fw_key_info,
            owner_man_key_info,
            image_metadata_list,
            version: 1,
            flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
            pqc_key_type: DEFAULT_PQC_KEY_TYPE,
            svn,
        };

        let gen = AuthManifestGenerator::new(Crypto::default());
        gen.generate(&gen_config).unwrap()
    }

    /// Creates an auth manifest with optional custom owner keys.
    /// If owner_config is None, uses default owner keys.
    fn create_auth_manifest_with_metadata_and_owner(
        image_metadata_list: Vec<AuthManifestImageMetadata>,
        svn: u32,
        owner_config: Option<&AuthManifestOwnerConfig>,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> AuthorizationManifest {
        let vendor_fw_key_info: AuthManifestGeneratorKeyConfig = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: VENDOR_ECC_KEY_0_PUBLIC,
                lms_pub_key: VENDOR_LMS_KEY_0_PUBLIC,
                mldsa_pub_key: VENDOR_MLDSA_KEY_0_PUBLIC,
            },
            priv_keys: Some(AuthManifestPrivKeysConfig {
                ecc_priv_key: VENDOR_ECC_KEY_0_PRIVATE,
                lms_priv_key: VENDOR_LMS_KEY_0_PRIVATE,
                mldsa_priv_key: VENDOR_MLDSA_KEY_0_PRIVATE,
            }),
        };

        let vendor_man_key_info: AuthManifestGeneratorKeyConfig = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: VENDOR_ECC_KEY_1_PUBLIC,
                lms_pub_key: VENDOR_LMS_KEY_1_PUBLIC,
                mldsa_pub_key: VENDOR_MLDSA_KEY_0_PUBLIC,
            },
            priv_keys: Some(AuthManifestPrivKeysConfig {
                ecc_priv_key: VENDOR_ECC_KEY_1_PRIVATE,
                lms_priv_key: VENDOR_LMS_KEY_1_PRIVATE,
                mldsa_priv_key: VENDOR_MLDSA_KEY_0_PRIVATE,
            }),
        };

        // Use custom owner keys if provided, otherwise use defaults
        let (owner_fw_key_info, owner_man_key_info) = if let Some(cfg) = owner_config {
            let key_config = AuthManifestGeneratorKeyConfig {
                pub_keys: cfg.pub_keys,
                priv_keys: cfg.priv_keys,
            };
            (Some(key_config.clone()), Some(key_config))
        } else {
            let default_owner_key = AuthManifestGeneratorKeyConfig {
                pub_keys: AuthManifestPubKeysConfig {
                    ecc_pub_key: OWNER_ECC_KEY_PUBLIC,
                    lms_pub_key: OWNER_LMS_KEY_PUBLIC,
                    mldsa_pub_key: OWNER_MLDSA_KEY_PUBLIC,
                },
                priv_keys: Some(AuthManifestPrivKeysConfig {
                    ecc_priv_key: OWNER_ECC_KEY_PRIVATE,
                    lms_priv_key: OWNER_LMS_KEY_PRIVATE,
                    mldsa_priv_key: OWNER_MLDSA_KEY_PRIVATE,
                }),
            };
            (Some(default_owner_key.clone()), Some(default_owner_key))
        };

        let gen_config: AuthManifestGeneratorConfig = AuthManifestGeneratorConfig {
            vendor_fw_key_info: Some(vendor_fw_key_info),
            vendor_man_key_info: Some(vendor_man_key_info),
            owner_fw_key_info,
            owner_man_key_info,
            image_metadata_list,
            version: 1,
            flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
            pqc_key_type,
            svn,
        };

        let gen = AuthManifestGenerator::new(Crypto::default());
        gen.generate(&gen_config).unwrap()
    }

    fn create_owner_auth_manifest_with_metadata_and_owner(
        image_metadata_list: Vec<AuthManifestImageMetadata>,
        svn: u32,
        owner_config: Option<&AuthManifestOwnerConfig>,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> Result<OwnerAuthorizationManifest> {
        let owner_key_info = if let Some(config) = owner_config {
            AuthManifestGeneratorKeyConfig {
                pub_keys: config.pub_keys,
                priv_keys: config.priv_keys,
            }
        } else {
            AuthManifestGeneratorKeyConfig {
                pub_keys: AuthManifestPubKeysConfig {
                    ecc_pub_key: OWNER_ECC_KEY_PUBLIC,
                    lms_pub_key: OWNER_LMS_KEY_PUBLIC,
                    mldsa_pub_key: OWNER_MLDSA_KEY_PUBLIC,
                },
                priv_keys: Some(AuthManifestPrivKeysConfig {
                    ecc_priv_key: OWNER_ECC_KEY_PRIVATE,
                    lms_priv_key: OWNER_LMS_KEY_PRIVATE,
                    mldsa_priv_key: OWNER_MLDSA_KEY_PRIVATE,
                }),
            }
        };
        let gen_config = OwnerAuthManifestGeneratorConfig {
            version: 1,
            svn,
            pqc_key_type,
            owner_fw_key_info: owner_key_info.clone(),
            owner_man_key_info: owner_key_info,
            image_metadata_list,
        };

        AuthManifestGenerator::new(Crypto::default()).generate_owner(&gen_config)
    }

    /// Generates an unsigned authorization manifest and exports a `SigningRequestJson` for offline signing.
    pub fn get_unsigned_auth_manifest(
        &mut self,
        name: Option<&str>,
        pub_key_paths: Option<&AuthManifestPubKeysPaths>,
    ) -> Result<(PathBuf, SigningRequestJson)> {
        if self.mcu_firmware.is_none() {
            bail!("MCU firmware is required to build auth manifest");
        }
        let mcu_fw_metadata =
            self.get_mcu_manifest_metadata(self.mcu_firmware.as_ref().unwrap())?;
        let soc_images_metadata = self.get_soc_images_metadata()?;
        let mut metadata = vec![mcu_fw_metadata, self.configured_vendor_auth_key_metadata()];
        metadata.extend(soc_images_metadata);

        let manifest = Self::create_unsigned_auth_manifest_with_metadata(
            metadata,
            self.soc_manifest_svn.unwrap_or(0),
            pub_key_paths,
        )?;

        let signing_request = create_signing_request(&manifest)?;

        let path = name
            .map(PathBuf::from)
            .unwrap_or_else(|| self.target_dir().join("soc-manifest"));
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, manifest.as_bytes())?;
        self.write_attestation_manifest_config(self.soc_images.as_deref().unwrap_or(&[]))?;
        self.soc_manifest = Some(path.clone());

        Ok((path, signing_request))
    }

    /// Creates an unsigned `AuthorizationManifest` with the specified image metadata list and public key paths.
    fn create_unsigned_auth_manifest_with_metadata(
        image_metadata_list: Vec<AuthManifestImageMetadata>,
        svn: u32,
        pub_key_paths: Option<&AuthManifestPubKeysPaths>,
    ) -> Result<AuthorizationManifest> {
        use zerocopy::FromBytes;

        let empty_paths = AuthManifestPubKeysPaths::default();
        let keys = pub_key_paths.unwrap_or(&empty_paths);

        let vendor_fw_ecc_pub = if let Some(path) = keys.vendor_fw_ecc_pub_key {
            Crypto::ecc_pub_key_from_pem(path)?
        } else {
            VENDOR_ECC_KEY_0_PUBLIC
        };
        let vendor_fw_lms_pub = if let Some(path) = keys.vendor_fw_lms_pub_key {
            caliptra_image_types::ImageLmsPublicKey::read_from_bytes(&std::fs::read(path)?)
                .map_err(|_| {
                    anyhow::anyhow!("Failed to parse LMS public key from {}", path.display())
                })?
        } else {
            VENDOR_LMS_KEY_0_PUBLIC
        };
        let vendor_fw_mldsa_pub = if let Some(path) = keys.vendor_fw_mldsa_pub_key {
            Crypto::mldsa_pub_key_from_file(path)?
        } else {
            VENDOR_MLDSA_KEY_0_PUBLIC
        };

        let vendor_man_ecc_pub = if let Some(path) = keys.vendor_man_ecc_pub_key {
            Crypto::ecc_pub_key_from_pem(path)?
        } else {
            VENDOR_ECC_KEY_1_PUBLIC
        };
        let vendor_man_lms_pub = if let Some(path) = keys.vendor_man_lms_pub_key {
            caliptra_image_types::ImageLmsPublicKey::read_from_bytes(&std::fs::read(path)?)
                .map_err(|_| {
                    anyhow::anyhow!("Failed to parse LMS public key from {}", path.display())
                })?
        } else {
            VENDOR_LMS_KEY_1_PUBLIC
        };
        let vendor_man_mldsa_pub = if let Some(path) = keys.vendor_man_mldsa_pub_key {
            Crypto::mldsa_pub_key_from_file(path)?
        } else {
            VENDOR_MLDSA_KEY_0_PUBLIC
        };

        let owner_fw_ecc_pub = if let Some(path) = keys.owner_fw_ecc_pub_key {
            Crypto::ecc_pub_key_from_pem(path)?
        } else {
            OWNER_ECC_KEY_PUBLIC
        };
        let owner_fw_lms_pub = if let Some(path) = keys.owner_fw_lms_pub_key {
            caliptra_image_types::ImageLmsPublicKey::read_from_bytes(&std::fs::read(path)?)
                .map_err(|_| {
                    anyhow::anyhow!("Failed to parse LMS public key from {}", path.display())
                })?
        } else {
            OWNER_LMS_KEY_PUBLIC
        };
        let owner_fw_mldsa_pub = if let Some(path) = keys.owner_fw_mldsa_pub_key {
            Crypto::mldsa_pub_key_from_file(path)?
        } else {
            OWNER_MLDSA_KEY_PUBLIC
        };

        let owner_man_ecc_pub = if let Some(path) = keys.owner_man_ecc_pub_key {
            Crypto::ecc_pub_key_from_pem(path)?
        } else {
            OWNER_ECC_KEY_PUBLIC
        };
        let owner_man_lms_pub = if let Some(path) = keys.owner_man_lms_pub_key {
            caliptra_image_types::ImageLmsPublicKey::read_from_bytes(&std::fs::read(path)?)
                .map_err(|_| {
                    anyhow::anyhow!("Failed to parse LMS public key from {}", path.display())
                })?
        } else {
            OWNER_LMS_KEY_PUBLIC
        };
        let owner_man_mldsa_pub = if let Some(path) = keys.owner_man_mldsa_pub_key {
            Crypto::mldsa_pub_key_from_file(path)?
        } else {
            OWNER_MLDSA_KEY_PUBLIC
        };

        let vendor_fw_key_info = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: vendor_fw_ecc_pub,
                lms_pub_key: vendor_fw_lms_pub,
                mldsa_pub_key: vendor_fw_mldsa_pub,
            },
            priv_keys: None,
        };

        let vendor_man_key_info = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: vendor_man_ecc_pub,
                lms_pub_key: vendor_man_lms_pub,
                mldsa_pub_key: vendor_man_mldsa_pub,
            },
            priv_keys: None,
        };

        let owner_fw_key_info = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: owner_fw_ecc_pub,
                lms_pub_key: owner_fw_lms_pub,
                mldsa_pub_key: owner_fw_mldsa_pub,
            },
            priv_keys: None,
        };

        let owner_man_key_info = AuthManifestGeneratorKeyConfig {
            pub_keys: AuthManifestPubKeysConfig {
                ecc_pub_key: owner_man_ecc_pub,
                lms_pub_key: owner_man_lms_pub,
                mldsa_pub_key: owner_man_mldsa_pub,
            },
            priv_keys: None,
        };

        let gen_config = AuthManifestGeneratorConfig {
            vendor_fw_key_info: Some(vendor_fw_key_info),
            vendor_man_key_info: Some(vendor_man_key_info),
            owner_fw_key_info: Some(owner_fw_key_info),
            owner_man_key_info: Some(owner_man_key_info),
            image_metadata_list,
            version: 1,
            flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
            pqc_key_type: keys.pqc_key_type.unwrap_or(DEFAULT_PQC_KEY_TYPE),
            svn,
        };

        let gen = AuthManifestGenerator::new(Crypto::default());
        gen.generate(&gen_config)
    }
}

#[derive(Debug, Clone)]
pub struct ImageCfg {
    pub path: PathBuf,
    pub network_filename: Option<String>,
    pub load_addr: u64,
    pub staging_addr: u64,
    pub image_id: u32,
    pub exec_bit: u32,
    pub component_id: u32,
    pub is_tcb: bool,
    pub is_ak_target: bool,
    pub is_export_cdi_target: bool,
    pub feature: String,
}
impl Default for ImageCfg {
    fn default() -> Self {
        ImageCfg {
            path: PathBuf::new(),
            network_filename: None,
            load_addr: 0,
            staging_addr: 0,
            image_id: 0,
            // exec_bit must be >= 2 (bits 0 and 1 are reserved by Caliptra)
            exec_bit: 2,
            component_id: 0,
            is_tcb: false,
            is_ak_target: false,
            is_export_cdi_target: false,
            feature: String::new(),
        }
    }
}

impl FromStr for ImageCfg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split(',').collect();
        if !(7..=10).contains(&parts.len()) {
            return Err(
                "Expected format: <path>,<load_addr>,<staging_addr>,<image_id>,<exec_bit>,<component_id>,<feature>[,<is_tcb>[,<is_ak_target>[,<network_filename>]]]".into(),
            );
        }

        let path = PathBuf::from(parts[0]);
        let network_filename = parts
            .get(9)
            .filter(|value| !value.is_empty())
            .map(|value| value.to_string());
        let load_addr = u64::from_str_radix(parts[1].trim_start_matches("0x"), 16)
            .map_err(|e: ParseIntError| e.to_string())?;
        let staging_addr = u64::from_str_radix(parts[2].trim_start_matches("0x"), 16)
            .map_err(|e: ParseIntError| e.to_string())?;
        let image_id = parts[3].parse::<u32>().map_err(|e| e.to_string())?;
        let exec_bit = parts[4].parse::<u32>().map_err(|e| e.to_string())?;
        let component_id = parts[5].parse::<u32>().map_err(|e| e.to_string())?;
        let feature = parts[6].to_string();
        let is_tcb = if let Some(is_tcb) = parts.get(7) {
            is_tcb.parse::<bool>().map_err(|e| e.to_string())?
        } else {
            false
        };
        let is_ak_target = if let Some(is_ak_target) = parts.get(8) {
            is_ak_target.parse::<bool>().map_err(|e| e.to_string())?
        } else {
            false
        };

        Ok(ImageCfg {
            path,
            network_filename,
            load_addr,
            staging_addr,
            image_id,
            exec_bit,
            component_id,
            is_tcb,
            is_ak_target,
            is_export_cdi_target: false,
            feature,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn local_core_cache_version_tracks_the_actual_checkout() {
        let output = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(crate::caliptra_sw_workspace_root())
            .output()
            .unwrap();
        assert!(output.status.success());
        let revision = String::from_utf8(output.stdout).unwrap().trim().to_owned();
        assert_eq!(crate::caliptra_source_revision().unwrap(), revision);
        let expected = crate::caliptra_source_changes()
            .unwrap()
            .is_empty()
            .then_some(revision);
        assert_eq!(
            super::CaliptraBuilder::caliptra_version().unwrap(),
            expected
        );
    }

    #[test]
    fn core_build_process_explicitly_selects_hardware() {
        use caliptra_mcu_hw_revision::HardwareRevision::{Latest, V2_1};
        for revision in [V2_1, Latest] {
            let command = super::CaliptraBuilder::core_build_command_for_revision(revision);
            assert!(command.get_envs().any(|(key, value)| {
                key == caliptra_mcu_hw_revision::ENV
                    && value == Some(std::ffi::OsStr::new(revision.as_str()))
            }));
        }
    }

    #[test]
    fn hardware_revision_cache_paths_do_not_alias() {
        use caliptra_mcu_hw_revision::HardwareRevision::{Latest, V2_1};
        for name in [
            "caliptra-rom-source-emulator.bin",
            "caliptra-rom-rom-2_1_2-fpga.bin",
            "caliptra-fw-bundle-source-emulator-0-key1-lms.bin",
        ] {
            let stable = super::CaliptraBuilder::cache_path_for_revision(V2_1, name);
            let latest = super::CaliptraBuilder::cache_path_for_revision(Latest, name);
            assert_ne!(stable, latest);
            assert_ne!(stable, crate::target_dir().join(name));
            assert_eq!(
                stable,
                super::CaliptraBuilder::cache_path_for_revision(V2_1, name)
            );
            assert!(stable
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("rev_2_1-"));
            assert!(latest
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("latest-"));
        }
    }

    use super::*;
    use caliptra_auth_man_types::OWNER_AUTH_MANIFEST_MARKER;
    use tempfile::tempdir;

    #[test]
    fn command_auth_reuses_existing_reserved_key_metadata() {
        use caliptra_auth_man_types::AUTH_MANIFEST_UEID_FW_ID;

        assert_eq!(AUTH_MANIFEST_UEID_FW_ID, 0x0000_0FFF);
        assert_eq!(V_AUTH_KEY_ID, 4);
        assert_eq!(OWNER_MEASUREMENT_POLICY_IDENTIFIER, 5);
        assert_eq!(O_AUTH_KEY_ID, 6);
        let builder = CaliptraBuilder::new(&crate::CaliptraBuildArgs::default())
            .with_command_auth_key_digests(Some([0x11; 48]), None)
            .unwrap();
        let metadata = builder.configured_vendor_auth_key_metadata();
        assert_eq!(metadata.fw_id, V_AUTH_KEY_ID);
        assert_eq!(metadata.component_id, V_AUTH_KEY_ID);
        assert_eq!(metadata.digest, [0x11; 48]);
        assert_eq!(metadata.flags, 0);
        assert_eq!(metadata.image_load_address.lo, 0);
        assert_eq!(metadata.image_load_address.hi, 0);
        assert_eq!(metadata.image_staging_address.lo, 0);
        assert_eq!(metadata.image_staging_address.hi, 0);
    }

    #[test]
    fn command_auth_configuration_updates_existing_imes_without_duplicates() {
        let directory = tempdir().unwrap();
        let firmware = directory.path().join("mcu.bin");
        std::fs::write(&firmware, b"command authorization test firmware").unwrap();
        let args = crate::CaliptraBuildArgs {
            mcu_firmware: Some(firmware),
            owner_soc_images: Some(Vec::new()),
            target_dir: Some(directory.path().to_path_buf()),
            ..Default::default()
        };
        let mut unconfigured = CaliptraBuilder::new(&args);
        let original_path = directory.path().join("without-command-keys.bin");
        let (path, _) = unconfigured
            .get_unsigned_auth_manifest(original_path.to_str(), None)
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        let manifest = AuthorizationManifest::read_from_bytes(&bytes).unwrap();
        assert_eq!(manifest.image_metadata_col.entry_count, 2);
        assert_eq!(
            manifest
                .image_metadata_col
                .image_metadata_list
                .iter()
                .find(|entry| entry.fw_id == V_AUTH_KEY_ID)
                .unwrap()
                .digest,
            VENDOR_AUTH_KEY_ANCHOR
        );
        let legacy_owner = unconfigured.get_owner_soc_images_metadata().unwrap();
        assert_eq!(legacy_owner.len(), 2);

        let mut configured = CaliptraBuilder::new(&args)
            .with_command_auth_key_digests(Some([0x11; 48]), Some([0x22; 48]))
            .unwrap();
        let original_path = directory.path().join("with-command-keys.bin");
        let (path, _) = configured
            .get_unsigned_auth_manifest(original_path.to_str(), None)
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        let manifest = AuthorizationManifest::read_from_bytes(&bytes).unwrap();
        let entries = &manifest.image_metadata_col.image_metadata_list
            [..manifest.image_metadata_col.entry_count as usize];
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.fw_id == V_AUTH_KEY_ID)
                .unwrap()
                .digest,
            [0x11; 48]
        );
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.fw_id == V_AUTH_KEY_ID)
                .count(),
            1
        );
        assert!(entries.iter().all(|entry| entry.fw_id != O_AUTH_KEY_ID));
        assert!(AuthManifestFlags::from(manifest.preamble.flags)
            .contains(AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED));

        let owner = configured.get_owner_soc_images_metadata().unwrap();
        assert_eq!(owner.len(), 2);
        assert_eq!(
            owner
                .iter()
                .find(|entry| entry.fw_id == O_AUTH_KEY_ID)
                .unwrap()
                .digest,
            [0x22; 48]
        );
        assert_eq!(
            owner
                .iter()
                .filter(|entry| entry.fw_id == O_AUTH_KEY_ID)
                .count(),
            1
        );
        for legacy in legacy_owner {
            let entry = owner
                .iter()
                .find(|entry| entry.fw_id == legacy.fw_id)
                .unwrap();
            let expected = if legacy.fw_id == O_AUTH_KEY_ID {
                [0x22; 48]
            } else {
                legacy.digest
            };
            assert_eq!(entry.digest, expected);
            assert_eq!(entry.component_id, legacy.component_id);
            assert_eq!(entry.flags, legacy.flags);
        }
        assert!(owner.iter().all(|entry| entry.fw_id != V_AUTH_KEY_ID));
    }

    #[test]
    fn command_auth_owner_key_image_and_digest_must_agree() {
        let directory = tempdir().unwrap();
        let key_path = directory.path().join("owner-key.bin");
        std::fs::write(&key_path, b"owner command authorization key").unwrap();
        let image = ImageCfg {
            path: key_path,
            image_id: O_AUTH_KEY_ID,
            component_id: O_AUTH_KEY_ID,
            ..Default::default()
        };
        let digest = CaliptraBuilder::get_soc_manifest_metadata(&image)
            .unwrap()
            .digest;
        let args = crate::CaliptraBuildArgs {
            owner_soc_images: Some(vec![image]),
            target_dir: Some(directory.path().to_path_buf()),
            ..Default::default()
        };
        let mut matching = CaliptraBuilder::new(&args)
            .with_command_auth_key_digests(None, Some(digest))
            .unwrap();
        let entries = matching.get_owner_soc_images_metadata().unwrap();
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.fw_id == O_AUTH_KEY_ID)
                .count(),
            1
        );
        let mut conflicting = CaliptraBuilder::new(&args)
            .with_command_auth_key_digests(None, Some([0; 48]))
            .unwrap();
        assert!(conflicting.get_owner_soc_images_metadata().is_err());
    }

    #[test]
    fn command_auth_configuration_cannot_silently_change_cached_manifests() {
        let args = crate::CaliptraBuildArgs {
            soc_manifest: Some(PathBuf::from("existing-original-manifest")),
            owner_auth_manifest: Some(PathBuf::from("existing-owner-manifest")),
            ..Default::default()
        };
        assert!(CaliptraBuilder::new(&args)
            .with_command_auth_key_digests(Some([0x11; 48]), None)
            .is_err());
        assert!(CaliptraBuilder::new(&args)
            .with_command_auth_key_digests(None, Some([0x22; 48]))
            .is_err());
        assert!(CaliptraBuilder::new(&args)
            .with_command_auth_key_digests(None, None)
            .is_ok());
    }

    #[test]
    fn test_image_cfg_optional_network_filename() {
        let config: ImageCfg =
            "image.bin,0x80000000,0x60000000,2,3,4,test-feature,true,false,tftp/image.bin"
                .parse()
                .unwrap();
        assert_eq!(config.network_filename.as_deref(), Some("tftp/image.bin"));

        let config: ImageCfg = "image.bin,0x80000000,0x60000000,2,3,4,test-feature"
            .parse()
            .unwrap();
        assert_eq!(config.network_filename, None);
    }

    #[test]
    fn test_get_owner_auth_manifest_uses_owner_soc_images() {
        let temp_dir = tempdir().unwrap();
        let vendor_image_path = temp_dir.path().join("vendor-image.bin");
        let owner_image_path = temp_dir.path().join("owner-image.bin");
        let manifest_path = temp_dir.path().join("owner-auth-manifest.bin");
        std::fs::write(&vendor_image_path, b"vendor image").unwrap();
        std::fs::write(&owner_image_path, b"owner image").unwrap();

        let mut builder = CaliptraBuilder::new(&crate::CaliptraBuildArgs {
            soc_images: Some(vec![ImageCfg {
                path: vendor_image_path,
                image_id: 0x1000,
                component_id: 0x1000,
                ..Default::default()
            }]),
            owner_soc_images: Some(vec![ImageCfg {
                path: owner_image_path,
                image_id: 0x10000,
                component_id: 0x10000,
                ..Default::default()
            }]),
            soc_manifest_svn: Some(7),
            owner_manifest_svn: Some(11),
            ..Default::default()
        });

        let path = builder
            .get_owner_auth_manifest(manifest_path.to_str())
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        let manifest = OwnerAuthorizationManifest::read_from_bytes(&bytes).unwrap();

        assert_eq!(manifest.preamble.marker, OWNER_AUTH_MANIFEST_MARKER);
        assert_eq!(manifest.preamble.svn, 11);
        assert_eq!(manifest.image_metadata_col.entry_count, 3);
        assert_eq!(
            manifest.image_metadata_col.image_metadata_list[0].fw_id,
            OWNER_MEASUREMENT_POLICY_IDENTIFIER
        );
        assert_eq!(
            manifest.image_metadata_col.image_metadata_list[1].fw_id,
            O_AUTH_KEY_ID
        );
        assert_eq!(
            manifest.image_metadata_col.image_metadata_list[2].fw_id,
            0x10000
        );
    }

    #[test]
    fn test_get_owner_measurement_policy_copies_cached_to_requested_path() {
        let temp_dir = tempdir().unwrap();
        let vendor_image_path = temp_dir.path().join("vendor-image.bin");
        let owner_image_path = temp_dir.path().join("owner-image.bin");
        let manifest_file = tempfile::NamedTempFile::new().unwrap();
        let policy_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(&vendor_image_path, b"vendor image").unwrap();
        std::fs::write(&owner_image_path, b"owner image").unwrap();

        let mut builder = CaliptraBuilder::new(&crate::CaliptraBuildArgs {
            soc_images: Some(vec![ImageCfg {
                path: vendor_image_path,
                image_id: 0x1000,
                component_id: 0x1000,
                ..Default::default()
            }]),
            owner_soc_images: Some(vec![ImageCfg {
                path: owner_image_path,
                image_id: 0x10000,
                component_id: 0x10000,
                ..Default::default()
            }]),
            ..Default::default()
        });

        // First call get_owner_auth_manifest, which internally generates and caches
        // the owner measurement policy at default location.
        let _ = builder
            .get_owner_auth_manifest(manifest_file.path().to_str())
            .unwrap();

        // Second call requests the policy at a specific destination (e.g. tempfile).
        let policy_path = builder
            .get_owner_measurement_policy(policy_file.path().to_str())
            .unwrap();
        assert_eq!(policy_path, policy_file.path());

        // Verify the file was actually written/copied and is NOT empty (0 bytes).
        let metadata = std::fs::metadata(&policy_path).unwrap();
        assert!(metadata.len() > 0, "Policy file must not be 0 bytes");
    }

    #[test]
    fn test_validate_owner_soc_image_fw_ids() {
        let image = |image_id| ImageCfg {
            image_id,
            ..Default::default()
        };

        CaliptraBuilder::validate_owner_soc_images(&[
            image(OWNER_MEASUREMENT_POLICY_IDENTIFIER),
            image(O_AUTH_KEY_ID),
            image(0x0001_0000),
            image(u32::MAX),
        ])
        .unwrap();

        let err = CaliptraBuilder::validate_owner_soc_images(&[image(0x0000_ffff)]).unwrap_err();
        assert!(err.to_string().contains("outside the owner-only range"));

        let err =
            CaliptraBuilder::validate_owner_soc_images(&[image(0x0001_0000), image(0x0001_0000)])
                .unwrap_err();
        assert!(err.to_string().contains("Duplicate owner firmware ID"));
    }

    #[test]
    fn test_generate_owner_measurement_policy() {
        let owner_images = vec![
            ImageCfg {
                image_id: 0x10000,
                is_tcb: false,
                ..Default::default()
            },
            ImageCfg {
                image_id: 0x11000,
                is_tcb: true,
                ..Default::default()
            },
        ];

        let policy = CaliptraBuilder::generate_owner_measurement_policy(&owner_images).unwrap();

        // 28-byte header + (4 entries * 8 bytes) + 16-byte load list header + (2 fw_ids * 4 bytes)
        // = 28 + 32 + 16 + 8 = 84 bytes
        assert_eq!(policy.len(), 84);

        let marker = u32::from_le_bytes(policy[0..4].try_into().unwrap());
        assert_eq!(marker, 0x4D41_4F4D); // MOAM

        let manifest_size = u32::from_le_bytes(policy[4..8].try_into().unwrap());
        assert_eq!(manifest_size, 60); // 28 + 32

        let version = u32::from_le_bytes(policy[8..12].try_into().unwrap());
        assert_eq!(version, 1);

        let header_size = u32::from_le_bytes(policy[12..16].try_into().unwrap());
        assert_eq!(header_size, 28);

        let entry_count = u32::from_le_bytes(policy[16..20].try_into().unwrap());
        assert_eq!(entry_count, 4);

        let tcb_entry_count = u32::from_le_bytes(policy[20..24].try_into().unwrap());
        assert_eq!(tcb_entry_count, 3); // 0x5, 0x6, 0x11000

        let vendor_len = u16::from_le_bytes(policy[24..26].try_into().unwrap());
        let model_len = u16::from_le_bytes(policy[26..28].try_into().unwrap());
        assert_eq!(vendor_len, 0);
        assert_eq!(model_len, 0);

        // Verify entries order: 0x5 (TCB), 0x6 (TCB), 0x11000 (TCB), 0x10000 (non-TCB)
        let e0_id = u32::from_le_bytes(policy[28..32].try_into().unwrap());
        let e0_flags = u32::from_le_bytes(policy[32..36].try_into().unwrap());
        assert_eq!(e0_id, OWNER_MEASUREMENT_POLICY_IDENTIFIER);
        assert_eq!(e0_flags, 1);

        let e1_id = u32::from_le_bytes(policy[36..40].try_into().unwrap());
        let e1_flags = u32::from_le_bytes(policy[40..44].try_into().unwrap());
        assert_eq!(e1_id, O_AUTH_KEY_ID);
        assert_eq!(e1_flags, 1);

        let e2_id = u32::from_le_bytes(policy[44..48].try_into().unwrap());
        let e2_flags = u32::from_le_bytes(policy[48..52].try_into().unwrap());
        assert_eq!(e2_id, 0x11000);
        assert_eq!(e2_flags, 1);

        let e3_id = u32::from_le_bytes(policy[52..56].try_into().unwrap());
        let e3_flags = u32::from_le_bytes(policy[56..60].try_into().unwrap());
        assert_eq!(e3_id, 0x10000);
        assert_eq!(e3_flags, 0);

        // Verify Owner FW load list header: [marker: MOLL, size: 24, version: 1, entry_count: 2]
        let ll_marker = u32::from_le_bytes(policy[60..64].try_into().unwrap());
        assert_eq!(ll_marker, 0x4C4C_4F4D); // MOLL

        let ll_size = u32::from_le_bytes(policy[64..68].try_into().unwrap());
        assert_eq!(ll_size, 24); // 16 + (2 * 4)

        let ll_version = u32::from_le_bytes(policy[68..72].try_into().unwrap());
        assert_eq!(ll_version, 1);

        let ll_count = u32::from_le_bytes(policy[72..76].try_into().unwrap());
        assert_eq!(ll_count, 2);

        // Verify FW load list IDs: [0x10000, 0x11000]
        let fw0 = u32::from_le_bytes(policy[76..80].try_into().unwrap());
        let fw1 = u32::from_le_bytes(policy[80..84].try_into().unwrap());
        assert_eq!(fw0, 0x10000);
        assert_eq!(fw1, 0x11000);
    }

    #[test]
    fn test_owner_policy_rejects_ak_target() {
        let owner_images = vec![ImageCfg {
            image_id: 0x10000,
            is_ak_target: true,
            ..Default::default()
        }];
        let err = CaliptraBuilder::generate_owner_measurement_policy(&owner_images).unwrap_err();
        assert!(err
            .to_string()
            .contains("cannot be attestation key targets"));
    }

    #[test]
    fn test_owner_manifest_enforces_32_entry_limit() {
        let temp_dir = tempdir().unwrap();
        let dummy_path = temp_dir.path().join("dummy.bin");
        std::fs::write(&dummy_path, b"test").unwrap();

        // 31 owner images + 0x5 policy + 0x6 key = 33 entries (> 32)
        let mut owner_images = Vec::new();
        for i in 0..31 {
            owner_images.push(ImageCfg {
                path: dummy_path.clone(),
                image_id: 0x10000 + i,
                ..Default::default()
            });
        }
        let mut builder = CaliptraBuilder::new(&crate::CaliptraBuildArgs {
            owner_soc_images: Some(owner_images),
            ..Default::default()
        });
        let err = builder.get_owner_soc_images_metadata().unwrap_err();
        assert!(err
            .to_string()
            .contains("exceeds maximum capacity of 32 entries"));
    }

    #[test]
    fn test_validate_firmware_pqc_key_type() {
        let mut manifest = vec![0u8; IMAGE_MANIFEST_BYTE_SIZE];
        manifest[8] = FwVerificationPqcKeyType::MLDSA.into();

        CaliptraBuilder::validate_fw_pqc_key_type(&manifest, FwVerificationPqcKeyType::MLDSA)
            .unwrap();
        let err =
            CaliptraBuilder::validate_fw_pqc_key_type(&manifest, FwVerificationPqcKeyType::LMS)
                .unwrap_err();
        assert!(err.to_string().contains("does not match configured"));
    }

    #[test]
    fn test_mldsa_key_type_is_shared_by_authorization_manifests() {
        let base_manifest = CaliptraBuilder::create_auth_manifest_with_metadata_and_owner(
            vec![AuthManifestImageMetadata {
                fw_id: 0x1000,
                ..Default::default()
            }],
            0,
            None,
            FwVerificationPqcKeyType::MLDSA,
        );
        let owner_manifest = CaliptraBuilder::create_owner_auth_manifest_with_metadata_and_owner(
            vec![AuthManifestImageMetadata {
                fw_id: 0x0001_0000,
                ..Default::default()
            }],
            0,
            None,
            FwVerificationPqcKeyType::MLDSA,
        )
        .unwrap();
        let expected_key = OWNER_MLDSA_KEY_PUBLIC.0.as_bytes();

        assert_eq!(
            &base_manifest.preamble.owner_pub_keys.pqc_pub_key.0[..expected_key.len()],
            expected_key
        );
        assert_eq!(
            &owner_manifest.preamble.owner_pub_keys.pqc_pub_key.0[..expected_key.len()],
            expected_key
        );
    }

    #[test]
    fn test_create_unsigned_auth_manifest_and_request() {
        let metadata = vec![AuthManifestImageMetadata {
            fw_id: 1,
            component_id: 2,
            ..Default::default()
        }];

        let manifest =
            CaliptraBuilder::create_unsigned_auth_manifest_with_metadata(metadata, 10, None)
                .unwrap();

        assert_eq!(manifest.preamble.version, 1);
        assert_eq!(manifest.preamble.svn, 10);
        assert_eq!(
            manifest.preamble.vendor_pub_keys_signatures.ecc_sig.r,
            [0u32; 12]
        );
        assert_eq!(
            manifest.preamble.owner_pub_keys_signatures.ecc_sig.r,
            [0u32; 12]
        );

        let req = create_signing_request(&manifest).unwrap();
        assert_eq!(req.version, 1);
        assert_eq!(
            req.requests.vendor_pub_keys_signatures.digest_sha384.len(),
            96
        );
        assert_eq!(
            req.requests.owner_pub_keys_signatures.digest_sha384.len(),
            96
        );
        assert_eq!(req.requests.vendor_imc_signatures.digest_sha384.len(), 96);
        assert_eq!(req.requests.owner_imc_signatures.digest_sha384.len(), 96);
    }

    #[test]
    fn test_mcu_runtime_svn_flag_encoding_and_validation() {
        use caliptra_mcu_hw_revision::HardwareRevision::{Latest, V2_1};

        for svn in [0, 1, 42, MAX_MCU_RUNTIME_SVN] {
            let mut flags = ImageMetadataFlags(0);
            flags.set_image_source(1);
            flags.set_exec_bit(5);
            CaliptraBuilder::encode_mcu_runtime_svn_for_revision(&mut flags, Some(svn), Latest)
                .unwrap();
            assert_eq!(flags.image_source(), 1);
            assert_eq!(flags.exec_bit(), 5);
            assert_eq!(mcu_runtime_svn_from_flags(flags.0), svn);
            assert_eq!(flags.0 & !(0xFF << 16), (5 << 8) | 1);
        }

        let mut flags = ImageMetadataFlags(0);
        let err = CaliptraBuilder::encode_mcu_runtime_svn_for_revision(
            &mut flags,
            Some(MAX_MCU_RUNTIME_SVN + 1),
            Latest,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds maximum"));

        CaliptraBuilder::encode_mcu_runtime_svn_for_revision(&mut flags, None, V2_1).unwrap();
        let err = CaliptraBuilder::encode_mcu_runtime_svn_for_revision(&mut flags, Some(0), V2_1)
            .unwrap_err();
        assert!(err.to_string().contains("not supported"));
    }

    #[test]
    fn test_unsigned_auth_manifest_encodes_independent_mcu_runtime_svn() {
        let directory = tempdir().unwrap();
        let firmware = directory.path().join("mcu.bin");
        std::fs::write(&firmware, b"mcu runtime svn test firmware").unwrap();

        let revision = crate::hardware_revision().unwrap();
        let mcu_svn = revision
            .supports(caliptra_mcu_hw_revision::Capability::McuRtSvnFuse)
            .then_some(42);
        let mut builder = CaliptraBuilder::new(&crate::CaliptraBuildArgs {
            mcu_firmware: Some(firmware),
            soc_manifest_svn: Some(7),
            mcu_runtime_svn: mcu_svn,
            target_dir: Some(directory.path().to_path_buf()),
            ..Default::default()
        });
        let manifest_path = directory.path().join("mcu-svn-manifest.bin");
        let (path, _) = builder
            .get_unsigned_auth_manifest(manifest_path.to_str(), None)
            .unwrap();
        let bytes = std::fs::read(path).unwrap();
        let manifest = AuthorizationManifest::read_from_bytes(&bytes).unwrap();
        assert_eq!(manifest.preamble.svn, 7);
        let mcu_ime = manifest.image_metadata_col.image_metadata_list
            [..manifest.image_metadata_col.entry_count as usize]
            .iter()
            .find(|entry| entry.fw_id == MCU_RT_IDENTIFIER)
            .unwrap();
        assert_eq!(
            mcu_runtime_svn_from_flags(mcu_ime.flags),
            mcu_svn.unwrap_or(0)
        );
    }

    #[test]
    fn test_create_unsigned_auth_manifest_mldsa() {
        let metadata = vec![AuthManifestImageMetadata {
            fw_id: 1,
            component_id: 2,
            ..Default::default()
        }];

        let key_paths = AuthManifestPubKeysPaths {
            pqc_key_type: Some(FwVerificationPqcKeyType::MLDSA),
            ..Default::default()
        };

        let manifest = CaliptraBuilder::create_unsigned_auth_manifest_with_metadata(
            metadata,
            1,
            Some(&key_paths),
        )
        .unwrap();

        assert_eq!(manifest.preamble.version, 1);

        let req = create_signing_request(&manifest).unwrap();
        assert_eq!(req.version, 1);
    }
}
