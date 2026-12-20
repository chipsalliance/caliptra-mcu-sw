// Licensed under the Apache-2.0 license

//! Caliptra Mailbox Client Library
//!
//! This library provides communication with Caliptra devices using the Mailbox transport
//! abstraction. The UdpTransportDriver implements MailboxDriver to provide UDP-based
//! communication, which is then used through the Mailbox transport layer.

mod network_driver;
pub mod validator;

pub use network_driver::UdpTransportDriver;
pub use validator::{
    run_basic_validation, run_verbose_validation, CaliptraHwRevision, ValidationResult, Validator,
};

// Re-export the debug unlock signer trait and types from the common crate
pub use caliptra_mcu_debug_unlock_signer::{
    DebugUnlockKeys, DebugUnlockSigner, LocalDebugUnlockSigner,
};

// Re-export the command authorizer trait and types from the common crate
pub use caliptra_mcu_command_auth_challenge_signer::{
    AsymmetricCommandAuthorizer, CommandAuthChallengeSigner,
};

// Re-export config from the shared library
pub use caliptra_mcu_core_util_host_mailbox_test_config::*;

use anyhow::Result;
use caliptra_mcu_core_util_host_command_types::attestation::{
    AsymAlgo, EvidenceFormat, GetAttestationResponse, PkiEntitySlot,
};
use caliptra_mcu_core_util_host_command_types::certificate::{
    AuthSetCertChainRequest, AuthSetCertChainResponse, DpeSignerContextCertResponse,
    DpeSignerContextSignResponse, ExportAttestedCsrResponse, GetCertChainInfoResponse,
    GetCertChainResponse, ProvisionIdevCertMode, ProvisionIdevCertResponse, SetCertChainResponse,
    MAX_CERT_CHAIN_CHUNK_SIZE,
};
use caliptra_mcu_core_util_host_command_types::crypto_aes::{
    AesMode, AES_GCM_IV_SIZE, AES_GCM_TAG_SIZE, AES_IV_SIZE,
};
use caliptra_mcu_core_util_host_command_types::crypto_asymmetric::{
    EcdhFinishResponse, EcdhGenerateResponse, EcdsaPublicKeyResponse, EcdsaSignResponse,
    CMB_ECDH_ENCRYPTED_CONTEXT_SIZE, CMB_ECDH_EXCHANGE_DATA_MAX_SIZE, ECC384_SCALAR_BYTE_SIZE,
};
use caliptra_mcu_core_util_host_command_types::crypto_delete::DeleteResponse;
use caliptra_mcu_core_util_host_command_types::crypto_hash::{
    ShaAlgorithm, ShaFinalResponse, ShaInitResponse, ShaUpdateResponse, SHA_CONTEXT_SIZE,
};
use caliptra_mcu_core_util_host_command_types::crypto_hmac::{
    CmKeyUsage, Cmk, HkdfExpandResponse, HkdfExtractResponse, HmacAlgorithm,
    HmacKdfCounterResponse, HmacResponse,
};
use caliptra_mcu_core_util_host_command_types::crypto_import::ImportResponse;
use caliptra_mcu_core_util_host_command_types::debug_unlock::{
    ProdDebugUnlockReqResponse, ProdDebugUnlockTokenRequest, ProdDebugUnlockTokenResponse,
};
use caliptra_mcu_core_util_host_command_types::device_ownership_transfer::{
    DotChallengeResponse, DotDisableRequest, DotEnableRequest, DotLockRequest, DotRotateRequest,
    DotStatusResponse, DotTransitionResponse, DotUnlockRequest, GetDotBackupBlobRequest,
    GetDotBackupBlobResponse,
};
use caliptra_mcu_core_util_host_command_types::fuse::{
    FeProgRequest, FeProgResponse, FuseIncreaseMinSvnRequest, FuseIncreaseMinSvnResponse,
    FuseLockPartitionRequest, FuseLockPartitionResponse, FuseRevokeVendorPkHashRequest,
    FuseRevokeVendorPkHashResponse, FuseRevokeVendorPubKeyRequest, FuseRevokeVendorPubKeyResponse,
    GetAuthCmdChallengeResponse, OcpLockRotateHekRequest, OcpLockRotateHekResponse,
    OcpLockSetPermaHekRequest, OcpLockSetPermaHekResponse, ProvisionVendorPkHashRequest,
    ProvisionVendorPkHashResponse,
};
use caliptra_mcu_core_util_host_command_types::{
    FieldEntropyStatusResponse, GetDeviceCapabilitiesResponse, GetFirmwareVersionResponse,
    HekStatusResponse, VendorPkHashStatusResponse,
};
use caliptra_mcu_core_util_host_transport::Mailbox;
use caliptra_util_host_commands::api::attestation::{
    caliptra_cmd_get_attestation, caliptra_cmd_get_attestation_formats,
};
use caliptra_util_host_commands::api::certificate::{
    caliptra_cmd_auth_set_cert_chain, caliptra_cmd_dpe_signer_context_cert,
    caliptra_cmd_dpe_signer_context_sign, caliptra_cmd_export_attested_csr,
    caliptra_cmd_get_cert_chain, caliptra_cmd_get_cert_chain_info,
    caliptra_cmd_provision_idevid_cert, caliptra_cmd_set_cert_chain,
};
use caliptra_util_host_commands::api::crypto_aes::{
    caliptra_aes_decrypt, caliptra_aes_encrypt, caliptra_aes_gcm_decrypt, caliptra_aes_gcm_encrypt,
    AesEncryptResult, AesGcmDecryptResult, AesGcmEncryptResult,
};
use caliptra_util_host_commands::api::crypto_asymmetric::{
    caliptra_cmd_ecdh_finish, caliptra_cmd_ecdh_generate, caliptra_cmd_ecdsa_public_key,
    caliptra_cmd_ecdsa_sign, caliptra_cmd_ecdsa_verify,
};
use caliptra_util_host_commands::api::crypto_delete::caliptra_cmd_delete;
use caliptra_util_host_commands::api::crypto_hash::{
    caliptra_cmd_sha_final, caliptra_cmd_sha_init, caliptra_cmd_sha_update,
};
use caliptra_util_host_commands::api::crypto_hmac::{
    caliptra_cmd_hkdf_expand, caliptra_cmd_hkdf_extract, caliptra_cmd_hmac,
    caliptra_cmd_hmac_kdf_counter,
};
use caliptra_util_host_commands::api::crypto_import::caliptra_cmd_import;
use caliptra_util_host_commands::api::debug_unlock::{
    caliptra_cmd_prod_debug_unlock_req, caliptra_cmd_prod_debug_unlock_token,
};
use caliptra_util_host_commands::api::device_info::{
    caliptra_cmd_field_entropy_status, caliptra_cmd_get_device_capabilities,
    caliptra_cmd_get_firmware_version, caliptra_cmd_hek_status, caliptra_cmd_vendor_pk_hash_status,
};
use caliptra_util_host_commands::api::device_ownership_transfer::{
    caliptra_cmd_dot_disable, caliptra_cmd_dot_enable, caliptra_cmd_dot_lock,
    caliptra_cmd_dot_rotate, caliptra_cmd_dot_status, caliptra_cmd_dot_unlock,
    caliptra_cmd_dot_unlock_challenge, caliptra_cmd_get_dot_backup_blob,
};
use caliptra_util_host_commands::api::fuse::{
    caliptra_cmd_fe_prog, caliptra_cmd_fuse_increase_min_svn, caliptra_cmd_fuse_lock_partition,
    caliptra_cmd_fuse_revoke_vendor_pk_hash, caliptra_cmd_fuse_revoke_vendor_pub_key,
    caliptra_cmd_get_auth_challenge, caliptra_cmd_ocp_lock_rotate_hek,
    caliptra_cmd_ocp_lock_set_perma_hek, caliptra_cmd_provision_vendor_pk_hash,
};
use caliptra_util_host_session::CaliptraSession;

const DEFAULT_SESSION_ID: u32 = 1;

/// High-level Mailbox Client for communicating with Caliptra devices
pub struct MailboxClient<'a> {
    transport: Mailbox<'a>,
}

impl<'a> MailboxClient<'a> {
    /// Create a new MailboxClient with the provided mailbox driver
    pub fn new(
        mailbox_driver: &'a mut dyn caliptra_mcu_core_util_host_transport::MailboxDriver,
    ) -> Self {
        let transport = Mailbox::new(mailbox_driver);
        Self { transport }
    }

    /// Create a new MailboxClient with UDP transport
    pub fn with_udp_driver(udp_driver: &'a mut UdpTransportDriver) -> Self {
        let transport = Mailbox::new(
            udp_driver as &mut dyn caliptra_mcu_core_util_host_transport::MailboxDriver,
        );
        Self { transport }
    }

    /// Execute the GetDeviceCapabilities command and return the response
    pub fn get_device_capabilities(&mut self) -> Result<GetDeviceCapabilitiesResponse> {
        println!("Executing GetDeviceCapabilities command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_get_device_capabilities(&mut session) {
            Ok(response) => {
                println!("✓ GetDeviceCapabilities succeeded!");
                println!(
                    "  Caliptra RT capabilities: 0x{:016X}",
                    response.caliptra_runtime_capabilities()
                );
                println!(
                    "  MCU RT capabilities: 0x{:08X}",
                    response.mcu_runtime_capabilities()
                );
                println!(
                    "  External commands: 0x{:08X}",
                    response.external_command_capabilities()
                );
                println!(
                    "  Authorized subcommands: 0x{:08X}",
                    response.authorized_subcommand_capabilities()
                );
                println!("  FIPS status: {}", response.common.fips_status);
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ GetDeviceCapabilities failed: {:?}", e);
                Err(anyhow::anyhow!(
                    "GetDeviceCapabilities command failed: {:?}",
                    e
                ))
            }
        }
    }

    /// Query whether all field-entropy partitions have been provisioned.
    pub fn field_entropy_status(&mut self) -> Result<FieldEntropyStatusResponse> {
        let mut session = CaliptraSession::new(1, &mut self.transport)
            .map_err(|e| anyhow::anyhow!("Failed to create session: {e:?}"))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {e:?}"))?;
        caliptra_cmd_field_entropy_status(&mut session)
            .map_err(|e| anyhow::anyhow!("FieldEntropyStatus command failed: {e:?}"))
    }

    /// Query vendor public-key hash slot occupancy and key types.
    pub fn vendor_pk_hash_status(&mut self) -> Result<VendorPkHashStatusResponse> {
        let mut session = CaliptraSession::new(1, &mut self.transport)
            .map_err(|e| anyhow::anyhow!("Failed to create session: {e:?}"))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {e:?}"))?;
        caliptra_cmd_vendor_pk_hash_status(&mut session)
            .map_err(|e| anyhow::anyhow!("VendorPkHashStatus command failed: {e:?}"))
    }

    /// Query hardware-exported key slot occupancy and configured slot count.
    pub fn hek_status(&mut self) -> Result<HekStatusResponse> {
        let mut session = CaliptraSession::new(1, &mut self.transport)
            .map_err(|e| anyhow::anyhow!("Failed to create session: {e:?}"))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {e:?}"))?;
        caliptra_cmd_hek_status(&mut session)
            .map_err(|e| anyhow::anyhow!("HekStatus command failed: {e:?}"))
    }

    /// Execute the GetFirmwareVersion command and return the response
    pub fn get_firmware_version(&mut self, fw_id: u32) -> Result<GetFirmwareVersionResponse> {
        println!("Executing GetFirmwareVersion command (fw_id={})...", fw_id);

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_get_firmware_version(&mut session, fw_id) {
            Ok(response) => {
                println!("✓ GetFirmwareVersion succeeded!");
                println!(
                    "  Version: {}.{}.{}.{}",
                    response.version[0],
                    response.version[1],
                    response.version[2],
                    response.version[3]
                );
                println!("  Git commit hash: {:02X?}", &response.commit_id[..8]);
                println!("  FIPS status: {}", response.common.fips_status);
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ GetFirmwareVersion failed: {:?}", e);
                Err(anyhow::anyhow!(
                    "GetFirmwareVersion command failed: {:?}",
                    e
                ))
            }
        }
    }

    /// Execute SHA Init command
    ///
    /// Initializes a SHA hash context with optional initial data.
    pub fn sha_init(&mut self, algorithm: ShaAlgorithm, data: &[u8]) -> Result<ShaInitResponse> {
        println!(
            "Executing SHA Init command (algo={:?}, {} bytes)...",
            algorithm,
            data.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_sha_init(&mut session, algorithm, data) {
            Ok(response) => {
                println!("✓ SHA Init succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ SHA Init failed: {:?}", e);
                Err(anyhow::anyhow!("SHA Init command failed: {:?}", e))
            }
        }
    }

    /// Execute SHA Update command
    ///
    /// Adds more data to an existing hash context.
    pub fn sha_update(
        &mut self,
        context: &[u8; SHA_CONTEXT_SIZE],
        data: &[u8],
    ) -> Result<ShaUpdateResponse> {
        println!("Executing SHA Update command ({} bytes)...", data.len());

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_sha_update(&mut session, context, data) {
            Ok(response) => {
                println!("✓ SHA Update succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ SHA Update failed: {:?}", e);
                Err(anyhow::anyhow!("SHA Update command failed: {:?}", e))
            }
        }
    }

    /// Execute SHA Final command
    ///
    /// Finalizes the hash and returns the result.
    pub fn sha_final(
        &mut self,
        context: &[u8; SHA_CONTEXT_SIZE],
        data: &[u8],
    ) -> Result<ShaFinalResponse> {
        println!(
            "Executing SHA Final command ({} bytes remaining)...",
            data.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_sha_final(&mut session, context, data) {
            Ok(response) => {
                println!("✓ SHA Final succeeded!");
                println!("  Hash size: {} bytes", response.hash_size);
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ SHA Final failed: {:?}", e);
                Err(anyhow::anyhow!("SHA Final command failed: {:?}", e))
            }
        }
    }

    /// Compute SHA hash in one operation
    ///
    /// Convenience function that performs init and final in a single call.
    pub fn sha_hash(&mut self, algorithm: ShaAlgorithm, data: &[u8]) -> Result<ShaFinalResponse> {
        println!(
            "Executing SHA one-shot hash (algo={:?}, {} bytes)...",
            algorithm,
            data.len()
        );

        let init_resp = self.sha_init(algorithm, data)?;
        self.sha_final(&init_resp.context, &[])
    }

    /// Execute HMAC command
    ///
    /// Computes HMAC over the provided data using the specified key and algorithm.
    pub fn hmac(
        &mut self,
        cmk: &Cmk,
        algorithm: HmacAlgorithm,
        data: &[u8],
    ) -> Result<HmacResponse> {
        println!(
            "Executing HMAC command (algo={:?}, {} bytes)...",
            algorithm,
            data.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_hmac(&mut session, cmk, algorithm, data) {
            Ok(response) => {
                println!("✓ HMAC succeeded!");
                println!("  MAC size: {} bytes", response.mac_size);
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ HMAC failed: {:?}", e);
                Err(anyhow::anyhow!("HMAC command failed: {:?}", e))
            }
        }
    }

    /// Execute HMAC KDF Counter command
    ///
    /// Derives a key using HMAC-based KDF in counter mode (NIST SP 800-108).
    /// `key_size` is in bytes (e.g., 32 for 256-bit key).
    pub fn hmac_kdf_counter(
        &mut self,
        kin: &Cmk,
        algorithm: HmacAlgorithm,
        key_usage: CmKeyUsage,
        key_size: u32,
        label: &[u8],
    ) -> Result<HmacKdfCounterResponse> {
        println!(
            "Executing HMAC KDF Counter command (algo={:?}, usage={:?}, size={} bytes, label={} bytes)...",
            algorithm,
            key_usage,
            key_size,
            label.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_hmac_kdf_counter(
            &mut session,
            kin,
            algorithm,
            key_usage,
            key_size,
            label,
        ) {
            Ok(response) => {
                println!("✓ HMAC KDF Counter succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ HMAC KDF Counter failed: {:?}", e);
                Err(anyhow::anyhow!("HMAC KDF Counter command failed: {:?}", e))
            }
        }
    }

    /// Execute HKDF-Extract and return its PRK as an encrypted CMK.
    pub fn hkdf_extract(
        &mut self,
        salt: &Cmk,
        ikm: &Cmk,
        algorithm: HmacAlgorithm,
    ) -> Result<HkdfExtractResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {e:?}"))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {e:?}"))?;
        caliptra_cmd_hkdf_extract(&mut session, salt, ikm, algorithm)
            .map_err(|e| anyhow::anyhow!("HKDF-Extract command failed: {e:?}"))
    }

    /// Execute HKDF-Expand and return its output key as an encrypted CMK.
    pub fn hkdf_expand(
        &mut self,
        prk: &Cmk,
        algorithm: HmacAlgorithm,
        key_usage: CmKeyUsage,
        key_size: u32,
        info: &[u8],
    ) -> Result<HkdfExpandResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {e:?}"))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {e:?}"))?;
        caliptra_cmd_hkdf_expand(&mut session, prk, algorithm, key_usage, key_size, info)
            .map_err(|e| anyhow::anyhow!("HKDF-Expand command failed: {e:?}"))
    }

    /// Execute Import command
    ///
    /// Imports a raw key and returns an encrypted CMK (Cryptographic Mailbox Key)
    /// that can be used for HMAC, HKDF, and other cryptographic operations.
    pub fn import(&mut self, key_usage: CmKeyUsage, key: &[u8]) -> Result<ImportResponse> {
        println!(
            "Executing Import command (usage={:?}, {} bytes)...",
            key_usage,
            key.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_import(&mut session, key_usage, key) {
            Ok(response) => {
                println!("✓ Import succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ Import failed: {:?}", e);
                Err(anyhow::anyhow!("Import command failed: {:?}", e))
            }
        }
    }

    /// Execute Delete command
    ///
    /// Deletes an encrypted CMK from storage. This frees up storage slots
    /// and should be called when a key is no longer needed.
    pub fn delete(&mut self, cmk: &Cmk) -> Result<DeleteResponse> {
        println!("Executing Delete command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_delete(&mut session, cmk) {
            Ok(response) => {
                println!("✓ Delete succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ Delete failed: {:?}", e);
                Err(anyhow::anyhow!("Delete command failed: {:?}", e))
            }
        }
    }

    /// Execute AES encryption
    ///
    /// Encrypts plaintext using AES-CBC or AES-CTR mode.
    pub fn aes_encrypt(
        &mut self,
        cmk: &Cmk,
        mode: AesMode,
        plaintext: &[u8],
    ) -> Result<AesEncryptResult> {
        println!(
            "Executing AES encrypt (mode={:?}, {} bytes)...",
            mode,
            plaintext.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_aes_encrypt(&mut session, cmk, mode, plaintext) {
            Ok(result) => {
                println!(
                    "✓ AES encrypt succeeded! {} bytes ciphertext",
                    result.ciphertext.len()
                );
                Ok(result)
            }
            Err(e) => {
                eprintln!("✗ AES encrypt failed: {:?}", e);
                Err(anyhow::anyhow!("AES encrypt failed: {:?}", e))
            }
        }
    }

    /// Execute AES decryption
    ///
    /// Decrypts ciphertext using AES-CBC or AES-CTR mode.
    pub fn aes_decrypt(
        &mut self,
        cmk: &Cmk,
        mode: AesMode,
        iv: &[u8; AES_IV_SIZE],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        println!(
            "Executing AES decrypt (mode={:?}, {} bytes)...",
            mode,
            ciphertext.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_aes_decrypt(&mut session, cmk, mode, iv, ciphertext) {
            Ok(plaintext) => {
                println!(
                    "✓ AES decrypt succeeded! {} bytes plaintext",
                    plaintext.len()
                );
                Ok(plaintext)
            }
            Err(e) => {
                eprintln!("✗ AES decrypt failed: {:?}", e);
                Err(anyhow::anyhow!("AES decrypt failed: {:?}", e))
            }
        }
    }

    /// Execute AES-GCM authenticated encryption
    ///
    /// Encrypts plaintext and authenticates both plaintext and AAD.
    pub fn aes_gcm_encrypt(
        &mut self,
        cmk: &Cmk,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<AesGcmEncryptResult> {
        println!(
            "Executing AES-GCM encrypt (aad={} bytes, plaintext={} bytes)...",
            aad.len(),
            plaintext.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_aes_gcm_encrypt(&mut session, cmk, aad, plaintext) {
            Ok(result) => {
                println!(
                    "✓ AES-GCM encrypt succeeded! {} bytes ciphertext",
                    result.ciphertext.len()
                );
                Ok(result)
            }
            Err(e) => {
                eprintln!("✗ AES-GCM encrypt failed: {:?}", e);
                Err(anyhow::anyhow!("AES-GCM encrypt failed: {:?}", e))
            }
        }
    }

    /// Execute AES-GCM authenticated decryption
    ///
    /// Decrypts ciphertext and verifies the authentication tag.
    pub fn aes_gcm_decrypt(
        &mut self,
        cmk: &Cmk,
        iv: &[u8; AES_GCM_IV_SIZE],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AES_GCM_TAG_SIZE],
    ) -> Result<AesGcmDecryptResult> {
        println!(
            "Executing AES-GCM decrypt (aad={} bytes, ciphertext={} bytes)...",
            aad.len(),
            ciphertext.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_aes_gcm_decrypt(&mut session, cmk, iv, aad, ciphertext, tag) {
            Ok(result) => {
                println!(
                    "✓ AES-GCM decrypt succeeded! tag_verified={}, {} bytes plaintext",
                    result.tag_verified,
                    result.plaintext.len()
                );
                Ok(result)
            }
            Err(e) => {
                eprintln!("✗ AES-GCM decrypt failed: {:?}", e);
                Err(anyhow::anyhow!("AES-GCM decrypt failed: {:?}", e))
            }
        }
    }

    /// Get the public key from an ECDSA CMK
    ///
    /// Extracts the public key (X, Y coordinates) from an encrypted ECDSA CMK.
    pub fn ecdsa_public_key(&mut self, cmk: &Cmk) -> Result<EcdsaPublicKeyResponse> {
        println!("Executing ECDSA public key command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_ecdsa_public_key(&mut session, cmk) {
            Ok(response) => {
                println!("✓ ECDSA public key succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ ECDSA public key failed: {:?}", e);
                Err(anyhow::anyhow!("ECDSA public key command failed: {:?}", e))
            }
        }
    }

    /// Sign a message with an ECDSA CMK
    ///
    /// Signs the provided message using ECDSA-P384.
    pub fn ecdsa_sign(&mut self, cmk: &Cmk, message: &[u8]) -> Result<EcdsaSignResponse> {
        println!("Executing ECDSA sign command ({} bytes)...", message.len());

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_ecdsa_sign(&mut session, cmk, message) {
            Ok(response) => {
                println!("✓ ECDSA sign succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ ECDSA sign failed: {:?}", e);
                Err(anyhow::anyhow!("ECDSA sign command failed: {:?}", e))
            }
        }
    }

    /// Verify an ECDSA signature
    ///
    /// Verifies a signature over a message using the public key derived from the CMK.
    pub fn ecdsa_verify(
        &mut self,
        cmk: &Cmk,
        message: &[u8],
        signature_r: &[u8; ECC384_SCALAR_BYTE_SIZE],
        signature_s: &[u8; ECC384_SCALAR_BYTE_SIZE],
    ) -> Result<()> {
        println!(
            "Executing ECDSA verify command ({} bytes)...",
            message.len()
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_ecdsa_verify(&mut session, cmk, message, signature_r, signature_s) {
            Ok(_) => {
                println!("✓ ECDSA verify succeeded!");
                Ok(())
            }
            Err(e) => {
                eprintln!("✗ ECDSA verify failed: {:?}", e);
                Err(anyhow::anyhow!("ECDSA verify command failed: {:?}", e))
            }
        }
    }

    /// Generate an ephemeral ECDH keypair
    ///
    /// Returns the context (for finish) and exchange data (public key to send to peer).
    pub fn ecdh_generate(&mut self) -> Result<EcdhGenerateResponse> {
        println!("Executing ECDH generate command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_ecdh_generate(&mut session) {
            Ok(response) => {
                println!("✓ ECDH generate succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ ECDH generate failed: {:?}", e);
                Err(anyhow::anyhow!("ECDH generate command failed: {:?}", e))
            }
        }
    }

    /// Complete ECDH key exchange and derive shared secret
    ///
    /// Uses the context from ecdh_generate and the peer's public key to derive a shared CMK.
    pub fn ecdh_finish(
        &mut self,
        context: &[u8; CMB_ECDH_ENCRYPTED_CONTEXT_SIZE],
        key_usage: CmKeyUsage,
        incoming_exchange_data: &[u8; CMB_ECDH_EXCHANGE_DATA_MAX_SIZE],
    ) -> Result<EcdhFinishResponse> {
        println!(
            "Executing ECDH finish command (key_usage={:?})...",
            key_usage
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_ecdh_finish(&mut session, context, key_usage, incoming_exchange_data) {
            Ok(response) => {
                println!("✓ ECDH finish succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ ECDH finish failed: {:?}", e);
                Err(anyhow::anyhow!("ECDH finish command failed: {:?}", e))
            }
        }
    }

    /// Request a production debug unlock challenge
    ///
    /// Sends a debug unlock request and receives a challenge containing
    /// the unique device identifier and a random challenge value.
    pub fn prod_debug_unlock_req(
        &mut self,
        unlock_level: u8,
    ) -> Result<ProdDebugUnlockReqResponse> {
        println!(
            "Executing production debug unlock request (unlock_level={})...",
            unlock_level
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_prod_debug_unlock_req(&mut session, unlock_level) {
            Ok(response) => {
                println!("✓ Production debug unlock request succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ Production debug unlock request failed: {:?}", e);
                Err(anyhow::anyhow!(
                    "Production debug unlock request command failed: {:?}",
                    e
                ))
            }
        }
    }

    /// Submit a production debug unlock token
    ///
    /// Submits a signed token to complete the debug unlock flow.
    pub fn prod_debug_unlock_token(
        &mut self,
        request: &ProdDebugUnlockTokenRequest,
    ) -> Result<ProdDebugUnlockTokenResponse> {
        println!("Executing production debug unlock token command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_prod_debug_unlock_token(&mut session, request) {
            Ok(response) => {
                println!("✓ Production debug unlock token succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ Production debug unlock token failed: {:?}", e);
                Err(anyhow::anyhow!(
                    "Production debug unlock token command failed: {:?}",
                    e
                ))
            }
        }
    }

    /// Export an attested CSR from the device
    pub fn export_attested_csr(
        &mut self,
        device_key_id: u32,
        algorithm: u32,
        nonce: &[u8; 32],
    ) -> Result<ExportAttestedCsrResponse> {
        println!("Executing ExportAttestedCsr command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_export_attested_csr(&mut session, device_key_id, algorithm, nonce) {
            Ok(response) => {
                println!("✓ ExportAttestedCsr succeeded!");
                println!("  CSR data length: {} bytes", response.data_len);
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ ExportAttestedCsr failed: {:?}", e);
                Err(anyhow::anyhow!("ExportAttestedCsr command failed: {:?}", e))
            }
        }
    }

    /// Retrieve signed attestation evidence from the device
    pub fn get_attestation(
        &mut self,
        format: EvidenceFormat,
        algorithm: AsymAlgo,
        entity: PkiEntitySlot,
        nonce: &[u8; 32],
    ) -> Result<GetAttestationResponse> {
        println!("Executing GetAttestation command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_get_attestation(&mut session, format, algorithm, entity, nonce) {
            Ok(response) => {
                println!("✓ GetAttestation succeeded!");
                println!(
                    "  format: {}, evidence length: {} bytes",
                    format.name(),
                    response.data_len
                );
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ GetAttestation failed: {:?}", e);
                Err(anyhow::anyhow!("GetAttestation command failed: {:?}", e))
            }
        }
    }

    /// Query which evidence formats the device supports
    ///
    /// The returned response carries a supported-format bitmap, decodable with
    /// `supported_formats()`.
    pub fn get_attestation_formats(&mut self) -> Result<GetAttestationResponse> {
        println!("Executing GetAttestation format query...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_get_attestation_formats(&mut session) {
            Ok(response) => {
                println!("✓ GetAttestation format query succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ GetAttestation format query failed: {:?}", e);
                Err(anyhow::anyhow!(
                    "GetAttestation format query failed: {:?}",
                    e
                ))
            }
        }
    }

    /// Query certificate chain metadata, total byte length, and raw DER SHA-384 digest.
    pub fn get_cert_chain_info(
        &mut self,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
    ) -> Result<GetCertChainInfoResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_get_cert_chain_info(&mut session, entity, algorithm)
            .map_err(|e| anyhow::anyhow!("GetCertChainInfo command failed: {:?}", e))
    }

    /// Read a chunk of the full raw DER certificate chain.
    pub fn get_cert_chain(
        &mut self,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        offset: u32,
        length: u32,
    ) -> Result<GetCertChainResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_get_cert_chain(&mut session, entity, algorithm, offset, length)
            .map_err(|e| anyhow::anyhow!("GetCertChain command failed: {:?}", e))
    }

    /// Read the complete raw DER certificate chain in chunks of `chunk_size` bytes.
    pub fn get_full_cert_chain(
        &mut self,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        chunk_size: u32,
    ) -> Result<Vec<u8>> {
        let step = chunk_size.clamp(1, MAX_CERT_CHAIN_CHUNK_SIZE as u32);
        let mut chain = Vec::new();
        let mut offset = 0u32;
        loop {
            let resp = self.get_cert_chain(entity, algorithm, offset, step)?;
            let bytes = resp.cert_bytes();
            if bytes.is_empty() {
                break;
            }
            chain.extend_from_slice(bytes);
            offset = offset
                .checked_add(bytes.len() as u32)
                .ok_or_else(|| anyhow::anyhow!("certificate chain offset overflow"))?;
            if (bytes.len() as u32) < step {
                break;
            }
        }
        Ok(chain)
    }

    /// Write a single endorsement certificate chain chunk (or erase when `offset == 0 && total_size == 0 && chunk.is_empty()`).
    pub fn set_cert_chain(
        &mut self,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        device_key_id: u32,
        offset: u32,
        total_size: u32,
        chunk: &[u8],
    ) -> Result<SetCertChainResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_set_cert_chain(
            &mut session,
            entity,
            algorithm,
            device_key_id,
            offset,
            total_size,
            chunk,
        )
        .map_err(|e| anyhow::anyhow!("SetCertChain command failed: {:?}", e))
    }

    /// Provision a complete endorsement certificate chain in chunks of `chunk_size` bytes.
    pub fn set_full_cert_chain(
        &mut self,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        device_key_id: u32,
        endorsement: &[u8],
        chunk_size: usize,
    ) -> Result<()> {
        let total_size = u32::try_from(endorsement.len())
            .map_err(|_| anyhow::anyhow!("endorsement chain length overflow"))?;
        if endorsement.is_empty() {
            self.set_cert_chain(entity, algorithm, device_key_id, 0, 0, &[])?;
            return Ok(());
        }
        let step = chunk_size.clamp(1, MAX_CERT_CHAIN_CHUNK_SIZE);
        let mut offset = 0usize;
        while offset < endorsement.len() {
            let end = (offset + step).min(endorsement.len());
            self.set_cert_chain(
                entity,
                algorithm,
                device_key_id,
                offset as u32,
                total_size,
                &endorsement[offset..end],
            )?;
            offset = end;
        }
        Ok(())
    }

    /// Provision an `IDevID` certificate or signature payload (`PopulateOnly` or `WriteOtp`).
    pub fn provision_idevid_cert(
        &mut self,
        algorithm: AsymAlgo,
        mode: ProvisionIdevCertMode,
        data: &[u8],
    ) -> Result<ProvisionIdevCertResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_provision_idevid_cert(&mut session, algorithm, mode, data)
            .map_err(|e| anyhow::anyhow!("ProvisionIdevCert command failed: {:?}", e))
    }

    /// Derive an Exported-CDI leaf X.509 certificate for `target_fw_id` (`0` uses the default `EXPORT_CDI_TARGET`).
    pub fn dpe_signer_context_cert(
        &mut self,
        target_fw_id: u32,
        algorithm: AsymAlgo,
    ) -> Result<DpeSignerContextCertResponse> {
        let mut session = CaliptraSession::new(
            DEFAULT_SESSION_ID,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_dpe_signer_context_cert(&mut session, target_fw_id, algorithm)
            .map_err(|e| anyhow::anyhow!("DpeSignerContextCert command failed: {:?}", e))
    }

    /// Sign `data` using the stashed Exported-CDI key for `target_fw_id` (`0` uses the default `EXPORT_CDI_TARGET`).
    pub fn dpe_signer_context_sign(
        &mut self,
        target_fw_id: u32,
        algorithm: AsymAlgo,
        data: &[u8],
    ) -> Result<DpeSignerContextSignResponse> {
        let mut session = CaliptraSession::new(
            DEFAULT_SESSION_ID,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_dpe_signer_context_sign(&mut session, target_fw_id, algorithm, data)
            .map_err(|e| anyhow::anyhow!("DpeSignerContextSign command failed: {:?}", e))
    }

    /// Execute `MC_AUTH_SET_CERT_CHAIN` (`0x4D41_5343`, `"MASC"`) via `0x0000_0012` (`AuthorizedCommand`).
    pub fn auth_set_cert_chain(
        &mut self,
        request: &AuthSetCertChainRequest,
    ) -> Result<AuthSetCertChainResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_auth_set_cert_chain(&mut session, request)
            .map_err(|e| anyhow::anyhow!("AuthSetCertChain command failed: {:?}", e))
    }

    /// Request an authorization command challenge nonce
    ///
    /// Returns a 48-byte random challenge that must be included in the
    /// hybrid-signature transcript for the next authorized command.
    pub fn get_auth_challenge(&mut self) -> Result<GetAuthCmdChallengeResponse> {
        println!("Executing GetAuthCmdChallenge command...");

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_get_auth_challenge(&mut session) {
            Ok(response) => {
                println!("✓ GetAuthCmdChallenge succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ GetAuthCmdChallenge failed: {:?}", e);
                Err(anyhow::anyhow!(
                    "GetAuthCmdChallenge command failed: {:?}",
                    e
                ))
            }
        }
    }

    /// Program field entropy for an OTP partition (authorized command)
    ///
    /// The request carries a valid hybrid signature over
    /// `cmd_id(BE) || partition(LE) || metadata || nonce` and the corresponding public
    /// keys.
    pub fn fe_prog(&mut self, request: &FeProgRequest) -> Result<FeProgResponse> {
        println!(
            "Executing FE_PROG command (partition={})...",
            request.partition
        );

        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;

        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;

        match caliptra_cmd_fe_prog(&mut session, request) {
            Ok(response) => {
                println!("✓ FE_PROG succeeded!");
                Ok(response)
            }
            Err(e) => {
                eprintln!("✗ FE_PROG failed: {:?}", e);
                Err(anyhow::anyhow!("FE_PROG command failed: {:?}", e))
            }
        }
    }

    pub fn dot_status(&mut self) -> Result<DotStatusResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_dot_status(&mut session)
            .map_err(|error| anyhow::anyhow!("DOT_STATUS command failed: {error:?}"))
    }

    pub fn dot_enable(&mut self, request: &DotEnableRequest) -> Result<DotTransitionResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_dot_enable(&mut session, request)
            .map_err(|error| anyhow::anyhow!("DOT_ENABLE command failed: {error:?}"))
    }

    pub fn dot_lock(&mut self, request: &DotLockRequest) -> Result<DotTransitionResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_dot_lock(&mut session, request)
            .map_err(|error| anyhow::anyhow!("DOT_LOCK command failed: {error:?}"))
    }

    pub fn get_dot_backup_blob(
        &mut self,
        request: &GetDotBackupBlobRequest,
    ) -> Result<GetDotBackupBlobResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_get_dot_backup_blob(&mut session, request)
            .map_err(|error| anyhow::anyhow!("GET_DOT_BACKUP_BLOB command failed: {error:?}"))
    }

    pub fn dot_rotate(&mut self, request: &DotRotateRequest) -> Result<DotTransitionResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_dot_rotate(&mut session, request)
            .map_err(|error| anyhow::anyhow!("DOT_ROTATE command failed: {error:?}"))
    }

    pub fn dot_unlock_challenge(&mut self) -> Result<DotChallengeResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_dot_unlock_challenge(&mut session)
            .map_err(|error| anyhow::anyhow!("DOT_UNLOCK_CHALLENGE command failed: {error:?}"))
    }

    pub fn dot_unlock(&mut self, request: &DotUnlockRequest) -> Result<DotTransitionResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_dot_unlock(&mut session, request)
            .map_err(|error| anyhow::anyhow!("DOT_UNLOCK command failed: {error:?}"))
    }

    pub fn dot_disable(&mut self, request: &DotDisableRequest) -> Result<DotTransitionResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|error| anyhow::anyhow!("Failed to create session: {error:?}"))?;
        session
            .connect()
            .map_err(|error| anyhow::anyhow!("Failed to connect to device: {error:?}"))?;
        caliptra_cmd_dot_disable(&mut session, request)
            .map_err(|error| anyhow::anyhow!("DOT_DISABLE command failed: {error:?}"))
    }

    /// Provision a vendor public-key hash (authorized command).
    pub fn provision_vendor_pk_hash(
        &mut self,
        request: &ProvisionVendorPkHashRequest,
    ) -> Result<ProvisionVendorPkHashResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_provision_vendor_pk_hash(&mut session, request)
            .map_err(|e| anyhow::anyhow!("ProvisionVendorPkHash command failed: {:?}", e))
    }

    /// Increase the selected minimum SVN (authorized command).
    pub fn fuse_increase_min_svn(
        &mut self,
        request: &FuseIncreaseMinSvnRequest,
    ) -> Result<FuseIncreaseMinSvnResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_fuse_increase_min_svn(&mut session, request)
            .map_err(|e| anyhow::anyhow!("FuseIncreaseMinSvn command failed: {:?}", e))
    }

    /// Revoke a vendor public key (authorized command).
    pub fn fuse_revoke_vendor_pub_key(
        &mut self,
        request: &FuseRevokeVendorPubKeyRequest,
    ) -> Result<FuseRevokeVendorPubKeyResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_fuse_revoke_vendor_pub_key(&mut session, request)
            .map_err(|e| anyhow::anyhow!("FuseRevokeVendorPubKey command failed: {:?}", e))
    }

    /// Revoke a vendor public-key hash (authorized command).
    pub fn fuse_revoke_vendor_pk_hash(
        &mut self,
        request: &FuseRevokeVendorPkHashRequest,
    ) -> Result<FuseRevokeVendorPkHashResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_fuse_revoke_vendor_pk_hash(&mut session, request)
            .map_err(|e| anyhow::anyhow!("FuseRevokeVendorPkHash command failed: {:?}", e))
    }

    /// Lock a fuse partition (authorized command).
    pub fn fuse_lock_partition(
        &mut self,
        request: &FuseLockPartitionRequest,
    ) -> Result<FuseLockPartitionResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_fuse_lock_partition(&mut session, request)
            .map_err(|e| anyhow::anyhow!("FuseLockPartition command failed: {:?}", e))
    }

    /// Rotate the active HEK (authorized command).
    pub fn ocp_lock_rotate_hek(
        &mut self,
        request: &OcpLockRotateHekRequest,
    ) -> Result<OcpLockRotateHekResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_ocp_lock_rotate_hek(&mut session, request)
            .map_err(|e| anyhow::anyhow!("OcpLockRotateHek command failed: {:?}", e))
    }

    /// Set permanent HEK (authorized command).
    pub fn ocp_lock_set_perma_hek(
        &mut self,
        request: &OcpLockSetPermaHekRequest,
    ) -> Result<OcpLockSetPermaHekResponse> {
        let mut session = CaliptraSession::new(
            1,
            &mut self.transport as &mut dyn caliptra_mcu_core_util_host_transport::Transport,
        )
        .map_err(|e| anyhow::anyhow!("Failed to create session: {:?}", e))?;
        session
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect to device: {:?}", e))?;
        caliptra_cmd_ocp_lock_set_perma_hek(&mut session, request)
            .map_err(|e| anyhow::anyhow!("OcpLockSetPermaHek command failed: {:?}", e))
    }
}
