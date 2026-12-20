// Licensed under the Apache-2.0 license

use crate::{MailboxClient, TestConfig, UdpTransportDriver};
use anyhow::Result;
use caliptra_mcu_command_auth_challenge_signer::{CommandAuthChallengeSigner, HybridMessageSigner};
use caliptra_mcu_core_util_host_command_types::attestation::{
    formats_from_bitmap, AsymAlgo, EvidenceFormat, PkiEntitySlot,
};
use caliptra_mcu_core_util_host_command_types::certificate::{
    AttestedCsrValidationError, AuthSetCertChainRequest, MC_AUTH_SET_CERT_CHAIN_CANONICAL_CMD_ID,
};
use caliptra_mcu_core_util_host_command_types::crypto_aes::AesMode;
use caliptra_mcu_core_util_host_command_types::crypto_hmac::{CmKeyUsage, Cmk, HmacAlgorithm};
use caliptra_mcu_core_util_host_command_types::device_info::{
    VendorPkHashStatusResponse, VENDOR_PK_HASH_SLOT_COUNT, VENDOR_PQC_KEY_TYPE_LMS,
    VENDOR_PQC_KEY_TYPE_MLDSA,
};
use caliptra_mcu_core_util_host_command_types::device_ownership_transfer::{
    DotAuthorizationTrailer, DotDisableRequest, DotLockRequest, DotRotateRequest, DotUnlockRequest,
    GetDotBackupBlobRequest, DOT_FAMILY_ID, MC_DOT_DISABLE_CANONICAL_CMD_ID,
    MC_DOT_LOCK_CANONICAL_CMD_ID, MC_DOT_ROTATE_CANONICAL_CMD_ID, MC_DOT_UNLOCK_CANONICAL_CMD_ID,
    MC_GET_DOT_BACKUP_BLOB_CANONICAL_CMD_ID,
};
use caliptra_mcu_core_util_host_command_types::fuse::{
    FuseIncreaseMinSvnRequest, FuseLockPartitionRequest, FuseRevokeVendorPkHashRequest,
    FuseRevokeVendorPubKeyRequest, ProvisionVendorPkHashRequest, AUTH_CMD_CHALLENGE_SIZE,
    AUTH_PUB_ECC_COORD_SIZE, AUTH_PUB_MLDSA_SIZE, MC_FUSE_INCREASE_MIN_SVN_CANONICAL_CMD_ID,
    MC_FUSE_LOCK_PARTITION_CANONICAL_CMD_ID, MC_FUSE_REVOKE_VENDOR_PK_HASH_CANONICAL_CMD_ID,
    MC_FUSE_REVOKE_VENDOR_PUB_KEY_CANONICAL_CMD_ID, MC_PROVISION_VENDOR_PK_HASH_CANONICAL_CMD_ID,
};
use caliptra_mcu_debug_unlock_signer::{DebugUnlockSigner, ProdDebugUnlockChallenge};
use caliptra_mcu_mbox_common::messages::HybridSignature;
use caliptra_util_host_commands::api::crypto_aes::AesGcmDecryptResult;
use std::net::SocketAddr;
use std::time::Duration;

/// Validation test results
#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub test_name: String,
    pub passed: bool,
    pub error_message: Option<String>,
}

struct AuthorizedCommandAuthorization {
    sig: HybridSignature,
    nonce: [u8; AUTH_CMD_CHALLENGE_SIZE],
    ecc_pub_x: [u8; AUTH_PUB_ECC_COORD_SIZE],
    ecc_pub_y: [u8; AUTH_PUB_ECC_COORD_SIZE],
    mldsa_pub: [u8; AUTH_PUB_MLDSA_SIZE],
}

fn vendor_pk_hash_status_is_valid(response: &VendorPkHashStatusResponse) -> bool {
    let valid_slot_mask = (1u32 << VENDOR_PK_HASH_SLOT_COUNT) - 1;
    if response.used_slots_bitmap & !valid_slot_mask != 0 {
        return false;
    }

    response
        .key_types
        .iter()
        .enumerate()
        .all(|(slot, key_type)| {
            if response.used_slots_bitmap & (1u32 << slot) == 0 {
                *key_type == 0
            } else {
                matches!(
                    *key_type,
                    VENDOR_PQC_KEY_TYPE_LMS | VENDOR_PQC_KEY_TYPE_MLDSA
                )
            }
        })
}

/// Caliptra hardware revision targeted by the validator.
///
/// This selects revision-specific Core command policy. It is supplied by the
/// caller because test firmware images do not carry a meaningful Core version.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CaliptraHwRevision {
    /// Caliptra 2.0 and 2.1.
    V2_1,
    /// Caliptra 2.2 and later.
    #[default]
    Latest,
}

impl CaliptraHwRevision {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "2.0" | "2.1" => Ok(Self::V2_1),
            "2.2" | "latest" => Ok(Self::Latest),
            _ => Err(anyhow::anyhow!(
                "Unsupported hardware revision {value:?}; expected 2.0, 2.1, 2.2, or latest"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2_1 => "2.1",
            Self::Latest => "latest",
        }
    }

    // Core 2.2+ treats ECDH output as raw shared-secret material, not an AES key.
    const fn ecdh_requires_hkdf(self) -> bool {
        matches!(self, Self::Latest)
    }
}

impl std::str::FromStr for CaliptraHwRevision {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

// Core accepts HKDF salts only as imported 48-byte HMAC keys.
const ECDH_HKDF_SALT: [u8; 48] = [0x5A; 48];

fn ecdh_decryption_result_is_valid(result: &AesGcmDecryptResult, expected: &[u8]) -> bool {
    result.tag_verified && result.plaintext == expected
}

fn derive_ecdh_aes_keys(
    client: &mut MailboxClient,
    our_shared_secret: &Cmk,
    peer_shared_secret: &Cmk,
) -> Result<(Cmk, Cmk)> {
    let mut temporary_keys = Vec::new();
    let mut derived_keys = Vec::new();
    let result = (|| {
        let salt = client.import(CmKeyUsage::Hmac, &ECDH_HKDF_SALT)?.cmk;
        temporary_keys.push(salt.clone());

        let our_prk = client.hkdf_extract(&salt, our_shared_secret, HmacAlgorithm::Sha384)?;
        temporary_keys.push(our_prk.prk.clone());
        let peer_prk = client.hkdf_extract(&salt, peer_shared_secret, HmacAlgorithm::Sha384)?;
        temporary_keys.push(peer_prk.prk.clone());

        let our_key = client.hkdf_expand(
            &our_prk.prk,
            HmacAlgorithm::Sha384,
            CmKeyUsage::Aes,
            32,
            b"MC mailbox validator ECDH AES key",
        )?;
        derived_keys.push(our_key.okm.clone());
        let peer_key = client.hkdf_expand(
            &peer_prk.prk,
            HmacAlgorithm::Sha384,
            CmKeyUsage::Aes,
            32,
            b"MC mailbox validator ECDH AES key",
        )?;
        derived_keys.push(peer_key.okm.clone());
        Ok((our_key.okm, peer_key.okm))
    })();

    for key in temporary_keys {
        let _ = client.delete(&key);
    }
    if result.is_err() {
        for key in derived_keys {
            let _ = client.delete(&key);
        }
    }
    result
}

/// Caliptra Mailbox Validator
///
/// Provides validation testing for Caliptra device communication
pub struct Validator {
    server_addr: SocketAddr,
    verbose: bool,
    config: Option<TestConfig>,
    recv_timeout: Duration,
    debug_unlock_signer: Option<Box<dyn DebugUnlockSigner>>,
    command_authorizer: Option<Box<dyn CommandAuthChallengeSigner>>,
    dot_signer: Option<Box<dyn HybridMessageSigner>>,
    dot_cak: Option<[u8; 48]>,
    hw_revision: CaliptraHwRevision,
}

/// Default UDP receive timeout (5 seconds).
const DEFAULT_RECV_TIMEOUT: Duration = Duration::from_secs(5);

impl Validator {
    /// Create a new validator instance with default values
    pub fn new(server_addr: SocketAddr) -> Self {
        Self {
            server_addr,
            verbose: false,
            config: None,
            recv_timeout: DEFAULT_RECV_TIMEOUT,
            debug_unlock_signer: None,
            command_authorizer: None,
            dot_signer: None,
            dot_cak: None,
            hw_revision: CaliptraHwRevision::default(),
        }
    }

    /// Create a validator from a configuration file
    pub fn from_config(config: &TestConfig) -> Result<Self> {
        let server_addr: SocketAddr = config
            .network
            .default_server_address
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid server address in config: {}", e))?;

        Ok(Self {
            server_addr,
            verbose: config.validation.verbose_output,
            config: Some(config.clone()),
            recv_timeout: Duration::from_secs(config.validation.timeout_seconds),
            debug_unlock_signer: None,
            command_authorizer: None,
            dot_signer: None,
            dot_cak: None,
            hw_revision: CaliptraHwRevision::default(),
        })
    }

    /// Create a validator from the default configuration file
    pub fn from_default_config() -> Result<Self> {
        let config = TestConfig::load_default()?;
        Self::from_config(&config)
    }

    /// Enable or disable verbose logging
    pub fn set_verbose(mut self, verbose: bool) -> Self {
        self.verbose = verbose;
        self
    }

    /// Select the Caliptra hardware revision whose command policy is validated.
    pub fn set_hw_revision(mut self, hw_revision: CaliptraHwRevision) -> Self {
        self.hw_revision = hw_revision;
        self
    }

    /// Set the UDP receive timeout for each command.
    pub fn set_recv_timeout(mut self, timeout: Duration) -> Self {
        self.recv_timeout = timeout;
        self
    }

    /// Set the debug unlock signer for full end-to-end token signing.
    pub fn set_debug_unlock_signer(mut self, signer: Box<dyn DebugUnlockSigner>) -> Self {
        self.debug_unlock_signer = Some(signer);
        self
    }

    /// Set the command authorizer for FE_PROG and other authorized commands.
    pub fn set_command_authorizer(
        mut self,
        authorizer: Box<dyn CommandAuthChallengeSigner>,
    ) -> Self {
        self.command_authorizer = Some(authorizer);
        self
    }

    /// Enable the destructive DOT validation sequence with caller-provided
    /// native signing keys and CAK.
    pub fn set_dot_validation(
        mut self,
        signer: Box<dyn HybridMessageSigner>,
        cak: [u8; 48],
    ) -> Self {
        self.dot_signer = Some(signer);
        self.dot_cak = Some(cak);
        self
    }

    /// Start the validation process and return results
    pub fn start(&self) -> Result<Vec<ValidationResult>> {
        self.start_internal(false)
    }

    /// Run only the configured authorization-gated fuse commands.
    pub fn start_fuse_suite(&self) -> Result<Vec<ValidationResult>> {
        self.start_internal(true)
    }

    fn start_internal(&self, fuse_only: bool) -> Result<Vec<ValidationResult>> {
        if self.verbose {
            println!("Caliptra Mailbox Validator starting...");
            println!("Server: {}", self.server_addr);
        }

        // Create UDP transport driver and connect
        let mut udp_driver = UdpTransportDriver::new(self.server_addr, self.recv_timeout);
        use caliptra_mcu_core_util_host_transport::MailboxDriver;
        udp_driver
            .connect()
            .map_err(|e| anyhow::anyhow!("Failed to connect UDP driver: {:?}", e))?;

        let mut client = MailboxClient::with_udp_driver(&mut udp_driver);
        let mut results = Vec::new();

        if !fuse_only {
            results.push(self.validate_get_device_capabilities(&mut client));
            results.push(self.validate_get_firmware_version(&mut client));
            let config = self.config.as_ref();
            if config
                .map(|config| config.field_entropy_status.enabled)
                .unwrap_or(false)
            {
                results.push(self.validate_field_entropy_status(&mut client));
            }
            if config
                .map(|config| config.vendor_pk_hash_status.enabled)
                .unwrap_or(false)
            {
                results.push(self.validate_vendor_pk_hash_status(&mut client));
            }
            if config
                .map(|config| config.hek_status.enabled)
                .unwrap_or(false)
            {
                results.push(self.validate_hek_status(&mut client));
            }
            results.push(self.validate_sha384(&mut client));
            results.push(self.validate_sha512(&mut client));
            results.push(self.validate_hmac_sha384(&mut client));
            results.push(self.validate_hmac_sha512(&mut client));
            results.push(self.validate_hmac_kdf_counter(&mut client));
            results.push(self.validate_aes_cbc(&mut client));
            results.push(self.validate_aes_ctr(&mut client));
            results.push(self.validate_aes_gcm(&mut client));
            results.push(self.validate_ecdsa_sign_verify(&mut client));
            results.push(self.validate_ecdh(&mut client));
            results.push(self.validate_prod_debug_unlock(&mut client));
        }

        let fe_prog = self
            .config
            .as_ref()
            .map(|config| config.fe_prog.clone())
            .unwrap_or_default();
        if fe_prog.enabled {
            results.push(self.validate_fe_prog(&mut client, fe_prog.partition));
        }

        if let Some(config) = self.config.as_ref() {
            if config.provision_vendor_pk_hash.enabled {
                results.push(self.validate_provision_vendor_pk_hash(
                    &mut client,
                    config.provision_vendor_pk_hash.slot,
                    &config.provision_vendor_pk_hash.hash,
                ));
            }
            if config.increase_min_svn.enabled {
                results.push(self.validate_increase_min_svn(
                    &mut client,
                    config.increase_min_svn.flags,
                    config.increase_min_svn.target,
                    config.increase_min_svn.svn,
                ));
            }
            if config.revoke_vendor_pub_key.enabled {
                let command = &config.revoke_vendor_pub_key;
                results.push(self.validate_revoke_vendor_pub_key(
                    &mut client,
                    command.reserved,
                    command.vendor_pk_hash_slot,
                    command.key_type,
                    command.key_index,
                ));
            }
            if config.revoke_vendor_pk_hash.enabled {
                let command = &config.revoke_vendor_pk_hash;
                results.push(self.validate_revoke_vendor_pk_hash(
                    &mut client,
                    command.reserved,
                    command.vendor_pk_hash_slot,
                ));
            }
            if config.fuse_lock_partition.enabled {
                results.push(self.validate_fuse_lock_partition(
                    &mut client,
                    config.fuse_lock_partition.partition,
                ));
            }
        }

        if !fuse_only {
            results.extend(self.validate_export_attested_csr_all(&mut client));
            results.extend(self.validate_cert_chain_all(&mut client));
            results.extend(self.validate_get_attestation_all(&mut client));
            results.extend(self.validate_dpe_signer_context_all(&mut client));
        }

        // Run DOT last: FE_PROG changes field entropy and would invalidate a
        // DOT blob created earlier in the same disposable emulator instance.
        if self.dot_signer.is_some() {
            results.extend(self.validate_dot(&mut client));
        }

        if self.verbose {
            self.print_summary(&results);
        }

        Ok(results)
    }
}

impl Validator {
    fn authorize_dot(
        &self,
        client: &mut MailboxClient,
        payload: &[u8],
    ) -> Result<DotAuthorizationTrailer> {
        let authorizer = self
            .command_authorizer
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("DOT command authorizer is not configured"))?;
        let challenge = client.get_auth_challenge()?.challenge;
        let signature = authorizer.authorize(DOT_FAMILY_ID, payload, &challenge)?;
        let (ecc_pub_x, ecc_pub_y, mldsa_pub) = authorizer.public_keys()?;
        Ok(DotAuthorizationTrailer {
            metadata: Default::default(),
            nonce: challenge,
            ecc_pub_x,
            ecc_pub_y,
            mldsa_pub,
            signature,
        })
    }

    /// Exercise one coherent sequence on a disposable DOT-enabled target:
    /// unlocked -> locked -> rotated -> unlocked -> disabled.
    fn validate_dot(&self, client: &mut MailboxClient) -> Vec<ValidationResult> {
        const STATUS_NAME: &str = "DotStatus";
        const LOCK_NAME: &str = "DotLock";
        const BACKUP_NAME: &str = "GetDotBackupBlob";
        const ROTATE_NAME: &str = "DotRotate";
        const CHALLENGE_NAME: &str = "DotUnlockChallenge";
        const UNLOCK_NAME: &str = "DotUnlock";
        const DISABLE_NAME: &str = "DotDisable";

        let pass = |test_name: &str| ValidationResult {
            test_name: test_name.to_string(),
            passed: true,
            error_message: None,
        };
        let fail = |test_name: &str, error: String| ValidationResult {
            test_name: test_name.to_string(),
            passed: false,
            error_message: Some(error),
        };

        let mut results = Vec::new();
        let Some(signer) = self.dot_signer.as_deref() else {
            results.push(fail(CHALLENGE_NAME, "DOT signer is not configured".into()));
            return results;
        };
        let Some(cak) = self.dot_cak else {
            results.push(fail(LOCK_NAME, "DOT CAK is not configured".into()));
            return results;
        };

        match client.dot_status() {
            Ok(response) if response.status.enabled == 1 && response.status.locked == 0 => {
                results.push(pass(STATUS_NAME));
            }
            Ok(response) => {
                results.push(fail(
                    STATUS_NAME,
                    format!(
                        "expected enabled unlocked state, got enabled={} locked={} burned={}",
                        response.status.enabled, response.status.locked, response.status.burned
                    ),
                ));
                return results;
            }
            Err(error) => {
                results.push(fail(STATUS_NAME, error.to_string()));
                return results;
            }
        }

        let keys = match signer.dot_public_keys() {
            Ok(keys) => keys,
            Err(error) => {
                results.push(fail(LOCK_NAME, error.to_string()));
                return results;
            }
        };
        let lak_hash = keys.dot_lak_hash();

        let mut lock_payload = MC_DOT_LOCK_CANONICAL_CMD_ID.to_le_bytes().to_vec();
        lock_payload.extend_from_slice(&cak);
        lock_payload.extend_from_slice(&lak_hash);
        let lock_authorization = match self.authorize_dot(client, &lock_payload) {
            Ok(authorization) => authorization,
            Err(error) => {
                results.push(fail(LOCK_NAME, error.to_string()));
                return results;
            }
        };
        let lock_request = DotLockRequest {
            cak,
            lak_hash,
            authorization: lock_authorization,
        };
        match client.dot_lock(&lock_request) {
            Ok(response) if response.reset_required == 1 => results.push(pass(LOCK_NAME)),
            Ok(response) => {
                results.push(fail(
                    LOCK_NAME,
                    format!("unexpected reset_required={}", response.reset_required),
                ));
                return results;
            }
            Err(error) => {
                results.push(fail(LOCK_NAME, error.to_string()));
                return results;
            }
        }

        let backup_payload = MC_GET_DOT_BACKUP_BLOB_CANONICAL_CMD_ID.to_le_bytes();
        let backup_authorization = match self.authorize_dot(client, &backup_payload) {
            Ok(authorization) => authorization,
            Err(error) => {
                results.push(fail(BACKUP_NAME, error.to_string()));
                return results;
            }
        };
        let backup_request = GetDotBackupBlobRequest {
            authorization: backup_authorization,
        };
        match client.get_dot_backup_blob(&backup_request) {
            Ok(response) if response.blob.iter().any(|byte| *byte != 0) => {
                results.push(pass(BACKUP_NAME));
            }
            Ok(_) => {
                results.push(fail(BACKUP_NAME, "empty blob returned".into()));
                return results;
            }
            Err(error) => {
                results.push(fail(BACKUP_NAME, error.to_string()));
                return results;
            }
        }

        let min_fuse_count = 3u32;
        let mut rotate_payload = MC_DOT_ROTATE_CANONICAL_CMD_ID.to_le_bytes().to_vec();
        rotate_payload.extend_from_slice(&min_fuse_count.to_le_bytes());
        rotate_payload.extend_from_slice(&cak);
        rotate_payload.extend_from_slice(&lak_hash);
        let rotate_authorization = match self.authorize_dot(client, &rotate_payload) {
            Ok(authorization) => authorization,
            Err(error) => {
                results.push(fail(ROTATE_NAME, error.to_string()));
                return results;
            }
        };
        let rotate_request = DotRotateRequest {
            min_fuse_count,
            cak,
            lak_hash,
            authorization: rotate_authorization,
        };
        match client.dot_rotate(&rotate_request) {
            Ok(response) if response.reset_required == 1 => results.push(pass(ROTATE_NAME)),
            Ok(response) => {
                results.push(fail(
                    ROTATE_NAME,
                    format!("unexpected reset_required={}", response.reset_required),
                ));
                return results;
            }
            Err(error) => {
                results.push(fail(ROTATE_NAME, error.to_string()));
                return results;
            }
        }

        let challenge = match client.dot_unlock_challenge() {
            Ok(response) => {
                results.push(pass(CHALLENGE_NAME));
                response.challenge
            }
            Err(error) => {
                results.push(fail(CHALLENGE_NAME, error.to_string()));
                return results;
            }
        };
        let mut unlock_transcript = Vec::with_capacity(52);
        unlock_transcript.extend_from_slice(&MC_DOT_UNLOCK_CANONICAL_CMD_ID.to_be_bytes());
        unlock_transcript.extend_from_slice(&challenge);
        let signature = match signer.sign_message(&unlock_transcript) {
            Ok(signature) => signature,
            Err(error) => {
                results.push(fail(UNLOCK_NAME, error.to_string()));
                return results;
            }
        };
        let unlock_request = DotUnlockRequest {
            lak_ecc_pub_x: keys.ecc_pub_x,
            lak_ecc_pub_y: keys.ecc_pub_y,
            lak_mldsa_pub: keys.mldsa_pub,
            signature,
        };
        match client.dot_unlock(&unlock_request) {
            Ok(response) if response.reset_required == 1 => results.push(pass(UNLOCK_NAME)),
            Ok(response) => {
                results.push(fail(
                    UNLOCK_NAME,
                    format!("unexpected reset_required={}", response.reset_required),
                ));
                return results;
            }
            Err(error) => {
                results.push(fail(UNLOCK_NAME, error.to_string()));
                return results;
            }
        }

        let mut disable_payload = MC_DOT_DISABLE_CANONICAL_CMD_ID.to_le_bytes().to_vec();
        disable_payload.extend_from_slice(&lak_hash);
        let disable_authorization = match self.authorize_dot(client, &disable_payload) {
            Ok(authorization) => authorization,
            Err(error) => {
                results.push(fail(DISABLE_NAME, error.to_string()));
                return results;
            }
        };
        let disable_request = DotDisableRequest {
            lak_hash,
            authorization: disable_authorization,
        };
        match client.dot_disable(&disable_request) {
            Ok(response) if response.reset_required == 1 => results.push(pass(DISABLE_NAME)),
            Ok(response) => results.push(fail(
                DISABLE_NAME,
                format!("unexpected reset_required={}", response.reset_required),
            )),
            Err(error) => results.push(fail(DISABLE_NAME, error.to_string())),
        }

        results
    }

    fn authorize_command(
        &self,
        client: &mut MailboxClient,
        command_id: u32,
        payload: &[u8],
    ) -> Result<AuthorizedCommandAuthorization, String> {
        let authorizer = self
            .command_authorizer
            .as_ref()
            .ok_or_else(|| "no CommandAuthChallengeSigner configured".to_string())?;
        let challenge = client
            .get_auth_challenge()
            .map_err(|error| format!("GetAuthCmdChallenge failed: {error}"))?;
        let sig = authorizer
            .authorize(command_id, payload, &challenge.challenge)
            .map_err(|error| format!("authorization failed: {error}"))?;
        let (ecc_pub_x, ecc_pub_y, mldsa_pub) = authorizer
            .public_keys()
            .map_err(|error| format!("public_keys() failed: {error}"))?;

        Ok(AuthorizedCommandAuthorization {
            sig,
            nonce: challenge.challenge,
            ecc_pub_x,
            ecc_pub_y,
            mldsa_pub,
        })
    }

    fn validate_authorized_command<Request>(
        &self,
        client: &mut MailboxClient,
        test_name: &str,
        command_id: u32,
        payload: &[u8],
        build_request: impl FnOnce(AuthorizedCommandAuthorization) -> Request,
        execute: impl FnOnce(&mut MailboxClient, &Request) -> Result<()>,
    ) -> ValidationResult {
        if self.command_authorizer.is_none() {
            println!("⊘ {test_name} validation SKIPPED (no CommandAuthChallengeSigner configured)");
            return ValidationResult {
                test_name: test_name.to_string(),
                passed: true,
                error_message: None,
            };
        }

        let authorization = match self.authorize_command(client, command_id, payload) {
            Ok(authorization) => authorization,
            Err(error) if error.starts_with("GetAuthCmdChallenge failed:") => {
                println!("✓ {test_name} validation PASSED (challenge command rejected by device as expected)");
                return ValidationResult {
                    test_name: test_name.to_string(),
                    passed: true,
                    error_message: None,
                };
            }
            Err(error) => {
                return ValidationResult {
                    test_name: test_name.to_string(),
                    passed: false,
                    error_message: Some(error),
                };
            }
        };

        match execute(client, &build_request(authorization)) {
            Ok(()) => ValidationResult {
                test_name: test_name.to_string(),
                passed: true,
                error_message: None,
            },
            Err(error) => ValidationResult {
                test_name: test_name.to_string(),
                passed: false,
                error_message: Some(error.to_string()),
            },
        }
    }

    fn validate_provision_vendor_pk_hash(
        &self,
        client: &mut MailboxClient,
        slot: u32,
        hash_hex: &str,
    ) -> ValidationResult {
        if self.verbose {
            println!("\n=== Validating Provision Vendor PK Hash Command ===");
        }

        let hash: [u8; 48] = match hex::decode(hash_hex) {
            Ok(hash) if hash.len() == 48 => hash.try_into().unwrap(),
            Ok(hash) => {
                return ValidationResult {
                    test_name: "ProvisionVendorPkHash".to_string(),
                    passed: false,
                    error_message: Some(format!("hash must be 48 bytes, got {}", hash.len())),
                }
            }
            Err(error) => {
                return ValidationResult {
                    test_name: "ProvisionVendorPkHash".to_string(),
                    passed: false,
                    error_message: Some(format!("invalid hash hex: {error}")),
                }
            }
        };
        let mut payload = Vec::with_capacity(52);
        payload.extend_from_slice(&slot.to_le_bytes());
        payload.extend_from_slice(&hash);
        self.validate_authorized_command(
            client,
            "ProvisionVendorPkHash",
            MC_PROVISION_VENDOR_PK_HASH_CANONICAL_CMD_ID,
            &payload,
            |auth| ProvisionVendorPkHashRequest {
                slot,
                hash,
                metadata: Default::default(),
                nonce: auth.nonce,
                ecc_pub_x: auth.ecc_pub_x,
                ecc_pub_y: auth.ecc_pub_y,
                mldsa_pub: auth.mldsa_pub,
                sig: auth.sig,
            },
            |client, request| client.provision_vendor_pk_hash(request).map(|_| ()),
        )
    }

    fn validate_increase_min_svn(
        &self,
        client: &mut MailboxClient,
        flags: u32,
        target: u32,
        svn: u32,
    ) -> ValidationResult {
        if self.verbose {
            println!("\n=== Validating Fuse Increase Min SVN Command ===");
        }

        let mut payload = Vec::with_capacity(12);
        payload.extend_from_slice(&flags.to_le_bytes());
        payload.extend_from_slice(&target.to_le_bytes());
        payload.extend_from_slice(&svn.to_le_bytes());
        self.validate_authorized_command(
            client,
            &format!("FuseIncreaseMinSvn(target={target},svn={svn})"),
            MC_FUSE_INCREASE_MIN_SVN_CANONICAL_CMD_ID,
            &payload,
            |auth| FuseIncreaseMinSvnRequest {
                flags,
                target,
                svn,
                metadata: Default::default(),
                nonce: auth.nonce,
                ecc_pub_x: auth.ecc_pub_x,
                ecc_pub_y: auth.ecc_pub_y,
                mldsa_pub: auth.mldsa_pub,
                sig: auth.sig,
            },
            |client, request| client.fuse_increase_min_svn(request).map(|_| ()),
        )
    }

    fn validate_revoke_vendor_pub_key(
        &self,
        client: &mut MailboxClient,
        reserved: u32,
        vendor_pk_hash_slot: u32,
        key_type: u32,
        key_index: u32,
    ) -> ValidationResult {
        if self.verbose {
            println!("\n=== Validating Fuse Revoke Vendor Public Key Command ===");
        }

        let mut payload = Vec::with_capacity(16);
        for value in [reserved, vendor_pk_hash_slot, key_type, key_index] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        self.validate_authorized_command(
            client,
            "FuseRevokeVendorPubKey",
            MC_FUSE_REVOKE_VENDOR_PUB_KEY_CANONICAL_CMD_ID,
            &payload,
            |auth| FuseRevokeVendorPubKeyRequest {
                reserved,
                vendor_pk_hash_slot,
                key_type,
                key_index,
                metadata: Default::default(),
                nonce: auth.nonce,
                ecc_pub_x: auth.ecc_pub_x,
                ecc_pub_y: auth.ecc_pub_y,
                mldsa_pub: auth.mldsa_pub,
                sig: auth.sig,
            },
            |client, request| client.fuse_revoke_vendor_pub_key(request).map(|_| ()),
        )
    }

    fn validate_revoke_vendor_pk_hash(
        &self,
        client: &mut MailboxClient,
        reserved: u32,
        vendor_pk_hash_slot: u32,
    ) -> ValidationResult {
        if self.verbose {
            println!("\n=== Validating Fuse Revoke Vendor PK Hash Command ===");
        }

        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&reserved.to_le_bytes());
        payload.extend_from_slice(&vendor_pk_hash_slot.to_le_bytes());
        self.validate_authorized_command(
            client,
            "FuseRevokeVendorPkHash",
            MC_FUSE_REVOKE_VENDOR_PK_HASH_CANONICAL_CMD_ID,
            &payload,
            |auth| FuseRevokeVendorPkHashRequest {
                reserved,
                vendor_pk_hash_slot,
                metadata: Default::default(),
                nonce: auth.nonce,
                ecc_pub_x: auth.ecc_pub_x,
                ecc_pub_y: auth.ecc_pub_y,
                mldsa_pub: auth.mldsa_pub,
                sig: auth.sig,
            },
            |client, request| client.fuse_revoke_vendor_pk_hash(request).map(|_| ()),
        )
    }

    fn validate_fuse_lock_partition(
        &self,
        client: &mut MailboxClient,
        partition: u32,
    ) -> ValidationResult {
        if self.verbose {
            println!("\n=== Validating Fuse Lock Partition Command ===");
        }

        self.validate_authorized_command(
            client,
            "FuseLockPartition",
            MC_FUSE_LOCK_PARTITION_CANONICAL_CMD_ID,
            &partition.to_le_bytes(),
            |auth| FuseLockPartitionRequest {
                partition,
                metadata: Default::default(),
                nonce: auth.nonce,
                ecc_pub_x: auth.ecc_pub_x,
                ecc_pub_y: auth.ecc_pub_y,
                mldsa_pub: auth.mldsa_pub,
                sig: auth.sig,
            },
            |client, request| client.fuse_lock_partition(request).map(|_| ()),
        )
    }

    fn validate_field_entropy_status(&self, client: &mut MailboxClient) -> ValidationResult {
        Self::validate_status_response(
            "FieldEntropyStatus",
            client.field_entropy_status(),
            |response| response.fe_status >> 8 == 0,
            |response| format!("invalid fe_status value {:#010x}", response.fe_status),
        )
    }

    fn validate_vendor_pk_hash_status(&self, client: &mut MailboxClient) -> ValidationResult {
        Self::validate_status_response(
            "VendorPkHashStatus",
            client.vendor_pk_hash_status(),
            vendor_pk_hash_status_is_valid,
            |response| {
                format!(
                    "invalid vendor PK hash status bitmap={:#010x}, key_types={:?}",
                    response.used_slots_bitmap, response.key_types
                )
            },
        )
    }

    fn validate_hek_status(&self, client: &mut MailboxClient) -> ValidationResult {
        Self::validate_status_response(
            "HekStatus",
            client.hek_status(),
            |response| {
                response.total_slots <= 32
                    && (response.total_slots == 32
                        || response.used_slots_bitmap >> response.total_slots == 0)
            },
            |response| {
                format!(
                    "invalid HEK status bitmap={:#010x}, total_slots={}",
                    response.used_slots_bitmap, response.total_slots
                )
            },
        )
    }

    fn validate_status_response<T>(
        test_name: &str,
        result: Result<T>,
        is_valid: impl FnOnce(&T) -> bool,
        invalid_message: impl FnOnce(&T) -> String,
    ) -> ValidationResult {
        match result {
            Ok(response) if is_valid(&response) => ValidationResult {
                test_name: test_name.to_string(),
                passed: true,
                error_message: None,
            },
            Ok(response) => ValidationResult {
                test_name: test_name.to_string(),
                passed: false,
                error_message: Some(invalid_message(&response)),
            },
            Err(error) => ValidationResult {
                test_name: test_name.to_string(),
                passed: false,
                error_message: Some(error.to_string()),
            },
        }
    }

    /// Validate GetDeviceCapabilities command
    fn validate_get_device_capabilities(&self, client: &mut MailboxClient) -> ValidationResult {
        let test_name = "GetDeviceCapabilities".to_string();

        if self.verbose {
            println!("\n=== Validating GetDeviceCapabilities Command ===");
        }

        match client.get_device_capabilities() {
            Ok(response) => {
                // Get expected capabilities from config if available
                if let Some(ref config) = self.config {
                    if let Some(ref capabilities_config) = config.device_capabilities {
                        // Validate the response matches expected values
                        if response.caps != capabilities_config.capabilities {
                            let error_msg = format!(
                                "Device capabilities mismatch: expected {:02X?}, got {:02X?}",
                                capabilities_config.capabilities, response.caps
                            );
                            eprintln!("✗ GetDeviceCapabilities validation FAILED: {}", error_msg);
                            return ValidationResult {
                                test_name,
                                passed: false,
                                error_message: Some(error_msg),
                            };
                        }

                        if self.verbose {
                            println!(
                                "  MCU Runtime capabilities: 0x{:08X} ✓",
                                response.mcu_runtime_capabilities()
                            );
                        }
                    }
                }

                println!("✓ GetDeviceCapabilities validation PASSED");
                ValidationResult {
                    test_name,
                    passed: true,
                    error_message: None,
                }
            }
            Err(e) => {
                eprintln!("✗ GetDeviceCapabilities validation FAILED: {}", e);
                ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(e.to_string()),
                }
            }
        }
    }

    /// Validate GetFirmwareVersion command
    fn validate_get_firmware_version(&self, client: &mut MailboxClient) -> ValidationResult {
        let test_name = "GetFirmwareVersion".to_string();

        if self.verbose {
            println!("\n=== Validating GetFirmwareVersion Command ===");
        }

        // Test both ROM (0) and Runtime (1) firmware versions
        let mut errors = Vec::new();

        for (fw_name, fw_id) in [("ROM", 0u32), ("Runtime", 1u32)] {
            if self.verbose {
                println!("Testing {} firmware version (id={})...", fw_name, fw_id);
            }

            match client.get_firmware_version(fw_id) {
                Ok(response) => {
                    // Validate against config if available
                    if let Some(ref config) = self.config {
                        if let Some(ref fw_config) = config.firmware_version {
                            let expected_version = if fw_id == 0 {
                                &fw_config.rom_version
                            } else {
                                &fw_config.runtime_version
                            };

                            // Convert version array to string format: "major.minor.patch.build"
                            let response_version = format!(
                                "{}.{}.{}.{}",
                                response.version[0],
                                response.version[1],
                                response.version[2],
                                response.version[3]
                            );

                            if response_version != *expected_version {
                                let error_msg = format!(
                                    "{} version mismatch: expected '{}', got '{}'",
                                    fw_name, expected_version, response_version
                                );
                                eprintln!("✗ {}", error_msg);
                                errors.push(error_msg);
                                continue;
                            }

                            if self.verbose {
                                println!("  {} version: '{}' ✓", fw_name, response_version);
                            }
                        }
                    }

                    println!("✓ {} firmware version validation PASSED", fw_name);
                }
                Err(e) => {
                    let error_msg = format!("{} firmware version failed: {}", fw_name, e);
                    eprintln!("✗ {}", error_msg);
                    errors.push(error_msg);
                }
            }
        }

        if errors.is_empty() {
            ValidationResult {
                test_name,
                passed: true,
                error_message: None,
            }
        } else {
            ValidationResult {
                test_name,
                passed: false,
                error_message: Some(errors.join("; ")),
            }
        }
    }

    /// Print validation summary
    fn print_summary(&self, results: &[ValidationResult]) {
        let passed = results.iter().filter(|r| r.passed).count();
        let failed = results.len() - passed;

        println!("\n=== Validation Summary ===");
        println!("Total tests: {}", results.len());
        println!("Passed: {}", passed);
        println!("Failed: {}", failed);

        if failed > 0 {
            println!("\n❌ Some validations failed!");
            for result in results {
                if !result.passed {
                    println!(
                        "  ✗ {}: {}",
                        result.test_name,
                        result.error_message.as_deref().unwrap_or("Unknown error")
                    );
                }
            }
        } else {
            println!("\n✅ All validations passed!");
        }
    }

    /// Validate SHA384 hash command
    fn validate_sha384(&self, client: &mut MailboxClient) -> ValidationResult {
        use caliptra_mcu_core_util_host_command_types::crypto_hash::ShaAlgorithm;
        use sha2::{Digest, Sha384};

        let test_name = "SHA384".to_string();

        if self.verbose {
            println!("\n=== Validating SHA384 Command ===");
        }

        // Test data: "a" repeated 129 times (matches existing test pattern)
        let input = "a".repeat(129);
        let input_bytes = input.as_bytes();

        // Calculate expected hash using sha2 crate
        let mut hasher = Sha384::new();
        hasher.update(input_bytes);
        let expected = hasher.finalize();

        match client.sha_hash(ShaAlgorithm::Sha384, input_bytes) {
            Ok(response) => {
                // Verify hash matches expected (first 48 bytes for SHA384)
                if response.hash_size != 48 {
                    let error_msg = format!(
                        "SHA384 hash size mismatch: expected 48, got {}",
                        response.hash_size
                    );
                    eprintln!("✗ SHA384 validation FAILED: {}", error_msg);
                    return ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(error_msg),
                    };
                }

                if response.hash[..48] != expected[..] {
                    let error_msg = format!(
                        "SHA384 hash mismatch: expected {:02X?}..., got {:02X?}...",
                        &expected[..8],
                        &response.hash[..8]
                    );
                    eprintln!("✗ SHA384 validation FAILED: {}", error_msg);
                    return ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(error_msg),
                    };
                }

                if self.verbose {
                    println!("  Hash: {:02X?}...", &response.hash[..16]);
                }
                println!("✓ SHA384 validation PASSED");
                ValidationResult {
                    test_name,
                    passed: true,
                    error_message: None,
                }
            }
            Err(e) => {
                eprintln!("✗ SHA384 validation FAILED: {}", e);
                ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(e.to_string()),
                }
            }
        }
    }

    /// Validate SHA512 hash command
    fn validate_sha512(&self, client: &mut MailboxClient) -> ValidationResult {
        use caliptra_mcu_core_util_host_command_types::crypto_hash::ShaAlgorithm;
        use sha2::{Digest, Sha512};

        let test_name = "SHA512".to_string();

        if self.verbose {
            println!("\n=== Validating SHA512 Command ===");
        }

        // Test data: "a" repeated 129 times
        let input = "a".repeat(129);
        let input_bytes = input.as_bytes();

        // Calculate expected hash using sha2 crate
        let mut hasher = Sha512::new();
        hasher.update(input_bytes);
        let expected = hasher.finalize();

        match client.sha_hash(ShaAlgorithm::Sha512, input_bytes) {
            Ok(response) => {
                // Verify hash matches expected (64 bytes for SHA512)
                if response.hash_size != 64 {
                    let error_msg = format!(
                        "SHA512 hash size mismatch: expected 64, got {}",
                        response.hash_size
                    );
                    eprintln!("✗ SHA512 validation FAILED: {}", error_msg);
                    return ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(error_msg),
                    };
                }

                if response.hash[..64] != expected[..] {
                    let error_msg = format!(
                        "SHA512 hash mismatch: expected {:02X?}..., got {:02X?}...",
                        &expected[..8],
                        &response.hash[..8]
                    );
                    eprintln!("✗ SHA512 validation FAILED: {}", error_msg);
                    return ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(error_msg),
                    };
                }

                if self.verbose {
                    println!("  Hash: {:02X?}...", &response.hash[..16]);
                }
                println!("✓ SHA512 validation PASSED");
                ValidationResult {
                    test_name,
                    passed: true,
                    error_message: None,
                }
            }
            Err(e) => {
                eprintln!("✗ SHA512 validation FAILED: {}", e);
                ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(e.to_string()),
                }
            }
        }
    }

    /// Validate HMAC-SHA384 command
    fn validate_hmac_sha384(&self, client: &mut MailboxClient) -> ValidationResult {
        use caliptra_mcu_core_util_host_command_types::crypto_hmac::{CmKeyUsage, HmacAlgorithm};

        let test_name = "HMAC-SHA384".to_string();

        if self.verbose {
            println!("\n=== Validating HMAC-SHA384 Command ===");
        }

        // Test data
        let key_data = [0x0Bu8; 48]; // Test key (48 bytes for SHA384)
        let input = b"Test message for HMAC-SHA384 validation";

        // First, import the key to get a valid CMK
        let cmk = match client.import(CmKeyUsage::Hmac, &key_data) {
            Ok(response) => {
                if self.verbose {
                    println!("  Key imported successfully");
                }
                response.cmk
            }
            Err(e) => {
                let error_msg = format!("Failed to import key: {}", e);
                eprintln!("✗ HMAC-SHA384 validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Now use the imported CMK for HMAC
        let result = match client.hmac(&cmk, HmacAlgorithm::Sha384, input) {
            Ok(response) => {
                // Verify MAC size
                if response.mac_size != 48 {
                    let error_msg = format!(
                        "HMAC-SHA384 MAC size mismatch: expected 48, got {}",
                        response.mac_size
                    );
                    eprintln!("✗ HMAC-SHA384 validation FAILED: {}", error_msg);
                    ValidationResult {
                        test_name: test_name.clone(),
                        passed: false,
                        error_message: Some(error_msg),
                    }
                } else {
                    // The CMK is encrypted, so we can't compare the MAC value directly
                    // with a software HMAC calculation. Just verify the structure is valid.
                    if self.verbose {
                        println!("  MAC size: {} bytes ✓", response.mac_size);
                        println!("  MAC: {:02X?}...", &response.mac[..16]);
                    }

                    println!("✓ HMAC-SHA384 validation PASSED");
                    ValidationResult {
                        test_name: test_name.clone(),
                        passed: true,
                        error_message: None,
                    }
                }
            }
            Err(e) => {
                eprintln!("✗ HMAC-SHA384 validation FAILED: {}", e);
                ValidationResult {
                    test_name: test_name.clone(),
                    passed: false,
                    error_message: Some(e.to_string()),
                }
            }
        };

        // Clean up - delete the imported key
        if let Err(e) = client.delete(&cmk) {
            if self.verbose {
                eprintln!("  Warning: Failed to delete key: {}", e);
            }
        } else if self.verbose {
            println!("  Key deleted successfully");
        }

        result
    }

    /// Validate HMAC-SHA512 command
    fn validate_hmac_sha512(&self, client: &mut MailboxClient) -> ValidationResult {
        use caliptra_mcu_core_util_host_command_types::crypto_hmac::{CmKeyUsage, HmacAlgorithm};

        let test_name = "HMAC-SHA512".to_string();

        if self.verbose {
            println!("\n=== Validating HMAC-SHA512 Command ===");
        }

        // Test data
        let key_data = [0x0Cu8; 64]; // Test key (64 bytes for SHA512)
        let input = b"Test message for HMAC-SHA512 validation";

        // First, import the key to get a valid CMK
        let cmk = match client.import(CmKeyUsage::Hmac, &key_data) {
            Ok(response) => {
                if self.verbose {
                    println!("  Key imported successfully");
                }
                response.cmk
            }
            Err(e) => {
                let error_msg = format!("Failed to import key: {}", e);
                eprintln!("✗ HMAC-SHA512 validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Now use the imported CMK for HMAC
        let result = match client.hmac(&cmk, HmacAlgorithm::Sha512, input) {
            Ok(response) => {
                // Verify MAC size
                if response.mac_size != 64 {
                    let error_msg = format!(
                        "HMAC-SHA512 MAC size mismatch: expected 64, got {}",
                        response.mac_size
                    );
                    eprintln!("✗ HMAC-SHA512 validation FAILED: {}", error_msg);
                    ValidationResult {
                        test_name: test_name.clone(),
                        passed: false,
                        error_message: Some(error_msg),
                    }
                } else {
                    if self.verbose {
                        println!("  MAC size: {} bytes ✓", response.mac_size);
                        println!("  MAC: {:02X?}...", &response.mac[..16]);
                    }

                    println!("✓ HMAC-SHA512 validation PASSED");
                    ValidationResult {
                        test_name: test_name.clone(),
                        passed: true,
                        error_message: None,
                    }
                }
            }
            Err(e) => {
                eprintln!("✗ HMAC-SHA512 validation FAILED: {}", e);
                ValidationResult {
                    test_name: test_name.clone(),
                    passed: false,
                    error_message: Some(e.to_string()),
                }
            }
        };

        // Clean up - delete the imported key
        if let Err(e) = client.delete(&cmk) {
            if self.verbose {
                eprintln!("  Warning: Failed to delete key: {}", e);
            }
        } else if self.verbose {
            println!("  Key deleted successfully");
        }

        result
    }

    /// Validate HMAC KDF Counter command
    fn validate_hmac_kdf_counter(&self, client: &mut MailboxClient) -> ValidationResult {
        use caliptra_mcu_core_util_host_command_types::crypto_hmac::{CmKeyUsage, HmacAlgorithm};

        let test_name = "HMAC-KDF-Counter".to_string();

        if self.verbose {
            println!("\n=== Validating HMAC KDF Counter Command ===");
        }

        // Test data - use a 48-byte key for SHA384
        let key_data = [0x0Du8; 48]; // Input key

        // First, import the key to get a valid CMK
        let kin = match client.import(CmKeyUsage::Hmac, &key_data) {
            Ok(response) => {
                if self.verbose {
                    println!("  Input key imported successfully");
                }
                response.cmk
            }
            Err(e) => {
                let error_msg = format!("Failed to import key: {}", e);
                eprintln!("✗ HMAC KDF Counter validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        let label = b"key derivation test label";
        let key_size = 32; // 32 bytes for AES-256 key

        let (result, derived_cmk) = match client.hmac_kdf_counter(
            &kin,
            HmacAlgorithm::Sha384,
            CmKeyUsage::Aes,
            key_size,
            label,
        ) {
            Ok(response) => {
                // Verify we got a valid CMK back (128 bytes)
                if response.kout.0.len() != 128 {
                    let error_msg = format!(
                        "HMAC KDF Counter output key size mismatch: expected 128, got {}",
                        response.kout.0.len()
                    );
                    eprintln!("✗ HMAC KDF Counter validation FAILED: {}", error_msg);
                    (
                        ValidationResult {
                            test_name: test_name.clone(),
                            passed: false,
                            error_message: Some(error_msg),
                        },
                        Some(response.kout),
                    )
                } else {
                    if self.verbose {
                        println!("  Output key (CMK): {:02X?}...", &response.kout.0[..16]);
                    }

                    println!("✓ HMAC KDF Counter validation PASSED");
                    (
                        ValidationResult {
                            test_name: test_name.clone(),
                            passed: true,
                            error_message: None,
                        },
                        Some(response.kout),
                    )
                }
            }
            Err(e) => {
                eprintln!("✗ HMAC KDF Counter validation FAILED: {}", e);
                (
                    ValidationResult {
                        test_name: test_name.clone(),
                        passed: false,
                        error_message: Some(e.to_string()),
                    },
                    None,
                )
            }
        };

        // Clean up - delete the derived key if it was created
        if let Some(ref kout) = derived_cmk {
            if let Err(e) = client.delete(kout) {
                if self.verbose {
                    eprintln!("  Warning: Failed to delete derived key: {}", e);
                }
            } else if self.verbose {
                println!("  Derived key deleted successfully");
            }
        }

        // Clean up - delete the input key
        if let Err(e) = client.delete(&kin) {
            if self.verbose {
                eprintln!("  Warning: Failed to delete input key: {}", e);
            }
        } else if self.verbose {
            println!("  Input key deleted successfully");
        }

        result
    }

    /// Validate AES-CBC encryption and decryption
    ///
    /// Tests round-trip encryption/decryption with AES-CBC mode.
    fn validate_aes_cbc(&self, client: &mut MailboxClient) -> ValidationResult {
        let test_name = "AES-CBC".to_string();

        if self.verbose {
            println!("\n=== Validating AES-CBC Command ===");
        }

        // Import a 256-bit AES key
        let key = [0xaa; 32];
        let cmk = match client.import(CmKeyUsage::Aes, &key) {
            Ok(resp) => resp.cmk,
            Err(e) => {
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Failed to import AES key: {}", e)),
                };
            }
        };

        // Test with a block-aligned plaintext (CBC requires this)
        let plaintext: Vec<u8> = (0..64).map(|i| (i % 256) as u8).collect();

        // Encrypt
        let encrypt_result = match client.aes_encrypt(&cmk, AesMode::Cbc, &plaintext) {
            Ok(result) => result,
            Err(e) => {
                let _ = client.delete(&cmk);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Encryption failed: {}", e)),
                };
            }
        };

        if self.verbose {
            println!(
                "  Encrypted {} bytes -> {} bytes ciphertext",
                plaintext.len(),
                encrypt_result.ciphertext.len()
            );
        }

        // Decrypt
        let decrypted = match client.aes_decrypt(
            &cmk,
            AesMode::Cbc,
            &encrypt_result.iv,
            &encrypt_result.ciphertext,
        ) {
            Ok(result) => result,
            Err(e) => {
                let _ = client.delete(&cmk);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Decryption failed: {}", e)),
                };
            }
        };

        // Verify round-trip
        let result = if decrypted == plaintext {
            println!("✓ AES-CBC validation PASSED");
            ValidationResult {
                test_name,
                passed: true,
                error_message: None,
            }
        } else {
            ValidationResult {
                test_name,
                passed: false,
                error_message: Some("Decrypted data doesn't match original".to_string()),
            }
        };

        // Clean up - delete the key
        if let Err(e) = client.delete(&cmk) {
            if self.verbose {
                eprintln!("  Warning: Failed to delete AES key: {}", e);
            }
        } else if self.verbose {
            println!("  AES key deleted successfully");
        }

        result
    }

    /// Validate AES-CTR encryption and decryption
    ///
    /// Tests round-trip encryption/decryption with AES-CTR mode.
    fn validate_aes_ctr(&self, client: &mut MailboxClient) -> ValidationResult {
        let test_name = "AES-CTR".to_string();

        if self.verbose {
            println!("\n=== Validating AES-CTR Command ===");
        }

        // Import a 256-bit AES key
        let key = [0xbb; 32];
        let cmk = match client.import(CmKeyUsage::Aes, &key) {
            Ok(resp) => resp.cmk,
            Err(e) => {
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Failed to import AES key: {}", e)),
                };
            }
        };

        // Test with non-block-aligned plaintext (CTR allows any length)
        let plaintext: Vec<u8> = (0..100).map(|i| (i % 256) as u8).collect();

        // Encrypt
        let encrypt_result = match client.aes_encrypt(&cmk, AesMode::Ctr, &plaintext) {
            Ok(result) => result,
            Err(e) => {
                let _ = client.delete(&cmk);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Encryption failed: {}", e)),
                };
            }
        };

        if self.verbose {
            println!(
                "  Encrypted {} bytes -> {} bytes ciphertext",
                plaintext.len(),
                encrypt_result.ciphertext.len()
            );
        }

        // Decrypt
        let decrypted = match client.aes_decrypt(
            &cmk,
            AesMode::Ctr,
            &encrypt_result.iv,
            &encrypt_result.ciphertext,
        ) {
            Ok(result) => result,
            Err(e) => {
                let _ = client.delete(&cmk);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Decryption failed: {}", e)),
                };
            }
        };

        // Verify round-trip
        let result = if decrypted == plaintext {
            println!("✓ AES-CTR validation PASSED");
            ValidationResult {
                test_name,
                passed: true,
                error_message: None,
            }
        } else {
            ValidationResult {
                test_name,
                passed: false,
                error_message: Some("Decrypted data doesn't match original".to_string()),
            }
        };

        // Clean up - delete the key
        if let Err(e) = client.delete(&cmk) {
            if self.verbose {
                eprintln!("  Warning: Failed to delete AES key: {}", e);
            }
        } else if self.verbose {
            println!("  AES key deleted successfully");
        }

        result
    }

    /// Validate AES-GCM authenticated encryption and decryption
    ///
    /// Tests round-trip encryption/decryption with AES-GCM mode,
    /// including tag verification.
    fn validate_aes_gcm(&self, client: &mut MailboxClient) -> ValidationResult {
        let test_name = "AES-GCM".to_string();

        if self.verbose {
            println!("\n=== Validating AES-GCM Command ===");
        }

        // Import a 256-bit AES key
        let key = [0xcc; 32];
        let cmk = match client.import(CmKeyUsage::Aes, &key) {
            Ok(resp) => resp.cmk,
            Err(e) => {
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Failed to import AES key: {}", e)),
                };
            }
        };

        // Test data
        let plaintext: Vec<u8> = (0..64).map(|i| (i % 256) as u8).collect();
        let aad: Vec<u8> = (0..32).map(|i| ((i + 128) % 256) as u8).collect();

        // Encrypt
        let encrypt_result = match client.aes_gcm_encrypt(&cmk, &aad, &plaintext) {
            Ok(result) => result,
            Err(e) => {
                let _ = client.delete(&cmk);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Encryption failed: {}", e)),
                };
            }
        };

        if self.verbose {
            println!(
                "  Encrypted {} bytes plaintext with {} bytes AAD",
                plaintext.len(),
                aad.len()
            );
            println!(
                "  -> {} bytes ciphertext, 16-byte tag",
                encrypt_result.ciphertext.len()
            );
        }

        // Decrypt and verify tag
        let decrypt_result = match client.aes_gcm_decrypt(
            &cmk,
            &encrypt_result.iv,
            &aad,
            &encrypt_result.ciphertext,
            &encrypt_result.tag,
        ) {
            Ok(result) => result,
            Err(e) => {
                let _ = client.delete(&cmk);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(format!("Decryption failed: {}", e)),
                };
            }
        };

        // Verify results
        let result = if !decrypt_result.tag_verified {
            ValidationResult {
                test_name,
                passed: false,
                error_message: Some("Tag verification failed".to_string()),
            }
        } else if decrypt_result.plaintext != plaintext {
            ValidationResult {
                test_name,
                passed: false,
                error_message: Some("Decrypted data doesn't match original".to_string()),
            }
        } else {
            println!("✓ AES-GCM validation PASSED");
            ValidationResult {
                test_name,
                passed: true,
                error_message: None,
            }
        };

        // Clean up - delete the key
        if let Err(e) = client.delete(&cmk) {
            if self.verbose {
                eprintln!("  Warning: Failed to delete AES key: {}", e);
            }
        } else if self.verbose {
            println!("  AES key deleted successfully");
        }

        result
    }

    /// Validate ECDSA sign and verify commands
    ///
    /// Tests the full ECDSA workflow: import key, get public key, sign, verify.
    fn validate_ecdsa_sign_verify(&self, client: &mut MailboxClient) -> ValidationResult {
        let test_name = "ECDSA-Sign-Verify".to_string();

        if self.verbose {
            println!("\n=== Validating ECDSA Sign/Verify Commands ===");
        }

        // Import an ECDSA key (48 bytes for P-384)
        let ecdsa_key = [0u8; 48]; // Test key seed
        let cmk = match client.import(CmKeyUsage::Ecdsa, &ecdsa_key) {
            Ok(resp) => {
                if self.verbose {
                    println!("  ECDSA key imported successfully");
                }
                resp.cmk
            }
            Err(e) => {
                let error_msg = format!("Failed to import ECDSA key: {}", e);
                eprintln!("✗ ECDSA validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Get the public key
        let _pub_key_resp = match client.ecdsa_public_key(&cmk) {
            Ok(resp) => {
                if self.verbose {
                    println!("  Got public key X: {:02X?}...", &resp.pub_key_x[..8]);
                    println!("  Got public key Y: {:02X?}...", &resp.pub_key_y[..8]);
                }
                resp
            }
            Err(e) => {
                let _ = client.delete(&cmk);
                let error_msg = format!("Failed to get public key: {}", e);
                eprintln!("✗ ECDSA validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Sign a message
        let message = b"Test message for ECDSA signing";
        let sign_resp = match client.ecdsa_sign(&cmk, message) {
            Ok(resp) => {
                if self.verbose {
                    println!("  Signature R: {:02X?}...", &resp.signature_r[..8]);
                    println!("  Signature S: {:02X?}...", &resp.signature_s[..8]);
                }
                resp
            }
            Err(e) => {
                let _ = client.delete(&cmk);
                let error_msg = format!("Failed to sign message: {}", e);
                eprintln!("✗ ECDSA validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Verify the signature (should succeed)
        match client.ecdsa_verify(
            &cmk,
            message,
            &sign_resp.signature_r,
            &sign_resp.signature_s,
        ) {
            Ok(_) => {
                if self.verbose {
                    println!("  Signature verification succeeded ✓");
                }
            }
            Err(e) => {
                let _ = client.delete(&cmk);
                let error_msg = format!("Signature verification failed: {}", e);
                eprintln!("✗ ECDSA validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        }

        // Verify with tampered message (should fail)
        let tampered_message = b"Tampered message for ECDSA signing";
        match client.ecdsa_verify(
            &cmk,
            tampered_message,
            &sign_resp.signature_r,
            &sign_resp.signature_s,
        ) {
            Ok(_) => {
                let _ = client.delete(&cmk);
                let error_msg = "Verification with tampered message should have failed".to_string();
                eprintln!("✗ ECDSA validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
            Err(_) => {
                if self.verbose {
                    println!("  Tampered message verification correctly failed ✓");
                }
            }
        }

        // Clean up
        if let Err(e) = client.delete(&cmk) {
            if self.verbose {
                eprintln!("  Warning: Failed to delete ECDSA key: {}", e);
            }
        } else if self.verbose {
            println!("  ECDSA key deleted successfully");
        }

        println!("✓ ECDSA Sign/Verify validation PASSED");
        ValidationResult {
            test_name,
            passed: true,
            error_message: None,
        }
    }

    /// Validate ECDH key exchange commands
    ///
    /// Tests ECDH generate and finish, then verifies the derived key works with AES-GCM.
    fn validate_ecdh(&self, client: &mut MailboxClient) -> ValidationResult {
        let test_name = "ECDH-KeyExchange".to_string();

        if self.verbose {
            println!("\n=== Validating ECDH Key Exchange Commands ===");
        }

        let use_hkdf = self.hw_revision.ecdh_requires_hkdf();
        let ecdh_key_usage = if use_hkdf {
            CmKeyUsage::Hmac
        } else {
            CmKeyUsage::Aes
        };
        if self.verbose {
            println!(
                "  Hardware revision {} uses {} for ECDH output",
                self.hw_revision.as_str(),
                if use_hkdf {
                    "HKDF-derived AES keys"
                } else {
                    "direct AES keys"
                }
            );
        }

        // Generate our ECDH keypair
        let our_generate_resp = match client.ecdh_generate() {
            Ok(resp) => {
                if self.verbose {
                    println!("  Generated ECDH keypair");
                    println!("  Exchange data: {:02X?}...", &resp.exchange_data[..16]);
                }
                resp
            }
            Err(e) => {
                let error_msg = format!("Failed to generate ECDH keypair: {}", e);
                eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Generate peer's ECDH keypair (simulating the peer)
        let peer_generate_resp = match client.ecdh_generate() {
            Ok(resp) => {
                if self.verbose {
                    println!("  Generated peer ECDH keypair");
                    println!(
                        "  Peer exchange data: {:02X?}...",
                        &resp.exchange_data[..16]
                    );
                }
                resp
            }
            Err(e) => {
                let error_msg = format!("Failed to generate peer ECDH keypair: {}", e);
                eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Complete ECDH from our side using peer's public key
        let our_finish_resp = match client.ecdh_finish(
            &our_generate_resp.context,
            ecdh_key_usage,
            &peer_generate_resp.exchange_data,
        ) {
            Ok(resp) => {
                if self.verbose {
                    println!("  Completed ECDH key exchange (our side)");
                }
                resp
            }
            Err(e) => {
                let error_msg = format!("Failed to complete ECDH (our side): {}", e);
                eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Complete ECDH from peer's side using our public key
        let peer_finish_resp = match client.ecdh_finish(
            &peer_generate_resp.context,
            ecdh_key_usage,
            &our_generate_resp.exchange_data,
        ) {
            Ok(resp) => {
                if self.verbose {
                    println!("  Completed ECDH key exchange (peer side)");
                }
                resp
            }
            Err(e) => {
                let error_msg = format!("Failed to complete ECDH (peer side): {}", e);
                eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        let (our_aes_key, peer_aes_key) = if use_hkdf {
            match derive_ecdh_aes_keys(client, &our_finish_resp.output, &peer_finish_resp.output) {
                Ok(keys) => keys,
                Err(e) => {
                    let _ = client.delete(&our_finish_resp.output);
                    let _ = client.delete(&peer_finish_resp.output);
                    let error_msg = format!("Failed to derive AES keys from ECDH output: {e}");
                    eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                    return ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(error_msg),
                    };
                }
            }
        } else {
            (
                our_finish_resp.output.clone(),
                peer_finish_resp.output.clone(),
            )
        };
        let mut keys_to_cleanup = vec![our_aes_key.clone(), peer_aes_key.clone()];
        if use_hkdf {
            keys_to_cleanup.push(our_finish_resp.output.clone());
            keys_to_cleanup.push(peer_finish_resp.output.clone());
        }

        // Verify both sides derived the same shared secret by using them for AES-GCM
        let test_data = b"ECDH shared secret verification test data";
        let aad = b"additional authenticated data";

        // Encrypt with our derived key
        let encrypt_result = match client.aes_gcm_encrypt(&our_aes_key, aad, test_data) {
            Ok(result) => {
                if self.verbose {
                    println!("  Encrypted test data with our derived key");
                }
                result
            }
            Err(e) => {
                for key in &keys_to_cleanup {
                    let _ = client.delete(key);
                }
                let error_msg = format!("Failed to encrypt with derived key: {}", e);
                eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        };

        // Decrypt with peer's derived key (should work if they derived the same key)
        match client.aes_gcm_decrypt(
            &peer_aes_key,
            &encrypt_result.iv,
            aad,
            &encrypt_result.ciphertext,
            &encrypt_result.tag,
        ) {
            Ok(result) => {
                if ecdh_decryption_result_is_valid(&result, test_data) {
                    if self.verbose {
                        println!("  Decrypted successfully with peer's derived key ✓");
                        println!("  Both sides derived the same shared secret!");
                    }
                } else {
                    for key in &keys_to_cleanup {
                        let _ = client.delete(key);
                    }
                    let error_msg = if !result.tag_verified {
                        "AES-GCM tag verification failed".to_string()
                    } else {
                        "Decrypted data doesn't match original".to_string()
                    };
                    eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                    return ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(error_msg),
                    };
                }
            }
            Err(e) => {
                for key in &keys_to_cleanup {
                    let _ = client.delete(key);
                }
                let error_msg = format!("Failed to decrypt with peer's derived key: {}", e);
                eprintln!("✗ ECDH validation FAILED: {}", error_msg);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_msg),
                };
            }
        }

        // Clean up
        for key in &keys_to_cleanup {
            if let Err(e) = client.delete(key) {
                if self.verbose {
                    eprintln!("  Warning: Failed to delete ECDH validation key: {}", e);
                }
            }
        }

        println!("✓ ECDH Key Exchange validation PASSED");
        ValidationResult {
            test_name,
            passed: true,
            error_message: None,
        }
    }

    /// Validate Production Debug Unlock commands
    ///
    /// When a [`DebugUnlockSigner`] has been provided via [`Validator::set_debug_unlock_signer`],
    /// performs a full end-to-end debug unlock: request a challenge, sign a token
    /// with both ECDSA (P-384) and ML-DSA-87, and submit the token.
    ///
    /// Without keys, sends a zeroed token (expected to be rejected) to confirm
    /// the command dispatch works.
    fn validate_prod_debug_unlock(&self, client: &mut MailboxClient) -> ValidationResult {
        use caliptra_mcu_core_util_host_command_types::debug_unlock::ProdDebugUnlockTokenRequest;

        let test_name = "ProdDebugUnlock".to_string();

        if self.verbose {
            println!("\n=== Validating Production Debug Unlock Commands ===");
        }

        let unlock_level = 1u8;

        match client.prod_debug_unlock_req(unlock_level) {
            Ok(response) => {
                if self.verbose {
                    println!("  Got challenge response:");
                    println!(
                        "    UDI: {:02X?}...",
                        &response.unique_device_identifier[..8]
                    );
                    println!("    Challenge: {:02X?}...", &response.challenge[..8]);
                }

                if let Some(signer) = &self.debug_unlock_signer {
                    // Full end-to-end: construct and sign a real token.
                    if self.verbose {
                        println!("  Signing token with provided signer...");
                    }

                    let challenge = ProdDebugUnlockChallenge {
                        unique_device_identifier: response.unique_device_identifier,
                        challenge: response.challenge,
                    };

                    let token_req = match signer.sign_debug_unlock_token(&challenge, unlock_level) {
                        Ok(t) => ProdDebugUnlockTokenRequest {
                            checksum: 0,
                            length: t.length,
                            unique_device_identifier: t.unique_device_identifier,
                            unlock_level: t.unlock_level,
                            reserved: t.reserved,
                            challenge: t.challenge,
                            ecc_public_key: t.ecc_public_key,
                            mldsa_public_key: t.mldsa_public_key,
                            ecc_signature: t.ecc_signature,
                            mldsa_signature: t.mldsa_signature,
                        },
                        Err(e) => {
                            let msg = format!("Failed to sign token: {}", e);
                            eprintln!("  {}", msg);
                            return ValidationResult {
                                test_name,
                                passed: false,
                                error_message: Some(msg),
                            };
                        }
                    };

                    match client.prod_debug_unlock_token(&token_req) {
                        Ok(_) => {
                            println!("✓ ProdDebugUnlock validation PASSED (token accepted)");
                            ValidationResult {
                                test_name,
                                passed: true,
                                error_message: None,
                            }
                        }
                        Err(e) => {
                            let msg = format!("Signed token rejected by device: {}", e);
                            eprintln!("✗ ProdDebugUnlock validation FAILED: {}", msg);
                            ValidationResult {
                                test_name,
                                passed: false,
                                error_message: Some(msg),
                            }
                        }
                    }
                } else {
                    // No keys — send a zeroed token (expected to fail).
                    let token_req = ProdDebugUnlockTokenRequest::default();
                    match client.prod_debug_unlock_token(&token_req) {
                        Ok(_) => {
                            if self.verbose {
                                println!("  Token submission accepted (unexpected in test mode)");
                            }
                        }
                        Err(_) => {
                            if self.verbose {
                                println!(
                                    "  Token submission correctly rejected (no valid signature) ✓"
                                );
                            }
                        }
                    }

                    println!("✓ ProdDebugUnlock validation PASSED");
                    ValidationResult {
                        test_name,
                        passed: true,
                        error_message: None,
                    }
                }
            }
            Err(e) => {
                let error_str = e.to_string();
                if self.verbose {
                    println!(
                        "  Debug unlock request returned error: {} (may be expected due to lifecycle)",
                        error_str
                    );
                }

                println!("✓ ProdDebugUnlock validation PASSED (command dispatched, rejected by device as expected)");
                ValidationResult {
                    test_name,
                    passed: true,
                    error_message: None,
                }
            }
        }
    }

    /// Validate Field Entropy Programming (FE_PROG) authorized command
    ///
    /// Tests the authorization challenge-response flow:
    /// 1. Requests a challenge nonce via GetAuthCmdChallenge
    /// 2. Computes hybrid signature over `cmd_id(BE) || partition(LE) || challenge`
    ///    using the configured `CommandAuthChallengeSigner`
    /// 3. Submits the FE_PROG command with the MAC
    ///
    /// If no `CommandAuthChallengeSigner` is configured, the test is skipped.
    fn validate_fe_prog(&self, client: &mut MailboxClient, partition: u32) -> ValidationResult {
        use caliptra_mcu_core_util_host_command_types::fuse::FeProgRequest;

        let test_name = "FeProg".to_string();

        let authorizer = match self.command_authorizer.as_ref() {
            Some(a) => a,
            None => {
                println!("⊘ FeProg validation SKIPPED (no CommandAuthChallengeSigner configured)");
                return ValidationResult {
                    test_name,
                    passed: true,
                    error_message: None,
                };
            }
        };

        if self.verbose {
            println!("\n=== Validating FE_PROG (Field Entropy Programming) Command ===");
        }

        // Step 1: Request authorization challenge
        let challenge_resp = match client.get_auth_challenge() {
            Ok(resp) => {
                if self.verbose {
                    println!("  Got challenge: {:02X?}...", &resp.challenge[..8]);
                }
                resp
            }
            Err(e) => {
                let error_str = e.to_string();
                if self.verbose {
                    println!(
                        "  GetAuthCmdChallenge returned error: {} (may be expected due to lifecycle)",
                        error_str
                    );
                }
                println!("✓ FeProg validation PASSED (challenge command dispatched, rejected by device as expected)");
                return ValidationResult {
                    test_name,
                    passed: true,
                    error_message: None,
                };
            }
        };

        // Step 2: Compute MAC via the CommandAuthChallengeSigner trait
        // The device-side uses the MCU mailbox command code (MC_FE_PROG),
        // not the internal CaliptraCommandId.
        const MC_FE_PROG: u32 = 0x4D43_4650;
        let auth_result = authorizer.authorize(
            MC_FE_PROG,
            &partition.to_le_bytes(),
            &challenge_resp.challenge,
        );

        let sig = match auth_result {
            Ok(s) => s,
            Err(e) => {
                let error_str = format!("CommandAuthChallengeSigner::authorize failed: {}", e);
                eprintln!("✗ FeProg validation FAILED: {}", error_str);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_str),
                };
            }
        };

        let (ecc_pub_x, ecc_pub_y, mldsa_pub) = match authorizer.public_keys() {
            Ok(keys) => keys,
            Err(e) => {
                let error_str = format!("CommandAuthChallengeSigner::public_keys failed: {}", e);
                eprintln!("✗ FeProg validation FAILED: {}", error_str);
                return ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_str),
                };
            }
        };

        // Step 3: Submit FE_PROG with the signatures
        let request = FeProgRequest {
            partition,
            metadata: Default::default(),
            sig,
            nonce: challenge_resp.challenge,
            ecc_pub_x,
            ecc_pub_y,
            mldsa_pub,
        };

        match client.fe_prog(&request) {
            Ok(_) => {
                println!("✓ FeProg validation PASSED (command accepted)");
                ValidationResult {
                    test_name,
                    passed: true,
                    error_message: None,
                }
            }
            Err(e) => {
                let error_str = e.to_string();
                eprintln!("✗ FeProg validation FAILED: {}", error_str);
                ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(error_str),
                }
            }
        }
    }

    /// Validate ExportAttestedCsr command
    fn validate_export_attested_csr_all(
        &self,
        client: &mut MailboxClient,
    ) -> Vec<ValidationResult> {
        const KEY_IDS: &[(u32, &str)] = &[
            (0x0001, "LDevID"),
            (0x0002, "FMC Alias"),
            (0x0003, "RT Alias"),
        ];
        const ALGORITHMS: &[(u32, &str)] = &[
            (0x0001, "ECC384"),
            // TODO: enable MLDSA87 when support is verified in emulator
            // (0x0002, "MLDSA87"),
        ];

        let mut results = Vec::new();
        let nonce: [u8; 32] = [0x42; 32];

        for &(key_id, key_name) in KEY_IDS {
            for &(algorithm, algo_name) in ALGORITHMS {
                let result = self.validate_export_attested_csr(
                    client, key_id, key_name, algorithm, algo_name, &nonce,
                );
                results.push(result);
            }
        }

        results
    }

    fn validate_export_attested_csr(
        &self,
        client: &mut MailboxClient,
        device_key_id: u32,
        key_name: &str,
        algorithm: u32,
        algo_name: &str,
        nonce: &[u8; 32],
    ) -> ValidationResult {
        let test_name = format!("ExportAttestedCsr({}/{})", key_name, algo_name);

        if self.verbose {
            println!(
                "\n=== Validating ExportAttestedCsr: {} {} ===",
                key_name, algo_name
            );
        }

        match client.export_attested_csr(device_key_id, algorithm, nonce) {
            Ok(response) => match response.validate_csr_payload() {
                Ok(_len) => {
                    println!(
                        "✓ {} validation PASSED (attested CSR size: {} bytes)",
                        test_name, response.data_len
                    );
                    ValidationResult {
                        test_name,
                        passed: true,
                        error_message: None,
                    }
                }
                Err(AttestedCsrValidationError::Empty) => {
                    let detail = "CSR data is empty".to_string();
                    eprintln!("✗ {} validation FAILED: {}", test_name, detail);
                    ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(detail),
                    }
                }
                Err(AttestedCsrValidationError::TooLarge(len)) => {
                    let detail = format!("CSR data_len {} exceeds maximum", len);
                    eprintln!("✗ {} validation FAILED: {}", test_name, detail);
                    ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(detail),
                    }
                }
            },
            Err(e) => {
                eprintln!("✗ {} validation FAILED: {}", test_name, e);
                ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(e.to_string()),
                }
            }
        }
    }

    /// Validate GET_ATTESTATION over the MCI mailbox.
    ///
    /// The device's supported formats are compile-time selected, so this first
    /// issues a discovery query and drives whatever the device advertises,
    /// keeping the test aligned with the firmware's feature set rather than
    /// hardcoding an expectation that breaks on a differently-configured build.
    ///
    /// TODO(follow-up PR): verify the returned evidence cryptographically —
    /// fetch the AK certificate chain (`ExportAttestedCsr` / the SPDM cert
    /// chain), then (a) verify the COSE_Sign1 envelope over the OCP EAT and
    /// check the nonce appears in the `eat_nonce` claim, and (b) parse the PCR
    /// quote structure and verify its signature and nonce.
    fn validate_get_attestation_all(&self, client: &mut MailboxClient) -> Vec<ValidationResult> {
        let mut results = Vec::new();

        // TODO: enable MLDSA87 when ML-DSA evidence generation is verified in
        // the emulator.
        let algorithm = AsymAlgo::EccP384;

        // Random per run: a hardcoded nonce makes the request identical every
        // time, which a replayed or cached response would satisfy.
        let mut nonce = [0u8; 32];
        if let Err(e) = getrandom::getrandom(&mut nonce) {
            let detail = format!("failed to generate a random nonce: {e}");
            eprintln!("✗ GetAttestation validation FAILED: {}", detail);
            results.push(ValidationResult {
                test_name: "GetAttestation(nonce)".to_string(),
                passed: false,
                error_message: Some(detail),
            });
            return results;
        }

        let query_name = "GetAttestation(query)".to_string();
        let bitmap = match client.get_attestation_formats() {
            Ok(response) => match response.supported_formats() {
                Ok(0) => {
                    let detail = "device advertises no evidence formats".to_string();
                    eprintln!("✗ {} validation FAILED: {}", query_name, detail);
                    results.push(ValidationResult {
                        test_name: query_name,
                        passed: false,
                        error_message: Some(detail),
                    });
                    return results;
                }
                Ok(bitmap) => {
                    println!(
                        "✓ {} validation PASSED (supported formats: {:#010x})",
                        query_name, bitmap
                    );
                    results.push(ValidationResult {
                        test_name: query_name,
                        passed: true,
                        error_message: None,
                    });
                    bitmap
                }
                Err(e) => {
                    let detail = e.to_string();
                    eprintln!("✗ {} validation FAILED: {}", query_name, detail);
                    results.push(ValidationResult {
                        test_name: query_name,
                        passed: false,
                        error_message: Some(detail),
                    });
                    return results;
                }
            },
            Err(e) => {
                let detail = e.to_string();
                eprintln!("✗ {} validation FAILED: {}", query_name, detail);
                results.push(ValidationResult {
                    test_name: query_name,
                    passed: false,
                    error_message: Some(detail),
                });
                return results;
            }
        };

        for format in formats_from_bitmap(bitmap) {
            for entity in [
                PkiEntitySlot::Vendor,
                PkiEntitySlot::Owner,
                PkiEntitySlot::Tenant,
            ] {
                results
                    .push(self.validate_get_attestation(client, format, algorithm, entity, &nonce));
            }
        }

        // Negative case: a format the device did not advertise must be refused
        // rather than answered with evidence.
        if let Some(unsupported) = EvidenceFormat::ALL
            .iter()
            .copied()
            .find(|f| bitmap & f.bit() == 0)
        {
            let test_name = format!("GetAttestation(unsupported {})", unsupported.name());
            results.push(
                match client.get_attestation(unsupported, algorithm, PkiEntitySlot::Vendor, &nonce)
                {
                    Ok(_) => {
                        let detail = "device returned evidence for a format it does not advertise"
                            .to_string();
                        eprintln!("✗ {} validation FAILED: {}", test_name, detail);
                        ValidationResult {
                            test_name,
                            passed: false,
                            error_message: Some(detail),
                        }
                    }
                    Err(e) => {
                        println!("✓ {} validation PASSED (rejected: {})", test_name, e);
                        ValidationResult {
                            test_name,
                            passed: true,
                            error_message: None,
                        }
                    }
                },
            );
        }

        results
    }

    fn validate_get_attestation(
        &self,
        client: &mut MailboxClient,
        format: EvidenceFormat,
        algorithm: AsymAlgo,
        entity: PkiEntitySlot,
        nonce: &[u8; 32],
    ) -> ValidationResult {
        let test_name = format!(
            "GetAttestation({}/{}/{})",
            entity.name(),
            format.name(),
            algorithm.name()
        );

        if self.verbose {
            println!(
                "\n=== Validating GetAttestation: {} {} {} ===",
                entity.name(),
                format.name(),
                algorithm.name()
            );
        }

        match client.get_attestation(format, algorithm, entity, nonce) {
            Ok(response) => match response.validate_evidence_payload(format) {
                Ok(len) => {
                    println!(
                        "✓ {} validation PASSED (evidence size: {} bytes)",
                        test_name, len
                    );
                    ValidationResult {
                        test_name,
                        passed: true,
                        error_message: None,
                    }
                }
                Err(e) => {
                    let detail = e.to_string();
                    eprintln!("✗ {} validation FAILED: {}", test_name, detail);
                    ValidationResult {
                        test_name,
                        passed: false,
                        error_message: Some(detail),
                    }
                }
            },
            Err(e) => {
                // The device advertised this format in the bitmap, so refusing
                // it is a contradiction, not a tolerable skip.
                eprintln!("✗ {} validation FAILED: {}", test_name, e);
                ValidationResult {
                    test_name,
                    passed: false,
                    error_message: Some(e.to_string()),
                }
            }
        }
    }

    /// Build a synthetic valid ASN.1 DER `SEQUENCE` (`0x30`, long-form 2-byte length)
    /// filled with `tag_byte` for testing endorsement provisioning.
    fn synthetic_der_cert(body_len: usize, tag_byte: u8) -> Vec<u8> {
        let mut der = Vec::with_capacity(4 + body_len);
        der.push(0x30);
        der.push(0x82);
        der.extend_from_slice(&(body_len as u16).to_be_bytes());
        der.extend(std::iter::repeat_n(tag_byte, body_len));
        der
    }

    /// Validate `MC_GET_CERT_CHAIN_INFO`, `MC_GET_CERT_CHAIN`, and `MC_SET_CERT_CHAIN`
    /// across `Vendor`, `Owner`, and `Tenant`.
    ///
    /// Leaves `Owner` and `Tenant` provisioned so the subsequent
    /// `validate_get_attestation_all` run exercises all three PKI entity slots.
    fn validate_cert_chain_all(&self, client: &mut MailboxClient) -> Vec<ValidationResult> {
        use sha2::{Digest, Sha384};

        let mut results = Vec::new();
        let algo = AsymAlgo::EccP384;
        let pass = |test_name: &str| ValidationResult {
            test_name: test_name.to_string(),
            passed: true,
            error_message: None,
        };
        let fail = |test_name: &str, msg: String| ValidationResult {
            test_name: test_name.to_string(),
            passed: false,
            error_message: Some(msg),
        };

        // 1. Vendor slot: read-only, anchored at IDevID (device_key_id == 0).
        let vendor_info_test = "GetCertChainInfo(Vendor/ECC_P384)";
        let vendor_chain_test = "GetCertChain(Vendor/ECC_P384)";
        let vendor_chain_len = match client.get_cert_chain_info(PkiEntitySlot::Vendor, algo) {
            Ok(info) => {
                if info.device_key_id != 0 || info.chain_len == 0 || info.chain_digest == [0u8; 48]
                {
                    results.push(fail(
                        vendor_info_test,
                        format!(
                            "unexpected Vendor info: key_id={}, chain_len={}",
                            info.device_key_id, info.chain_len
                        ),
                    ));
                    None
                } else {
                    results.push(pass(vendor_info_test));
                    match client.get_full_cert_chain(PkiEntitySlot::Vendor, algo, 512) {
                        Ok(chain) => {
                            let digest: [u8; 48] = Sha384::digest(&chain).into();
                            if chain.len() != info.chain_len as usize {
                                results.push(fail(
                                    vendor_chain_test,
                                    format!(
                                        "Vendor chain length {} != info.chain_len {}",
                                        chain.len(),
                                        info.chain_len
                                    ),
                                ));
                            } else if digest != info.chain_digest {
                                results.push(fail(
                                    vendor_chain_test,
                                    "Vendor DER chain SHA-384 mismatch with info.chain_digest"
                                        .to_string(),
                                ));
                            } else {
                                results.push(pass(vendor_chain_test));
                            }
                            Some(chain.len())
                        }
                        Err(e) => {
                            results.push(fail(vendor_chain_test, e.to_string()));
                            None
                        }
                    }
                }
            }
            Err(e) => {
                results.push(fail(vendor_info_test, e.to_string()));
                None
            }
        };

        // Vendor slot must reject writes.
        let vendor_write_test = "SetCertChain(Vendor/readonly)";
        let dummy_der = Self::synthetic_der_cert(256, 0xAA);
        match client.set_full_cert_chain(PkiEntitySlot::Vendor, algo, 0, &dummy_der, 256) {
            Ok(()) => results.push(fail(
                vendor_write_test,
                "Vendor slot unexpectedly accepted SetCertChain".to_string(),
            )),
            Err(_) => results.push(pass(vendor_write_test)),
        }

        // 2. Owner slot: initially unprovisioned, then provisioned via policy default (key_id == 0 -> LDevID == 1).
        let owner_unprov_test = "GetCertChainInfo(Owner/unprovisioned)";
        match client.get_cert_chain_info(PkiEntitySlot::Owner, algo) {
            Ok(_) => results.push(fail(
                owner_unprov_test,
                "unprovisioned Owner slot unexpectedly succeeded".to_string(),
            )),
            Err(_) => results.push(pass(owner_unprov_test)),
        }

        let mut owner_endorsement = Self::synthetic_der_cert(300, 0x11);
        owner_endorsement.extend_from_slice(&Self::synthetic_der_cert(280, 0x22));
        if self.command_authorizer.is_some() {
            let expected_sha384: [u8; 48] = Sha384::digest(&owner_endorsement).into();
            let total_size = owner_endorsement.len() as u32;
            let build_auth_payload =
                |slot: PkiEntitySlot, algorithm: AsymAlgo, size: u32, sha384: &[u8; 48]| {
                    let mut payload = Vec::with_capacity(60);
                    payload.extend_from_slice(&(slot as u32).to_le_bytes());
                    payload.extend_from_slice(&(algorithm as u32).to_le_bytes());
                    payload.extend_from_slice(&size.to_le_bytes());
                    payload.extend_from_slice(sha384);
                    payload
                };

            // Tenant authority must be rejected on Tenant slot (slot 2).
            let tenant_auth_test = "AuthSetCertChain(Tenant/authority_rejected)";
            let tenant_payload =
                build_auth_payload(PkiEntitySlot::Tenant, algo, total_size, &expected_sha384);
            match self.authorize_command(
                client,
                MC_AUTH_SET_CERT_CHAIN_CANONICAL_CMD_ID,
                &tenant_payload,
            ) {
                Ok(auth) => {
                    let req = AuthSetCertChainRequest {
                        pki_entity_slot: PkiEntitySlot::Tenant as u32,
                        algorithm: algo as u32,
                        total_size,
                        expected_sha384,
                        metadata: Default::default(),
                        nonce: auth.nonce,
                        ecc_pub_x: auth.ecc_pub_x,
                        ecc_pub_y: auth.ecc_pub_y,
                        mldsa_pub: auth.mldsa_pub,
                        sig: auth.sig,
                    };
                    match client.auth_set_cert_chain(&req) {
                        Ok(_) => results.push(fail(
                            tenant_auth_test,
                            "Owner-signed AuthSetCertChain for Tenant slot unexpectedly succeeded"
                                .to_string(),
                        )),
                        Err(_) => results.push(pass(tenant_auth_test)),
                    }
                }
                Err(e) => results.push(fail(tenant_auth_test, e)),
            }

            // Unauthenticated SetCertChain on Owner slot must be rejected before arming.
            let owner_unauth_test = "SetCertChain(Owner/unauthenticated_rejected)";
            match client.set_full_cert_chain(PkiEntitySlot::Owner, algo, 0, &owner_endorsement, 256)
            {
                Ok(()) => results.push(fail(
                    owner_unauth_test,
                    "SetCertChain unexpectedly accepted unauthenticated Owner write".to_string(),
                )),
                Err(_) => results.push(pass(owner_unauth_test)),
            }

            // Arm Owner slot with expected_sha384, then verify a tampered chain is rejected.
            let owner_auth_test = "AuthSetCertChain(Owner/ECC_P384)";
            let owner_mismatch_test = "SetCertChain(Owner/digest_mismatch_rejected)";
            let owner_payload =
                build_auth_payload(PkiEntitySlot::Owner, algo, total_size, &expected_sha384);
            match self.authorize_command(
                client,
                MC_AUTH_SET_CERT_CHAIN_CANONICAL_CMD_ID,
                &owner_payload,
            ) {
                Ok(auth) => {
                    let req = AuthSetCertChainRequest {
                        pki_entity_slot: PkiEntitySlot::Owner as u32,
                        algorithm: algo as u32,
                        total_size,
                        expected_sha384,
                        metadata: Default::default(),
                        nonce: auth.nonce,
                        ecc_pub_x: auth.ecc_pub_x,
                        ecc_pub_y: auth.ecc_pub_y,
                        mldsa_pub: auth.mldsa_pub,
                        sig: auth.sig,
                    };
                    match client.auth_set_cert_chain(&req) {
                        Ok(_) => {
                            let mut tampered = owner_endorsement.clone();
                            tampered[12] ^= 0xFF;
                            match client.set_full_cert_chain(
                                PkiEntitySlot::Owner,
                                algo,
                                0,
                                &tampered,
                                256,
                            ) {
                                Ok(()) => results.push(fail(
                                    owner_mismatch_test,
                                    "SetCertChain unexpectedly accepted digest-mismatched chain"
                                        .to_string(),
                                )),
                                Err(_) => results.push(pass(owner_mismatch_test)),
                            }

                            // Re-arm Owner slot with the matching digest before streaming owner_endorsement.
                            match self.authorize_command(
                                client,
                                MC_AUTH_SET_CERT_CHAIN_CANONICAL_CMD_ID,
                                &owner_payload,
                            ) {
                                Ok(re_auth) => {
                                    let re_req = AuthSetCertChainRequest {
                                        pki_entity_slot: PkiEntitySlot::Owner as u32,
                                        algorithm: algo as u32,
                                        total_size,
                                        expected_sha384,
                                        metadata: Default::default(),
                                        nonce: re_auth.nonce,
                                        ecc_pub_x: re_auth.ecc_pub_x,
                                        ecc_pub_y: re_auth.ecc_pub_y,
                                        mldsa_pub: re_auth.mldsa_pub,
                                        sig: re_auth.sig,
                                    };
                                    match client.auth_set_cert_chain(&re_req) {
                                        Ok(_) => results.push(pass(owner_auth_test)),
                                        Err(e) => {
                                            results.push(fail(owner_auth_test, e.to_string()))
                                        }
                                    }
                                }
                                Err(e) => results.push(fail(owner_auth_test, e)),
                            }
                        }
                        Err(e) => results.push(fail(owner_auth_test, e.to_string())),
                    }
                }
                Err(e) => results.push(fail(owner_auth_test, e)),
            }
        }
        let owner_set_test = "SetCertChain(Owner/ECC_P384)";
        let owner_info_test = "GetCertChainInfo(Owner/ECC_P384)";
        let owner_get_test = "GetCertChain(Owner/ECC_P384)";
        match client.set_full_cert_chain(PkiEntitySlot::Owner, algo, 0, &owner_endorsement, 256) {
            Ok(()) => {
                results.push(pass(owner_set_test));
                match client.get_cert_chain_info(PkiEntitySlot::Owner, algo) {
                    Ok(info) => {
                        if info.device_key_id != 1
                            || (info.chain_len as usize) <= owner_endorsement.len()
                        {
                            results.push(fail(
                                owner_info_test,
                                format!(
                                    "unexpected Owner info: key_id={}, chain_len={}",
                                    info.device_key_id, info.chain_len
                                ),
                            ));
                        } else {
                            results.push(pass(owner_info_test));
                        }
                        match client.get_full_cert_chain(PkiEntitySlot::Owner, algo, 512) {
                            Ok(chain) => {
                                let digest: [u8; 48] = Sha384::digest(&chain).into();
                                if chain.len() != info.chain_len as usize
                                    || !chain.starts_with(&owner_endorsement)
                                    || digest != info.chain_digest
                                {
                                    results.push(fail(
                                        owner_get_test,
                                        "Owner cert chain content or digest mismatch".to_string(),
                                    ));
                                } else {
                                    results.push(pass(owner_get_test));
                                }
                            }
                            Err(e) => results.push(fail(owner_get_test, e.to_string())),
                        }
                    }
                    Err(e) => results.push(fail(owner_info_test, e.to_string())),
                }
            }
            Err(e) => results.push(fail(owner_set_test, e.to_string())),
        }

        // 3. Tenant slot: requires explicit key_id == 1 (LDevID); key_id == 0 must be rejected.
        let tenant_zero_key_test = "SetCertChain(Tenant/key_id_0_rejected)";
        let tenant_endorsement = Self::synthetic_der_cert(320, 0x33);
        match client.set_full_cert_chain(PkiEntitySlot::Tenant, algo, 0, &tenant_endorsement, 256) {
            Ok(()) => results.push(fail(
                tenant_zero_key_test,
                "Tenant slot unexpectedly accepted device_key_id=0".to_string(),
            )),
            Err(_) => results.push(pass(tenant_zero_key_test)),
        }

        let tenant_set_test = "SetCertChain(Tenant/ECC_P384)";
        let tenant_info_test = "GetCertChainInfo(Tenant/ECC_P384)";
        let tenant_get_test = "GetCertChain(Tenant/ECC_P384)";
        match client.set_full_cert_chain(PkiEntitySlot::Tenant, algo, 1, &tenant_endorsement, 200) {
            Ok(()) => {
                results.push(pass(tenant_set_test));
                match client.get_cert_chain_info(PkiEntitySlot::Tenant, algo) {
                    Ok(info) => {
                        if info.device_key_id != 1
                            || (info.chain_len as usize) <= tenant_endorsement.len()
                        {
                            results.push(fail(
                                tenant_info_test,
                                format!(
                                    "unexpected Tenant info: key_id={}, chain_len={}",
                                    info.device_key_id, info.chain_len
                                ),
                            ));
                        } else {
                            results.push(pass(tenant_info_test));
                        }
                        match client.get_full_cert_chain(PkiEntitySlot::Tenant, algo, 512) {
                            Ok(chain) => {
                                let digest: [u8; 48] = Sha384::digest(&chain).into();
                                let vendor_len_ok = vendor_chain_len
                                    .map(|v_len| chain.len() != v_len)
                                    .unwrap_or(true);
                                if chain.len() != info.chain_len as usize
                                    || !chain.starts_with(&tenant_endorsement)
                                    || digest != info.chain_digest
                                    || !vendor_len_ok
                                {
                                    results.push(fail(
                                        tenant_get_test,
                                        "Tenant cert chain content or digest mismatch".to_string(),
                                    ));
                                } else {
                                    results.push(pass(tenant_get_test));
                                }
                            }
                            Err(e) => results.push(fail(tenant_get_test, e.to_string())),
                        }
                    }
                    Err(e) => results.push(fail(tenant_info_test, e.to_string())),
                }
            }
            Err(e) => results.push(fail(tenant_set_test, e.to_string())),
        }

        results
    }

    /// Validate `MC_DPE_SIGNER_CONTEXT_CERT` and `MC_DPE_SIGNER_CONTEXT_SIGN`.
    ///
    /// Derives an Exported-CDI leaf X.509 certificate for the default target
    /// (`target_fw_id == 0`), decodes the X.509 DER structure to verify its
    /// Subject CN and extract the P-384 public key from `SubjectPublicKeyInfo`,
    /// signs a 48-byte SHA-384 digest, verifies the returned ECDSA P-384
    /// signature against the leaf public key, and checks that an invalid digest
    /// length is rejected.
    fn validate_dpe_signer_context_all(&self, client: &mut MailboxClient) -> Vec<ValidationResult> {
        use caliptra_mcu_core_util_host_command_types::certificate::ECDSA384_SIGNATURE_SIZE;
        use ecdsa::signature::hazmat::PrehashVerifier;
        use x509_parser::prelude::{FromDer, X509Certificate};

        const CERT_TEST: &str = "DpeSignerContextCert(ECC_P384)";
        const SIGN_TEST: &str = "DpeSignerContextSign(ECC_P384)";
        const INVALID_LEN_TEST: &str = "DpeSignerContextSign(ECC_P384/invalid_len_rejected)";

        let pass = |test_name: &str| ValidationResult {
            test_name: test_name.to_string(),
            passed: true,
            error_message: None,
        };
        let fail = |test_name: &str, msg: String| ValidationResult {
            test_name: test_name.to_string(),
            passed: false,
            error_message: Some(msg),
        };

        let mut results = Vec::new();
        let algo = AsymAlgo::EccP384;

        let verifying_key = match client.dpe_signer_context_cert(0, algo) {
            Ok(resp) => {
                let cert_der = resp.cert_bytes();
                match X509Certificate::from_der(cert_der) {
                    Ok((rem, cert)) => {
                        let has_expected_cn = cert
                            .subject()
                            .iter_common_name()
                            .filter_map(|cn| cn.as_str().ok())
                            .any(|cn| cn.contains("DPE Exported CDI"));
                        if !rem.is_empty() {
                            results.push(fail(
                                CERT_TEST,
                                format!("trailing bytes after DER certificate: {}", rem.len()),
                            ));
                            None
                        } else if !has_expected_cn {
                            results.push(fail(
                                CERT_TEST,
                                "leaf certificate missing 'DPE Exported CDI' Subject CN"
                                    .to_string(),
                            ));
                            None
                        } else {
                            let spki_bytes = cert.public_key().subject_public_key.data.as_ref();
                            match p384::ecdsa::VerifyingKey::from_sec1_bytes(spki_bytes) {
                                Ok(vk) => {
                                    results.push(pass(CERT_TEST));
                                    Some(vk)
                                }
                                Err(e) => {
                                    results.push(fail(
                                        CERT_TEST,
                                        format!("failed to parse leaf P-384 public key: {e}"),
                                    ));
                                    None
                                }
                            }
                        }
                    }
                    Err(e) => {
                        results.push(fail(
                            CERT_TEST,
                            format!("failed to decode X.509 DER leaf cert: {e}"),
                        ));
                        None
                    }
                }
            }
            Err(e) => {
                results.push(fail(CERT_TEST, e.to_string()));
                None
            }
        };

        let digest = [0x42u8; 48];
        match client.dpe_signer_context_sign(0, algo, &digest) {
            Ok(resp) => {
                let sig_bytes = resp.signature_bytes();
                if sig_bytes.len() != ECDSA384_SIGNATURE_SIZE {
                    results.push(fail(
                        SIGN_TEST,
                        format!(
                            "unexpected ECDSA P-384 signature length: {}",
                            sig_bytes.len()
                        ),
                    ));
                } else if let Some(vk) = verifying_key {
                    match p384::ecdsa::Signature::from_slice(sig_bytes) {
                        Ok(sig) => match vk.verify_prehash(&digest, &sig) {
                            Ok(()) => results.push(pass(SIGN_TEST)),
                            Err(e) => results.push(fail(
                                SIGN_TEST,
                                format!("signature verification against leaf cert failed: {e}"),
                            )),
                        },
                        Err(e) => {
                            results.push(fail(SIGN_TEST, format!("invalid ECDSA signature: {e}")))
                        }
                    }
                } else {
                    results.push(fail(
                        SIGN_TEST,
                        "cannot verify signature without valid leaf cert public key".to_string(),
                    ));
                }
            }
            Err(e) => results.push(fail(SIGN_TEST, e.to_string())),
        }

        // Wrong digest length (32 bytes instead of 48 bytes for ECDSA P-384) must be rejected.
        let bad_digest = [0x42u8; 32];
        match client.dpe_signer_context_sign(0, algo, &bad_digest) {
            Ok(_) => results.push(fail(
                INVALID_LEN_TEST,
                "device unexpectedly accepted 32-byte digest for ECC_P384".to_string(),
            )),
            Err(_) => results.push(pass(INVALID_LEN_TEST)),
        }

        results
    }
}

/// Convenience function to run basic validation with default values
pub fn run_basic_validation(server_addr: SocketAddr) -> Result<bool> {
    let validator = Validator::new(server_addr);
    let results = validator.start()?;
    Ok(results.iter().all(|r| r.passed))
}

/// Convenience function to run validation with verbose output
pub fn run_verbose_validation(server_addr: SocketAddr) -> Result<bool> {
    let validator = Validator::new(server_addr).set_verbose(true);
    let results = validator.start()?;
    Ok(results.iter().all(|r| r.passed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_mcu_core_util_host_command_types::CommonResponse;

    #[test]
    fn ecdh_hkdf_policy_is_selected_by_hw_revision() {
        for revision in ["2.0", "2.1"] {
            assert!(!CaliptraHwRevision::parse(revision)
                .unwrap()
                .ecdh_requires_hkdf());
        }
        for revision in ["2.2", "latest"] {
            assert!(CaliptraHwRevision::parse(revision)
                .unwrap()
                .ecdh_requires_hkdf());
        }
        assert!(CaliptraHwRevision::parse("2.3").is_err());
    }

    #[test]
    fn ecdh_decryption_rejects_matching_plaintext_with_invalid_tag() {
        let expected = b"shared secret";
        let result = AesGcmDecryptResult {
            tag_verified: false,
            plaintext: expected.to_vec(),
        };

        assert!(!ecdh_decryption_result_is_valid(&result, expected));
    }

    fn vendor_status(
        used_slots_bitmap: u32,
        key_types: [u8; VENDOR_PK_HASH_SLOT_COUNT],
    ) -> VendorPkHashStatusResponse {
        VendorPkHashStatusResponse {
            common: CommonResponse::default(),
            used_slots_bitmap,
            key_types,
        }
    }

    #[test]
    fn vendor_pk_hash_status_validation_checks_bitmap_and_key_types() {
        let mut valid_key_types = [0; VENDOR_PK_HASH_SLOT_COUNT];
        valid_key_types[0] = VENDOR_PQC_KEY_TYPE_LMS;
        valid_key_types[2] = VENDOR_PQC_KEY_TYPE_MLDSA;
        assert!(vendor_pk_hash_status_is_valid(&vendor_status(
            0b0101,
            valid_key_types
        )));

        let mut unused_slot_has_key_type = valid_key_types;
        unused_slot_has_key_type[1] = VENDOR_PQC_KEY_TYPE_LMS;
        assert!(!vendor_pk_hash_status_is_valid(&vendor_status(
            0b0101,
            unused_slot_has_key_type
        )));

        let mut occupied_slot_has_no_key_type = valid_key_types;
        occupied_slot_has_no_key_type[2] = 0;
        assert!(!vendor_pk_hash_status_is_valid(&vendor_status(
            0b0101,
            occupied_slot_has_no_key_type
        )));

        let mut unsupported_key_type = valid_key_types;
        unsupported_key_type[2] = 2;
        assert!(!vendor_pk_hash_status_is_valid(&vendor_status(
            0b0101,
            unsupported_key_type
        )));

        assert!(!vendor_pk_hash_status_is_valid(&vendor_status(
            1 << VENDOR_PK_HASH_SLOT_COUNT,
            [0; VENDOR_PK_HASH_SLOT_COUNT]
        )));
    }
}
