// Licensed under the Apache-2.0 license

pub(crate) mod debug_log;
pub(crate) mod device_ops;

use caliptra_mcu_attestation_evidence::SIGNED_OCP_EAT_MAX_SIZE;
use caliptra_mcu_common_commands::{
    AsymAlgo, CaliptraCmdHandler, CaliptraCmdResult, CaliptraCompletionCode, CertChainInfo,
    DebugUnlockChallenge, DeviceCapabilities, EvidenceFormat, FirmwareVersion, GetLogResult,
    PkiEntitySlot, ProvisionIdevCertMode, ATTESTATION_NONCE_LEN,
};
use caliptra_mcu_config::capabilities::{
    encode_capabilities, AuthorizedSubcommandCapabilities, ExternalCommandCapabilities,
    McuRuntimeCapabilities,
};
use caliptra_mcu_config::version::get_mcu_runtime_version;
#[cfg(feature = "ocp-lock")]
use caliptra_mcu_libsyscall_caliptra::mailbox::Mailbox;
use caliptra_mcu_libsyscall_caliptra::otp::Otp;
use caliptra_mcu_libsyscall_caliptra::DefaultSyscalls;
#[cfg(feature = "ocp-lock")]
use caliptra_mcu_mbox_common::messages::EndorsementAlgorithm as MboxEndorsementAlgorithm;
use caliptra_mcu_mbox_common::messages::{
    DotDisablePayload, DotLockPayload, DotOverrideChallengePayload, DotOverridePayload,
    DotRotatePayload, DotStatus, DotUnlockPayload, AUTH_CMD_NONCE_LEN, DOT_BLOB_SIZE,
};
#[cfg(feature = "ocp-lock")]
use caliptra_mcu_measurement_api::signer::CaliptraDpeSigner;
use caliptra_mcu_otp_fuse::fuse_read_dai_params;
#[cfg(feature = "ocp-lock")]
use mcu_caliptra_api::error::CaliptraApiError;
#[cfg(feature = "ocp-lock")]
use mcu_caliptra_api::ocp_lock::{
    HpkeHandle, OcpLock, OcpLockEnumerateHpkeHandlesResp, SekState as OcpLockSekState,
};
use mcu_caliptra_api::{core_capabilities, core_firmware_version, ScratchAlloc};
#[cfg(feature = "pcr-quote")]
use mcu_caliptra_api::{PCR_QUOTE_ECC384_BUF_LEN, PCR_QUOTE_MLDSA87_BUF_LEN};
#[cfg(feature = "ocp-lock")]
use zerocopy::IntoBytes;

pub struct CaliptraCmdBackend;

fn mcu_runtime_capabilities() -> McuRuntimeCapabilities {
    let mut capabilities = McuRuntimeCapabilities::empty();
    if cfg!(feature = "flash-boot") {
        capabilities |= McuRuntimeCapabilities::FLASH_BOOT;
    }
    if cfg!(feature = "streaming-boot") {
        capabilities |= McuRuntimeCapabilities::STREAMING_BOOT;
    }
    if cfg!(feature = "firmware-update") {
        capabilities |= McuRuntimeCapabilities::FIRMWARE_UPDATE;
    }
    if cfg!(feature = "spdm") {
        capabilities |= McuRuntimeCapabilities::SPDM_RESPONDER;
    }
    if cfg!(feature = "mctp-vdm-service") {
        capabilities |= McuRuntimeCapabilities::MCTP_VDM_RESPONDER;
    }
    if cfg!(feature = "userspace-log") {
        capabilities |= McuRuntimeCapabilities::USERSPACE_DEBUG_LOG;
    }
    if cfg!(feature = "mcu-mbox-service") {
        capabilities |= McuRuntimeCapabilities::MCI_MAILBOX_SERVICE;
    }
    if cfg!(feature = "doe") {
        capabilities |= McuRuntimeCapabilities::DOE;
    }
    capabilities
}

fn external_command_capabilities() -> ExternalCommandCapabilities {
    let mut capabilities = ExternalCommandCapabilities::empty();
    if cfg!(feature = "mctp-vdm-service") {
        capabilities |= ExternalCommandCapabilities::FIRMWARE_VERSION
            | ExternalCommandCapabilities::DEVICE_CAPABILITIES
            | ExternalCommandCapabilities::GET_DEBUG_LOG
            | ExternalCommandCapabilities::CLEAR_DEBUG_LOG;
    }
    if cfg!(feature = "spdm") {
        capabilities |= ExternalCommandCapabilities::REQUEST_DEBUG_UNLOCK
            | ExternalCommandCapabilities::AUTHORIZE_DEBUG_UNLOCK_TOKEN;
    }
    if cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service") {
        capabilities |= ExternalCommandCapabilities::AUTHORIZED_COMMAND;
    }
    // EXPORT_ATTESTED_CSR is reachable over the SPDM VDM transport and the MCU
    // mailbox, so advertise it whenever either responder is built.
    if cfg!(feature = "attested-csr")
        && (cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service"))
    {
        capabilities |= ExternalCommandCapabilities::EXPORT_ATTESTED_CSR;
    }
    if cfg!(feature = "cert-provisioning")
        && !cfg!(feature = "vendor-certs-oob")
        && (cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service"))
    {
        capabilities |= ExternalCommandCapabilities::PROVISION_IDEV_CERT;
    }
    // GET_ATTESTATION is transport-agnostic: it is reachable over the SPDM VDM
    // transport and the MCU mailbox, so advertise it whenever either responder
    // is built and this build can produce at least one evidence format.
    if (cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service"))
        && SUPPORTED_EVIDENCE_FORMATS != 0
    {
        capabilities |= ExternalCommandCapabilities::GET_ATTESTATION;
    }
    if cfg!(feature = "dot-spdm-vdm") || cfg!(feature = "dot-mci-mailbox") {
        capabilities |= ExternalCommandCapabilities::DEVICE_OWNERSHIP_TRANSFER;
    }
    if cfg!(feature = "ocp-lock") && (cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service"))
    {
        capabilities |= ExternalCommandCapabilities::OCP_LOCK;
    }
    capabilities
}

/// Upper bound, in bytes, on evidence for one `(format, algorithm)` pair; `0`
/// when this build cannot produce it.
///
/// Every bound comes from the generator that would actually run, so the
/// transports' buffer reservations follow automatically when a generator is
/// enabled, disabled, or resized. Nothing here is an independently declared
/// number.
const fn evidence_len(format: EvidenceFormat, algorithm: AsymAlgo) -> usize {
    match (format, algorithm) {
        (EvidenceFormat::OcpEat, AsymAlgo::EccP384 | AsymAlgo::Mldsa87) => SIGNED_OCP_EAT_MAX_SIZE,
        #[cfg(feature = "pcr-quote")]
        (EvidenceFormat::PcrQuote, AsymAlgo::EccP384) => PCR_QUOTE_ECC384_BUF_LEN,
        #[cfg(feature = "pcr-quote")]
        (EvidenceFormat::PcrQuote, AsymAlgo::Mldsa87) => PCR_QUOTE_MLDSA87_BUF_LEN,
        _ => 0,
    }
}

/// Every `(format, algorithm)` pair `GET_ATTESTATION` can name, in bitmap and
/// worst-case-size order. Keeping one list means the bitmap, the worst-case
/// bound, and the per-pair lookup cannot drift apart.
const EVIDENCE_PAIRS: [(EvidenceFormat, AsymAlgo); 4] = [
    (EvidenceFormat::OcpEat, AsymAlgo::EccP384),
    (EvidenceFormat::OcpEat, AsymAlgo::Mldsa87),
    (EvidenceFormat::PcrQuote, AsymAlgo::EccP384),
    (EvidenceFormat::PcrQuote, AsymAlgo::Mldsa87),
];

/// Bitmap of formats this build can produce, returned for a format-discovery
/// query. A format is advertised when at least one algorithm works for it.
const SUPPORTED_EVIDENCE_FORMATS: u32 = {
    let mut bits = 0u32;
    let mut i = 0;
    while i < EVIDENCE_PAIRS.len() {
        let (format, algorithm) = EVIDENCE_PAIRS[i];
        if evidence_len(format, algorithm) != 0 {
            bits |= format.bit();
        }
        i += 1;
    }
    bits
};

/// Worst case across every enabled generator. Transports use this to size
/// static contracts (the VDM large-response capacity and the mailbox response
/// allocation); the per-request path still uses the per-pair value so a small
/// format never reserves the large one's buffer.
const MAX_ATTESTATION_EVIDENCE_LEN: usize = {
    let mut max = 0;
    let mut i = 0;
    while i < EVIDENCE_PAIRS.len() {
        let (format, algorithm) = EVIDENCE_PAIRS[i];
        let len = evidence_len(format, algorithm);
        if len > max {
            max = len;
        }
        i += 1;
    }
    max
};

fn authorized_subcommand_capabilities() -> AuthorizedSubcommandCapabilities {
    let mut capabilities = AuthorizedSubcommandCapabilities::empty();
    if cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service") {
        capabilities |= AuthorizedSubcommandCapabilities::GET_AUTH_CHALLENGE
            | AuthorizedSubcommandCapabilities::PROVISION_VENDOR_PK_HASH
            | AuthorizedSubcommandCapabilities::FUSE_INCREASE_MIN_SVN
            | AuthorizedSubcommandCapabilities::PROGRAM_FIELD_ENTROPY
            | AuthorizedSubcommandCapabilities::FUSE_REVOKE_VENDOR_PUBLIC_KEY
            | AuthorizedSubcommandCapabilities::FUSE_REVOKE_VENDOR_PK_HASH
            | AuthorizedSubcommandCapabilities::FUSE_LOCK_PARTITION
            | AuthorizedSubcommandCapabilities::PROVISION_OWNER_PK_HASH
            | AuthorizedSubcommandCapabilities::LC_TRANSITION;
    }
    if cfg!(feature = "dot-spdm-vdm") || cfg!(feature = "dot-mci-mailbox") {
        capabilities |= AuthorizedSubcommandCapabilities::DOT_ENABLE
            | AuthorizedSubcommandCapabilities::DOT_LOCK
            | AuthorizedSubcommandCapabilities::DOT_DISABLE
            | AuthorizedSubcommandCapabilities::DOT_ROTATE
            | AuthorizedSubcommandCapabilities::GET_DOT_BACKUP_BLOB;
    }
    if cfg!(feature = "ocp-lock") && (cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service"))
    {
        capabilities |= AuthorizedSubcommandCapabilities::OCP_LOCK_PROGRAM_HEK
            | AuthorizedSubcommandCapabilities::OCP_LOCK_ZERO_HEK
            | AuthorizedSubcommandCapabilities::OCP_LOCK_ROTATE_HEK
            | AuthorizedSubcommandCapabilities::OCP_LOCK_SET_PERMA_HEK;
    }
    if cfg!(feature = "cert-provisioning")
        && (cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service"))
    {
        capabilities |= AuthorizedSubcommandCapabilities::AUTH_SET_CERT_CHAIN;
    }
    capabilities
}

fn write_firmware_version(
    version: &mut FirmwareVersion,
    packed_version: u32,
) -> CaliptraCmdResult<()> {
    let major = (packed_version >> 24) & 0xff;
    let minor = (packed_version >> 16) & 0xff;
    let patch = packed_version & 0xffff;

    version.ver_str.fill(0);
    let mut len = 0;
    push_decimal(&mut version.ver_str, &mut len, major)?;
    push_byte(&mut version.ver_str, &mut len, b'.')?;
    push_decimal(&mut version.ver_str, &mut len, minor)?;
    push_byte(&mut version.ver_str, &mut len, b'.')?;
    push_decimal(&mut version.ver_str, &mut len, patch)?;
    version.len = len;
    Ok(())
}

fn push_byte(buf: &mut [u8], len: &mut usize, byte: u8) -> CaliptraCmdResult<()> {
    let slot = buf
        .get_mut(*len)
        .ok_or(CaliptraCompletionCode::InvalidPayloadSize)?;
    *slot = byte;
    *len += 1;
    Ok(())
}

fn push_decimal(buf: &mut [u8], len: &mut usize, value: u32) -> CaliptraCmdResult<()> {
    // u32 has at most 10 decimal digits.
    let mut digits = [0u8; 10];
    let mut remaining = value;
    let mut count = 0;
    for digit in &mut digits {
        *digit = b'0' + (remaining % 10) as u8;
        remaining /= 10;
        count += 1;
        if remaining == 0 {
            break;
        }
    }
    for &digit in digits.iter().take(count).rev() {
        push_byte(buf, len, digit)?;
    }
    Ok(())
}

impl CaliptraCmdHandler for CaliptraCmdBackend {
    async fn get_firmware_version(
        &self,
        index: u32,
        version: &mut FirmwareVersion,
    ) -> CaliptraCmdResult<()> {
        let packed_version = match index {
            0 => {
                core_firmware_version()
                    .await
                    .map_err(device_ops::map_mcu_err)?
                    .runtime
            }
            1 => get_mcu_runtime_version(),
            2 => return Err(CaliptraCompletionCode::UnsupportedOperation),
            _ => return Err(CaliptraCompletionCode::InvalidParameter),
        };

        write_firmware_version(version, packed_version)
    }

    async fn get_device_capabilities(
        &self,
        capabilities: &mut DeviceCapabilities,
    ) -> CaliptraCmdResult<()> {
        let core = core_capabilities().await.map_err(device_ops::map_mcu_err)?;
        capabilities.caliptra_rt.copy_from_slice(&core[..8]);
        capabilities.caliptra_fmc.copy_from_slice(&core[8..12]);
        capabilities.caliptra_rom.copy_from_slice(&core[12..16]);
        capabilities.mcu_rom = encode_capabilities(
            caliptra_mcu_libsyscall_caliptra::system::System::mcu_rom_capabilities()
                .unwrap_or_default(),
        );
        capabilities.mcu_rt = encode_capabilities(mcu_runtime_capabilities().bits());
        capabilities.external_commands =
            encode_capabilities(external_command_capabilities().bits());
        capabilities.authorized_subcommands =
            encode_capabilities(authorized_subcommand_capabilities().bits());
        capabilities.reserved.fill(0);
        capabilities.vendor.fill(0);
        Ok(())
    }

    #[cfg(feature = "attested-csr")]
    async fn export_attested_csr<Alloc: ScratchAlloc>(
        &self,
        _alloc: &Alloc,
        device_key_id: u32,
        algorithm: u32,
        nonce: &[u8; 32],
        csr_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        device_ops::export_attested_csr(device_key_id, algorithm, nonce, csr_buf).await
    }

    async fn export_idevid_csr<Alloc: ScratchAlloc>(
        &self,
        _alloc: &Alloc,
        algorithm: u32,
        csr_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        device_ops::export_idevid_csr(algorithm, csr_buf).await
    }

    const SUPPORTED_EVIDENCE_FORMATS: u32 = SUPPORTED_EVIDENCE_FORMATS;
    const MAX_ATTESTATION_EVIDENCE_LEN: usize = MAX_ATTESTATION_EVIDENCE_LEN;

    fn attestation_evidence_len(format: EvidenceFormat, algorithm: AsymAlgo) -> usize {
        evidence_len(format, algorithm)
    }

    async fn get_attestation<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        format: EvidenceFormat,
        algorithm: AsymAlgo,
        entity: PkiEntitySlot,
        nonce: &[u8; ATTESTATION_NONCE_LEN],
        out: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        device_ops::get_attestation(alloc, format, algorithm, entity, nonce, out).await
    }

    async fn get_cert_chain_info<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        info: &mut CertChainInfo,
    ) -> CaliptraCmdResult<()> {
        device_ops::get_cert_chain_info(alloc, entity, algorithm, info).await
    }

    async fn get_cert_chain<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        offset: u32,
        out: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        device_ops::get_cert_chain(alloc, entity, algorithm, offset, out).await
    }

    async fn set_cert_chain<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        device_key_id: u32,
        offset: u32,
        total_size: u32,
        data: &[u8],
    ) -> CaliptraCmdResult<()> {
        device_ops::set_cert_chain(
            alloc,
            entity,
            algorithm,
            device_key_id,
            offset,
            total_size,
            data,
        )
        .await
    }

    async fn provision_idevid_cert<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        algorithm: AsymAlgo,
        mode: ProvisionIdevCertMode,
        data: &[u8],
    ) -> CaliptraCmdResult<()> {
        device_ops::provision_idevid_cert(alloc, algorithm, mode, data).await
    }

    async fn auth_set_cert_chain(
        &self,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        total_size: u32,
        expected_sha384: &[u8; 48],
    ) -> CaliptraCmdResult<()> {
        device_ops::auth_set_cert_chain(entity, algorithm, total_size, expected_sha384).await
    }

    /// Drain entries of `log_type` from the backing store.
    ///
    /// The debug log uses the selected Tock logging capsule via
    /// [`LoggingSyscall`](caliptra_mcu_libsyscall_caliptra::logging::LoggingSyscall);
    /// the kernel cursor is advanced as entries are consumed and any entry
    /// that does not fit is held over for the next call.
    async fn get_log(&self, log_type: u32, data: &mut [u8]) -> CaliptraCmdResult<GetLogResult> {
        device_ops::get_debug_log(log_type, data).await
    }

    /// Erase the log of `log_type` and reset the read cursor.
    async fn clear_log(&self, log_type: u32) -> CaliptraCmdResult<()> {
        device_ops::clear_debug_log(log_type).await
    }

    async fn provision_vendor_pk_hash(&self, slot: u32, hash: &[u8; 48]) -> CaliptraCmdResult<()> {
        device_ops::provision_vendor_pk_hash(slot, hash)
    }

    async fn provision_owner_pk_hash(&self, hash: &[u8; 48]) -> CaliptraCmdResult<()> {
        device_ops::provision_owner_pk_hash(hash)
    }

    async fn fuse_lock_partition(&self, partition: u32) -> CaliptraCmdResult<()> {
        device_ops::fuse_lock_partition(partition)
    }

    async fn lc_transition(&self, target: u32, token: &[u8; 16]) -> CaliptraCmdResult<()> {
        device_ops::lc_transition(target, token)
    }

    async fn fuse_read(
        &self,
        partition: u32,
        entry: u32,
        data: &mut [u8],
    ) -> CaliptraCmdResult<u32> {
        let params = fuse_read_dai_params(partition, entry, data.len() / 4)
            .map_err(|_| CaliptraCompletionCode::InvalidParameter)?;
        let otp = Otp::<DefaultSyscalls>::new();
        for (index, word) in data
            .chunks_exact_mut(4)
            .take(params.words_to_read)
            .enumerate()
        {
            let value = otp
                .read_raw(params.base_word_addr as u32, index as u32)
                .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
            word.copy_from_slice(&value.to_ne_bytes());
        }
        Ok(params.valid_bits)
    }

    async fn fuse_write(&self, word_addr: u32, data: u32, mask: u32) -> CaliptraCmdResult<()> {
        let _svn_guard = caliptra_mcu_libsyscall_caliptra::otp::SVN_UPDATE_LOCK
            .lock()
            .await;
        Otp::<DefaultSyscalls>::new()
            .write_raw(word_addr, data, mask)
            .map_err(|error| match error {
                caliptra_mcu_libtock_platform::ErrorCode::Invalid => {
                    CaliptraCompletionCode::InvalidParameter
                }
                _ => CaliptraCompletionCode::OperationFailed,
            })
    }

    async fn increase_min_svn<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        target: caliptra_mcu_mbox_common::messages::SvnTarget,
        svn: u32,
    ) -> CaliptraCmdResult<()> {
        device_ops::increase_min_svn(alloc, target, svn).await
    }

    async fn revoke_vendor_pub_key<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        vendor_pk_hash_slot: u32,
        key_type: u32,
        key_index: u32,
    ) -> CaliptraCmdResult<()> {
        device_ops::revoke_vendor_pub_key(alloc, vendor_pk_hash_slot, key_type, key_index).await
    }

    async fn revoke_vendor_pk_hash(&self, vendor_pk_hash_slot: u32) -> CaliptraCmdResult<()> {
        device_ops::revoke_vendor_pk_hash(vendor_pk_hash_slot)
    }

    async fn program_field_entropy<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        partition: u32,
    ) -> CaliptraCmdResult<()> {
        device_ops::program_field_entropy(alloc, partition).await
    }

    async fn field_entropy_status<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
    ) -> CaliptraCmdResult<u32> {
        device_ops::field_entropy_status(alloc).await
    }

    async fn vendor_pk_hash_status(&self) -> CaliptraCmdResult<(u32, [u8; 16])> {
        device_ops::vendor_pk_hash_status()
    }

    async fn hek_status(&self) -> CaliptraCmdResult<(u32, u32)> {
        device_ops::hek_status()
    }

    async fn lc_status(&self) -> CaliptraCmdResult<(u32, u32, u32)> {
        device_ops::lc_status()
    }

    async fn dot_enable(&self) -> CaliptraCmdResult<()> {
        device_ops::dot_enable()
    }

    async fn dot_lock<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotLockPayload,
    ) -> CaliptraCmdResult<()> {
        device_ops::dot_lock(alloc, request).await
    }

    async fn dot_disable<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotDisablePayload,
    ) -> CaliptraCmdResult<()> {
        device_ops::dot_disable(alloc, request).await
    }

    async fn dot_rotate<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotRotatePayload,
    ) -> CaliptraCmdResult<()> {
        device_ops::dot_rotate(alloc, request).await
    }

    async fn dot_status(&self, status: &mut DotStatus) -> CaliptraCmdResult<()> {
        *status = device_ops::dot_status()?;
        Ok(())
    }

    async fn dot_recovery<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        blob: &[u8; DOT_BLOB_SIZE],
    ) -> CaliptraCmdResult<()> {
        device_ops::dot_recovery(alloc, blob).await
    }

    async fn dot_override_challenge<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotOverrideChallengePayload,
    ) -> CaliptraCmdResult<[u8; AUTH_CMD_NONCE_LEN]> {
        device_ops::dot_override_challenge(alloc, request).await
    }

    async fn dot_override<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotOverridePayload,
    ) -> CaliptraCmdResult<()> {
        device_ops::dot_override(alloc, request).await
    }

    async fn dot_unlock_challenge<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
    ) -> CaliptraCmdResult<[u8; caliptra_mcu_mbox_common::messages::AUTH_CMD_NONCE_LEN]> {
        device_ops::dot_unlock_challenge(alloc).await
    }

    async fn dot_unlock<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotUnlockPayload,
    ) -> CaliptraCmdResult<()> {
        device_ops::dot_unlock(alloc, request).await
    }

    async fn dot_get_backup_blob<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        blob: &mut [u8; DOT_BLOB_SIZE],
    ) -> CaliptraCmdResult<()> {
        device_ops::dot_get_backup_blob(alloc, blob).await
    }

    async fn request_debug_unlock<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        unlock_level: u8,
        challenge: &mut DebugUnlockChallenge,
    ) -> CaliptraCmdResult<()> {
        let mut out = [0u8; caliptra_mcu_common_commands::DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE
            + caliptra_mcu_common_commands::DEBUG_UNLOCK_CHALLENGE_SIZE];
        let len = device_ops::request_debug_unlock(alloc, unlock_level, &mut out).await?;
        if len != out.len() {
            return Err(CaliptraCompletionCode::OperationFailed);
        }
        challenge.unique_device_identifier.copy_from_slice(
            &out[..caliptra_mcu_common_commands::DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE],
        );
        challenge.challenge.copy_from_slice(
            &out[caliptra_mcu_common_commands::DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE..],
        );
        Ok(())
    }

    async fn authorize_debug_unlock_token<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        token_request: &[u8],
    ) -> CaliptraCmdResult<()> {
        // Pass-through: the requester sends a complete Caliptra request
        // (including the mailbox checksum header), identical to the VDM path.
        device_ops::authorize_debug_unlock_token(alloc, token_request).await
    }

    #[cfg(feature = "ocp-lock")]
    async fn get_ocp_lock_endorsement_cert<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        hpke_handle: &HpkeHandle,
        algorithm: MboxEndorsementAlgorithm,
        cert_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        let algo = algorithm
            .0
            .try_into()
            .map_err(|_| CaliptraCompletionCode::InvalidParameter)?;
        let mailbox = caliptra_mcu_libsyscall_caliptra::mailbox::Mailbox::new();
        let ocp_lock = OcpLock::new(&mailbox, &crate::ocp_lock_config::APP_RUNTIME_CONFIG);
        let signer = CaliptraDpeSigner::with_algorithm(algo, alloc);

        ocp_lock
            .get_hpke_public_key_x509(hpke_handle, cert_buf, &signer)
            .await
            .map_err(|e| match e {
                CaliptraApiError::MailboxBusy => CaliptraCompletionCode::CaliptraMailboxBusy,
                CaliptraApiError::BufferTooSmall => CaliptraCompletionCode::CaliptraBufferTooSmall,
                _ => CaliptraCompletionCode::OperationFailed,
            })
    }

    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_enumerate_hpke_handles(&self, data: &mut [u8]) -> CaliptraCmdResult<usize> {
        let mailbox = Mailbox::new();
        let ocp_lock = OcpLock::new(&mailbox, &crate::ocp_lock_config::APP_RUNTIME_CONFIG);
        let mut resp = OcpLockEnumerateHpkeHandlesResp::default();
        ocp_lock
            .enumerate_hpke_handles(&mut resp)
            .await
            .map_err(|e| match e {
                CaliptraApiError::MailboxBusy => CaliptraCompletionCode::CaliptraMailboxBusy,
                _ => CaliptraCompletionCode::OperationFailed,
            })?;
        let body =
            &resp.as_bytes()[core::mem::size_of::<caliptra_api::mailbox::MailboxRespHeader>()..];
        data.get_mut(..body.len())
            .ok_or(CaliptraCompletionCode::InsufficientResources)?
            .copy_from_slice(body);
        Ok(body.len())
    }

    #[cfg(feature = "ocp-lock")]
    async fn get_ocp_lock_epoch_key_report<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        nonce: &[u8; 32],
        sek_state: caliptra_mcu_mbox_common::messages::SekState,
        algorithm: MboxEndorsementAlgorithm,
        report_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        let algo = algorithm
            .0
            .try_into()
            .map_err(|_| CaliptraCompletionCode::InvalidParameter)?;
        let sek_state = OcpLockSekState::try_from(sek_state as u16)
            .map_err(|_| CaliptraCompletionCode::InvalidParameter)?;
        let mailbox = Mailbox::new();
        let ocp_lock = OcpLock::new(&mailbox, &crate::ocp_lock_config::APP_RUNTIME_CONFIG);
        let signer = CaliptraDpeSigner::with_algorithm(algo, alloc);

        let len = ocp_lock
            .get_ocp_lock_epoch_key_report(nonce, sek_state, &signer, report_buf)
            .await
            .map_err(|e| match e {
                CaliptraApiError::MailboxBusy => CaliptraCompletionCode::CaliptraMailboxBusy,
                CaliptraApiError::BufferTooSmall | CaliptraApiError::InvalidArgBufferTooSmall => {
                    CaliptraCompletionCode::CaliptraBufferTooSmall
                }
                _ => CaliptraCompletionCode::OperationFailed,
            })?;

        Ok(len)
    }

    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_program_hek<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        slot: u32,
    ) -> CaliptraCmdResult<()> {
        device_ops::ocp_lock_program_hek(alloc, slot).await
    }

    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_zero_hek<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        slot: u32,
    ) -> CaliptraCmdResult<()> {
        device_ops::ocp_lock_zero_hek(alloc, slot).await
    }

    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_rotate_hek<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        slot: u32,
    ) -> CaliptraCmdResult<()> {
        device_ops::ocp_lock_rotate_hek(alloc, slot).await
    }

    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_set_perma_hek(&self) -> CaliptraCmdResult<()> {
        device_ops::ocp_lock_set_perma_hek()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_boundaries_preserve_output_and_short_buffer_errors() {
        for (value, expected) in [(0, &b"0"[..]), (u32::MAX, &b"4294967295"[..])] {
            let mut buf = [0xa5; 12];
            let mut len = 1;
            push_decimal(&mut buf, &mut len, value).unwrap();
            assert_eq!(&buf[1..len], expected);
            assert_eq!(buf[0], 0xa5);
            assert!(buf[len..].iter().all(|&byte| byte == 0xa5));
        }

        let mut buf = [0xa5; 3];
        let mut len = 1;
        assert_eq!(
            push_decimal(&mut buf, &mut len, 1234),
            Err(CaliptraCompletionCode::InvalidPayloadSize)
        );
        assert_eq!(buf, [0xa5, b'1', b'2']);
        assert_eq!(len, 3);
    }

    #[test]
    fn firmware_version_extremes_preserve_fields_and_zero_padding() {
        let mut version = FirmwareVersion::default();
        for (packed, expected) in [(0, &b"0.0.0"[..]), (u32::MAX, &b"255.255.65535"[..])] {
            version.ver_str.fill(0xa5);
            write_firmware_version(&mut version, packed).unwrap();
            assert_eq!(&version.ver_str[..version.len], expected);
            assert!(version.ver_str[version.len..].iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn capability_masks_follow_compiled_services() {
        let runtime = mcu_runtime_capabilities();
        let commands = external_command_capabilities();
        let authorized = authorized_subcommand_capabilities();
        let mctp_commands = ExternalCommandCapabilities::FIRMWARE_VERSION
            | ExternalCommandCapabilities::DEVICE_CAPABILITIES
            | ExternalCommandCapabilities::GET_DEBUG_LOG
            | ExternalCommandCapabilities::CLEAR_DEBUG_LOG;
        let spdm_commands = ExternalCommandCapabilities::REQUEST_DEBUG_UNLOCK
            | ExternalCommandCapabilities::AUTHORIZE_DEBUG_UNLOCK_TOKEN;
        let authorized_transport = cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service");
        let dot_transport = cfg!(feature = "dot-spdm-vdm") || cfg!(feature = "dot-mci-mailbox");
        let ocp_lock_transport = cfg!(feature = "ocp-lock") && authorized_transport;

        assert_eq!(authorized.bits() & (1 << 17), 0);
        assert_eq!(
            runtime.contains(McuRuntimeCapabilities::MCTP_VDM_RESPONDER),
            cfg!(feature = "mctp-vdm-service")
        );
        assert_eq!(
            commands.contains(mctp_commands),
            cfg!(feature = "mctp-vdm-service")
        );
        assert_eq!(
            runtime.contains(McuRuntimeCapabilities::SPDM_RESPONDER),
            cfg!(feature = "spdm")
        );
        assert_eq!(commands.contains(spdm_commands), cfg!(feature = "spdm"));
        assert_eq!(
            commands.contains(ExternalCommandCapabilities::AUTHORIZED_COMMAND),
            authorized_transport
        );
        assert_eq!(
            commands.contains(ExternalCommandCapabilities::EXPORT_ATTESTED_CSR),
            authorized_transport && cfg!(feature = "attested-csr")
        );
        assert_eq!(
            commands.contains(ExternalCommandCapabilities::PROVISION_IDEV_CERT),
            authorized_transport
                && cfg!(feature = "cert-provisioning")
                && !cfg!(feature = "vendor-certs-oob")
        );
        assert_eq!(
            commands.contains(ExternalCommandCapabilities::DEVICE_OWNERSHIP_TRANSFER),
            dot_transport
        );
        assert_eq!(
            authorized.contains(
                AuthorizedSubcommandCapabilities::GET_AUTH_CHALLENGE
                    | AuthorizedSubcommandCapabilities::PROVISION_VENDOR_PK_HASH
                    | AuthorizedSubcommandCapabilities::FUSE_INCREASE_MIN_SVN
                    | AuthorizedSubcommandCapabilities::PROGRAM_FIELD_ENTROPY
                    | AuthorizedSubcommandCapabilities::FUSE_REVOKE_VENDOR_PUBLIC_KEY
                    | AuthorizedSubcommandCapabilities::FUSE_REVOKE_VENDOR_PK_HASH
                    | AuthorizedSubcommandCapabilities::FUSE_LOCK_PARTITION
                    | AuthorizedSubcommandCapabilities::PROVISION_OWNER_PK_HASH
                    | AuthorizedSubcommandCapabilities::LC_TRANSITION
            ),
            authorized_transport
        );
        assert_eq!(
            authorized.contains(
                AuthorizedSubcommandCapabilities::DOT_ENABLE
                    | AuthorizedSubcommandCapabilities::DOT_LOCK
                    | AuthorizedSubcommandCapabilities::DOT_DISABLE
                    | AuthorizedSubcommandCapabilities::DOT_ROTATE
                    | AuthorizedSubcommandCapabilities::GET_DOT_BACKUP_BLOB
            ),
            dot_transport
        );
        assert_eq!(
            authorized.contains(
                AuthorizedSubcommandCapabilities::OCP_LOCK_PROGRAM_HEK
                    | AuthorizedSubcommandCapabilities::OCP_LOCK_ZERO_HEK
                    | AuthorizedSubcommandCapabilities::OCP_LOCK_ROTATE_HEK
                    | AuthorizedSubcommandCapabilities::OCP_LOCK_SET_PERMA_HEK
            ),
            ocp_lock_transport
        );
        assert_eq!(
            authorized.contains(AuthorizedSubcommandCapabilities::AUTH_SET_CERT_CHAIN),
            authorized_transport && cfg!(feature = "cert-provisioning")
        );
        assert_eq!(
            commands.contains(ExternalCommandCapabilities::OCP_LOCK),
            ocp_lock_transport
        );
        assert_eq!(
            runtime.contains(McuRuntimeCapabilities::DOE),
            cfg!(feature = "doe")
        );
        assert_eq!(
            commands.contains(ExternalCommandCapabilities::GET_ATTESTATION),
            (cfg!(feature = "spdm") || cfg!(feature = "mcu-mbox-service"))
                && SUPPORTED_EVIDENCE_FORMATS != 0
        );
    }
}
