// Licensed under the Apache-2.0 license

#![cfg_attr(target_arch = "riscv32", no_std)]
#![allow(async_fn_in_trait)]

pub mod command;

#[cfg(feature = "ocp-lock")]
use caliptra_api::mailbox::HpkeHandle;
use caliptra_mcu_mbox_common::authorization::{AuthorizationMetadata, CommandAuthority};
pub use caliptra_mcu_mbox_common::messages::AuthSetCertChainPayload;
use caliptra_mcu_mbox_common::messages::{
    CommandId, DotDisablePayload, DotLockPayload, DotOverrideChallengePayload, DotOverridePayload,
    DotRotatePayload, DotStatus, DotUnlockPayload, HybridSignature, SvnTarget, AUTH_CMD_NONCE_LEN,
    DOT_BLOB_SIZE,
};
#[cfg(feature = "ocp-lock")]
use caliptra_mcu_mbox_common::messages::{EndorsementAlgorithm, SekState};
use mcu_caliptra_api::ScratchAlloc;
use zerocopy::{Immutable, IntoBytes};

pub use caliptra_api::mailbox::MAX_ATTESTED_CSR_RESP_DATA_SIZE as MAX_ATTESTED_CSR_DATA_LEN;
pub const MAX_FW_VERSION_LEN: usize = 32;

/// Device key identifiers used by `export_attested_csr`.
pub const DEVICE_KEY_ID_DISCOVERY: u32 = 0x0000;
pub const DEVICE_KEY_ID_LDEV_ID: u32 = 0x0001;
pub const DEVICE_KEY_ID_FMC_ALIAS: u32 = 0x0002;
pub const DEVICE_KEY_ID_RT_ALIAS: u32 = 0x0003;

/// Size of the unique device identifier in bytes.
pub const DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE: usize = 32;
/// Size of the debug unlock challenge in bytes.
pub const DEBUG_UNLOCK_CHALLENGE_SIZE: usize = 48;

/// Caliptra command completion codes.
/// Standard codes (0x00-0x0F) follow the OCP command registry:
/// https://github.com/opencomputeproject/ocp-registry/blob/main/command-registry.md
/// Codes 0xC0-0xFF: Reserved for Caliptra project-specific error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CaliptraCompletionCode {
    // OCP standard codes (0x00-0x0F)
    Success = 0x00,
    GeneralError = 0x01,
    InvalidParameter = 0x02,
    InvalidLength = 0x03,
    InvalidIdentifier = 0x04,
    OperationFailed = 0x05,
    InsufficientResources = 0x06,
    UnsupportedOperation = 0x07,
    DeviceNotReady = 0x08,
    InvalidCommandVersion = 0x09,
    InvalidPayloadSize = 0x0A,
    Timeout = 0x0B,
    AccessDenied = 0x0C,
    ResourceUnavailable = 0x0D,
    PolicyViolation = 0x0E,
    InvalidState = 0x0F,

    // Caliptra project-specific codes (0xC0-0xFF)
    CaliptraMailboxBusy = 0xC0,
    CaliptraBufferTooSmall = 0xC1,
}

/// Result type for Caliptra command handlers.
pub type CaliptraCmdResult<T> = Result<T, CaliptraCompletionCode>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedCsrData {
    pub len: usize,
    pub data: [u8; MAX_ATTESTED_CSR_DATA_LEN],
}

impl Default for AttestedCsrData {
    fn default() -> Self {
        Self {
            len: 0,
            data: [0u8; MAX_ATTESTED_CSR_DATA_LEN],
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FirmwareVersion {
    pub len: usize,
    pub ver_str: [u8; MAX_FW_VERSION_LEN],
}

/// Attestation evidence formats carried by `GET_ATTESTATION`.
///
/// Wire-stable: these values appear verbatim in the `evidence_format` field of
/// both the SPDM VDM and MCU mailbox requests.
///
/// `0` is reserved on the wire as the format-discovery query and therefore has
/// no enum variant; the dispatch layer handles it before decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum EvidenceFormat {
    /// Signed OCP Entity Attestation Token carrying OCP EAT profile claims.
    OcpEat = 1,
    /// Caliptra PCR quote.
    PcrQuote = 2,
}

/// Wire value reserved for the format-discovery query.
///
/// A request carrying this `evidence_format` returns the responder's
/// [`EvidenceFormat`] bitmap instead of evidence.
pub const EVIDENCE_FORMAT_QUERY: u32 = 0;

/// Nonce length for `GET_ATTESTATION`, matching `EXPORT_ATTESTED_CSR`.
pub const ATTESTATION_NONCE_LEN: usize = 32;

impl EvidenceFormat {
    /// Bit position of this format in a supported-formats bitmap.
    ///
    /// Bit `n` is set when the responder supports the format whose wire value
    /// is `n`, so bit 0 is never set (it is the query sentinel).
    pub const fn bit(self) -> u32 {
        1u32 << (self as u32)
    }
}

impl TryFrom<u32> for EvidenceFormat {
    type Error = CaliptraCompletionCode;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(EvidenceFormat::OcpEat),
            2 => Ok(EvidenceFormat::PcrQuote),
            _ => Err(CaliptraCompletionCode::InvalidParameter),
        }
    }
}

/// Signing algorithms selectable by `GET_ATTESTATION`.
///
/// Values match the `algorithm` field already used by `EXPORT_ATTESTED_CSR`
/// (`0x0001` = ECC384, `0x0002` = MLDSA87).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum AsymAlgo {
    EccP384 = 1,
    Mldsa87 = 2,
}

impl TryFrom<u32> for AsymAlgo {
    type Error = CaliptraCompletionCode;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(AsymAlgo::EccP384),
            2 => Ok(AsymAlgo::Mldsa87),
            _ => Err(CaliptraCompletionCode::InvalidParameter),
        }
    }
}

/// PKI entity whose hierarchy endorses the evidence's signing key.
///
/// This selects an endorsement hierarchy, not a signing key: every slot signs
/// with the same DPE leaf key, and whether an entity can be served follows the
/// provisioning state of its `(role, algorithm)` certificate chain in the
/// common certificate store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum PkiEntitySlot {
    /// Vendor (device manufacturer) hierarchy.
    #[default]
    Vendor = 0,
    /// Owner hierarchy.
    Owner = 1,
    /// Tenant hierarchy.
    Tenant = 2,
}

impl TryFrom<u32> for PkiEntitySlot {
    type Error = CaliptraCompletionCode;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(PkiEntitySlot::Vendor),
            1 => Ok(PkiEntitySlot::Owner),
            2 => Ok(PkiEntitySlot::Tenant),
            _ => Err(CaliptraCompletionCode::InvalidParameter),
        }
    }
}

/// Operation mode for `MC_PROVISION_IDEV_CERT` / VDM `PROVISION_IDEV_CERT`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ProvisionIdevCertMode {
    /// Populate the `IDevID` certificate into Caliptra Core RAM only without
    /// burning or locking OTP.
    #[default]
    PopulateOnly = 0,
    /// Write the `IDevID` certificate (or signature) to the external OTP
    /// partition, verify the readback, lock the partition, and populate
    /// Caliptra Core.
    WriteOtp = 1,
}

impl TryFrom<u32> for ProvisionIdevCertMode {
    type Error = CaliptraCompletionCode;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::PopulateOnly),
            1 => Ok(Self::WriteOtp),
            _ => Err(CaliptraCompletionCode::InvalidParameter),
        }
    }
}

/// Metadata, byte length, and raw DER SHA-384 digest for a certificate chain slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertChainInfo {
    pub device_key_id: u32,
    pub chain_len: u32,
    pub chain_digest: [u8; 48],
}

impl Default for CertChainInfo {
    fn default() -> Self {
        Self {
            device_key_id: 0,
            chain_len: 0,
            chain_digest: [0u8; 48],
        }
    }
}

/// Log type identifiers used by `get_log` / `clear_log`.
///
/// These values are wire-stable (carried in the MCU mailbox `log_type` field
/// and implied by Caliptra/MCTP VDM command codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum LogType {
    /// MCU debug log (selected Tock logging capsule).
    Debug = 0,
}

impl TryFrom<u32> for LogType {
    type Error = CaliptraCompletionCode;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(LogType::Debug),
            _ => Err(CaliptraCompletionCode::InvalidParameter),
        }
    }
}

/// Result of a single `get_log` invocation.
///
/// Read-side cursor is owned by the implementor. Callers drain the log by
/// repeating `get_log` until `more_data == false`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GetLogResult {
    /// Number of valid bytes written into the caller-supplied buffer.
    pub bytes_written: usize,
    /// `true` if at least one further entry remains that did not fit in the
    /// caller's buffer; `false` if the log was fully drained by this call.
    pub more_data: bool,
}

#[repr(C)]
#[derive(Debug, Default, IntoBytes, Immutable, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub caliptra_rt: [u8; 8],            // Bytes [0:7], big-endian
    pub caliptra_fmc: [u8; 4],           // Bytes [8:11], big-endian
    pub caliptra_rom: [u8; 4],           // Bytes [12:15], big-endian
    pub mcu_rom: [u8; 4],                // Bytes [16:19], big-endian
    pub mcu_rt: [u8; 4],                 // Bytes [20:23], big-endian
    pub external_commands: [u8; 4],      // Bytes [24:27], big-endian
    pub authorized_subcommands: [u8; 4], // Bytes [28:31], big-endian
    pub reserved: [u8; 16],              // Bytes [32:47], zero
    pub vendor: [u8; 16],                // Bytes [48:63], vendor-defined
}

/// Debug unlock challenge response returned by `request_debug_unlock`.
#[derive(Debug, Clone)]
pub struct DebugUnlockChallenge {
    pub unique_device_identifier: [u8; DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE],
    pub challenge: [u8; DEBUG_UNLOCK_CHALLENGE_SIZE],
}

impl Default for DebugUnlockChallenge {
    fn default() -> Self {
        Self {
            unique_device_identifier: [0u8; DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE],
            challenge: [0u8; DEBUG_UNLOCK_CHALLENGE_SIZE],
        }
    }
}

/// Vendor command body limits, excluding authorization and transport framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorCommandLimits {
    pub max_payload_len: usize,
    pub max_response_len: usize,
}

/// Asynchronous trait for handling Caliptra common commands across all transport protocols.
///
/// Each function represents a transport-agnostic command handler. Implementors should provide
/// the specific logic for each command as required by their application.
pub trait CaliptraCmdHandler {
    /// Retrieves the firmware version for the given index.
    ///
    /// # Arguments
    /// * `index` - The firmware index to query.
    /// * `version` - Mutable reference to store the firmware version.
    ///
    /// # Returns
    /// * `CaliptraCmdResult<()>` - Ok on success, or an error.
    async fn get_firmware_version(
        &self,
        index: u32,
        version: &mut FirmwareVersion,
    ) -> CaliptraCmdResult<()>;

    /// Retrieves the device capabilities.
    ///
    /// # Arguments
    /// * `capabilities` - Mutable reference to store the device capabilities.
    ///
    /// # Returns
    /// * `CaliptraCmdResult<()>` - Ok on success, or an error.
    async fn get_device_capabilities(
        &self,
        capabilities: &mut DeviceCapabilities,
    ) -> CaliptraCmdResult<()>;

    /// Describes a supported `VUxy` target inside `AuthorizedCommand`.
    ///
    /// This side-effect-free lookup runs before authorization. Payloads must fit
    /// [`command::MAX_AUTHORIZED_PAYLOAD_LEN`]. The declared response limit must
    /// fit the transport's existing response buffer; no resizing is done.
    /// The default registers no vendor commands.
    fn vendor_command_limits(_cmd_id: u32) -> Option<VendorCommandLimits> {
        None
    }

    /// Executes a vendor command after the common authorization checks pass.
    ///
    /// `payload` excludes the target ID and authorization block. `response`
    /// contains only body space, bounded by the registered response limit.
    /// Return the number of bytes written, never greater than `response.len()`.
    /// Transport headers and checksums remain the frontend's responsibility.
    async fn handle_vendor_command<Alloc: ScratchAlloc>(
        &self,
        _alloc: &Alloc,
        _cmd_id: u32,
        _payload: &[u8],
        _response: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Exports an attested CSR or performs keypair discovery.
    ///
    /// # Arguments
    /// * `device_key_id` - The device key identifier (0x0000=Discovery / KeyPairInventory, 0x0001=LDevID, 0x0002=FMC Alias, 0x0003=RT Alias).
    /// * `algorithm` - The asymmetric algorithm (0x0001=ECC384, 0x0002=MLDSA87).
    /// * `nonce` - A 32-byte nonce provided by the requester for freshness.
    /// * `csr_buf` - Mutable buffer to write the CSR DER data into directly.
    ///
    /// # Returns
    /// * `CaliptraCmdResult<usize>` - Number of bytes written on success, or an error.
    ///
    /// The default implementation returns `UnsupportedOperation`, for
    /// integrations that do not export attested CSRs.
    async fn export_attested_csr<Alloc: ScratchAlloc>(
        &self,
        _alloc: &Alloc,
        _device_key_id: u32,
        _algorithm: u32,
        _nonce: &[u8; 32],
        _csr_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Exports an IDevID CSR (manufacturing mode only).
    ///
    /// # Arguments
    /// * `alloc` - Scratch allocator for mailbox operations.
    /// * `algorithm` - The asymmetric algorithm (0x0001=ECC384, 0x0002=MLDSA87).
    /// * `csr_buf` - Mutable buffer to write the CSR DER data into directly.
    ///
    /// # Returns
    /// * `CaliptraCmdResult<usize>` - Number of bytes written on success, or an error.
    async fn export_idevid_csr<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        algorithm: u32,
        csr_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        let _ = (alloc, algorithm, csr_buf);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Bitmap of [`EvidenceFormat`]s this build can produce.
    ///
    /// Bit `n` is set when the format whose wire value is `n` is supported; see
    /// [`EvidenceFormat::bit`]. Returned verbatim to a requester that issues a
    /// [`EVIDENCE_FORMAT_QUERY`] request.
    ///
    /// Implementors must keep this consistent with
    /// [`attestation_evidence_len`](Self::attestation_evidence_len): a format
    /// advertised here must report a non-zero length for at least one
    /// algorithm.
    const SUPPORTED_EVIDENCE_FORMATS: u32 = 0;

    /// Largest evidence this build can emit for any supported format and
    /// algorithm.
    ///
    /// This is the worst case across every enabled evidence generator and is
    /// what transports use to size static contracts (VDM large-response
    /// capacity, mailbox response buffers). Per-request buffers should use the
    /// narrower [`attestation_evidence_len`](Self::attestation_evidence_len)
    /// instead, so that an ECC quote does not reserve an ML-DSA-sized buffer.
    const MAX_ATTESTATION_EVIDENCE_LEN: usize = 0;

    /// Upper bound, in bytes, on evidence for one specific format and
    /// algorithm; `0` when the pair is not supported by this build.
    ///
    /// Transports call this before generating evidence so they can reserve
    /// exactly what the requested pair needs and reject unsupported pairs
    /// without allocating.
    fn attestation_evidence_len(format: EvidenceFormat, algorithm: AsymAlgo) -> usize {
        let _ = (format, algorithm);
        0
    }

    /// Generates signed attestation evidence in the requested format.
    ///
    /// # Arguments
    /// * `format` - Evidence encoding; see [`EvidenceFormat`].
    /// * `algorithm` - Signing algorithm; see [`AsymAlgo`].
    /// * `entity` - PKI entity whose hierarchy signs; see [`PkiEntitySlot`].
    /// * `nonce` - Requester-supplied freshness nonce, bound into the evidence.
    /// * `out` - Destination buffer. Callers must size it to at least
    ///   [`attestation_evidence_len`](Self::attestation_evidence_len) for the
    ///   requested pair.
    ///
    /// # Returns
    /// * `Ok(usize)` - Number of evidence bytes written into `out`.
    /// * `Err(CaliptraCompletionCode::UnsupportedOperation)` - The
    ///   format/algorithm pair, or the requested entity, is not enabled in this
    ///   build.
    /// * `Err(CaliptraCompletionCode::InsufficientResources)` - `out` is too
    ///   small for the generated evidence.
    async fn get_attestation<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        format: EvidenceFormat,
        algorithm: AsymAlgo,
        entity: PkiEntitySlot,
        nonce: &[u8; ATTESTATION_NONCE_LEN],
        out: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        let _ = (alloc, format, algorithm, entity, nonce, out);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Retrieves metadata, total byte length, and raw DER SHA-384 digest for a
    /// provisioned `(entity, algorithm)` certificate chain slot.
    async fn get_cert_chain_info<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        info: &mut CertChainInfo,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, entity, algorithm, info);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Reads a contiguous byte slice of the complete raw DER certificate chain
    /// for a provisioned `(entity, algorithm)` slot into `out`.
    async fn get_cert_chain<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        offset: u32,
        out: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        let _ = (alloc, entity, algorithm, offset, out);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Provisions, replaces, or erases the PKI endorsement chain for a managed
    /// `(entity, algorithm)` slot.
    #[allow(clippy::too_many_arguments)]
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
        let _ = (
            alloc,
            entity,
            algorithm,
            device_key_id,
            offset,
            total_size,
            data,
        );
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Populates and/or writes to OTP the Vendor `IDevID` certificate for `algorithm`.
    async fn provision_idevid_cert<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        algorithm: AsymAlgo,
        mode: ProvisionIdevCertMode,
        data: &[u8],
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, algorithm, mode, data);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Arms `(entity, algorithm)` for an authorized endorsement chain write or
    /// erase (`total_size == 0`) matching `(total_size, expected_sha384)`.
    async fn auth_set_cert_chain(
        &self,
        entity: PkiEntitySlot,
        algorithm: AsymAlgo,
        total_size: u32,
        expected_sha384: &[u8; 48],
    ) -> CaliptraCmdResult<()> {
        let _ = (entity, algorithm, total_size, expected_sha384);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Requests a production debug unlock challenge.
    ///
    /// # Arguments
    /// * `unlock_level` - The debug unlock level requested (1-8).
    /// * `challenge` - Mutable reference to store the challenge response.
    ///
    /// # Returns
    /// * `CaliptraCmdResult<()>` - Ok on success, or an error.
    async fn request_debug_unlock<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        unlock_level: u8,
        challenge: &mut DebugUnlockChallenge,
    ) -> CaliptraCmdResult<()>;

    /// Submits a signed debug unlock token.
    ///
    /// The token payload is streamed in chunks via the chunked mailbox API
    /// because it can be very large (~7.5KB due to MLDSA keys/signatures).
    ///
    /// # Arguments
    /// * `token_data` - The complete token payload bytes (excluding checksum header).
    ///
    /// # Returns
    /// * `CaliptraCmdResult<()>` - Ok on success, or an error.
    async fn authorize_debug_unlock_token<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        token_data: &[u8],
    ) -> CaliptraCmdResult<()>;

    /// Drain log entries of `log_type` into `data`.
    ///
    /// Reads as many complete log entries as fit into `data`. Entries are not
    /// split: if the next entry does not fit in the remaining buffer, it is
    /// left in place for the caller's next invocation and the returned
    /// `more_data` flag is set to `true`.
    ///
    /// Implementors own the read-side cursor; `clear_log` resets it.
    ///
    /// # Arguments
    /// * `log_type` - Log identifier; see [`LogType`].
    /// * `data` - Destination buffer for serialized log entries.
    ///
    /// # Returns
    /// * `Ok(GetLogResult)` on success.
    /// * `Err(CaliptraCompletionCode::InvalidParameter)` for unknown `log_type`.
    /// * `Err(CaliptraCompletionCode::UnsupportedOperation)` if the implementor
    ///   does not provide this log on the current platform.
    async fn get_log(&self, log_type: u32, data: &mut [u8]) -> CaliptraCmdResult<GetLogResult> {
        let _ = (log_type, data);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Clear (erase) the log of `log_type` and reset the read cursor.
    ///
    /// # Arguments
    /// * `log_type` - Log identifier; see [`LogType`].
    ///
    /// # Returns
    /// * `Ok(())` on success.
    /// * `Err(CaliptraCompletionCode::InvalidParameter)` for unknown `log_type`.
    /// * `Err(CaliptraCompletionCode::UnsupportedOperation)` if the implementor
    ///   does not provide this log on the current platform.
    async fn clear_log(&self, log_type: u32) -> CaliptraCmdResult<()> {
        let _ = log_type;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Provision a vendor public-key hash in an OTP slot.
    async fn provision_vendor_pk_hash(&self, slot: u32, hash: &[u8; 48]) -> CaliptraCmdResult<()> {
        let _ = (slot, hash);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Provision the owner public-key hash in OTP.
    async fn provision_owner_pk_hash(&self, hash: &[u8; 48]) -> CaliptraCmdResult<()> {
        let _ = hash;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Increase the selected minimum SVN.
    async fn increase_min_svn<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        target: SvnTarget,
        svn: u32,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, target, svn);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Revoke one vendor public key in a provisioned public-key-hash slot.
    async fn revoke_vendor_pub_key<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        vendor_pk_hash_slot: u32,
        key_type: u32,
        key_index: u32,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, vendor_pk_hash_slot, key_type, key_index);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Revoke a provisioned vendor public-key-hash slot.
    async fn revoke_vendor_pk_hash(&self, vendor_pk_hash_slot: u32) -> CaliptraCmdResult<()> {
        let _ = vendor_pk_hash_slot;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Program field entropy for a given partition.
    ///
    /// Over both the MCU mailbox and VDM paths, the dispatch layer verifies
    /// authorization via `CommandAuthorizer::verify_signatures` before invoking
    /// this transport-agnostic handler.
    ///
    /// # Arguments
    /// * `partition` - The partition index to program.
    ///
    /// # Returns
    /// * `CaliptraCmdResult<()>` - Ok on success, or an error.
    async fn program_field_entropy<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        partition: u32,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, partition);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Reports the packed field entropy partition status from `FW_INFO.fe_status`.
    async fn field_entropy_status<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
    ) -> CaliptraCmdResult<u32> {
        let _ = alloc;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Reports occupied vendor public-key hash slots and their PQC key types.
    async fn vendor_pk_hash_status(&self) -> CaliptraCmdResult<(u32, [u8; 16])> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Reports used HEK slots and the total number of configured HEK slots.
    async fn hek_status(&self) -> CaliptraCmdResult<(u32, u32)> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Reports the raw lifecycle controller STATUS, LC_STATE and LC_TRANSITION_CNT registers.
    async fn lc_status(&self) -> CaliptraCmdResult<(u32, u32, u32)> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Retrieves the OCP Lock endorsement certificate using task-local scratch
    /// for the signing request and response.
    #[cfg(feature = "ocp-lock")]
    async fn get_ocp_lock_endorsement_cert<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        hpke_handle: &HpkeHandle,
        algorithm: EndorsementAlgorithm,
        cert_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        let _ = (alloc, hpke_handle, algorithm, cert_buf);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Enumerates the OCP Lock HPKE handles.
    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_enumerate_hpke_handles(&self, data: &mut [u8]) -> CaliptraCmdResult<usize> {
        let _ = data;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Retrieves the OCP Lock Epoch Key Report using task-local scratch for the
    /// signing request and response.
    #[cfg(feature = "ocp-lock")]
    async fn get_ocp_lock_epoch_key_report<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        nonce: &[u8; 32],
        sek_state: SekState,
        algorithm: EndorsementAlgorithm,
        report_buf: &mut [u8],
    ) -> CaliptraCmdResult<usize> {
        let _ = (alloc, nonce, sek_state, algorithm, report_buf);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Rotate the active HEK to the specified slot.
    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_program_hek<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        slot: u32,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, slot);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Zero the specified HEK slot.
    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_zero_hek<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        slot: u32,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, slot);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Rotate the active HEK to the specified slot.
    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_rotate_hek<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        slot: u32,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, slot);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Set permanent HEK lock.
    #[cfg(feature = "ocp-lock")]
    async fn ocp_lock_set_perma_hek(&self) -> CaliptraCmdResult<()> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Lock an OTP partition against further writes.
    async fn fuse_lock_partition(&self, partition: u32) -> CaliptraCmdResult<()> {
        let _ = partition;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Make one lifecycle controller transition attempt to state id `target` with the
    /// unhashed `token`. The new state takes effect after a subsystem reset.
    async fn lc_transition(&self, target: u32, token: &[u8; 16]) -> CaliptraCmdResult<()> {
        let _ = (target, token);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Read one raw OTP entry for the MCI-only fuse command.
    async fn fuse_read(
        &self,
        partition: u32,
        entry: u32,
        data: &mut [u8],
    ) -> CaliptraCmdResult<u32> {
        let _ = (partition, entry, data);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Write one raw OTP word for the MCI-only fuse command.
    async fn fuse_write(&self, word_addr: u32, data: u32, mask: u32) -> CaliptraCmdResult<()> {
        let _ = (word_addr, data, mask);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Permanently enable the DOT boot flow.
    async fn dot_enable(&self) -> CaliptraCmdResult<()> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Verify and commit a persistent DOT lock transition.
    async fn dot_lock<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotLockPayload,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, request);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Verify and commit a persistent DOT disabled-state transition.
    async fn dot_disable<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotDisablePayload,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, request);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Rotate the DOT epoch by two fuse bits and reseal ownership state.
    async fn dot_rotate<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotRotatePayload,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, request);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Read the current DOT initialization, parity, and fuse count.
    async fn dot_status(&self, status: &mut DotStatus) -> CaliptraCmdResult<()> {
        let _ = status;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Authenticate and restore a DOT blob for the current locked fuse epoch.
    async fn dot_recovery<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        blob: &[u8; DOT_BLOB_SIZE],
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, blob);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Validate recovery public keys and generate an override challenge.
    async fn dot_override_challenge<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotOverrideChallengePayload,
    ) -> CaliptraCmdResult<[u8; AUTH_CMD_NONCE_LEN]> {
        let _ = (alloc, request);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Verify recovery-key signatures and apply a DOT override transition.
    async fn dot_override<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotOverridePayload,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, request);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Authenticate the current DOT blob and generate a one-time unlock challenge.
    async fn dot_unlock_challenge<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
    ) -> CaliptraCmdResult<[u8; AUTH_CMD_NONCE_LEN]> {
        let _ = alloc;
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Verify and commit an ODD-to-EVEN DOT unlock transition.
    async fn dot_unlock<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        request: &DotUnlockPayload,
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, request);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Authenticate and return the current ODD-state DOT blob for backup.
    ///
    /// No LAK signature is required: the opaque blob contains public key
    /// hashes and an HMAC, not secret key material. Transport access remains a
    /// platform policy decision, and implementations must verify the HMAC
    /// before returning bytes.
    async fn dot_get_backup_blob<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        blob: &mut [u8; DOT_BLOB_SIZE],
    ) -> CaliptraCmdResult<()> {
        let _ = (alloc, blob);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }
}

pub struct AuthorizationError;

pub type AuthorizationResult<T> = Result<T, AuthorizationError>;

pub trait CommandAuthorizer {
    fn permits_authority(&self, cmd_id: u32, payload: &[u8], authority: CommandAuthority) -> bool {
        match CommandId(cmd_id) {
            CommandId::MC_AUTH_SET_CERT_CHAIN => match payload
                .first_chunk::<4>()
                .and_then(|bytes| PkiEntitySlot::try_from(u32::from_le_bytes(*bytes)).ok())
            {
                Some(PkiEntitySlot::Vendor) => {
                    matches!(
                        authority,
                        CommandAuthority::VendorOwner | CommandAuthority::Owner
                    )
                }
                Some(PkiEntitySlot::Owner) => authority == CommandAuthority::Owner,
                Some(PkiEntitySlot::Tenant) | None => false,
            },
            _ => authority == CommandAuthority::Owner,
        }
    }

    fn device_ueid(&self) -> AuthorizationResult<[u8; 16]> {
        Err(AuthorizationError)
    }

    /// Generate the one-use challenge returned by `MACC`.
    async fn generate_challenge<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
    ) -> Result<[u8; AUTH_CMD_NONCE_LEN], AuthorizationError> {
        let mut challenge = [0u8; AUTH_CMD_NONCE_LEN];
        mcu_caliptra_api::rng_generate(alloc, &mut challenge)
            .await
            .map_err(|_| AuthorizationError)?;
        Ok(challenge)
    }

    /// Validate manifest-backed keys and both signatures, consuming a live
    /// challenge when the signed nonce is nonzero. Authority and UEID checks
    /// run before this; an all-zero nonce selects replayable Offline authorization.
    #[allow(clippy::too_many_arguments)]
    async fn verify_signatures<Alloc: ScratchAlloc>(
        &self,
        alloc: &Alloc,
        cmd_id: u32,
        payload: &[u8],
        metadata: &AuthorizationMetadata,
        nonce: &[u8; AUTH_CMD_NONCE_LEN],
        ecc_pub_x: &[u8; 48],
        ecc_pub_y: &[u8; 48],
        mldsa_pub: &[u8; 2592],
        sig: &HybridSignature,
    ) -> Result<(), AuthorizationError>;

    /// Get the challenge from the last call to `MC_GET_AUTH_CMD_CHALLENGE`.
    ///
    /// This consumes the challenge so it can only be used once.
    fn take_challenge(&self) -> Option<[u8; AUTH_CMD_NONCE_LEN]>;

    /// Set the challenge nonce to be used on the next authorized command.
    fn set_challenge(&self, challenge: [u8; AUTH_CMD_NONCE_LEN]);
}
