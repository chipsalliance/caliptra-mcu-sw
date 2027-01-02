// Licensed under the Apache-2.0 license

//! Caliptra VENDOR_DEFINED Message (VDM) backend.
//!
//! Implements [`SpdmVdmBackend`] for the Caliptra VDM protocol (IANA standards
//! body, vendor id [`CALIPTRA_VENDOR_ID`]). The backend decodes the
//! Caliptra VDM message header, dispatches the command, and frames the response.
//! Transport-neutral operations use [`caliptra_mcu_common_commands::CaliptraCmdHandler`].
//! SPDM-specific stream state and shared command authorization use separate hooks.

mod commands;

use caliptra_mcu_common_commands::{CaliptraCmdHandler, CommandAuthorizer};
use caliptra_mcu_spdm_codec::{SpdmMsgHdrPdu, StandardsBodyId, VendorDefinedReqPdu};
use caliptra_mcu_spdm_traits::{
    McuResult, SpdmPalAlloc, SpdmPalIo, SpdmVdmBackend, VdmRegistry, VdmResponse, VdmResponseBuffer,
};
use mcu_error::codes::INVARIANT;

pub use caliptra_mcu_spdm_codec::vendor_defined::iana::ocp::caliptra::{
    CaliptraCompletionCode, CaliptraVdmCmdResult, CaliptraVdmCommand, CaliptraVdmResult,
    CALIPTRA_VDM_COMMAND_VERSION, CALIPTRA_VENDOR_ID,
};
pub use commands::authorized_command::{
    AUTH_SET_CERT_CHAIN_CMD_ID, DEVICE_OWNERSHIP_TRANSFER_CMD_ID, DOT_DISABLE_CMD_ID,
    DOT_ENABLE_CMD_ID, DOT_LOCK_CMD_ID, DOT_ROTATE_CMD_ID, FE_PROG_CMD_ID,
    FUSE_LOCK_PARTITION_CMD_ID, GET_AUTH_CHALLENGE_CMD_ID, GET_DOT_BACKUP_BLOB_CMD_ID,
    INCREASE_MIN_SVN_CMD_ID, LC_TRANSITION_CMD_ID, PROVISION_OWNER_PK_HASH_CMD_ID,
    PROVISION_VENDOR_PK_HASH_CMD_ID, REVOKE_VENDOR_PK_HASH_CMD_ID, REVOKE_VENDOR_PUB_KEY_CMD_ID,
};
#[cfg(feature = "ocp-lock")]
pub use commands::authorized_command::{
    OCP_LOCK_CMD_ID, OCP_LOCK_PROGRAM_HEK_CMD_ID, OCP_LOCK_ROTATE_HEK_CMD_ID,
    OCP_LOCK_SET_PERMA_HEK_CMD_ID, OCP_LOCK_ZERO_HEK_CMD_ID,
};

/// Caliptra VDM message header length: `[command_version, command_code]`.
const VDM_HEADER_LEN: usize = 2;
/// Caliptra VDM large-response framing prefix:
/// `[command_version, command_code, completion, data_len]`.
const LARGE_PAYLOAD_HEADER_LEN: usize = VDM_HEADER_LEN + 1 + 4;
/// Maximum CSR/log payload staged in one Caliptra VDM response.
/// When `attested-csr` is enabled, matches
/// `caliptra_mcu_mbox_common::messages::MAX_ATTESTED_CSR_RESP_DATA_SIZE` (12.8 KiB).
/// Otherwise defaults to 4 KiB to avoid inflating the baseline SPDM scratch pool.
#[cfg(feature = "attested-csr")]
const MAX_LARGE_COMMAND_DATA_LEN: usize =
    caliptra_mcu_mbox_common::messages::MAX_ATTESTED_CSR_RESP_DATA_SIZE;
#[cfg(not(feature = "attested-csr"))]
const MAX_LARGE_COMMAND_DATA_LEN: usize = 4096;
/// Maximum complete Caliptra VDM large payload:
/// `[command_version, command_code, completion, data_len, data...]`.
const MAX_LARGE_VDM_PAYLOAD_LEN: usize = LARGE_PAYLOAD_HEADER_LEN + MAX_LARGE_COMMAND_DATA_LEN;

/// SPDM and Caliptra VDM bytes preceding a command body:
/// common header, VENDOR_DEFINED prefix, IANA vendor ID, request length, and
/// Caliptra command header.
pub const SPDM_REQUEST_FRAMING_LEN: usize = SpdmMsgHdrPdu::SIZE
    + VendorDefinedReqPdu::SIZE
    + core::mem::size_of::<u32>()
    + core::mem::size_of::<u16>()
    + VDM_HEADER_LEN;

/// Largest complete logical SPDM request for an enabled `AuthorizedCommand`.
pub const MAX_AUTHORIZED_COMMAND_SPDM_REQUEST_LEN: usize =
    SPDM_REQUEST_FRAMING_LEN + commands::authorized_command::MAX_REQUEST_LEN;

/// Platform hook for SPDM-specific Caliptra VDM stream state.
pub trait CaliptraVdmStreamOps {
    /// Starts streaming a production debug unlock token request.
    async fn start_authorize_debug_unlock_token_stream<A: SpdmPalAlloc>(
        &self,
        _token_len: usize,
        _first: &[u8],
        _scratch: &A,
    ) -> CaliptraVdmResult<()> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Streams additional production debug unlock token bytes.
    async fn continue_authorize_debug_unlock_token_stream<A: SpdmPalAlloc>(
        &self,
        _chunk: &[u8],
        _scratch: &A,
    ) -> CaliptraVdmResult<()> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Finishes a streaming production debug unlock token request.
    async fn finish_authorize_debug_unlock_token_stream<A: SpdmPalAlloc>(
        &self,
        _scratch: &A,
    ) -> CaliptraVdmResult<()> {
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }

    /// Aborts a streaming production debug unlock token request.
    async fn abort_authorize_debug_unlock_token_stream<A: SpdmPalAlloc>(&self, _scratch: &A) {}
}

pub trait CaliptraVdmAuthorization: CommandAuthorizer {}

impl<T: CommandAuthorizer> CaliptraVdmAuthorization for T {}

/// Caliptra VDM backend with separate shared-command, stream, and authorization hooks.
pub struct CaliptraVdm<'a, H, S, A> {
    commands: &'a H,
    stream: &'a S,
    authorization: &'a A,
}

impl<'a, H, S, A> CaliptraVdm<'a, H, S, A> {
    pub fn new(commands: &'a H, stream: &'a S, authorization: &'a A) -> Self {
        Self {
            commands,
            stream,
            authorization,
        }
    }
}

/// Largest large-response buffer this backend can ever rent, given `H`.
///
/// Worst case across every large-capable command. The attestation term is
/// derived from the evidence generators the build actually enables rather than
/// declared independently, so it stays correct when the integrator changes the
/// enabled formats, claim set, or signing algorithm.
///
/// Exposed as a free `const fn` so integrators can assert their declared
/// `MaxSPDMmsgSize` covers it at build time: the rented buffer comes out of the
/// SPDM scratch pool, and a pool that cannot serve this much turns an otherwise
/// valid `GET_ATTESTATION` into a runtime allocation failure.
pub const fn large_response_capacity<H: CaliptraCmdHandler>() -> usize {
    let attestation = commands::get_attestation::LARGE_PREFIX_LEN + H::MAX_ATTESTATION_EVIDENCE_LEN;
    if attestation > MAX_LARGE_VDM_PAYLOAD_LEN {
        attestation
    } else {
        MAX_LARGE_VDM_PAYLOAD_LEN
    }
}

impl<H, S, A> SpdmVdmBackend for CaliptraVdm<'_, H, S, A>
where
    H: CaliptraCmdHandler,
    S: CaliptraVdmStreamOps,
    A: CaliptraVdmAuthorization,
{
    // Caliptra VDM can emit responses (CSRs, attestation evidence, logs) larger
    // than one transport frame, so the stack provisions the buffered
    // large-response path.
    const USES_LARGE_RESPONSE: bool = true;
    const LARGE_RESPONSE_CAPACITY: usize = large_response_capacity::<H>();

    /// Reserves the persistent large-message buffer only for the commands that
    /// can actually overflow one transport frame, sized to that command's own
    /// worst case rather than the backend-wide maximum.
    ///
    /// Debug-unlock and authorization commands always answer inline, so they
    /// reserve nothing.
    fn large_response_capacity(&self, req: &[u8]) -> usize {
        let Some(command) = req
            .get(1)
            .copied()
            .and_then(|code| CaliptraVdmCommand::try_from(code).ok())
        else {
            return 0;
        };

        match command {
            #[cfg(feature = "attested-csr")]
            CaliptraVdmCommand::ExportAttestedCsr => {
                LARGE_PAYLOAD_HEADER_LEN + MAX_LARGE_COMMAND_DATA_LEN
            }
            // Not compiled in: answered inline with UnsupportedOperation.
            #[cfg(not(feature = "attested-csr"))]
            CaliptraVdmCommand::ExportAttestedCsr => 0,
            // Evidence size depends on the requested format and algorithm, so
            // reserve only what this specific pair needs: an ECC PCR quote must
            // not rent an ML-DSA-sized buffer. Malformed requests, discovery
            // queries, and unsupported pairs all report length 0 and are
            // answered inline.
            CaliptraVdmCommand::GetAttestation => {
                let body = &req[VDM_HEADER_LEN.min(req.len())..];
                match commands::get_attestation::decode_format(body) {
                    Some((format, algorithm)) => {
                        match H::attestation_evidence_len(format, algorithm) {
                            0 => 0,
                            len => commands::get_attestation::LARGE_PREFIX_LEN + len,
                        }
                    }
                    None => 0,
                }
            }
            CaliptraVdmCommand::RequestDebugUnlock
            | CaliptraVdmCommand::AuthorizeDebugUnlockToken
            | CaliptraVdmCommand::ProvisionIdevCert
            | CaliptraVdmCommand::DeviceOwnershipTransfer
            | CaliptraVdmCommand::AuthorizedCommand
            | CaliptraVdmCommand::OcpLock => 0,
        }
    }

    fn match_id(&self, registry: &VdmRegistry<'_>) -> bool {
        registry.standard_id == StandardsBodyId::Iana.as_u16()
            && registry.vendor_id == CALIPTRA_VENDOR_ID.to_le_bytes()
    }

    async fn start_authorize_debug_unlock_token_stream<Alloc, Io>(
        &self,
        req_len: usize,
        first: &[u8],
        alloc: &Alloc,
        _io: &Io,
    ) -> McuResult<bool>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        if first.len() < VDM_HEADER_LEN || req_len < VDM_HEADER_LEN {
            return Err(INVARIANT);
        }
        if first[0] != CALIPTRA_VDM_COMMAND_VERSION
            || first[1] != CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8
        {
            return Ok(false);
        }
        match self
            .stream
            .start_authorize_debug_unlock_token_stream(
                req_len - VDM_HEADER_LEN,
                &first[VDM_HEADER_LEN..],
                alloc,
            )
            .await
        {
            Ok(()) => Ok(true),
            Err(CaliptraCompletionCode::UnsupportedOperation) => Ok(false),
            Err(_) => Err(INVARIANT),
        }
    }

    async fn continue_authorize_debug_unlock_token_stream<Alloc, Io>(
        &self,
        chunk: &[u8],
        alloc: &Alloc,
        _io: &Io,
    ) -> McuResult<()>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        self.stream
            .continue_authorize_debug_unlock_token_stream(chunk, alloc)
            .await
            .map_err(|_| INVARIANT)
    }

    async fn finish_authorize_debug_unlock_token_stream<Alloc, Io>(
        &self,
        rsp: VdmResponseBuffer<'_, Alloc, Io>,
    ) -> McuResult<VdmResponse>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        let out = rsp
            .inline
            .first_chunk_mut::<{ VDM_HEADER_LEN + 1 }>()
            .ok_or(INVARIANT)?;
        let completion = match self
            .stream
            .finish_authorize_debug_unlock_token_stream(rsp.alloc)
            .await
        {
            Ok(()) => CaliptraCompletionCode::Success,
            Err(code) => code,
        };
        out[0] = CALIPTRA_VDM_COMMAND_VERSION;
        out[1] = CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8;
        out[2] = completion as u8;
        Ok(VdmResponse::Inline(VDM_HEADER_LEN + 1))
    }

    async fn abort_authorize_debug_unlock_token_stream<Alloc, Io>(&self, alloc: &Alloc, _io: &Io)
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        self.stream
            .abort_authorize_debug_unlock_token_stream(alloc)
            .await;
    }

    async fn handle_request<Alloc, Io>(
        &self,
        req: &[u8],
        rsp: VdmResponseBuffer<'_, Alloc, Io>,
    ) -> McuResult<VdmResponse>
    where
        Alloc: SpdmPalAlloc,
        Io: SpdmPalIo,
    {
        // Decode the Caliptra VDM header `[command_version, command_code]`. A
        // truncated header leaves no command code to echo, so no vendor-defined
        // response can be formed; the handler returns a plain McuError and the
        // stack classifies it into an SPDM ERROR PDU.
        let (header, cmd_req) = req.split_first_chunk::<VDM_HEADER_LEN>().ok_or(INVARIANT)?;
        let [command_version, command_code] = *header;

        let VdmResponseBuffer {
            inline: out,
            large,
            alloc,
            io: _,
        } = rsp;
        let scratch = alloc;
        // No room for even the response header + completion code → no
        // vendor-defined response can be formed; surfaced as an SPDM error by
        // the stack.
        let (header, payload) = out
            .split_first_chunk_mut::<VDM_HEADER_LEN>()
            .ok_or(INVARIANT)?;
        if payload.is_empty() {
            return Err(INVARIANT);
        }
        // Echo the response header (version + command code).
        *header = [CALIPTRA_VDM_COMMAND_VERSION, command_code];

        // A mismatched command version is reported as a VDM completion, not an
        // SPDM error (the envelope itself is well-formed).
        if command_version != CALIPTRA_VDM_COMMAND_VERSION {
            *payload.first_mut().ok_or(INVARIANT)? =
                CaliptraCompletionCode::InvalidCommandVersion as u8;
            return Ok(VdmResponse::Inline(VDM_HEADER_LEN + 1));
        }

        let result = match CaliptraVdmCommand::try_from(command_code) {
            Ok(CaliptraVdmCommand::RequestDebugUnlock) => {
                commands::debug_unlock::handle_request_debug_unlock(
                    self.commands,
                    cmd_req,
                    scratch,
                    payload,
                )
                .await
            }
            Ok(CaliptraVdmCommand::AuthorizeDebugUnlockToken) => {
                commands::debug_unlock::handle_authorize_debug_unlock_token(
                    self.commands,
                    cmd_req,
                    scratch,
                    payload,
                )
                .await
            }
            Ok(CaliptraVdmCommand::ProvisionIdevCert) => {
                commands::handle_provision_idevid_cert(self.commands, cmd_req, scratch, payload)
                    .await
            }
            #[cfg(feature = "attested-csr")]
            Ok(CaliptraVdmCommand::ExportAttestedCsr) => {
                commands::export_attested_csr::handle(
                    self.commands,
                    cmd_req,
                    command_code,
                    payload,
                    large,
                    scratch,
                )
                .await
            }
            Ok(CaliptraVdmCommand::GetAttestation) => {
                commands::get_attestation::handle(
                    self.commands,
                    cmd_req,
                    command_code,
                    payload,
                    large,
                    scratch,
                )
                .await
            }
            #[cfg(feature = "device-ownership-transfer")]
            Ok(CaliptraVdmCommand::DeviceOwnershipTransfer) => {
                commands::device_ownership_transfer::handle(
                    self.commands,
                    cmd_req,
                    scratch,
                    payload,
                )
                .await
            }
            Ok(CaliptraVdmCommand::AuthorizedCommand) => {
                commands::authorized_command::handle(
                    self.commands,
                    self.authorization,
                    cmd_req,
                    scratch,
                    payload,
                )
                .await
            }
            #[cfg(feature = "ocp-lock")]
            Ok(CaliptraVdmCommand::OcpLock) => {
                commands::ocp_lock::handle(self.commands, cmd_req, scratch, payload).await
            }
            // Recognized-but-unimplemented and unknown command codes both map to
            // an UnsupportedOperation completion.
            _ => CaliptraVdmCmdResult::Error(CaliptraCompletionCode::UnsupportedOperation),
        };

        match result {
            CaliptraVdmCmdResult::Response(n) => Ok(VdmResponse::Inline(VDM_HEADER_LEN + n)),
            // The command wrote the complete VDM payload (header + data) into `large`.
            CaliptraVdmCmdResult::Large(n) => Ok(VdmResponse::Large(n)),
            CaliptraVdmCmdResult::Error(code) => {
                *payload.first_mut().ok_or(INVARIANT)? = code as u8;
                Ok(VdmResponse::Inline(VDM_HEADER_LEN + 1))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::future::Future;
    use core::marker::PhantomData;
    use core::ops::{Deref, DerefMut};
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    use caliptra_mcu_common_commands::{
        AsymAlgo, AuthorizationError, CaliptraCompletionCode as CommonCompletionCode,
        CommandAuthorizer, DeviceCapabilities, EvidenceFormat, FirmwareVersion, PkiEntitySlot,
        ProvisionIdevCertMode, VendorCommandLimits,
    };
    use caliptra_mcu_mbox_common::authorization::{AuthorizationMetadata, CommandAuthMode};
    use caliptra_mcu_mbox_common::messages::{HybridSignature, AUTH_CMD_NONCE_LEN};

    /// Stand-in for an ECC PCR quote: small enough to prove the per-format
    /// reservation is narrower than the backend-wide maximum.
    const TEST_QUOTE_ECC_LEN: usize = 1840;
    /// Stand-in for the largest evidence this test build can emit.
    const TEST_MAX_EVIDENCE_LEN: usize = 6388;
    const TEST_VENDOR_ECHO: u32 = u32::from_be_bytes(*b"VU01");
    const TEST_VENDOR_BAD_LEN: u32 = u32::from_be_bytes(*b"VU02");
    use caliptra_mcu_spdm_traits::{
        SpdmPalAlloc, SpdmPalIo, SpdmPalIoKind, SpdmVdmBackend, VdmResponse, VdmResponseBuffer,
    };
    use mcu_error::McuResult;
    use std::boxed::Box;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::vec;
    use std::vec::Vec;
    use zerocopy::IntoBytes;

    use super::*;

    struct TestIo;

    impl SpdmPalIo for TestIo {
        fn kind(&self) -> SpdmPalIoKind {
            SpdmPalIoKind::Message
        }

        fn request(&self) -> &[u8] {
            &[]
        }
    }

    struct TestBox<'a, T: 'a> {
        value: Box<T>,
        _lifetime: PhantomData<&'a ()>,
    }

    impl<T> Deref for TestBox<'_, T> {
        type Target = T;

        fn deref(&self) -> &Self::Target {
            &self.value
        }
    }

    impl<T> DerefMut for TestBox<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.value
        }
    }

    struct TestAlloc;

    impl mcu_caliptra_api::ScratchAlloc for TestAlloc {
        type Buf<'a>
            = Vec<u8>
        where
            Self: 'a;

        fn alloc(&self, len: usize) -> McuResult<Self::Buf<'_>> {
            Ok(vec![0u8; len])
        }
    }

    impl mcu_caliptra_api::ScratchAllocProvider for TestAlloc {
        type Alloc = Self;

        fn allocator(&self) -> &Self::Alloc {
            self
        }
    }

    impl SpdmPalAlloc for TestAlloc {
        type Box<'a, T>
            = TestBox<'a, T>
        where
            Self: 'a,
            T: 'a;
        type Bytes<'a>
            = Vec<u8>
        where
            Self: 'a;
        type LargeBuf = Vec<u8>;

        fn alloc<T: Sized>(&self, _io: &impl SpdmPalIo, value: T) -> McuResult<Self::Box<'_, T>> {
            Ok(TestBox {
                value: Box::new(value),
                _lifetime: PhantomData,
            })
        }

        fn alloc_bytes(&self, _io: &impl SpdmPalIo, len: usize) -> McuResult<Self::Bytes<'_>> {
            Ok(vec![0; len])
        }

        fn large_buffered_msg_capacity(&self) -> usize {
            4096
        }

        fn alloc_large_buf(&self, len: usize) -> McuResult<Self::LargeBuf> {
            Ok(vec![0; len])
        }

        fn large_buf_into_bytes(
            &self,
            mut buf: Self::LargeBuf,
            len: usize,
        ) -> McuResult<Self::Bytes<'_>> {
            buf.truncate(len);
            Ok(buf)
        }

        type PersistentBox<T: Sized + 'static> = Box<T>;

        fn alloc_persistent<T: Sized + 'static>(
            &self,
            value: T,
        ) -> McuResult<Self::PersistentBox<T>> {
            Ok(Box::new(value))
        }
    }

    const DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE: usize = 32;
    const DEBUG_UNLOCK_CHALLENGE_SIZE: usize = 48;
    const TEST_AUTH_CHALLENGE: [u8; 48] = [0xA5; 48];

    #[derive(Debug, PartialEq, Eq)]
    enum AuthorizedOperation {
        ProvisionVendorPkHash {
            slot: u32,
            hash: [u8; 48],
        },
        ProvisionOwnerPkHash {
            hash: [u8; 48],
        },
        IncreaseMinSvn {
            flags: u32,
            target: u32,
            svn: u32,
        },
        RevokeVendorPubKey {
            reserved: u32,
            slot: u32,
            key_type: u32,
            key_index: u32,
        },
        RevokeVendorPkHash {
            reserved: u32,
            slot: u32,
        },
        FuseLockPartition {
            partition: u32,
        },
        LcTransition {
            target: u32,
            token: [u8; 16],
        },
        Vendor([u8; 4]),
        DotEnable,
        DotLock {
            cak: [u8; 48],
            lak_hash: [u8; 48],
        },
        DotDisable {
            lak_hash: [u8; 48],
        },
        DotRotate {
            min_fuse_count: u32,
            cak: [u8; 48],
            lak_hash: [u8; 48],
        },
        AuthSetCertChain {
            entity: PkiEntitySlot,
            algorithm: AsymAlgo,
            total_size: u32,
            expected_sha384: [u8; 48],
        },
        #[cfg(feature = "ocp-lock")]
        OcpLockRotateHek {
            slot: u32,
        },
        #[cfg(feature = "ocp-lock")]
        OcpLockSetPermaHek,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct AttestedCsrArgs {
        device_key_id: u32,
        algorithm: u32,
        nonce: [u8; 32],
    }

    struct TestCommands {
        csr_len: usize,
        evidence_len: usize,
        authorized_token: Mutex<Option<Vec<u8>>>,
        dot_enable_calls: AtomicUsize,
        dot_lock_calls: AtomicUsize,
        dot_disable_calls: AtomicUsize,
        dot_rotate_calls: AtomicUsize,
        dot_status_calls: AtomicUsize,
        dot_recovery_calls: AtomicUsize,
        dot_override_challenge_calls: AtomicUsize,
        dot_override_calls: AtomicUsize,
        dot_challenge_calls: AtomicUsize,
        dot_unlock_calls: AtomicUsize,
        dot_backup_calls: AtomicUsize,
        authorized_operation: Mutex<Option<AuthorizedOperation>>,
        authorization_error: Mutex<Option<CommonCompletionCode>>,
        enforce_authorization: bool,
        generated_nonce: [u8; AUTH_CMD_NONCE_LEN],
        challenge: Mutex<Option<[u8; 48]>>,
        last_attested_csr_args: Mutex<Option<AttestedCsrArgs>>,
        last_provision_idev_args: Mutex<Option<(AsymAlgo, ProvisionIdevCertMode, Vec<u8>)>>,
    }

    impl TestCommands {
        fn new(csr_len: usize) -> Self {
            Self {
                csr_len,
                evidence_len: 0,
                authorized_token: Mutex::new(None),
                dot_enable_calls: AtomicUsize::new(0),
                dot_lock_calls: AtomicUsize::new(0),
                dot_disable_calls: AtomicUsize::new(0),
                dot_rotate_calls: AtomicUsize::new(0),
                dot_status_calls: AtomicUsize::new(0),
                dot_recovery_calls: AtomicUsize::new(0),
                dot_override_challenge_calls: AtomicUsize::new(0),
                dot_override_calls: AtomicUsize::new(0),
                dot_challenge_calls: AtomicUsize::new(0),
                dot_unlock_calls: AtomicUsize::new(0),
                dot_backup_calls: AtomicUsize::new(0),
                authorized_operation: Mutex::new(None),
                authorization_error: Mutex::new(None),
                enforce_authorization: false,
                generated_nonce: TEST_AUTH_CHALLENGE,
                challenge: Mutex::new(None),
                last_attested_csr_args: Mutex::new(None),
                last_provision_idev_args: Mutex::new(None),
            }
        }

        fn with_evidence(csr_len: usize, evidence_len: usize) -> Self {
            Self {
                csr_len,
                evidence_len,
                authorized_token: Mutex::new(None),
                dot_enable_calls: AtomicUsize::new(0),
                dot_lock_calls: AtomicUsize::new(0),
                dot_disable_calls: AtomicUsize::new(0),
                dot_rotate_calls: AtomicUsize::new(0),
                dot_status_calls: AtomicUsize::new(0),
                dot_recovery_calls: AtomicUsize::new(0),
                dot_override_challenge_calls: AtomicUsize::new(0),
                dot_override_calls: AtomicUsize::new(0),
                dot_challenge_calls: AtomicUsize::new(0),
                dot_unlock_calls: AtomicUsize::new(0),
                dot_backup_calls: AtomicUsize::new(0),
                authorized_operation: Mutex::new(None),
                authorization_error: Mutex::new(None),
                enforce_authorization: false,
                generated_nonce: TEST_AUTH_CHALLENGE,
                challenge: Mutex::new(None),
                last_attested_csr_args: Mutex::new(None),
                last_provision_idev_args: Mutex::new(None),
            }
        }

        fn with_authorization(mut self) -> Self {
            self.enforce_authorization = true;
            self
        }

        fn complete_authorized(
            &self,
            operation: AuthorizedOperation,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            if let Some(code) = self.authorization_error.lock().unwrap().take() {
                return Err(code);
            }
            self.authorized_operation.lock().unwrap().replace(operation);
            Ok(())
        }

        fn write_csr(
            &self,
            out: &mut [u8],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<usize> {
            if out.len() < self.csr_len {
                return Err(
                    caliptra_mcu_common_commands::CaliptraCompletionCode::InsufficientResources,
                );
            }
            for (i, byte) in out[..self.csr_len].iter_mut().enumerate() {
                *byte = i as u8;
            }
            Ok(self.csr_len)
        }
    }

    impl CaliptraCmdHandler for TestCommands {
        async fn get_firmware_version(
            &self,
            area_index: u32,
            out: &mut FirmwareVersion,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            if area_index != 1 {
                return Err(caliptra_mcu_common_commands::CaliptraCompletionCode::InvalidParameter);
            }
            out.ver_str[..5].copy_from_slice(b"1.2.3");
            out.len = 5;
            Ok(())
        }

        async fn get_device_capabilities(
            &self,
            out: &mut DeviceCapabilities,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            out.caliptra_rt = [0x11; 8];
            out.mcu_rt = [0x22; 4];
            Ok(())
        }

        fn vendor_command_limits(cmd_id: u32) -> Option<VendorCommandLimits> {
            matches!(cmd_id, TEST_VENDOR_ECHO | TEST_VENDOR_BAD_LEN).then_some(
                VendorCommandLimits {
                    max_payload_len: 4,
                    max_response_len: 4,
                },
            )
        }

        async fn handle_vendor_command<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            cmd_id: u32,
            payload: &[u8],
            response: &mut [u8],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<usize> {
            if cmd_id == TEST_VENDOR_BAD_LEN {
                return Ok(response.len() + 1);
            }
            let payload: [u8; 4] = payload
                .try_into()
                .map_err(|_| CommonCompletionCode::InvalidPayloadSize)?;
            self.complete_authorized(AuthorizedOperation::Vendor(payload))?;
            response.copy_from_slice(&payload);
            Ok(payload.len())
        }

        // Both formats are advertised, but only PcrQuote/EccP384 and
        // OcpEat/EccP384 report a length, so ML-DSA pairs exercise the
        // unsupported-pair path.
        const SUPPORTED_EVIDENCE_FORMATS: u32 =
            EvidenceFormat::OcpEat.bit() | EvidenceFormat::PcrQuote.bit();
        const MAX_ATTESTATION_EVIDENCE_LEN: usize = TEST_MAX_EVIDENCE_LEN;

        fn attestation_evidence_len(format: EvidenceFormat, algorithm: AsymAlgo) -> usize {
            match (format, algorithm) {
                (EvidenceFormat::PcrQuote, AsymAlgo::EccP384) => TEST_QUOTE_ECC_LEN,
                (EvidenceFormat::OcpEat, AsymAlgo::EccP384) => TEST_MAX_EVIDENCE_LEN,
                _ => 0,
            }
        }

        async fn get_attestation<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            _format: EvidenceFormat,
            _algorithm: AsymAlgo,
            _entity: caliptra_mcu_common_commands::PkiEntitySlot,
            _nonce: &[u8; 32],
            out: &mut [u8],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<usize> {
            if out.len() < self.evidence_len {
                return Err(
                    caliptra_mcu_common_commands::CaliptraCompletionCode::InsufficientResources,
                );
            }
            for (i, byte) in out[..self.evidence_len].iter_mut().enumerate() {
                *byte = (0xA0 + i) as u8;
            }
            Ok(self.evidence_len)
        }

        async fn export_attested_csr<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            device_key_id: u32,
            algorithm: u32,
            nonce: &[u8; 32],
            out: &mut [u8],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<usize> {
            *self.last_attested_csr_args.lock().unwrap() = Some(AttestedCsrArgs {
                device_key_id,
                algorithm,
                nonce: *nonce,
            });
            self.write_csr(out)
        }

        async fn request_debug_unlock<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            unlock_level: u8,
            challenge: &mut caliptra_mcu_common_commands::DebugUnlockChallenge,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            if unlock_level != 7 {
                return Err(caliptra_mcu_common_commands::CaliptraCompletionCode::InvalidParameter);
            }
            challenge.unique_device_identifier.fill(0x11);
            challenge.challenge.fill(0x22);
            Ok(())
        }

        async fn authorize_debug_unlock_token<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            token_data: &[u8],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.authorized_token
                .lock()
                .unwrap()
                .replace(token_data.to_vec());
            Ok(())
        }

        async fn provision_idevid_cert<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            algorithm: AsymAlgo,
            mode: ProvisionIdevCertMode,
            data: &[u8],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            if data == [0xFF; 4] {
                return Err(CommonCompletionCode::InvalidState);
            }
            *self.last_provision_idev_args.lock().unwrap() = Some((algorithm, mode, data.to_vec()));
            Ok(())
        }

        async fn dot_enable(&self) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_enable_calls.fetch_add(1, Ordering::Relaxed);
            self.complete_authorized(AuthorizedOperation::DotEnable)
        }

        async fn provision_vendor_pk_hash(
            &self,
            slot: u32,
            hash: &[u8; 48],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::ProvisionVendorPkHash {
                slot,
                hash: *hash,
            })
        }

        async fn provision_owner_pk_hash(
            &self,
            hash: &[u8; 48],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::ProvisionOwnerPkHash { hash: *hash })
        }

        async fn increase_min_svn<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            target: caliptra_mcu_mbox_common::messages::SvnTarget,
            svn: u32,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            if target == caliptra_mcu_mbox_common::messages::SvnTarget::OwnerSocManifest {
                return Err(CommonCompletionCode::UnsupportedOperation);
            }
            self.complete_authorized(AuthorizedOperation::IncreaseMinSvn {
                flags: 0,
                target: target as u32,
                svn,
            })
        }

        async fn program_field_entropy<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            _partition: u32,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            Ok(())
        }

        async fn revoke_vendor_pub_key<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            slot: u32,
            key_type: u32,
            key_index: u32,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::RevokeVendorPubKey {
                reserved: 0,
                slot,
                key_type,
                key_index,
            })
        }

        async fn revoke_vendor_pk_hash(
            &self,
            slot: u32,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::RevokeVendorPkHash { reserved: 0, slot })
        }

        async fn fuse_lock_partition(
            &self,
            partition: u32,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::FuseLockPartition { partition })
        }

        async fn lc_transition(
            &self,
            target: u32,
            token: &[u8; 16],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::LcTransition {
                target,
                token: *token,
            })
        }

        async fn auth_set_cert_chain(
            &self,
            entity: PkiEntitySlot,
            algorithm: AsymAlgo,
            total_size: u32,
            expected_sha384: &[u8; 48],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::AuthSetCertChain {
                entity,
                algorithm,
                total_size,
                expected_sha384: *expected_sha384,
            })
        }

        async fn dot_lock<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            request: &caliptra_mcu_mbox_common::messages::DotLockPayload,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_lock_calls.fetch_add(1, Ordering::Relaxed);
            self.complete_authorized(AuthorizedOperation::DotLock {
                cak: request.cak,
                lak_hash: request.lak_hash,
            })
        }
        async fn dot_disable<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            request: &caliptra_mcu_mbox_common::messages::DotDisablePayload,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_disable_calls.fetch_add(1, Ordering::Relaxed);
            self.complete_authorized(AuthorizedOperation::DotDisable {
                lak_hash: request.lak_hash,
            })
        }

        async fn dot_rotate<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            request: &caliptra_mcu_mbox_common::messages::DotRotatePayload,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_rotate_calls.fetch_add(1, Ordering::Relaxed);
            self.complete_authorized(AuthorizedOperation::DotRotate {
                min_fuse_count: request.min_fuse_count,
                cak: request.cak,
                lak_hash: request.lak_hash,
            })
        }

        async fn dot_status(
            &self,
            status: &mut caliptra_mcu_mbox_common::messages::DotStatus,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_status_calls.fetch_add(1, Ordering::Relaxed);
            *status = caliptra_mcu_mbox_common::messages::DotStatus {
                enabled: 1,
                locked: 1,
                burned: 3,
            };
            Ok(())
        }

        async fn dot_recovery<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            _blob: &[u8; caliptra_mcu_mbox_common::messages::DOT_BLOB_SIZE],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_recovery_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn dot_override_challenge<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            _request: &caliptra_mcu_mbox_common::messages::DotOverrideChallengePayload,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<
            [u8; caliptra_mcu_mbox_common::messages::AUTH_CMD_NONCE_LEN],
        > {
            self.dot_override_challenge_calls
                .fetch_add(1, Ordering::Relaxed);
            Ok([0xC3; caliptra_mcu_mbox_common::messages::AUTH_CMD_NONCE_LEN])
        }

        async fn dot_override<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            _request: &caliptra_mcu_mbox_common::messages::DotOverridePayload,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_override_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn dot_unlock_challenge<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<
            [u8; caliptra_mcu_mbox_common::messages::AUTH_CMD_NONCE_LEN],
        > {
            self.dot_challenge_calls.fetch_add(1, Ordering::Relaxed);
            Ok([0xA5; caliptra_mcu_mbox_common::messages::AUTH_CMD_NONCE_LEN])
        }
        async fn dot_unlock<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            _request: &caliptra_mcu_mbox_common::messages::DotUnlockPayload,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_unlock_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        async fn dot_get_backup_blob<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            blob: &mut [u8; caliptra_mcu_mbox_common::messages::DOT_BLOB_SIZE],
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.dot_backup_calls.fetch_add(1, Ordering::Relaxed);
            blob.fill(0x5A);
            Ok(())
        }

        #[cfg(feature = "ocp-lock")]
        async fn ocp_lock_rotate_hek<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            slot: u32,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::OcpLockRotateHek { slot })
        }

        #[cfg(feature = "ocp-lock")]
        async fn ocp_lock_set_perma_hek(
            &self,
        ) -> caliptra_mcu_common_commands::CaliptraCmdResult<()> {
            self.complete_authorized(AuthorizedOperation::OcpLockSetPermaHek)
        }
    }

    impl CaliptraVdmStreamOps for TestCommands {}

    impl CommandAuthorizer for TestCommands {
        fn device_ueid(&self) -> Result<[u8; 16], AuthorizationError> {
            Ok([0x42; 16])
        }

        async fn generate_challenge<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
        ) -> Result<[u8; AUTH_CMD_NONCE_LEN], AuthorizationError> {
            Ok(self.generated_nonce)
        }

        async fn verify_signatures<Alloc: mcu_caliptra_api::ScratchAlloc>(
            &self,
            _alloc: &Alloc,
            cmd_id: u32,
            payload: &[u8],
            metadata: &AuthorizationMetadata,
            nonce: &[u8; AUTH_CMD_NONCE_LEN],
            _ecc_pub_x: &[u8; 48],
            _ecc_pub_y: &[u8; 48],
            _mldsa_pub: &[u8; 2592],
            signature: &HybridSignature,
        ) -> Result<(), AuthorizationError> {
            if !self.enforce_authorization {
                return Ok(());
            }
            let challenge = if CommandAuthMode::from_nonce(nonce) == CommandAuthMode::ChallengeBound
            {
                let challenge = self.take_challenge().ok_or(AuthorizationError)?;
                if *nonce != challenge {
                    return Err(AuthorizationError);
                }
                challenge
            } else {
                [0; AUTH_CMD_NONCE_LEN]
            };
            let signature = signature.as_bytes();
            let payload_end = 4 + payload.len();
            let metadata_end = payload_end + metadata.as_bytes().len();
            let challenge_end = metadata_end + challenge.len();
            if signature[..4] != cmd_id.to_be_bytes()
                || signature[4..payload_end] != *payload
                || signature[payload_end..metadata_end] != *metadata.as_bytes()
                || signature[metadata_end..challenge_end] != challenge
                || signature[challenge_end..signature.len() - 1]
                    .iter()
                    .any(|byte| *byte != 0x3C)
                || signature.last() != Some(&0)
            {
                return Err(AuthorizationError);
            }
            Ok(())
        }

        fn take_challenge(&self) -> Option<[u8; AUTH_CMD_NONCE_LEN]> {
            self.challenge.lock().unwrap().take()
        }

        fn set_challenge(&self, challenge: [u8; AUTH_CMD_NONCE_LEN]) {
            *self.challenge.lock().unwrap() = Some(challenge);
        }
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        fn raw_waker() -> RawWaker {
            fn clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            fn wake(_: *const ()) {}
            fn wake_by_ref(_: *const ()) {}
            fn drop(_: *const ()) {}
            RawWaker::new(
                core::ptr::null(),
                &RawWakerVTable::new(clone, wake, wake_by_ref, drop),
            )
        }

        // SAFETY: The no-op waker never dereferences the data pointer; these
        // tests only poll futures that complete synchronously.
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut context = Context::from_waker(&waker);
        let mut future = Box::pin(future);
        loop {
            match Future::poll(Pin::as_mut(&mut future), &mut context) {
                Poll::Ready(output) => return output,
                Poll::Pending => core::hint::spin_loop(),
            }
        }
    }

    fn dispatch(
        cmds: &TestCommands,
        req: &[u8],
        inline_len: usize,
        large_len: usize,
    ) -> (VdmResponse, Vec<u8>, Vec<u8>) {
        let alloc = TestAlloc;
        let io = TestIo;
        let backend = CaliptraVdm::new(cmds, cmds, cmds);
        let mut inline = vec![0; inline_len];
        let mut large = vec![0; large_len];
        let response = block_on(backend.handle_request(
            req,
            VdmResponseBuffer {
                inline: &mut inline,
                large: &mut large,
                alloc: &alloc,
                io: &io,
            },
        ))
        .expect("VDM dispatch should complete");
        (response, inline, large)
    }

    fn assert_inline(response: VdmResponse, expected_len: usize) {
        match response {
            VdmResponse::Inline(len) => assert_eq!(len, expected_len),
            VdmResponse::Large(_) => panic!("expected inline response"),
        }
    }

    fn assert_large(response: VdmResponse, expected_len: usize) {
        match response {
            VdmResponse::Large(len) => assert_eq!(len, expected_len),
            VdmResponse::Inline(_) => panic!("expected large response"),
        }
    }

    fn authorized_req_with_sig(sub_cmd: u32, payload: &[u8], sig: &HybridSignature) -> Vec<u8> {
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::AuthorizedCommand as u8,
        ];
        req.extend_from_slice(&sub_cmd.to_le_bytes());
        req.extend_from_slice(payload);
        req.extend_from_slice(AuthorizationMetadata::default().as_bytes());
        req.extend_from_slice(&TEST_AUTH_CHALLENGE);
        req.extend_from_slice(&[0u8; 48]);
        req.extend_from_slice(&[0u8; 48]);
        req.extend_from_slice(&[0u8; 2592]);
        req.extend_from_slice(sig.as_bytes());
        req
    }

    fn authorized_req(sub_cmd: u32, payload: &[u8]) -> Vec<u8> {
        authorized_req_with_sig(sub_cmd, payload, &HybridSignature::default())
    }

    /// Deterministic test signature containing the complete signed preimage.
    /// The production verifier performs ECC and ML-DSA verification over this
    /// same `cmd_id(BE) || payload || metadata || challenge(48)` byte sequence.
    fn test_signature(cmd_id: u32, payload: &[u8], challenge: &[u8; 48]) -> HybridSignature {
        test_signature_with_metadata(
            cmd_id,
            payload,
            &AuthorizationMetadata::default(),
            challenge,
        )
    }

    fn test_signature_with_metadata(
        cmd_id: u32,
        payload: &[u8],
        metadata: &AuthorizationMetadata,
        challenge: &[u8; 48],
    ) -> HybridSignature {
        let mut sig = HybridSignature::default();
        sig.as_mut_bytes().fill(0x3C);
        let payload_end = 4 + payload.len();
        let metadata_end = payload_end + metadata.as_bytes().len();
        let preimage_len = metadata_end + challenge.len();
        let preimage = &mut sig.as_mut_bytes()[..preimage_len];
        preimage[..4].copy_from_slice(&cmd_id.to_be_bytes());
        preimage[4..payload_end].copy_from_slice(payload);
        preimage[payload_end..metadata_end].copy_from_slice(metadata.as_bytes());
        preimage[metadata_end..].copy_from_slice(challenge);
        *sig.mldsa_sig.last_mut().unwrap() = 0;
        sig
    }

    fn authorized_request_with_context(
        command_id: u32,
        payload: &[u8],
        metadata: AuthorizationMetadata,
        nonce: [u8; AUTH_CMD_NONCE_LEN],
    ) -> Vec<u8> {
        use caliptra_mcu_mbox_common::authorization::AuthorizationBlock;

        let block = AuthorizationBlock {
            metadata,
            nonce,
            signature: test_signature_with_metadata(command_id, payload, &metadata, &nonce),
            ..Default::default()
        };
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::AuthorizedCommand as u8,
        ];
        request.extend_from_slice(&command_id.to_le_bytes());
        request.extend_from_slice(payload);
        request.extend_from_slice(block.as_bytes());
        request
    }

    fn issue_test_challenge(cmds: &TestCommands) {
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::AuthorizedCommand as u8,
        ];
        req.extend_from_slice(&GET_AUTH_CHALLENGE_CMD_ID.to_le_bytes());
        let (response, inline, _) = dispatch(cmds, &req, 64, 0);
        assert_inline(response, 51);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
    }

    #[cfg(feature = "attested-csr")]
    fn export_attested_csr_req() -> Vec<u8> {
        export_attested_csr_req_with(7, 1, &[0x5A; 32])
    }

    #[cfg(feature = "attested-csr")]
    fn export_attested_csr_req_with(
        device_key_id: u32,
        algorithm: u32,
        nonce: &[u8; 32],
    ) -> Vec<u8> {
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::ExportAttestedCsr as u8,
        ];
        req.extend_from_slice(&device_key_id.to_le_bytes());
        req.extend_from_slice(&algorithm.to_le_bytes());
        req.extend_from_slice(nonce);
        req
    }

    fn backend_capacity(req: &[u8]) -> usize {
        let cmds = TestCommands::new(0);
        CaliptraVdm::new(&cmds, &cmds, &cmds).large_response_capacity(req)
    }

    #[cfg(feature = "attested-csr")]
    #[test]
    fn large_capacity_reserved_only_for_export_attested_csr() {
        assert_eq!(
            backend_capacity(&export_attested_csr_req()),
            LARGE_PAYLOAD_HEADER_LEN + MAX_LARGE_COMMAND_DATA_LEN
        );

        for command in [
            CaliptraVdmCommand::GetAttestation,
            CaliptraVdmCommand::RequestDebugUnlock,
            CaliptraVdmCommand::AuthorizeDebugUnlockToken,
            CaliptraVdmCommand::ProvisionIdevCert,
            CaliptraVdmCommand::AuthorizedCommand,
        ] {
            let req = [CALIPTRA_VDM_COMMAND_VERSION, command as u8];
            assert_eq!(backend_capacity(&req), 0, "{command:?} must stay inline");
        }
    }

    #[test]
    fn provision_idevid_cert_dispatches_and_validates_payload() {
        let cmds = TestCommands::new(0);
        let cert_bytes = [0x30u8, 0x03, 0x02, 0x01, 0x01];

        for (algo, mode) in [
            (AsymAlgo::EccP384, ProvisionIdevCertMode::PopulateOnly),
            (AsymAlgo::Mldsa87, ProvisionIdevCertMode::WriteOtp),
        ] {
            let mut req = vec![
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::ProvisionIdevCert as u8,
            ];
            req.extend_from_slice(&(algo as u32).to_le_bytes());
            req.extend_from_slice(&(mode as u32).to_le_bytes());
            req.extend_from_slice(&(cert_bytes.len() as u32).to_le_bytes());
            req.extend_from_slice(&cert_bytes);

            let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
            assert_inline(response, 3);
            assert_eq!(inline[0], CALIPTRA_VDM_COMMAND_VERSION);
            assert_eq!(inline[1], CaliptraVdmCommand::ProvisionIdevCert as u8);
            assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
            assert_eq!(
                cmds.last_provision_idev_args.lock().unwrap().take(),
                Some((algo, mode, cert_bytes.to_vec())),
            );
        }

        // Handler InvalidState propagates as CaliptraCompletionCode::InvalidState.
        let mut locked_req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::ProvisionIdevCert as u8,
        ];
        locked_req.extend_from_slice(&(AsymAlgo::EccP384 as u32).to_le_bytes());
        locked_req.extend_from_slice(&(ProvisionIdevCertMode::WriteOtp as u32).to_le_bytes());
        locked_req.extend_from_slice(&4u32.to_le_bytes());
        locked_req.extend_from_slice(&[0xFF; 4]);
        let (response, inline, _) = dispatch(&cmds, &locked_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidState as u8);

        // Truncated header, zero data_len, mismatched data_len, bad algo, or bad mode fail.
        let bad_cases = [
            (
                vec![
                    CALIPTRA_VDM_COMMAND_VERSION,
                    CaliptraVdmCommand::ProvisionIdevCert as u8,
                    0,
                ],
                CaliptraCompletionCode::InvalidPayloadSize,
            ),
            (
                {
                    let mut r = vec![
                        CALIPTRA_VDM_COMMAND_VERSION,
                        CaliptraVdmCommand::ProvisionIdevCert as u8,
                    ];
                    r.extend_from_slice(&(AsymAlgo::EccP384 as u32).to_le_bytes());
                    r.extend_from_slice(&0u32.to_le_bytes());
                    r.extend_from_slice(&0u32.to_le_bytes());
                    r
                },
                CaliptraCompletionCode::InvalidPayloadSize,
            ),
            (
                {
                    let mut r = vec![
                        CALIPTRA_VDM_COMMAND_VERSION,
                        CaliptraVdmCommand::ProvisionIdevCert as u8,
                    ];
                    r.extend_from_slice(&(AsymAlgo::EccP384 as u32).to_le_bytes());
                    r.extend_from_slice(&0u32.to_le_bytes());
                    r.extend_from_slice(&5u32.to_le_bytes());
                    r.extend_from_slice(&[0x30, 0x02, 0x05, 0x00]);
                    r
                },
                CaliptraCompletionCode::InvalidPayloadSize,
            ),
            (
                {
                    let mut r = vec![
                        CALIPTRA_VDM_COMMAND_VERSION,
                        CaliptraVdmCommand::ProvisionIdevCert as u8,
                    ];
                    r.extend_from_slice(&99u32.to_le_bytes());
                    r.extend_from_slice(&0u32.to_le_bytes());
                    r.extend_from_slice(&4u32.to_le_bytes());
                    r.extend_from_slice(&[0x30, 0x02, 0x05, 0x00]);
                    r
                },
                CaliptraCompletionCode::InvalidParameter,
            ),
            (
                {
                    let mut r = vec![
                        CALIPTRA_VDM_COMMAND_VERSION,
                        CaliptraVdmCommand::ProvisionIdevCert as u8,
                    ];
                    r.extend_from_slice(&(AsymAlgo::EccP384 as u32).to_le_bytes());
                    r.extend_from_slice(&2u32.to_le_bytes());
                    r.extend_from_slice(&4u32.to_le_bytes());
                    r.extend_from_slice(&[0x30, 0x02, 0x05, 0x00]);
                    r
                },
                CaliptraCompletionCode::InvalidParameter,
            ),
        ];

        for (req, expected) in bad_cases {
            let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
            assert_inline(response, 3);
            assert_eq!(inline[2], expected as u8);
        }
    }

    #[test]
    fn large_capacity_is_zero_for_undecodable_requests() {
        assert_eq!(backend_capacity(&[]), 0);
        assert_eq!(backend_capacity(&[CALIPTRA_VDM_COMMAND_VERSION]), 0);
        assert_eq!(backend_capacity(&[CALIPTRA_VDM_COMMAND_VERSION, 0xFF]), 0);
    }

    fn get_attestation_req(format: u32, algorithm: u32) -> Vec<u8> {
        get_attestation_req_for(format, algorithm, PkiEntitySlot::Vendor as u32)
    }

    fn get_attestation_req_for(format: u32, algorithm: u32, entity: u32) -> Vec<u8> {
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::GetAttestation as u8,
        ];
        req.extend_from_slice(&format.to_le_bytes());
        req.extend_from_slice(&algorithm.to_le_bytes());
        req.extend_from_slice(&entity.to_le_bytes());
        req.extend_from_slice(&[0x5A; 32]);
        req
    }

    const GA_PREFIX: usize = commands::get_attestation::INLINE_PREFIX_LEN;

    /// The whole point of the per-request hook: an ECC quote must not rent an
    /// ML-DSA-sized buffer, and unserviceable requests must rent nothing.
    #[test]
    fn large_capacity_for_get_attestation_tracks_the_requested_format() {
        let quote = get_attestation_req(EvidenceFormat::PcrQuote as u32, AsymAlgo::EccP384 as u32);
        assert_eq!(
            backend_capacity(&quote),
            commands::get_attestation::LARGE_PREFIX_LEN + TEST_QUOTE_ECC_LEN
        );

        let eat = get_attestation_req(EvidenceFormat::OcpEat as u32, AsymAlgo::EccP384 as u32);
        assert_eq!(
            backend_capacity(&eat),
            commands::get_attestation::LARGE_PREFIX_LEN + TEST_MAX_EVIDENCE_LEN
        );
        assert!(backend_capacity(&eat) > backend_capacity(&quote));

        // Discovery query, unsupported pair, and malformed body all answer
        // inline and must not reserve the large buffer.
        for req in [
            get_attestation_req(0, 0),
            get_attestation_req(EvidenceFormat::PcrQuote as u32, AsymAlgo::Mldsa87 as u32),
            get_attestation_req(0xDEAD_BEEF, AsymAlgo::EccP384 as u32),
            vec![
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::GetAttestation as u8,
            ],
        ] {
            assert_eq!(backend_capacity(&req), 0);
        }
    }

    #[test]
    fn get_attestation_query_returns_supported_format_bitmap() {
        let cmds = TestCommands::new(0);
        let (response, inline, _) = dispatch(&cmds, &get_attestation_req(0, 0), 64, 0);

        assert_inline(response, 2 + GA_PREFIX + 4);
        assert_eq!(inline[1], CaliptraVdmCommand::GetAttestation as u8);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        // Echoed format is the query sentinel, and the bitmap is the payload.
        assert_eq!(u32::from_le_bytes(inline[3..7].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(inline[7..11].try_into().unwrap()), 4);
        assert_eq!(
            u32::from_le_bytes(inline[11..15].try_into().unwrap()),
            EvidenceFormat::OcpEat.bit() | EvidenceFormat::PcrQuote.bit()
        );
    }

    #[test]
    fn get_attestation_uses_inline_response_when_it_fits() {
        let cmds = TestCommands::with_evidence(0, 12);
        let req = get_attestation_req(EvidenceFormat::PcrQuote as u32, AsymAlgo::EccP384 as u32);
        let (response, inline, _) = dispatch(&cmds, &req, 64, 64);

        assert_inline(response, 2 + GA_PREFIX + 12);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            u32::from_le_bytes(inline[3..7].try_into().unwrap()),
            EvidenceFormat::PcrQuote as u32
        );
        assert_eq!(u32::from_le_bytes(inline[7..11].try_into().unwrap()), 12);
        assert_eq!(inline[11], 0xA0);
    }

    #[test]
    fn get_attestation_uses_large_response_when_inline_is_too_small() {
        let cmds = TestCommands::with_evidence(0, 64);
        let req = get_attestation_req(EvidenceFormat::PcrQuote as u32, AsymAlgo::EccP384 as u32);
        let (response, _, large) = dispatch(&cmds, &req, 16, 256);

        assert_large(response, commands::get_attestation::LARGE_PREFIX_LEN + 64);
        assert_eq!(large[0], CALIPTRA_VDM_COMMAND_VERSION);
        assert_eq!(large[1], CaliptraVdmCommand::GetAttestation as u8);
        assert_eq!(large[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            u32::from_le_bytes(large[3..7].try_into().unwrap()),
            EvidenceFormat::PcrQuote as u32
        );
        assert_eq!(u32::from_le_bytes(large[7..11].try_into().unwrap()), 64);
        assert_eq!(large[commands::get_attestation::LARGE_PREFIX_LEN], 0xA0);
    }

    /// A format/algorithm pair the build cannot serve is refused before any
    /// evidence generation is attempted, and is distinguishable from a
    /// malformed request.
    #[test]
    fn get_attestation_rejects_unsupported_and_malformed_requests() {
        let cmds = TestCommands::with_evidence(0, 12);

        let cases = [
            (
                get_attestation_req(EvidenceFormat::PcrQuote as u32, AsymAlgo::Mldsa87 as u32),
                CaliptraCompletionCode::UnsupportedOperation,
            ),
            (
                get_attestation_req(0x99, AsymAlgo::EccP384 as u32),
                CaliptraCompletionCode::InvalidParameter,
            ),
            (
                get_attestation_req(EvidenceFormat::OcpEat as u32, 0x99),
                CaliptraCompletionCode::InvalidParameter,
            ),
            (
                get_attestation_req_for(
                    EvidenceFormat::OcpEat as u32,
                    AsymAlgo::EccP384 as u32,
                    0x99,
                ),
                CaliptraCompletionCode::InvalidParameter,
            ),
            (
                vec![
                    CALIPTRA_VDM_COMMAND_VERSION,
                    CaliptraVdmCommand::GetAttestation as u8,
                ],
                CaliptraCompletionCode::InvalidPayloadSize,
            ),
        ];

        for (req, expected) in cases {
            let (response, inline, _) = dispatch(&cmds, &req, 64, 0);
            assert_inline(response, 3);
            assert_eq!(inline[2], expected as u8, "unexpected code for {req:02X?}");
        }
    }

    #[test]
    fn bad_command_version_returns_vdm_completion() {
        let cmds = TestCommands::new(0);
        let (response, inline, _) = dispatch(
            &cmds,
            &[0x7F, CaliptraVdmCommand::RequestDebugUnlock as u8],
            32,
            0,
        );

        assert_inline(response, 3);
        assert_eq!(
            &inline[..3],
            &[
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::RequestDebugUnlock as u8,
                CaliptraCompletionCode::InvalidCommandVersion as u8,
            ]
        );
    }

    #[cfg(feature = "attested-csr")]
    #[test]
    fn invalid_payload_length_returns_vdm_completion() {
        let cmds = TestCommands::new(0);
        let (response, inline, _) = dispatch(
            &cmds,
            &[
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::ExportAttestedCsr as u8,
                0,
            ],
            32,
            64,
        );

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
    }

    #[test]
    fn unsupported_command_returns_vdm_completion() {
        let cmds = TestCommands::new(0);
        for command in [0x02, 0x7E] {
            assert!(CaliptraVdmCommand::try_from(command).is_err());
            let (response, inline, _) =
                dispatch(&cmds, &[CALIPTRA_VDM_COMMAND_VERSION, command], 32, 0);

            assert_inline(response, 3);
            assert_eq!(
                &inline[..3],
                &[
                    CALIPTRA_VDM_COMMAND_VERSION,
                    command,
                    CaliptraCompletionCode::UnsupportedOperation as u8,
                ]
            );
        }
    }

    #[cfg(not(feature = "device-ownership-transfer"))]
    #[test]
    fn device_ownership_transfer_is_unsupported_when_disabled() {
        let cmds = TestCommands::new(0);
        let (response, inline, _) = dispatch(
            &cmds,
            &[
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
            ],
            16,
            0,
        );

        assert_inline(response, 3);
        assert_eq!(
            inline[2],
            CaliptraCompletionCode::UnsupportedOperation as u8
        );
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn direct_dot_enable_is_rejected() {
        use caliptra_mcu_mbox_common::messages::CommandId;

        let cmds = TestCommands::new(0);
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_ENABLE.0.to_le_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert_eq!(cmds.dot_enable_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn authorized_dot_enable_dispatches_through_dot_family() {
        use caliptra_mcu_mbox_common::messages::CommandId;

        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let signed_payload = CommandId::MC_DOT_ENABLE.0.to_le_bytes();
        let sig = test_signature(
            DEVICE_OWNERSHIP_TRANSFER_CMD_ID,
            &signed_payload,
            &TEST_AUTH_CHALLENGE,
        );
        let request =
            authorized_req_with_sig(DEVICE_OWNERSHIP_TRANSFER_CMD_ID, &signed_payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.dot_enable_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::DotEnable)
        );
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn direct_dot_lock_is_rejected() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotLockPayload};
        use zerocopy::IntoBytes;

        let cmds = TestCommands::new(0);
        let mut payload = DotLockPayload::default();
        payload.cak[0] = 1;
        payload.lak_hash[0] = 1;
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_LOCK.0.to_le_bytes());
        request.extend_from_slice(payload.as_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert_eq!(cmds.dot_lock_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn authorized_dot_lock_dispatches_through_dot_family() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotLockPayload};

        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let request_payload = DotLockPayload {
            cak: [0xA5; 48],
            lak_hash: [0x5A; 48],
        };
        let mut signed_payload = CommandId::MC_DOT_LOCK.0.to_le_bytes().to_vec();
        signed_payload.extend_from_slice(request_payload.as_bytes());
        let sig = test_signature(
            DEVICE_OWNERSHIP_TRANSFER_CMD_ID,
            &signed_payload,
            &TEST_AUTH_CHALLENGE,
        );
        let request =
            authorized_req_with_sig(DEVICE_OWNERSHIP_TRANSFER_CMD_ID, &signed_payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.dot_lock_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::DotLock {
                cak: request_payload.cak,
                lak_hash: request_payload.lak_hash,
            })
        );
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn direct_dot_disable_is_rejected() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotDisablePayload};
        use zerocopy::IntoBytes;

        let cmds = TestCommands::new(0);
        let mut payload = DotDisablePayload::default();
        payload.lak_hash[0] = 1;
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_DISABLE.0.to_le_bytes());
        request.extend_from_slice(payload.as_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert_eq!(cmds.dot_disable_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn authorized_dot_disable_dispatches_through_dot_family() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotDisablePayload};

        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let request_payload = DotDisablePayload {
            lak_hash: [0x5A; 48],
        };
        let mut signed_payload = CommandId::MC_DOT_DISABLE.0.to_le_bytes().to_vec();
        signed_payload.extend_from_slice(request_payload.as_bytes());
        let sig = test_signature(
            DEVICE_OWNERSHIP_TRANSFER_CMD_ID,
            &signed_payload,
            &TEST_AUTH_CHALLENGE,
        );
        let request =
            authorized_req_with_sig(DEVICE_OWNERSHIP_TRANSFER_CMD_ID, &signed_payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.dot_disable_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::DotDisable {
                lak_hash: request_payload.lak_hash,
            })
        );
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn direct_dot_rotate_is_rejected() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotRotatePayload};

        let cmds = TestCommands::new(0);
        let payload = DotRotatePayload {
            min_fuse_count: 2,
            cak: [0xA5; 48],
            lak_hash: [0x5A; 48],
        };
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_ROTATE.0.to_le_bytes());
        request.extend_from_slice(payload.as_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert_eq!(cmds.dot_rotate_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn authorized_dot_rotate_dispatches_through_dot_family() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotRotatePayload};

        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let request_payload = DotRotatePayload {
            min_fuse_count: 2,
            cak: [0xA5; 48],
            lak_hash: [0x5A; 48],
        };
        let mut signed_payload = CommandId::MC_DOT_ROTATE.0.to_le_bytes().to_vec();
        signed_payload.extend_from_slice(request_payload.as_bytes());
        let sig = test_signature(
            DEVICE_OWNERSHIP_TRANSFER_CMD_ID,
            &signed_payload,
            &TEST_AUTH_CHALLENGE,
        );
        let request =
            authorized_req_with_sig(DEVICE_OWNERSHIP_TRANSFER_CMD_ID, &signed_payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.dot_rotate_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::DotRotate {
                min_fuse_count: request_payload.min_fuse_count,
                cak: request_payload.cak,
                lak_hash: request_payload.lak_hash,
            })
        );
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn dot_unlock_challenge_dispatches_through_device_ownership_transfer() {
        use caliptra_mcu_mbox_common::messages::{CommandId, AUTH_CMD_NONCE_LEN};

        let cmds = TestCommands::new(0);
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_UNLOCK_CHALLENGE.0.to_le_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 64, 0);

        assert_inline(response, 3 + AUTH_CMD_NONCE_LEN);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            &inline[3..3 + AUTH_CMD_NONCE_LEN],
            &[0xA5; AUTH_CMD_NONCE_LEN]
        );
        assert_eq!(cmds.dot_challenge_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn dot_unlock_dispatches_through_device_ownership_transfer() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotUnlockPayload};
        use zerocopy::IntoBytes;

        let cmds = TestCommands::new(0);
        let mut payload = DotUnlockPayload::default();
        payload.lak_ecc_pub_x[0] = 1;
        payload.lak_mldsa_pub[0] = 1;
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_UNLOCK.0.to_le_bytes());
        request.extend_from_slice(payload.as_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.dot_unlock_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn dot_status_dispatches_through_device_ownership_transfer() {
        use caliptra_mcu_mbox_common::messages::CommandId;

        let cmds = TestCommands::new(0);
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_STATUS.0.to_le_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);

        assert_inline(response, 7);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(&inline[3..7], &[1, 1, 3, 0]);
        assert_eq!(cmds.dot_status_calls.load(Ordering::Relaxed), 1);

        request.push(0);
        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
        assert_eq!(cmds.dot_status_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn dot_recovery_dispatches_through_device_ownership_transfer() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DOT_BLOB_SIZE};

        let cmds = TestCommands::new(0);
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_RECOVERY.0.to_le_bytes());
        request.extend_from_slice(&[0x5A; DOT_BLOB_SIZE]);

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.dot_recovery_calls.load(Ordering::Relaxed), 1);

        request.pop();
        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
        assert_eq!(cmds.dot_recovery_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn dot_override_challenge_dispatches_through_device_ownership_transfer() {
        use caliptra_mcu_mbox_common::messages::{
            CommandId, DotOverrideChallengePayload, AUTH_CMD_NONCE_LEN,
        };

        let cmds = TestCommands::new(0);
        let payload = DotOverrideChallengePayload::default();
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_OVERRIDE_CHALLENGE.0.to_le_bytes());
        request.extend_from_slice(payload.as_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 64, 0);
        assert_inline(response, 3 + AUTH_CMD_NONCE_LEN);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            &inline[3..3 + AUTH_CMD_NONCE_LEN],
            &[0xC3; AUTH_CMD_NONCE_LEN]
        );
        assert_eq!(cmds.dot_override_challenge_calls.load(Ordering::Relaxed), 1);

        request.pop();
        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
        assert_eq!(cmds.dot_override_challenge_calls.load(Ordering::Relaxed), 1);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn direct_dot_get_backup_blob_is_rejected() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DOT_BLOB_SIZE};

        let cmds = TestCommands::new(0);
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_GET_DOT_BACKUP_BLOB.0.to_le_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 3 + DOT_BLOB_SIZE, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert_eq!(cmds.dot_backup_calls.load(Ordering::Relaxed), 0);
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn authorized_dot_get_backup_blob_dispatches_through_dot_family() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DOT_BLOB_SIZE};

        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let signed_payload = CommandId::MC_GET_DOT_BACKUP_BLOB.0.to_le_bytes();
        let sig = test_signature(
            DEVICE_OWNERSHIP_TRANSFER_CMD_ID,
            &signed_payload,
            &TEST_AUTH_CHALLENGE,
        );
        let request =
            authorized_req_with_sig(DEVICE_OWNERSHIP_TRANSFER_CMD_ID, &signed_payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &request, 3 + DOT_BLOB_SIZE, 0);

        assert_inline(response, 3 + DOT_BLOB_SIZE);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(&inline[3..], &[0x5A; DOT_BLOB_SIZE]);
        assert_eq!(cmds.dot_backup_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn authorization_supports_device_and_fleet_scope_in_both_modes() {
        use caliptra_mcu_mbox_common::authorization::CommandAuthority;

        let cmds = TestCommands::new(0).with_authorization();
        for mode in [CommandAuthMode::ChallengeBound, CommandAuthMode::Offline] {
            for ueid in [[0; 16], [0x42; 16]] {
                let nonce = match mode {
                    CommandAuthMode::ChallengeBound => {
                        issue_test_challenge(&cmds);
                        TEST_AUTH_CHALLENGE
                    }
                    CommandAuthMode::Offline => [0; AUTH_CMD_NONCE_LEN],
                };
                let request = authorized_request_with_context(
                    FUSE_LOCK_PARTITION_CMD_ID,
                    &0u32.to_le_bytes(),
                    AuthorizationMetadata::new(CommandAuthority::Owner, ueid),
                    nonce,
                );
                let (response, inline, _) = dispatch(&cmds, &request, 3, 0);
                assert_inline(response, 3);
                assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
                assert!(cmds.authorized_operation.lock().unwrap().take().is_some());
                assert!(cmds.challenge.lock().unwrap().is_none());

                let (response, inline, _) = dispatch(&cmds, &request, 3, 0);
                assert_inline(response, 3);
                match mode {
                    CommandAuthMode::ChallengeBound => {
                        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
                        assert!(cmds.authorized_operation.lock().unwrap().is_none());
                    }
                    CommandAuthMode::Offline => {
                        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
                        assert!(cmds.authorized_operation.lock().unwrap().is_some());
                    }
                }
            }
        }
    }

    #[test]
    fn authorization_rejects_forbidden_authority_target_and_version() {
        use caliptra_mcu_mbox_common::authorization::CommandAuthority;
        use zerocopy::little_endian::U32;

        let mut wrong_version = AuthorizationMetadata::default();
        wrong_version.version = U32::new(0);
        let mut unknown_authority = AuthorizationMetadata::default();
        unknown_authority.authority = U32::new(0);
        let cases = [
            AuthorizationMetadata::new(CommandAuthority::VendorOwner, [0; 16]),
            AuthorizationMetadata::new(CommandAuthority::Owner, [0x43; 16]),
            wrong_version,
            unknown_authority,
        ];
        for metadata in cases {
            let cmds = TestCommands::new(0);
            let request = authorized_request_with_context(
                FUSE_LOCK_PARTITION_CMD_ID,
                &0u32.to_le_bytes(),
                metadata,
                TEST_AUTH_CHALLENGE,
            );
            let (response, inline, _) = dispatch(&cmds, &request, 3, 0);
            assert_inline(response, 3);
            assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
            assert!(cmds.authorized_operation.lock().unwrap().is_none());
        }
    }

    #[test]
    fn authorization_rejects_legacy_trailers_and_nonzero_signature_padding() {
        let payload = 0u32.to_le_bytes();
        let mut request = authorized_request_with_context(
            FUSE_LOCK_PARTITION_CMD_ID,
            &payload,
            AuthorizationMetadata::default(),
            TEST_AUTH_CHALLENGE,
        );
        *request.last_mut().unwrap() = 1;
        let cmds = TestCommands::new(0);
        let (response, inline, _) = dispatch(&cmds, &request, 3, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert!(cmds.authorized_operation.lock().unwrap().is_none());

        let metadata_offset = 2 + core::mem::size_of::<u32>() + payload.len();
        request.drain(
            metadata_offset..metadata_offset + core::mem::size_of::<AuthorizationMetadata>(),
        );
        let (response, inline, _) = dispatch(&cmds, &request, 3, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
        assert!(cmds.authorized_operation.lock().unwrap().is_none());
    }

    #[test]
    fn zero_rng_challenge_is_rejected_without_replacing_live_challenge() {
        let mut cmds = TestCommands::new(0);
        cmds.generated_nonce = [0; AUTH_CMD_NONCE_LEN];
        cmds.set_challenge(TEST_AUTH_CHALLENGE);
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::AuthorizedCommand as u8,
        ];
        request.extend_from_slice(&GET_AUTH_CHALLENGE_CMD_ID.to_le_bytes());
        let (response, inline, _) = dispatch(&cmds, &request, 51, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::OperationFailed as u8);
        assert_eq!(*cmds.challenge.lock().unwrap(), Some(TEST_AUTH_CHALLENGE));
    }

    #[test]
    fn offline_requests_preserve_live_challenges_and_signed_mode() {
        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let payload = 0u32.to_le_bytes();
        let offline = authorized_request_with_context(
            FUSE_LOCK_PARTITION_CMD_ID,
            &payload,
            AuthorizationMetadata::default(),
            [0; AUTH_CMD_NONCE_LEN],
        );
        let (response, inline, _) = dispatch(&cmds, &offline, 3, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert!(cmds.authorized_operation.lock().unwrap().take().is_some());
        assert_eq!(*cmds.challenge.lock().unwrap(), Some(TEST_AUTH_CHALLENGE));

        let bound = authorized_request_with_context(
            FUSE_LOCK_PARTITION_CMD_ID,
            &payload,
            AuthorizationMetadata::default(),
            TEST_AUTH_CHALLENGE,
        );
        let mut tampered = bound.clone();
        let nonce_offset = VDM_HEADER_LEN
            + core::mem::size_of::<u32>()
            + payload.len()
            + core::mem::size_of::<AuthorizationMetadata>();
        tampered[nonce_offset..nonce_offset + AUTH_CMD_NONCE_LEN].fill(0);
        let (response, inline, _) = dispatch(&cmds, &tampered, 3, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert!(cmds.authorized_operation.lock().unwrap().is_none());
        assert_eq!(*cmds.challenge.lock().unwrap(), Some(TEST_AUTH_CHALLENGE));

        let (response, inline, _) = dispatch(&cmds, &bound, 3, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert!(cmds.authorized_operation.lock().unwrap().take().is_some());
        assert!(cmds.challenge.lock().unwrap().is_none());

        let (response, inline, _) = dispatch(&cmds, &bound, 3, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert!(cmds.authorized_operation.lock().unwrap().is_none());
    }

    #[test]
    fn fe_prog_accepts_unaligned_wire_payload() {
        let cmds = TestCommands::new(0);
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::AuthorizedCommand as u8,
        ];
        req.extend_from_slice(&FE_PROG_CMD_ID.to_le_bytes());
        req.extend_from_slice(&0u32.to_le_bytes());
        req.extend_from_slice(AuthorizationMetadata::default().as_bytes());
        req.extend_from_slice(&TEST_AUTH_CHALLENGE);
        req.extend_from_slice(&[0u8; 48]);
        req.extend_from_slice(&[0u8; 48]);
        req.extend_from_slice(&[0u8; 2592]);
        req.extend_from_slice(HybridSignature::default().as_bytes());

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
    }

    #[test]
    fn auth_set_cert_chain_enforces_per_slot_authority_and_dispatches() {
        use caliptra_mcu_mbox_common::authorization::CommandAuthority;
        use caliptra_mcu_mbox_common::messages::AuthSetCertChainPayload;

        let cmds = TestCommands::new(0).with_authorization();
        let expected_sha384 = [0xAB; 48];

        // Vendor (slot 0) accepts both VendorOwner and Owner.
        let vendor_payload = AuthSetCertChainPayload {
            pki_entity_slot: PkiEntitySlot::Vendor as u32,
            algorithm: AsymAlgo::EccP384 as u32,
            total_size: 1024,
            expected_sha384,
        };
        for authority in [CommandAuthority::VendorOwner, CommandAuthority::Owner] {
            issue_test_challenge(&cmds);
            let vendor_ok_req = authorized_request_with_context(
                AUTH_SET_CERT_CHAIN_CMD_ID,
                vendor_payload.as_bytes(),
                AuthorizationMetadata::new(authority, [0x42; 16]),
                TEST_AUTH_CHALLENGE,
            );
            let (response, inline, _) = dispatch(&cmds, &vendor_ok_req, 16, 0);
            assert_inline(response, 3);
            assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
            assert_eq!(
                cmds.authorized_operation.lock().unwrap().take(),
                Some(AuthorizedOperation::AuthSetCertChain {
                    entity: PkiEntitySlot::Vendor,
                    algorithm: AsymAlgo::EccP384,
                    total_size: 1024,
                    expected_sha384,
                })
            );
        }

        // Owner (slot 1) accepts Owner and rejects VendorOwner.
        let owner_payload = AuthSetCertChainPayload {
            pki_entity_slot: PkiEntitySlot::Owner as u32,
            algorithm: AsymAlgo::Mldsa87 as u32,
            total_size: 2048,
            expected_sha384,
        };
        let owner_vendor_req = authorized_request_with_context(
            AUTH_SET_CERT_CHAIN_CMD_ID,
            owner_payload.as_bytes(),
            AuthorizationMetadata::new(CommandAuthority::VendorOwner, [0x42; 16]),
            [0; AUTH_CMD_NONCE_LEN],
        );
        let (response, inline, _) = dispatch(&cmds, &owner_vendor_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert!(cmds.authorized_operation.lock().unwrap().is_none());

        let owner_req = authorized_request_with_context(
            AUTH_SET_CERT_CHAIN_CMD_ID,
            owner_payload.as_bytes(),
            AuthorizationMetadata::new(CommandAuthority::Owner, [0x42; 16]),
            [0; AUTH_CMD_NONCE_LEN],
        );
        let (response, inline, _) = dispatch(&cmds, &owner_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::AuthSetCertChain {
                entity: PkiEntitySlot::Owner,
                algorithm: AsymAlgo::Mldsa87,
                total_size: 2048,
                expected_sha384,
            })
        );

        // Tenant (slot 2) has no authority and rejects both VendorOwner and Owner.
        let tenant_payload = AuthSetCertChainPayload {
            pki_entity_slot: PkiEntitySlot::Tenant as u32,
            algorithm: AsymAlgo::Mldsa87 as u32,
            total_size: 2048,
            expected_sha384,
        };
        for authority in [CommandAuthority::VendorOwner, CommandAuthority::Owner] {
            let tenant_req = authorized_request_with_context(
                AUTH_SET_CERT_CHAIN_CMD_ID,
                tenant_payload.as_bytes(),
                AuthorizationMetadata::new(authority, [0x42; 16]),
                [0; AUTH_CMD_NONCE_LEN],
            );
            let (response, inline, _) = dispatch(&cmds, &tenant_req, 16, 0);
            assert_inline(response, 3);
            assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
            assert!(cmds.authorized_operation.lock().unwrap().is_none());
        }

        // Out-of-range algorithm returns InvalidParameter.
        let bad_algo = AuthSetCertChainPayload {
            pki_entity_slot: PkiEntitySlot::Owner as u32,
            algorithm: 99,
            total_size: 1024,
            expected_sha384,
        };
        let bad_req = authorized_request_with_context(
            AUTH_SET_CERT_CHAIN_CMD_ID,
            bad_algo.as_bytes(),
            AuthorizationMetadata::new(CommandAuthority::Owner, [0x42; 16]),
            [0; AUTH_CMD_NONCE_LEN],
        );
        let (response, inline, _) = dispatch(&cmds, &bad_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidParameter as u8);
        assert!(cmds.authorized_operation.lock().unwrap().is_none());
    }

    #[cfg(feature = "attested-csr")]
    #[test]
    fn export_attested_csr_uses_inline_response_when_it_fits() {
        let cmds = TestCommands::new(12);
        let req = export_attested_csr_req();
        let (response, inline, _) = dispatch(&cmds, &req, 64, 64);

        assert_inline(response, 2 + 1 + 4 + 12);
        assert_eq!(inline[0], CALIPTRA_VDM_COMMAND_VERSION);
        assert_eq!(inline[1], CaliptraVdmCommand::ExportAttestedCsr as u8);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(u32::from_le_bytes(inline[3..7].try_into().unwrap()), 12);
        assert_eq!(&inline[7..19], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    }

    #[cfg(feature = "attested-csr")]
    #[test]
    fn export_attested_csr_allows_empty_inline_csr() {
        let cmds = TestCommands::new(0);
        let req = export_attested_csr_req();
        let (response, inline, _) = dispatch(&cmds, &req, 2 + 1 + 4, 0);

        assert_inline(response, 2 + 1 + 4);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(u32::from_le_bytes(inline[3..7].try_into().unwrap()), 0);
    }

    #[cfg(feature = "attested-csr")]
    #[test]
    fn export_attested_csr_uses_large_response_when_inline_is_too_small() {
        let cmds = TestCommands::new(12);
        let req = export_attested_csr_req();
        let (response, _inline, large) = dispatch(&cmds, &req, 10, 64);

        assert_large(response, 2 + 1 + 4 + 12);
        assert_eq!(large[0], CALIPTRA_VDM_COMMAND_VERSION);
        assert_eq!(large[1], CaliptraVdmCommand::ExportAttestedCsr as u8);
        assert_eq!(large[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(u32::from_le_bytes(large[3..7].try_into().unwrap()), 12);
        assert_eq!(&large[7..19], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    }

    #[cfg(feature = "attested-csr")]
    #[test]
    fn export_attested_csr_discovery_key_id_zero_ecc384() {
        let cmds = TestCommands::new(16);
        let nonce = [0x42u8; 32];
        let req = export_attested_csr_req_with(0, 1, &nonce);
        let (response, inline, _) = dispatch(&cmds, &req, 64, 64);

        assert_inline(response, 2 + 1 + 4 + 16);
        assert_eq!(inline[0], CALIPTRA_VDM_COMMAND_VERSION);
        assert_eq!(inline[1], CaliptraVdmCommand::ExportAttestedCsr as u8);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(u32::from_le_bytes(inline[3..7].try_into().unwrap()), 16);

        let args = cmds.last_attested_csr_args.lock().unwrap().take().unwrap();
        assert_eq!(args.device_key_id, 0);
        assert_eq!(args.algorithm, 1);
        assert_eq!(args.nonce, nonce);
    }

    #[test]
    #[cfg(feature = "attested-csr")]
    fn export_attested_csr_discovery_key_id_zero_mldsa87() {
        // A realistic ML-DSA-87 discovery response produces a 4,627-byte signature
        // alone, which with COSE headers and inventory claims totals ~4,800 bytes.
        const REALISTIC_MLDSA_DISCOVERY_LEN: usize = 4800;
        let cmds = TestCommands::new(REALISTIC_MLDSA_DISCOVERY_LEN);
        let nonce = [0x77u8; 32];
        let req = export_attested_csr_req_with(0, 2, &nonce);
        let (response, _inline, large) = dispatch(
            &cmds,
            &req,
            64,
            LARGE_PAYLOAD_HEADER_LEN + MAX_LARGE_COMMAND_DATA_LEN,
        );

        assert_large(response, 2 + 1 + 4 + REALISTIC_MLDSA_DISCOVERY_LEN);
        assert_eq!(large[0], CALIPTRA_VDM_COMMAND_VERSION);
        assert_eq!(large[1], CaliptraVdmCommand::ExportAttestedCsr as u8);
        assert_eq!(large[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            u32::from_le_bytes(large[3..7].try_into().unwrap()),
            REALISTIC_MLDSA_DISCOVERY_LEN as u32
        );

        let args = cmds.last_attested_csr_args.lock().unwrap().take().unwrap();
        assert_eq!(args.device_key_id, 0);
        assert_eq!(args.algorithm, 2);
        assert_eq!(args.nonce, nonce);
    }

    #[test]
    #[cfg(feature = "attested-csr")]
    fn export_attested_csr_mldsa87_large_csr() {
        const REALISTIC_MLDSA_CSR_LEN: usize = 12_200;
        let cmds = TestCommands::new(REALISTIC_MLDSA_CSR_LEN);
        let nonce = [0x88u8; 32];
        let req = export_attested_csr_req_with(1, 2, &nonce);
        let (response, _inline, large) = dispatch(
            &cmds,
            &req,
            64,
            LARGE_PAYLOAD_HEADER_LEN + MAX_LARGE_COMMAND_DATA_LEN,
        );

        assert_large(response, 2 + 1 + 4 + REALISTIC_MLDSA_CSR_LEN);
        assert_eq!(large[0], CALIPTRA_VDM_COMMAND_VERSION);
        assert_eq!(large[1], CaliptraVdmCommand::ExportAttestedCsr as u8);
        assert_eq!(large[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            u32::from_le_bytes(large[3..7].try_into().unwrap()),
            REALISTIC_MLDSA_CSR_LEN as u32
        );

        let args = cmds.last_attested_csr_args.lock().unwrap().take().unwrap();
        assert_eq!(args.device_key_id, 1);
        assert_eq!(args.algorithm, 2);
        assert_eq!(args.nonce, nonce);
    }

    #[test]
    #[cfg(not(feature = "attested-csr"))]
    fn export_attested_csr_unsupported_without_feature() {
        let cmds = TestCommands::new(16);
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::ExportAttestedCsr as u8,
        ];
        req.extend_from_slice(&1u32.to_le_bytes());
        req.extend_from_slice(&1u32.to_le_bytes());
        req.extend_from_slice(&[0x5A; 32]);

        assert_eq!(backend_capacity(&req), 0);

        let (response, inline, _) = dispatch(&cmds, &req, 64, 0);
        assert_inline(response, 3);
        assert_eq!(inline[1], CaliptraVdmCommand::ExportAttestedCsr as u8);
        assert_eq!(
            inline[2],
            CaliptraCompletionCode::UnsupportedOperation as u8
        );
        assert!(cmds.last_attested_csr_args.lock().unwrap().is_none());
    }

    #[test]
    fn request_debug_unlock_returns_unique_device_id_and_challenge() {
        let cmds = TestCommands::new(0);
        let req = [
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::RequestDebugUnlock as u8,
            7,
        ];
        let (response, inline, _) = dispatch(&cmds, &req, 128, 0);

        assert_inline(
            response,
            2 + 1 + DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE + DEBUG_UNLOCK_CHALLENGE_SIZE,
        );
        assert_eq!(inline[0], CALIPTRA_VDM_COMMAND_VERSION);
        assert_eq!(inline[1], CaliptraVdmCommand::RequestDebugUnlock as u8);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            &inline[3..3 + DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE],
            &[0x11; DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE]
        );
        assert_eq!(
            &inline[3 + DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE
                ..3 + DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE + DEBUG_UNLOCK_CHALLENGE_SIZE],
            &[0x22; DEBUG_UNLOCK_CHALLENGE_SIZE]
        );
    }

    #[cfg(feature = "device-ownership-transfer")]
    #[test]
    fn dot_override_dispatches_through_device_ownership_transfer() {
        use caliptra_mcu_mbox_common::messages::{CommandId, DotOverridePayload};

        let cmds = TestCommands::new(0);
        let payload = DotOverridePayload::default();
        let mut request = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::DeviceOwnershipTransfer as u8,
        ];
        request.extend_from_slice(&CommandId::MC_DOT_OVERRIDE.0.to_le_bytes());
        request.extend_from_slice(payload.as_bytes());

        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.dot_override_calls.load(Ordering::Relaxed), 1);

        request.pop();
        let (response, inline, _) = dispatch(&cmds, &request, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
        assert_eq!(cmds.dot_override_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn request_debug_unlock_rejects_trailing_payload() {
        let cmds = TestCommands::new(0);
        let req = [
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::RequestDebugUnlock as u8,
            7,
            0xaa,
        ];
        let (response, inline, _) = dispatch(&cmds, &req, 128, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
    }

    #[test]
    fn authorized_fuse_commands_parse_golden_packets() {
        let cases = [
            (
                PROVISION_VENDOR_PK_HASH_CMD_ID,
                {
                    let mut payload = vec![];
                    payload.extend_from_slice(&2u32.to_le_bytes());
                    payload.extend_from_slice(&[0x5A; 48]);
                    payload
                },
                AuthorizedOperation::ProvisionVendorPkHash {
                    slot: 2,
                    hash: [0x5A; 48],
                },
            ),
            (
                PROVISION_OWNER_PK_HASH_CMD_ID,
                vec![0xC3; 48],
                AuthorizedOperation::ProvisionOwnerPkHash { hash: [0xC3; 48] },
            ),
            (
                INCREASE_MIN_SVN_CMD_ID,
                {
                    let mut payload = vec![];
                    payload.extend_from_slice(&0u32.to_le_bytes());
                    payload.extend_from_slice(&1u32.to_le_bytes());
                    payload.extend_from_slice(&17u32.to_le_bytes());
                    payload
                },
                AuthorizedOperation::IncreaseMinSvn {
                    flags: 0,
                    target: 1,
                    svn: 17,
                },
            ),
            (
                REVOKE_VENDOR_PUB_KEY_CMD_ID,
                {
                    let mut payload = vec![];
                    payload.extend_from_slice(&0u32.to_le_bytes());
                    payload.extend_from_slice(&3u32.to_le_bytes());
                    payload.extend_from_slice(&2u32.to_le_bytes());
                    payload.extend_from_slice(&7u32.to_le_bytes());
                    payload
                },
                AuthorizedOperation::RevokeVendorPubKey {
                    reserved: 0,
                    slot: 3,
                    key_type: 2,
                    key_index: 7,
                },
            ),
            (
                REVOKE_VENDOR_PK_HASH_CMD_ID,
                {
                    let mut payload = vec![];
                    payload.extend_from_slice(&0u32.to_le_bytes());
                    payload.extend_from_slice(&4u32.to_le_bytes());
                    payload
                },
                AuthorizedOperation::RevokeVendorPkHash {
                    reserved: 0,
                    slot: 4,
                },
            ),
            (
                FUSE_LOCK_PARTITION_CMD_ID,
                0x0Eu32.to_le_bytes().to_vec(),
                AuthorizedOperation::FuseLockPartition { partition: 0x0E },
            ),
            (
                LC_TRANSITION_CMD_ID,
                {
                    let mut payload = 17u32.to_le_bytes().to_vec();
                    payload.extend_from_slice(&[0x5A; 16]);
                    payload
                },
                AuthorizedOperation::LcTransition {
                    target: 17,
                    token: [0x5A; 16],
                },
            ),
        ];

        for (sub_cmd, payload, expected) in cases {
            let cmds = TestCommands::new(0).with_authorization();
            issue_test_challenge(&cmds);
            let sig = test_signature(sub_cmd, &payload, &TEST_AUTH_CHALLENGE);
            let req = authorized_req_with_sig(sub_cmd, &payload, &sig);
            assert_eq!(&req[2..6], &sub_cmd.to_le_bytes());
            assert_eq!(&req[6..6 + payload.len()], payload.as_slice());

            let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
            assert_inline(response, 3);
            assert_eq!(
                &inline[..3],
                &[
                    CALIPTRA_VDM_COMMAND_VERSION,
                    CaliptraVdmCommand::AuthorizedCommand as u8,
                    CaliptraCompletionCode::Success as u8,
                ]
            );
            assert_eq!(
                cmds.authorized_operation.lock().unwrap().take(),
                Some(expected)
            );
        }
    }

    #[test]
    fn retired_zeroization_command_is_rejected_by_shared_dispatch_and_spdm() {
        use caliptra_mcu_common_commands::command::{execute_authorized, CommandPolicy};

        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let command_id = 0x4D5A_524D;
        let payload = [0x5A; 16];
        let signature = test_signature(command_id, &payload, &TEST_AUTH_CHALLENGE);
        let req = authorized_req_with_sig(command_id, &payload, &signature);
        let mut output = [0xCC; 8];

        assert_eq!(
            block_on(execute_authorized(
                &cmds,
                &cmds,
                &TestAlloc,
                &req[VDM_HEADER_LEN..],
                &mut output,
                CommandPolicy::MCI,
            )),
            Err(CommonCompletionCode::InvalidParameter)
        );
        assert_eq!(output, [0xCC; 8]);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(
            &inline[..3],
            &[
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::AuthorizedCommand as u8,
                CaliptraCompletionCode::InvalidParameter as u8,
            ]
        );
        assert_eq!(*cmds.challenge.lock().unwrap(), Some(TEST_AUTH_CHALLENGE));
        assert_eq!(*cmds.authorized_operation.lock().unwrap(), None);
    }

    #[test]
    fn authorized_commands_reject_missing_truncated_and_oversized_signatures() {
        let payloads = [
            (PROVISION_VENDOR_PK_HASH_CMD_ID, vec![0u8; 52]),
            (PROVISION_OWNER_PK_HASH_CMD_ID, vec![0u8; 48]),
            (INCREASE_MIN_SVN_CMD_ID, vec![0u8; 12]),
            (REVOKE_VENDOR_PUB_KEY_CMD_ID, vec![0u8; 16]),
            (REVOKE_VENDOR_PK_HASH_CMD_ID, vec![0u8; 8]),
            (FUSE_LOCK_PARTITION_CMD_ID, vec![0u8; 4]),
            (LC_TRANSITION_CMD_ID, vec![0u8; 20]),
            #[cfg(feature = "device-ownership-transfer")]
            (
                DEVICE_OWNERSHIP_TRANSFER_CMD_ID,
                DOT_ENABLE_CMD_ID.to_le_bytes().to_vec(),
            ),
            #[cfg(feature = "device-ownership-transfer")]
            (DEVICE_OWNERSHIP_TRANSFER_CMD_ID, {
                let mut payload = DOT_LOCK_CMD_ID.to_le_bytes().to_vec();
                payload.resize(
                    4 + core::mem::size_of::<caliptra_mcu_mbox_common::messages::DotLockPayload>(),
                    0,
                );
                payload
            }),
            #[cfg(feature = "device-ownership-transfer")]
            (DEVICE_OWNERSHIP_TRANSFER_CMD_ID, {
                let mut payload = DOT_DISABLE_CMD_ID.to_le_bytes().to_vec();
                payload.resize(
                    4 + core::mem::size_of::<caliptra_mcu_mbox_common::messages::DotDisablePayload>(
                    ),
                    0,
                );
                payload
            }),
            #[cfg(feature = "device-ownership-transfer")]
            (DEVICE_OWNERSHIP_TRANSFER_CMD_ID, {
                let mut payload = DOT_ROTATE_CMD_ID.to_le_bytes().to_vec();
                payload.resize(
                    4 + core::mem::size_of::<caliptra_mcu_mbox_common::messages::DotRotatePayload>(
                    ),
                    0,
                );
                payload
            }),
            #[cfg(feature = "device-ownership-transfer")]
            (
                DEVICE_OWNERSHIP_TRANSFER_CMD_ID,
                GET_DOT_BACKUP_BLOB_CMD_ID.to_le_bytes().to_vec(),
            ),
        ];

        for (sub_cmd, payload) in payloads {
            let cmds = TestCommands::new(0);
            let mut missing = vec![
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::AuthorizedCommand as u8,
            ];
            missing.extend_from_slice(&sub_cmd.to_le_bytes());
            missing.extend_from_slice(&payload);
            for req in [
                missing,
                {
                    let mut req = authorized_req(sub_cmd, &payload);
                    req.pop();
                    req
                },
                {
                    let mut req = authorized_req(sub_cmd, &payload);
                    req.push(0xA5);
                    req
                },
            ] {
                let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
                assert_inline(response, 3);
                assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
            }
        }
    }

    #[test]
    fn authorized_command_rejects_bad_signature_and_consumes_challenge() {
        let cmds = TestCommands::new(0).with_authorization();
        let payload = [0u8; 12];
        issue_test_challenge(&cmds);
        let bad_req = authorized_req(INCREASE_MIN_SVN_CMD_ID, &payload);

        let (response, inline, _) = dispatch(&cmds, &bad_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);

        // This signature is valid for the original challenge, but verification
        // must fail because the bad attempt already consumed that challenge.
        let sig = test_signature(INCREASE_MIN_SVN_CMD_ID, &payload, &TEST_AUTH_CHALLENGE);
        let valid_req = authorized_req_with_sig(INCREASE_MIN_SVN_CMD_ID, &payload, &sig);
        let (response, inline, _) = dispatch(&cmds, &valid_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);

        // The same signed preimage succeeds after obtaining a fresh challenge.
        issue_test_challenge(&cmds);
        let (response, inline, _) = dispatch(&cmds, &valid_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
    }

    #[test]
    fn increase_min_svn_rejects_reserved_owner_target() {
        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let mut payload = vec![];
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(
            &(caliptra_mcu_mbox_common::messages::SvnTarget::OwnerSocManifest as u32).to_le_bytes(),
        );
        payload.extend_from_slice(&17u32.to_le_bytes());
        let sig = test_signature(INCREASE_MIN_SVN_CMD_ID, &payload, &TEST_AUTH_CHALLENGE);
        let req = authorized_req_with_sig(INCREASE_MIN_SVN_CMD_ID, &payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(
            inline[2],
            CaliptraCompletionCode::UnsupportedOperation as u8
        );
        assert_eq!(*cmds.authorized_operation.lock().unwrap(), None);
    }

    #[test]
    fn authorized_command_rejects_signature_for_wrong_command() {
        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let payload = [0u8; 12];
        let sig = test_signature(
            PROVISION_VENDOR_PK_HASH_CMD_ID,
            &payload,
            &TEST_AUTH_CHALLENGE,
        );
        let req = authorized_req_with_sig(INCREASE_MIN_SVN_CMD_ID, &payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
    }

    #[test]
    fn authorized_command_rejects_signature_for_wrong_payload_or_challenge() {
        let cmds = TestCommands::new(0).with_authorization();
        let payload = [0u8; 12];

        issue_test_challenge(&cmds);
        let sig = test_signature(INCREASE_MIN_SVN_CMD_ID, &[1u8; 12], &TEST_AUTH_CHALLENGE);
        let req = authorized_req_with_sig(INCREASE_MIN_SVN_CMD_ID, &payload, &sig);
        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);

        issue_test_challenge(&cmds);
        let sig = test_signature(INCREASE_MIN_SVN_CMD_ID, &payload, &[0x5A; 48]);
        let req = authorized_req_with_sig(INCREASE_MIN_SVN_CMD_ID, &payload, &sig);
        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
    }

    #[test]
    fn authorized_command_rejects_reused_challenge() {
        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let payload = [0u8; 12];
        let sig = test_signature(INCREASE_MIN_SVN_CMD_ID, &payload, &TEST_AUTH_CHALLENGE);
        let req = authorized_req_with_sig(INCREASE_MIN_SVN_CMD_ID, &payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
    }

    #[test]
    fn authorized_command_maps_authorization_failures() {
        let cmds = TestCommands::new(0);
        cmds.authorization_error
            .lock()
            .unwrap()
            .replace(CommonCompletionCode::AccessDenied);
        let req = authorized_req(INCREASE_MIN_SVN_CMD_ID, &[0u8; 12]);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
        assert_eq!(*cmds.authorized_operation.lock().unwrap(), None);
    }

    #[test]
    fn get_auth_challenge_returns_48_bytes() {
        let cmds = TestCommands::new(0);
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::AuthorizedCommand as u8,
        ];
        req.extend_from_slice(&GET_AUTH_CHALLENGE_CMD_ID.to_le_bytes());

        let (response, inline, _) = dispatch(&cmds, &req, 64, 0);
        assert_inline(response, 3 + 48);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(&inline[3..51], &[0xA5; 48]);
    }

    fn signed_vendor_req(cmd_id: u32, payload: &[u8]) -> Vec<u8> {
        authorized_request_with_context(
            cmd_id,
            payload,
            AuthorizationMetadata::default(),
            [0; AUTH_CMD_NONCE_LEN],
        )
    }

    #[test]
    fn vendor_unique_commands_fit_existing_spdm_response_buffers() {
        let cmds = TestCommands::new(0).with_authorization();
        let payload = [1, 2, 3, 4];
        let req = signed_vendor_req(TEST_VENDOR_ECHO, &payload);
        assert_eq!(backend_capacity(&req), 0);
        let (response, inline, _) = dispatch(&cmds, &req, 7, 0);
        assert_inline(response, 7);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(&inline[3..7], &payload);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::Vendor(payload))
        );
    }

    #[test]
    fn vendor_unique_commands_fit_the_existing_mci_response_body() {
        use caliptra_mcu_common_commands::command::{
            execute_authorized, CommandPolicy, CommandResponse,
        };

        let cmds = TestCommands::new(0).with_authorization();
        let payload = [1, 2, 3, 4];
        let req = signed_vendor_req(TEST_VENDOR_ECHO, &payload);
        let mut response = [0; 4];
        assert_eq!(
            block_on(execute_authorized(
                &cmds,
                &cmds,
                &TestAlloc,
                &req[VDM_HEADER_LEN..],
                &mut response,
                CommandPolicy::MCI,
            )),
            Ok(CommandResponse::Data(4))
        );
        assert_eq!(response, payload);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::Vendor(payload))
        );
    }

    #[test]
    fn vendor_unique_commands_reject_bad_authorization_and_lengths() {
        let payload = [1, 2, 3, 4];
        let req = signed_vendor_req(TEST_VENDOR_ECHO, &payload);
        let mut tampered = req.clone();
        tampered[VDM_HEADER_LEN + 4] ^= 1;
        for (request, inline_len, expected) in [
            (tampered, 7, CaliptraCompletionCode::AccessDenied),
            (
                signed_vendor_req(TEST_VENDOR_ECHO, &[0; 5]),
                7,
                CaliptraCompletionCode::InvalidPayloadSize,
            ),
            (
                req[..VDM_HEADER_LEN + 4].to_vec(),
                7,
                CaliptraCompletionCode::InvalidPayloadSize,
            ),
            (req, 6, CaliptraCompletionCode::InsufficientResources),
            (
                signed_vendor_req(TEST_VENDOR_BAD_LEN, &payload),
                7,
                CaliptraCompletionCode::OperationFailed,
            ),
        ] {
            let cmds = TestCommands::new(0).with_authorization();
            let (response, inline, _) = dispatch(&cmds, &request, inline_len, 0);
            assert_inline(response, 3);
            assert_eq!(inline[2], expected as u8);
            assert_eq!(*cmds.authorized_operation.lock().unwrap(), None);
        }
    }

    #[test]
    fn vendor_unique_authorized_commands_are_reserved_but_unsupported() {
        use caliptra_mcu_mbox_common::messages::CommandId;

        for sub_cmd in [
            CommandId::VENDOR_UNIQUE_COMMAND_START.0,
            u32::from_be_bytes(*b"VU9A"),
            CommandId::VENDOR_UNIQUE_COMMAND_END.0,
        ] {
            let cmds = TestCommands::new(0);
            let mut req = vec![
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::AuthorizedCommand as u8,
            ];
            req.extend_from_slice(&sub_cmd.to_le_bytes());

            let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
            assert_inline(response, 3);
            assert_eq!(
                inline[2],
                CaliptraCompletionCode::UnsupportedOperation as u8
            );
        }
    }

    #[test]
    fn authorize_debug_unlock_token_accepts_large_request_payload() {
        let cmds = TestCommands::new(0);
        let token = vec![0xA5; 1024];
        let mut req = vec![
            CALIPTRA_VDM_COMMAND_VERSION,
            CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8,
        ];
        req.extend_from_slice(&token);
        let (response, inline, _) = dispatch(&cmds, &req, 32, 0);

        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(cmds.authorized_token.lock().unwrap().take(), Some(token));
    }

    #[cfg(feature = "ocp-lock")]
    #[test]
    fn ocp_lock_rotate_hek_dispatches_under_authorized_command() {
        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let slot: u32 = 2;
        let mut payload = Vec::new();
        payload.extend_from_slice(&OCP_LOCK_ROTATE_HEK_CMD_ID.to_le_bytes());
        payload.extend_from_slice(&slot.to_le_bytes());
        let sig = test_signature(OCP_LOCK_CMD_ID, &payload, &TEST_AUTH_CHALLENGE);
        let req = authorized_req_with_sig(OCP_LOCK_CMD_ID, &payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::OcpLockRotateHek { slot })
        );
    }

    #[cfg(feature = "ocp-lock")]
    #[test]
    fn ocp_lock_set_perma_hek_dispatches_under_authorized_command() {
        let cmds = TestCommands::new(0).with_authorization();
        issue_test_challenge(&cmds);
        let payload = OCP_LOCK_SET_PERMA_HEK_CMD_ID.to_le_bytes();
        let sig = test_signature(OCP_LOCK_CMD_ID, &payload, &TEST_AUTH_CHALLENGE);
        let req = authorized_req_with_sig(OCP_LOCK_CMD_ID, &payload, &sig);

        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::Success as u8);
        assert_eq!(
            cmds.authorized_operation.lock().unwrap().take(),
            Some(AuthorizedOperation::OcpLockSetPermaHek)
        );
    }

    #[cfg(feature = "ocp-lock")]
    #[test]
    fn ocp_lock_commands_reject_invalid_payload_sizes() {
        let cmds = TestCommands::new(0);

        // rotate_hek expects 8 bytes payload (4 FourCC + 4 slot); give 7
        let mut bad_rotate = Vec::new();
        bad_rotate.extend_from_slice(&OCP_LOCK_ROTATE_HEK_CMD_ID.to_le_bytes());
        bad_rotate.extend_from_slice(&[0u8; 3]);
        let req = authorized_req(OCP_LOCK_CMD_ID, &bad_rotate);
        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);

        // set_perma_hek expects 4 bytes payload (4 FourCC); give 5
        let mut bad_perma = Vec::new();
        bad_perma.extend_from_slice(&OCP_LOCK_SET_PERMA_HEK_CMD_ID.to_le_bytes());
        bad_perma.push(0);
        let req = authorized_req(OCP_LOCK_CMD_ID, &bad_perma);
        let (response, inline, _) = dispatch(&cmds, &req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::InvalidPayloadSize as u8);
    }

    #[cfg(feature = "ocp-lock")]
    #[test]
    fn ocp_lock_commands_reject_native_0x13_access_denied() {
        let cmds = TestCommands::new(0);

        let mut rotate_req = vec![1, CaliptraVdmCommand::OcpLock as u8];
        rotate_req.extend_from_slice(&OCP_LOCK_ROTATE_HEK_CMD_ID.to_le_bytes());
        rotate_req.extend_from_slice(&1u32.to_le_bytes());
        let (response, inline, _) = dispatch(&cmds, &rotate_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);

        let mut perma_req = vec![1, CaliptraVdmCommand::OcpLock as u8];
        perma_req.extend_from_slice(&OCP_LOCK_SET_PERMA_HEK_CMD_ID.to_le_bytes());
        let (response, inline, _) = dispatch(&cmds, &perma_req, 16, 0);
        assert_inline(response, 3);
        assert_eq!(inline[2], CaliptraCompletionCode::AccessDenied as u8);
    }
}
