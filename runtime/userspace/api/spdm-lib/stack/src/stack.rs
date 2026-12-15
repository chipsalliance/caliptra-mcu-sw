// Licensed under the Apache-2.0 license

//! SPDM responder state machine and dispatcher.
//!
//! This module owns the [`SpdmStack`] run loop, the connection-scoped
//! [`ConnectionState`], and the [`Phase`] enum that enforces the
//! strict SPDM ordering
//! `GET_VERSION → GET_CAPABILITIES → NEGOTIATE_ALGORITHMS`. Per-command
//! handlers live in `algorithms`, `capabilities`, `certificate`,
//! `chunk`, `digests`, and `version`.
//!
//! `GET_VERSION` is legal in any phase; the dispatcher resets
//! connection-scoped state via [`ConnectionState::reset_negotiation`]
//! before invoking [`version::handle_get_version`] so the handler
//! itself is unaware of the phase.

use caliptra_mcu_spdm_codec::{
    encode_aad, AeadAlgos, AsymAlgos, CapFlags, DheAlgos, HashAlgos, KemAlgos, KeyExSel,
    KeyScheduleAlgos, MeasHashAlgos, MeasSpec, OtherParamSupport, PqcAsymAlgos, ReqRespCode,
    SecuredMessageHeader, SpdmMsgHdrPdu, SpdmVersion, AES_256_GCM_TAG_SIZE, SECURED_MSG_HDR_SIZE,
};
use caliptra_mcu_spdm_traits::SpdmPalAlloc;
use caliptra_mcu_spdm_traits::*;
use zerocopy::FromBytes;

use crate::build::{alloc_padded, build_error_response, encode_error_response};
use crate::error::{
    SpdmError, SpdmResult, CALIPTRA_EXTENDED_ERROR_SIZE, SPDM_DECRYPT_ERROR, SPDM_INVALID_REQUEST,
    SPDM_REQUEST_RESYNCH, SPDM_REQUEST_SESSION_TERMINATED, SPDM_SESSION_REQUIRED,
    SPDM_UNEXPECTED_REQUEST, SPDM_UNSPECIFIED, SPDM_UNSUPPORTED_REQUEST, SPDM_VERSION_MISMATCH,
};
#[cfg(feature = "spdm-set-heartbeat")]
use crate::heartbeat;
use crate::key_schedule::SessionKeyType;
use crate::session::{SessionInfo, SessionManager, SessionNegotiatedState, SessionState};
use crate::{
    algorithms, capabilities, certificate, challenge, chunk, digests, end_session, finish,
    key_exchange, measurements, vendor_defined, version,
};

/// Type alias for the SessionManager with full PAL type resolution.
pub(crate) type Sessions<Pal, const N: usize> = SessionManager<
    <Pal as SpdmPalSessionCrypto>::Key,
    <Pal as SpdmPalHash>::State,
    <Pal as SpdmPalAlloc>::PersistentBox<
        SessionInfo<<Pal as SpdmPalSessionCrypto>::Key, <Pal as SpdmPalHash>::State>,
    >,
    N,
>;

/// Type alias for ConnectionState with full PAL type resolution.
pub(crate) type ConnState<'a, Pal> =
    ConnectionState<<Pal as SpdmPalHash>::State, <Pal as SpdmPalAlloc>::LargeBuf>;

/// Connection phase tracked on the responder so the dispatcher can
/// enforce the SPDM ordering
/// `GET_VERSION → GET_CAPABILITIES → NEGOTIATE_ALGORITHMS`.
///
/// `GET_VERSION` is legal in every phase (it resets the connection),
/// so phase checks live in the individual handlers and only reject
/// **out-of-order** messages, not late `GET_VERSION` calls.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Initial phase. Only `GET_VERSION` is accepted.
    Start,
    /// `GET_VERSION` exchanged. `GET_CAPABILITIES` is now legal.
    AfterVersion,
    /// `GET_CAPABILITIES` exchanged. `NEGOTIATE_ALGORITHMS` is now legal.
    AfterCapabilities,
    /// `NEGOTIATE_ALGORITHMS` exchanged. Ready for post-negotiation
    /// authentication and discovery commands.
    AfterAlgorithms,
    /// `GET_DIGESTS` completed.
    AfterDigests,
    /// `GET_CERTIFICATE` completed (may be re-issued multiple times
    /// for pagination).
    AfterCertificate,
}

/// Per-connection responder state.
///
/// Bundles two logically distinct concerns:
///
/// 1. **Local responder policy** (the upper block of fields). Set once
///    at construction and never modified during a connection — this is
///    what the responder advertises for `CAPABILITIES` and
///    `ALGORITHMS`.
/// 2. **Connection-scoped negotiation results** (the lower block).
///    Captured from the peer during the
///    `GET_VERSION` → `GET_CAPABILITIES` → `NEGOTIATE_ALGORITHMS`
///    handshake and reset on every `GET_VERSION` via
///    [`Self::reset_negotiation`].
pub struct ConnectionState<S, L> {
    // ---- Local responder policy (fixed at startup) -----------------------
    /// Responder `CT` time exponent.
    /// Maximum response time is `2^ct_exponent` µs.
    pub ct_exponent: u8,
    /// Responder capability bitmap advertised in `CAPABILITIES`.
    pub cap_flags: CapFlags,

    /// Measurement specification (always `DMTF` for this responder).
    pub measurement_spec: MeasSpec,
    /// `OtherParamSupport` bitmap advertised in `ALGORITHMS`.
    pub other_param_support: OtherParamSupport,
    /// Hash algorithm used for `MEASUREMENTS` digests.
    pub meas_hash_algo: MeasHashAlgos,
    /// Base asymmetric algorithm advertised for `CHALLENGE_AUTH`.
    pub base_asym_sel: AsymAlgos,
    /// Base hash algorithm (transcript hash + everything else).
    pub base_hash_sel: HashAlgos,
    /// Post-quantum asymmetric algorithm advertised for `CHALLENGE_AUTH`.
    pub pqc_asym_sel: PqcAsymAlgos,
    /// Diffie-Hellman group bitmap for `KEY_EXCHANGE`.
    pub dhe: DheAlgos,
    /// ML-KEM group bitmap for `KEY_EXCHANGE`.
    pub kem: KemAlgos,
    /// AEAD suite bitmap for secured-message protection.
    pub aead: AeadAlgos,
    /// Key-schedule bitmap (always `SPDM` for this responder).
    pub key_schedule: KeyScheduleAlgos,

    // ---- Connection-scoped negotiation -----------------------------------
    /// Current connection phase.
    pub phase: Phase,
    /// Negotiated SPDM version. Defaults to the minimum supported
    /// version (V1.2) and is overwritten on a successful
    /// `GET_CAPABILITIES`.
    pub version: SpdmVersion,
    /// Peer-advertised `DataTransferSize` (V1.2+ `GET_CAPABILITIES`).
    pub peer_data_transfer_size: u32,
    /// Peer-advertised `MaxSPDMmsgSize` (V1.2+ `GET_CAPABILITIES`).
    pub peer_max_spdm_msg_size: u32,
    /// Effective local capability flags advertised in CAPABILITIES for this
    /// connection after version gating.
    pub advertised_cap_flags: CapFlags,
    /// Peer-advertised capability flags.
    pub peer_cap_flags: CapFlags,
    /// Negotiated OtherParamsSel from NEGOTIATE_ALGORITHMS.
    pub other_param_sel: OtherParamSupport,
    /// Negotiated BaseAsymSel from NEGOTIATE_ALGORITHMS.
    pub negotiated_base_asym_sel: AsymAlgos,
    /// Negotiated BaseHashSel from NEGOTIATE_ALGORITHMS.
    pub negotiated_base_hash_sel: HashAlgos,
    /// Negotiated PqcAsymSel from NEGOTIATE_ALGORITHMS.
    pub negotiated_pqc_asym_sel: PqcAsymAlgos,
    /// Negotiated key-exchange mechanism from NEGOTIATE_ALGORITHMS.
    pub negotiated_key_ex_sel: KeyExSel,
    /// Transcript state (running VCA/M1/L1 hashes per SPDM).
    pub transcript: crate::transcript::Transcript<S>,
    /// Consolidated context managing large-payload request reassembly and response chunking.
    pub(crate) large_msg_ctx: chunk::LargeMessageCtx<L>,
}

impl<S, L> ConnectionState<S, L> {
    /// Builds the Caliptra responder's fixed local-policy advertisement.
    ///
    /// # Returns
    ///
    /// A new `ConnectionState` with:
    ///
    /// * `ct_exponent = 20` (≈ 1 s — `2^20` µs).
    /// * `cap_flags = CERT | CHAL | MEAS_SIG | ALIAS_CERT | KEY_EX |
    ///   ENCRYPT | MAC | CHUNK`, plus SET_CERTIFICATE capabilities when
    ///   the `set-certificate` feature is enabled. `HANDSHAKE_IN_THE_CLEAR` is
    ///   intentionally omitted — FINISH is encrypted with handshake keys.
    /// * `measurement_spec = DMTF`, `meas_hash_algo = SHA_384`,
    ///   `base_asym_sel = ECDSA_ECC_NIST_P384`, `pqc_asym_sel = ML_DSA_87`,
    ///   `base_hash_sel = SHA_384`.
    /// * `dhe = SECP_384_R1`, `aead = AES_256_GCM`,
    ///   `key_schedule = SPDM`, `other_param_support = OPAQUE_DATA_FMT1`.
    /// * `phase = Start`, `version = V12`, peer fields cleared.
    pub fn caliptra() -> Self {
        let cap_flags = CapFlags::CERT
            | CapFlags::CHAL
            | CapFlags::MEAS_SIG
            | CapFlags::ALIAS_CERT
            | CapFlags::KEY_EX
            | CapFlags::ENCRYPT
            | CapFlags::MAC
            | CapFlags::CHUNK
            | CapFlags::LARGE_RESP
            | heartbeat_cap_flags()
            | set_certificate_cap_flags();
        let other_param_support =
            OtherParamSupport::OPAQUE_DATA_FMT1 | set_certificate_other_params();

        Self {
            ct_exponent: 20, // 2^20 µs
            cap_flags,

            measurement_spec: MeasSpec::DMTF,
            other_param_support,
            meas_hash_algo: MeasHashAlgos::SHA_384,
            base_asym_sel: AsymAlgos::ECDSA_ECC_NIST_P384,
            base_hash_sel: HashAlgos::SHA_384,
            pqc_asym_sel: PqcAsymAlgos::ML_DSA_87,
            dhe: DheAlgos::SECP_384_R1,
            kem: KemAlgos::ML_KEM1024,
            aead: AeadAlgos::AES_256_GCM,
            key_schedule: KeyScheduleAlgos::SPDM,

            phase: Phase::Start,
            version: SpdmVersion::V12,
            peer_data_transfer_size: 0,
            peer_max_spdm_msg_size: 0,
            advertised_cap_flags: CapFlags::EMPTY,
            peer_cap_flags: CapFlags::EMPTY,
            other_param_sel: OtherParamSupport::EMPTY,
            negotiated_base_asym_sel: AsymAlgos::EMPTY,
            negotiated_base_hash_sel: HashAlgos::EMPTY,
            negotiated_pqc_asym_sel: PqcAsymAlgos::EMPTY,
            negotiated_key_ex_sel: KeyExSel::None,
            transcript: crate::transcript::Transcript::new(),
            large_msg_ctx: chunk::LargeMessageCtx::new(),
        }
    }

    /// Returns true when both peers negotiated CHUNK support.
    pub(crate) fn chunking_enabled(&self) -> bool {
        self.cap_flags.contains(CapFlags::CHUNK) && self.peer_cap_flags.contains(CapFlags::CHUNK)
    }

    /// Returns true when both peers set HBEAT_CAP. DSP0274 section 10.21
    /// HEARTBEAT applies only if both the Requester and Responder support it.
    pub(crate) fn heartbeat_enabled(&self) -> bool {
        self.cap_flags.contains(CapFlags::HBEAT) && self.peer_cap_flags.contains(CapFlags::HBEAT)
    }

    pub(crate) fn effective_data_transfer_size<Pal: SpdmPal>(&self, pal: &Pal) -> usize {
        let peer = if self.peer_data_transfer_size == 0 {
            pal.mtu()
        } else {
            self.peer_data_transfer_size as usize
        };
        pal.mtu().min(peer)
    }

    /// Peer-advertised `MaxSPDMmsgSize`.
    ///
    /// Successful capabilities negotiation guarantees a non-zero peer limit.
    pub(crate) fn peer_max_spdm_message_size(&self) -> SpdmResult<usize> {
        if self.peer_max_spdm_msg_size == 0 {
            return Err(SPDM_UNSPECIFIED);
        }
        Ok(self.peer_max_spdm_msg_size as usize)
    }

    /// Maximum buffered response allowed by both local storage and the peer.
    pub(crate) fn max_buffered_response_size(&self, local_capacity: usize) -> SpdmResult<usize> {
        Ok(local_capacity.min(self.peer_max_spdm_message_size()?))
    }

    /// Convert the negotiated asymmetric algorithm to
    /// [`SpdmPalAsymAlgo`] for cert-store calls.
    pub(crate) fn asym_algo(&self) -> SpdmPalAsymAlgo {
        if self
            .negotiated_pqc_asym_sel
            .contains(PqcAsymAlgos::ML_DSA_87)
        {
            SpdmPalAsymAlgo::MlDsa87
        } else {
            SpdmPalAsymAlgo::EccP384
        }
    }
}

impl<S, L: core::ops::DerefMut<Target = [u8]>> ConnectionState<S, L> {
    /// Resets the connection-level large message context, securely wiping any buffered bytes.
    pub(crate) fn reset_negotiation(&mut self) {
        self.phase = Phase::Start;
        self.version = SpdmVersion::V12;
        self.peer_data_transfer_size = 0;
        self.peer_max_spdm_msg_size = 0;
        self.advertised_cap_flags = CapFlags::EMPTY;
        self.peer_cap_flags = CapFlags::EMPTY;
        self.other_param_sel = OtherParamSupport::EMPTY;
        self.negotiated_base_asym_sel = AsymAlgos::EMPTY;
        self.negotiated_base_hash_sel = HashAlgos::EMPTY;
        self.negotiated_pqc_asym_sel = PqcAsymAlgos::EMPTY;
        self.negotiated_key_ex_sel = KeyExSel::None;
        self.transcript.reset();
        self.large_msg_ctx.reset();
    }

    /// Resets the incoming chunk reassembly state, securely wiping any buffered reassembly bytes.
    pub(crate) fn reset_chunk_assembly(&mut self) {
        self.large_msg_ctx.reset();
    }
}

impl<S, L> Default for ConnectionState<S, L> {
    fn default() -> Self {
        Self::caliptra()
    }
}

pub(crate) fn multi_key_conn_rsp<S, L>(state: &ConnectionState<S, L>) -> SpdmResult<bool> {
    let selected = state
        .other_param_sel
        .contains(OtherParamSupport::MULTI_KEY_CONN);
    if state.version < SpdmVersion::V13 {
        return if selected {
            Err(SPDM_INVALID_REQUEST)
        } else {
            Ok(false)
        };
    }

    match (state.advertised_cap_flags.multi_key_field(), selected) {
        (0b00, false) => Ok(false),
        (0b00, true) => Err(SPDM_INVALID_REQUEST),
        (0b01, false) => Err(SPDM_INVALID_REQUEST),
        (0b01, true) => Ok(true),
        (0b10, false) => Ok(false),
        (0b10, true) => Ok(true),
        _ => Err(SPDM_INVALID_REQUEST),
    }
}

#[cfg(feature = "set-certificate")]
fn set_certificate_cap_flags() -> CapFlags {
    CapFlags::SET_CERT | CapFlags::MULTI_KEY_CONN_RSP | CapFlags::GET_KEY_PAIR_INFO
}

#[cfg(not(feature = "set-certificate"))]
fn set_certificate_cap_flags() -> CapFlags {
    CapFlags::EMPTY
}

#[cfg(feature = "set-certificate")]
fn set_certificate_other_params() -> OtherParamSupport {
    OtherParamSupport::MULTI_KEY_CONN
}

#[cfg(not(feature = "set-certificate"))]
fn set_certificate_other_params() -> OtherParamSupport {
    OtherParamSupport::EMPTY
}

// Advertise HBEAT_CAP only when the heartbeat liveness watchdog is compiled in.
// With the feature off, no HBEAT_CAP is advertised, so per DSP0274 the
// HeartbeatPeriod is always zero and no liveness is expected (spec-legal
// "heartbeat not supported").
fn heartbeat_cap_flags() -> CapFlags {
    if cfg!(feature = "spdm-set-heartbeat") {
        CapFlags::HBEAT
    } else {
        CapFlags::EMPTY
    }
}

/// Tear down every session whose liveness deadline has passed at `now_ms`.
/// `expire_due` erases their keys. With `debug-trace`, this also writes a
/// console line, so a watchdog teardown can be told apart from other session
/// losses.
#[cfg(feature = "spdm-set-heartbeat")]
fn expire_sessions<Pal: SpdmPal, const N: usize>(sessions: &mut Sessions<Pal, N>, now_ms: u64) {
    let cleared = sessions.expire_due(now_ms);
    #[cfg(feature = "debug-trace")]
    {
        if cleared != 0 {
            use core::fmt::Write;
            let mut console = caliptra_mcu_libtock_console::Console::<
                caliptra_mcu_libsyscall_caliptra::DefaultSyscalls,
            >::writer();
            let _ = writeln!(
                &mut console,
                "[spdm] watchdog (heartbeat/handshake timeout) expired {} session(s) at now_ms={}",
                cleared, now_ms
            );
        }
    }
    #[cfg(not(feature = "debug-trace"))]
    let _ = cleared;
}

/// Receive the next request for the run loop.
///
/// With the heartbeat liveness watchdog compiled in, this reaps expired
/// sessions before every wait and again as soon as a request arrives. A busy
/// session therefore cannot keep a silent session's keys alive. While any
/// session is armed, the receive is raced against a timer for the nearest
/// deadline. When the timer wins, expired sessions are torn down and the timer
/// is re-armed, but the same receive future is kept and polled again:
/// `recv_request` holds a kernel subscription and buffer and is not
/// cancellation-safe, so it is never dropped. Only the timer future is ever
/// dropped, and the PAL's `sleep` is cancellation-safe. With no armed session,
/// or with the feature off, this is a plain blocking receive.
///
/// Taken as a free function over split borrows (`pal` shared, `sessions`
/// mutable) rather than a `&mut self` method: the returned `Io` borrows only
/// `pal`, so the caller keeps `sessions`/`state` free to borrow mutably for
/// dispatch. This also keeps the feature-flag branching out of the run loop.
#[cfg(feature = "spdm-set-heartbeat")]
async fn recv_next<'p, Pal: SpdmPal, const N: usize>(
    pal: &'p Pal,
    sessions: &mut Sessions<Pal, N>,
) -> McuResult<<Pal as SpdmPalIoTransport>::Io<'p>> {
    use crate::select::{select, Either};
    let mut recv = core::pin::pin!(pal.recv_request());
    loop {
        let now = pal.now().0;
        expire_sessions::<Pal, N>(sessions, now);
        let Some(deadline) = sessions.nearest_deadline_ms() else {
            return recv.await;
        };
        let delay = Milliseconds(deadline.saturating_sub(now));
        if let Either::First(io) = select(recv.as_mut(), pal.sleep(delay)).await {
            // A session may have expired while we waited. Reap it before
            // dispatching, so a request that arrives after its session's
            // deadline is not served on that session.
            expire_sessions::<Pal, N>(sessions, pal.now().0);
            return io;
        }
    }
}

#[cfg(not(feature = "spdm-set-heartbeat"))]
async fn recv_next<'p, Pal: SpdmPal, const N: usize>(
    pal: &'p Pal,
    _sessions: &mut Sessions<Pal, N>,
) -> McuResult<<Pal as SpdmPalIoTransport>::Io<'p>> {
    pal.recv_request().await
}

/// SPDM responder state machine + dispatcher.
///
/// Owns a `Pal` (transport + allocator), the [`ConnectionState`],
/// and a fixed-size session table.
/// Drive it with [`Self::run`], which loops forever until the
/// transport returns a fatal error.
pub struct SpdmStack<
    Pal: SpdmPal,
    const MAX_SESSIONS: usize = 1,
    Vdm: SpdmVdmBackend = NoVdmBackend,
> {
    pub(crate) pal: Pal,
    pub(crate) state: ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    #[allow(clippy::type_complexity)]
    pub(crate) sessions: Sessions<Pal, MAX_SESSIONS>,
    vdm_backend: Vdm,
}

impl<Pal: SpdmPal, const MAX_SESSIONS: usize> SpdmStack<Pal, MAX_SESSIONS, NoVdmBackend> {
    /// Constructs a new responder over `pal` with the default
    /// (Caliptra) local-policy advertisement and no VENDOR_DEFINED support
    /// (`VENDOR_DEFINED_REQUEST` -> `SPDM_UNSUPPORTED_REQUEST`). Use
    /// [`Self::with_vdm_backend`] to register a VDM backend.
    ///
    /// # Parameters
    ///
    /// * `pal` — The platform abstraction implementing both transport
    ///   and allocator.
    ///
    /// # Returns
    ///
    /// A new `SpdmStack` in [`Phase::Start`].
    pub fn new(pal: Pal) -> Self {
        Self::with_vdm_backend(pal, NoVdmBackend)
    }
}

impl<Pal: SpdmPal, const MAX_SESSIONS: usize, Vdm: SpdmVdmBackend>
    SpdmStack<Pal, MAX_SESSIONS, Vdm>
{
    /// Constructs a responder over `pal` with a static-dispatch VDM backend.
    ///
    /// If the PAL cannot hold at least one transport-sized large message,
    /// `CHUNK` is removed from the advertised capabilities.
    pub fn with_vdm_backend(pal: Pal, vdm_backend: Vdm) -> Self {
        assert!(
            pal.max_inbound_spdm_request_size() >= pal.mtu(),
            "MaxSPDMmsgSize must be at least DataTransferSize"
        );
        assert!(
            pal.max_inbound_spdm_request_size() <= u32::MAX as usize,
            "MaxSPDMmsgSize exceeds the SPDM field width"
        );
        let mut state = ConnectionState::<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>::default();
        if pal.large_buffered_msg_capacity() < pal.mtu() {
            state.cap_flags =
                CapFlags::from_bits(state.cap_flags.into_bits() & !CapFlags::CHUNK.into_bits());
        }
        Self {
            pal,
            state,
            sessions: SessionManager::new(),
            vdm_backend,
        }
    }

    /// Restore sessions and connection state persisted across a hitless firmware update.
    ///
    /// Queries [`SpdmPalSessionStore::restore_sessions`] and
    /// [`SpdmPalSessionStore::restore_vca`], inserts each valid session into the
    /// in-memory [`SessionManager`] in [`SessionState::Established`], and
    /// restores the connection state to [`Phase::AfterAlgorithms`] so existing
    /// sessions and new session handshakes continue to operate without repeating
    /// connection negotiation.
    #[inline(never)]
    pub fn restore_retained_sessions(&mut self) -> McuResult<usize> {
        let mut loaded: [Option<PersistedSession<Pal::Key>>; MAX_SESSIONS] =
            core::array::from_fn(|_| None);
        let count = self.pal.restore_sessions(&mut loaded)?;
        let mut restored = 0usize;
        let mut conn_info: Option<(SessionNegotiatedState, SpdmPalKeyExAlgo)> = None;
        for slot_entry in loaded.iter_mut().take(count.min(MAX_SESSIONS)) {
            let Some(persisted) = slot_entry.take() else {
                continue;
            };
            let slot = persisted.slot;
            let session_id = persisted.session_id;
            let Some(version) =
                SpdmVersion::from_u8(persisted.version).filter(|&v| v >= SpdmVersion::V12)
            else {
                let _ = self.pal.remove_session(slot, session_id);
                continue;
            };
            let algo_valid = self.pal.provisioned_slots(persisted.asym_algo) != 0
                && !(persisted.asym_algo == SpdmPalAsymAlgo::MlDsa87 && version < SpdmVersion::V14)
                && match persisted.key_ex_algo {
                    SpdmPalKeyExAlgo::None => false,
                    SpdmPalKeyExAlgo::Dhe => true,
                    SpdmPalKeyExAlgo::Kem => version >= SpdmVersion::V14,
                };
            if !algo_valid {
                let _ = self.pal.remove_session(slot, session_id);
                continue;
            }
            let negotiated = SessionNegotiatedState {
                version,
                asym_algo: persisted.asym_algo,
                other_param_sel: OtherParamSupport::from_bits(persisted.other_param_sel)
                    & self.state.other_param_support,
                termination_policy: true,
                restored_from_hfu: true,
                peer_cap_flags: CapFlags::from_bits(persisted.peer_cap_flags),
                peer_data_transfer_size: persisted.peer_data_transfer_size,
                peer_max_spdm_msg_size: persisted.peer_max_spdm_msg_size,
            };
            let rsp_id = (session_id >> 16) as u16;
            if rsp_id == 0 || self.sessions.has_rsp_id(rsp_id) {
                let _ = self.pal.remove_session(slot, session_id);
                continue;
            }
            let Ok(info) =
                alloc_session_slot(&mut self.sessions, &self.pal, session_id, negotiated)
            else {
                let _ = self.pal.remove_session(slot, session_id);
                continue;
            };
            info.persistent_slot = Some(slot);
            info.state = SessionState::Established;
            info.key_schedule.restore_data_keys(
                persisted.request_data_secret,
                persisted.response_data_secret,
                persisted.request_seq,
                persisted.response_seq,
            );
            self.sessions.advance_past_rsp_id(rsp_id);
            if conn_info.is_none() {
                conn_info = Some((negotiated, persisted.key_ex_algo));
            }
            restored += 1;
        }
        if let Some((negotiated, key_ex_algo)) = conn_info {
            let Some(vca) = self.pal.restore_vca().ok().flatten() else {
                self.sessions.remove_all_and_destroy();
                let _ = self.pal.clear_sessions();
                return Err(mcu_error::codes::INVARIANT);
            };
            apply_negotiated_to_conn(&mut self.state, negotiated, &self.pal);
            self.state.negotiated_base_hash_sel = HashAlgos::SHA_384;
            self.state.negotiated_key_ex_sel = match key_ex_algo {
                SpdmPalKeyExAlgo::None => caliptra_mcu_spdm_codec::KeyExSel::None,
                SpdmPalKeyExAlgo::Dhe => caliptra_mcu_spdm_codec::KeyExSel::Dhe,
                SpdmPalKeyExAlgo::Kem => caliptra_mcu_spdm_codec::KeyExSel::Kem,
            };
            self.state.transcript.reset();
            self.state.transcript.vca = Some(vca);
        }
        Ok(restored)
    }

    /// Main responder run loop. On each iteration: receive one request, dispatch
    /// it to the matching handler (routing `VENDOR_DEFINED_REQUEST` to the
    /// registered VDM backend), and send back either the handler's response or a
    /// SPDM `ERROR` PDU. A matched VDM backend can request no response for
    /// vendor-protocol failures that should be dropped. Returns only on a fatal
    /// transport error (`recv_request` / `send_response` failure).
    ///
    /// # Returns
    ///
    /// * `Err(McuErrorCode)` — A fatal transport error. Successful
    ///   loops never return.
    pub async fn run(&mut self) -> McuResult<()> {
        #[cfg(feature = "debug-trace")]
        use core::fmt::Write;
        #[cfg(feature = "debug-trace")]
        let mut console = caliptra_mcu_libtock_console::Console::<
            caliptra_mcu_libsyscall_caliptra::DefaultSyscalls,
        >::writer();
        loop {
            // Receive the next request. With the heartbeat watchdog compiled in,
            // this races the receive against the nearest session liveness
            // deadline; with the feature off it is a plain blocking receive.
            // Kept disjoint from the other fields so `io` (which borrows
            // `self.pal`) does not pin a `&mut self` borrow across the loop.
            let io = recv_next(&self.pal, &mut self.sessions).await?;
            #[cfg(feature = "debug-trace")]
            {
                let r = io.request();
                let n = r.len().min(8);
                let _ = write!(&mut console, "[spdm] req len={}", r.len());
                for x in &r[..n] {
                    let _ = write!(&mut console, " {:02x}", x);
                }
                let _ = writeln!(&mut console);
            }

            let kind = io.kind();
            let (res, err_version) = match kind {
                SpdmPalIoKind::Message => {
                    let (code, req_version) = decode_header(io.request());
                    (
                        dispatch(
                            &mut self.state,
                            &mut self.sessions,
                            &self.pal,
                            &io,
                            code,
                            &self.vdm_backend,
                        )
                        .await
                        .map(Some),
                        req_version,
                    )
                }
                SpdmPalIoKind::SecuredMessage => (
                    handle_secured_request(
                        &mut self.state,
                        &mut self.sessions,
                        &self.pal,
                        &io,
                        &self.vdm_backend,
                    )
                    .await,
                    self.state.version,
                ),
            };
            match res {
                Ok(Some(mut rsp)) => {
                    #[cfg(feature = "debug-trace")]
                    if kind == SpdmPalIoKind::Message {
                        let head = self.pal.header_size();
                        let body = &rsp[head..];
                        let n = body.len().min(8);
                        let _ = write!(&mut console, "[spdm] rsp len={}", body.len());
                        for x in &body[..n] {
                            let _ = write!(&mut console, " {:02x}", x);
                        }
                        let _ = writeln!(&mut console);
                    } else {
                        let _ = writeln!(&mut console, "[spdm] sec rsp len={}", rsp.len());
                    }
                    self.pal.send_response(&io, kind, &mut rsp).await?
                }
                Ok(None) => {}
                Err(e) => {
                    if e.is_no_response() {
                        continue;
                    }
                    #[cfg(feature = "debug-trace")]
                    {
                        let _ = writeln!(
                            &mut console,
                            "[spdm] err spec=0x{:02x} ver=0x{:02x}",
                            e.spec_byte(),
                            err_version.to_u8()
                        );
                    }
                    self.send_error_pdu(&io, e, err_version).await?
                }
            }
        }
    }

    /// Builds and sends a SPDM `ERROR` PDU.
    ///
    /// If the `ERROR` PDU itself cannot be built (e.g. allocator
    /// exhausted) the request is silently dropped — there is nothing
    /// meaningful to send back. Transport-level failures on the send
    /// path are still propagated.
    ///
    /// # Parameters
    ///
    /// * `io` — The I/O handle of the current request (used for
    ///   `send_response` and as the allocator's scoping handle).
    /// * `err` — The handler-returned [`SpdmError`]; its spec byte
    ///   becomes the `ERROR` PDU's `param1`.
    /// * `req_version` — The SPDM version decoded from the request
    ///   header. Used as the `ERROR` response version, except for
    ///   `VersionMismatch` which always uses V1.0 (the requester and
    ///   responder don't agree on the version, so reply at the
    ///   protocol floor).
    ///
    /// # Returns
    ///
    /// * `Ok(())` — `ERROR` PDU sent, or build failed and was dropped.
    ///
    /// # Errors
    ///
    /// * `Err(McuErrorCode)` — Transport-level failure during send.
    async fn send_error_pdu(
        &self,
        io: &<Pal as SpdmPalIoTransport>::Io<'_>,
        err: SpdmError,
        req_version: SpdmVersion,
    ) -> McuResult<()> {
        // ERROR response uses the same version as
        // the requester's message. For `VersionMismatch`, the
        // responder shall instead use the highest supported version
        // (libspdm matches: post-negotiation = negotiated, else V1.0;
        // the conformance validator expects the request version
        // verbatim for the non-VersionMismatch path).
        let rsp_version = if err.spec_byte() == SPDM_VERSION_MISMATCH.spec_byte() {
            if (self.state.phase as u8) >= (Phase::AfterCapabilities as u8) {
                self.state.version
            } else {
                SpdmVersion::V10
            }
        } else {
            req_version
        };

        let Ok(mut err_rsp) = build_error_response(&self.pal, io, rsp_version, err) else {
            // Allocator exhausted or codec failure — nothing more we
            // can do for this exchange.
            return Ok(());
        };

        self.pal
            .send_response(io, SpdmPalIoKind::Message, &mut err_rsp)
            .await
    }
}

/// Routes a decoded request code to the matching handler.
///
/// Free-standing (rather than a method on [`SpdmStack`]) so the
/// caller can keep an independent borrow on `self.pal` via `io`
/// alongside the `&mut self.state` borrow needed by handlers.
///
/// # Parameters
///
/// * `state` — Mutable connection state (forwarded to handlers).
/// * `pal` — Borrowed PAL (forwarded to handlers).
/// * `io` — I/O handle for the current request.
/// * `code` — The decoded SPDM request code.
///
/// # Returns
///
/// * `Ok(PalBytes)` — Handler's encoded response.
///
/// # Errors
///
/// * [`SPDM_INVALID_REQUEST`] — header decode failed
///   (`code == ReqRespCode(0)`).
/// * [`SPDM_UNSUPPORTED_REQUEST`] — code is recognised by SPDM but
///   not handled by this responder.
/// * Whatever the specific handler returns.
async fn dispatch<'a, Pal: SpdmPal, Vdm: SpdmVdmBackend, const MAX_SESSIONS: usize>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    code: ReqRespCode,
    vdm: &Vdm,
) -> SpdmResult<PalBytes<'a, Pal>> {
    // GET_VERSION resets the connection, but malformed requests must not alter
    // existing connection, session, or large-message state.
    if code == ReqRespCode::GET_VERSION {
        version::validate_get_version(io.request())?;
    }
    abort_chunk_reassembly_if_interrupted(state, pal, io, vdm, code).await;
    if code == ReqRespCode::GET_VERSION {
        state.reset_negotiation();
        sessions.remove_all_and_destroy();
        let _ = pal.clear_sessions();
        return version::handle_get_version(state, pal, io).await;
    }
    if code != ReqRespCode::CHUNK_GET
        && code != ReqRespCode::CHUNK_SEND
        && state.large_msg_ctx.response_in_progress()
    {
        state.large_msg_ctx.reset();
    }
    // A failed signing-algorithm negotiation must not fall back to ECC
    // in post-negotiation handlers.
    if (state.phase as u8) >= (Phase::AfterAlgorithms as u8)
        && state.negotiated_base_asym_sel.is_empty()
        && state.negotiated_pqc_asym_sel.is_empty()
    {
        return Err(SPDM_REQUEST_RESYNCH);
    }
    match code {
        ReqRespCode::GET_VERSION => unreachable!(),
        ReqRespCode::GET_CAPABILITIES => {
            capabilities::handle_get_capabilities(state, pal, io).await
        }
        ReqRespCode::NEGOTIATE_ALGORITHMS => {
            algorithms::handle_negotiate_algorithms(state, pal, io).await
        }
        ReqRespCode::GET_DIGESTS => {
            let (resp, _) = digests::handle_get_digests(state, pal, io, io.request()).await?;
            Ok(resp)
        }
        ReqRespCode::GET_CERTIFICATE => {
            let (resp, _) =
                certificate::handle_get_certificate(state, pal, io, io.request()).await?;
            Ok(resp)
        }
        ReqRespCode::CHALLENGE => challenge::handle_challenge(state, pal, io).await,
        ReqRespCode::CHUNK_SEND => {
            chunk::handle_chunk_send(state, sessions, pal, io, vdm, io.request(), None, true).await
        }
        ReqRespCode::CHUNK_GET => chunk::handle_chunk_get(state, pal, io, io.request()).await,
        #[cfg(feature = "set-certificate")]
        ReqRespCode::SET_CERTIFICATE => {
            crate::set_certificate::handle_set_certificate(state, pal, io).await
        }
        #[cfg(not(feature = "set-certificate"))]
        ReqRespCode::SET_CERTIFICATE => Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
        ReqRespCode::GET_MEASUREMENTS => {
            let (resp, _) =
                measurements::handle_get_measurements_req(state, pal, io, io.request()).await?;
            Ok(resp)
        }
        ReqRespCode::VENDOR_DEFINED_REQUEST => {
            let (resp, _) = vendor_defined::handle_vendor_defined_request(
                vdm,
                state,
                pal,
                io,
                io.request(),
                false,
            )
            .await?;
            Ok(resp)
        }
        ReqRespCode::KEY_EXCHANGE => {
            key_exchange::handle_key_exchange(state, sessions, pal, io).await
        }
        ReqRespCode::FINISH | ReqRespCode::END_SESSION => Err(SPDM_SESSION_REQUIRED),
        // With the feature, HEARTBEAT is supported only when both sides set HBEAT_CAP
        // (checked before the session, as in libspdm): then an unsecured request gets
        // SessionRequired, otherwise UnsupportedRequest, matching the secured arm.
        // Without the feature HBEAT_CAP is not advertised and HEARTBEAT is
        // unsupported in every phase.
        #[cfg(feature = "spdm-set-heartbeat")]
        ReqRespCode::HEARTBEAT if !state.heartbeat_enabled() => {
            Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0))
        }
        #[cfg(feature = "spdm-set-heartbeat")]
        ReqRespCode::HEARTBEAT => Err(SPDM_SESSION_REQUIRED),
        #[cfg(not(feature = "spdm-set-heartbeat"))]
        ReqRespCode::HEARTBEAT => Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
        ReqRespCode(0) => Err(SPDM_INVALID_REQUEST),
        _ => Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
    }
}

async fn abort_chunk_reassembly_if_interrupted<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    code: ReqRespCode,
) {
    if code != ReqRespCode::CHUNK_SEND && state.large_msg_ctx.request_in_progress() {
        chunk::abort_active_streaming_request(state, pal, io, vdm).await;
        state.large_msg_ctx.reset();
    }
}

async fn cleanup_terminated_session_large_msg_ctx<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    session_id: u32,
) {
    if state.large_msg_ctx.request_in_progress()
        && state.large_msg_ctx.request_session_id() == Some(session_id)
    {
        chunk::abort_active_streaming_request(state, pal, io, vdm).await;
        state.large_msg_ctx.reset();
    } else if state.large_msg_ctx.response_in_progress() {
        state.large_msg_ctx.reset();
    }
}

#[inline(never)]
pub(crate) fn alloc_session_slot<'s, Pal: SpdmPal, const MAX_SESSIONS: usize>(
    sessions: &'s mut Sessions<Pal, MAX_SESSIONS>,
    pal: &Pal,
    session_id: u32,
    negotiated: SessionNegotiatedState,
) -> SpdmResult<&'s mut SessionInfo<Pal::Key, Pal::State>> {
    sessions.insert_with_negotiated(session_id, negotiated, |info| pal.alloc_persistent(info))
}

#[inline(never)]
pub(crate) fn create_session_slot<Pal: SpdmPal, const MAX_SESSIONS: usize>(
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &Pal,
    req_session_id: u16,
    negotiated: SessionNegotiatedState,
) -> SpdmResult<u32> {
    let rsp_id = sessions.alloc_rsp_session_id(req_session_id)?;
    let session_id = ((rsp_id as u32) << 16) | (req_session_id as u32);
    alloc_session_slot(sessions, pal, session_id, negotiated)?;
    Ok(session_id)
}

#[inline(never)]
fn terminate_session<Pal: SpdmPal, const MAX_SESSIONS: usize>(
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &Pal,
    session_id: u32,
) {
    if let Some(session) = sessions.find(session_id) {
        if session.negotiated.termination_policy && session.state == SessionState::Established {
            if let Some(slot) = session.persistent_slot {
                let _ = pal.remove_session(slot, session_id);
            }
        }
    }
    sessions.remove_and_destroy(session_id);
}

#[inline(never)]
fn try_sync_session_seqs<Pal: SpdmPal, const MAX_SESSIONS: usize>(
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &Pal,
    session_id: u32,
) -> bool {
    if let Some(session) = sessions.find(session_id) {
        if session.negotiated.termination_policy && session.state == SessionState::Established {
            if let Some(slot) = session.persistent_slot {
                let (req_seq, rsp_seq) = session.key_schedule.data_seq_numbers();
                if pal.update_seq_numbers(slot, req_seq, rsp_seq).is_err() {
                    terminate_session(sessions, pal, session_id);
                    return false;
                }
            }
        }
    }
    true
}

#[inline(never)]
fn persist_established_session<Pal: SpdmPal>(
    state: &ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    session: &mut crate::session::SessionInfo<<Pal as SpdmPalSessionCrypto>::Key, Pal::State>,
    pal: &Pal,
    session_id: u32,
) {
    session.negotiated.termination_policy &= pal.retain_session(session_id);
    if !session.negotiated.termination_policy {
        return;
    }
    let key_ex_algo = match state.negotiated_key_ex_sel {
        caliptra_mcu_spdm_codec::KeyExSel::None => SpdmPalKeyExAlgo::None,
        caliptra_mcu_spdm_codec::KeyExSel::Dhe => SpdmPalKeyExAlgo::Dhe,
        caliptra_mcu_spdm_codec::KeyExSel::Kem => SpdmPalKeyExAlgo::Kem,
    };
    let saved_slot = if let Some((req_secret, rsp_secret, req_seq, rsp_seq)) =
        session.key_schedule.data_secrets_and_seqs()
    {
        let persisted = PersistedSession {
            slot: 0,
            session_id,
            version: session.negotiated.version.to_u8(),
            asym_algo: session.negotiated.asym_algo,
            other_param_sel: session.negotiated.other_param_sel.into_bits(),
            key_ex_algo,
            peer_cap_flags: session.negotiated.peer_cap_flags.into_bits(),
            peer_data_transfer_size: session.negotiated.peer_data_transfer_size,
            peer_max_spdm_msg_size: session.negotiated.peer_max_spdm_msg_size,
            request_data_secret: req_secret.clone(),
            response_data_secret: rsp_secret.clone(),
            request_seq: req_seq,
            response_seq: rsp_seq,
        };
        pal.save_session(&persisted).ok()
    } else {
        None
    };
    if let Some(slot) = saved_slot {
        if let Some(vca) = state.transcript.vca.as_ref() {
            if pal.save_vca(vca).is_ok() {
                session.persistent_slot = Some(slot);
                return;
            }
        }
        let _ = pal.remove_session(slot, session_id);
    }
    session.negotiated.termination_policy = false;
    session.persistent_slot = None;
}

// ── Secured message handling ────────────────────────────────────────

/// Handle an incoming secured message.
///
/// Parses the session ID, dispatches to the inner handler, and
/// destroys the session on fatal session errors or persistence failures.
async fn handle_secured_request<
    'a,
    Pal: SpdmPal,
    Vdm: SpdmVdmBackend,
    const MAX_SESSIONS: usize,
>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
) -> SpdmResult<Option<PalBytes<'a, Pal>>> {
    let req = io.request();

    // Parse session_id from the secured message header.
    let (hdr, _) = SecuredMessageHeader::ref_from_prefix(req).map_err(|_| SPDM_INVALID_REQUEST)?;
    let session_id = hdr.session_id_u32();
    if sessions.find(session_id).is_none() {
        return Ok(None);
    }

    let rsp = match handle_secured_inner(state, sessions, pal, io, session_id, vdm).await {
        Ok(rsp) => Some(rsp),
        Err(e) => {
            if e.is_no_response() {
                let _ = try_sync_session_seqs(sessions, pal, session_id);
                None
            } else if let Some(session) = sessions.find_mut(session_id) {
                let session_version = session.negotiated.version;
                let key_type = match session.state {
                    SessionState::HandshakeInProgress => SessionKeyType::ResponseHandshakeKey,
                    SessionState::Established => SessionKeyType::ResponseDataKey,
                };
                let mut error_rsp = [0u8; SpdmMsgHdrPdu::SIZE + 2 + CALIPTRA_EXTENDED_ERROR_SIZE];
                let rsp = if let Ok(error_rsp) =
                    encode_error_response(&mut error_rsp, session_version, e)
                {
                    encrypt_secured_spdm_response(
                        pal,
                        io,
                        session,
                        session_id,
                        session_version,
                        key_type,
                        error_rsp,
                    )
                    .await
                    .ok()
                } else {
                    None
                };
                let should_terminate = rsp.is_none()
                    || matches!(
                        e.spec_byte(),
                        b if b == SPDM_DECRYPT_ERROR.spec_byte()
                            || b == SPDM_REQUEST_RESYNCH.spec_byte()
                            || b == SPDM_REQUEST_SESSION_TERMINATED.spec_byte()
                    );
                if should_terminate {
                    terminate_session(sessions, pal, session_id);
                    rsp
                } else if try_sync_session_seqs(sessions, pal, session_id) {
                    rsp
                } else {
                    None
                }
            } else {
                None
            }
        }
    };
    if sessions.find(session_id).is_none() {
        cleanup_terminated_session_large_msg_ctx(state, pal, io, vdm, session_id).await;
    }
    Ok(rsp)
}

fn apply_negotiated_to_conn<Pal: SpdmPal>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    negotiated: SessionNegotiatedState,
    pal: &Pal,
) {
    let prev_phase = state.phase;
    let prev_version = state.version;
    if (state.phase as u8) < (Phase::AfterAlgorithms as u8) {
        state.phase = Phase::AfterAlgorithms;
    }
    state.version = negotiated.version;
    state.other_param_sel = negotiated.other_param_sel & state.other_param_support;
    if negotiated.peer_data_transfer_size != 0 {
        state.peer_data_transfer_size = negotiated.peer_data_transfer_size;
    }
    if negotiated.peer_max_spdm_msg_size != 0 {
        state.peer_max_spdm_msg_size = negotiated.peer_max_spdm_msg_size;
    }
    if state.advertised_cap_flags == CapFlags::EMPTY || prev_version != negotiated.version {
        state.advertised_cap_flags =
            capabilities::effective_advertised_cap_flags(state.cap_flags, negotiated.version, pal);
    }
    if negotiated.peer_cap_flags != CapFlags::EMPTY || prev_phase == Phase::Start {
        state.peer_cap_flags = negotiated.peer_cap_flags;
    }
    match negotiated.asym_algo {
        SpdmPalAsymAlgo::EccP384 => {
            state.negotiated_base_asym_sel = AsymAlgos::ECDSA_ECC_NIST_P384;
            state.negotiated_pqc_asym_sel = PqcAsymAlgos::EMPTY;
        }
        SpdmPalAsymAlgo::MlDsa87 => {
            state.negotiated_base_asym_sel = AsymAlgos::EMPTY;
            state.negotiated_pqc_asym_sel = PqcAsymAlgos::ML_DSA_87;
        }
    }
}

/// Inner secured message handler: decrypt → dispatch → encrypt.
async fn handle_secured_inner<'a, Pal: SpdmPal, Vdm: SpdmVdmBackend, const MAX_SESSIONS: usize>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    session_id: u32,
    vdm: &Vdm,
) -> SpdmResult<PalBytes<'a, Pal>> {
    let req = io.request();
    let negotiated = sessions
        .find(session_id)
        .ok_or(SPDM_UNSPECIFIED)?
        .negotiated;
    let version = negotiated.version;

    // ── Parse secured message envelope ──────────────────────────────
    let (hdr, payload) =
        SecuredMessageHeader::ref_from_prefix(req).map_err(|_| SPDM_INVALID_REQUEST)?;
    let length = hdr.length_u16() as usize;

    // length = ciphertext_len + tag_len
    if payload.len() < length || length < AES_256_GCM_TAG_SIZE {
        return Err(SPDM_INVALID_REQUEST);
    }
    let ct_len = length - AES_256_GCM_TAG_SIZE;
    let ciphertext = &payload[..ct_len];
    let tag: &[u8; AES_256_GCM_TAG_SIZE] = payload[ct_len..ct_len + AES_256_GCM_TAG_SIZE]
        .try_into()
        .map_err(|_| SPDM_INVALID_REQUEST)?;

    let decrypt_key_type = match sessions.find(session_id).ok_or(SPDM_UNSPECIFIED)?.state {
        SessionState::HandshakeInProgress => SessionKeyType::RequestHandshakeKey,
        SessionState::Established => SessionKeyType::RequestDataKey,
    };

    let aad = req
        .get(..SECURED_MSG_HDR_SIZE)
        .ok_or(SPDM_INVALID_REQUEST)?;

    // ── Decrypt ─────────────────────────────────────────────────────
    let mut plaintext = pal.alloc_bytes(io, ct_len)?;
    {
        let session = sessions.find_mut(session_id).ok_or(SPDM_UNSPECIFIED)?;
        if session
            .key_schedule
            .decrypt(
                pal,
                io,
                decrypt_key_type,
                version.to_u8(),
                aad,
                ciphertext,
                tag,
                plaintext.get_mut(..ct_len).ok_or(SPDM_UNSPECIFIED)?,
            )
            .await
            .map_err(|_| SPDM_DECRYPT_ERROR)?
            != ct_len
        {
            return Err(SPDM_DECRYPT_ERROR);
        }
        // Keep-alive: an authenticated (successfully decrypted) request is
        // session traffic (DSP0274 1.4.0 section 10.21), so it restarts the
        // liveness watchdog before dispatch, whether the request then succeeds
        // or draws an ERROR. A record that fails decryption does not count.
        // Touch is a no-op before FINISH (the handshake timeout stays), FINISH
        // re-arms below, and END_SESSION removes the session.
        session.touch_heartbeat(pal.now().0);
    }

    // ── Parse app_data_length + spdm_msg ────────────────────────────
    if ct_len < 2 {
        return Err(SPDM_INVALID_REQUEST);
    }
    let app_data_len =
        u16::from_le_bytes(*plaintext.first_chunk::<2>().ok_or(SPDM_UNSPECIFIED)?) as usize;
    if app_data_len + 2 != ct_len {
        return Err(SPDM_INVALID_REQUEST);
    }
    let spdm_msg = plaintext.get(2..2 + app_data_len).ok_or(SPDM_UNSPECIFIED)?;

    // ── Dispatch on SPDM code ───────────────────────────────────────
    let (spdm_hdr, _) =
        SpdmMsgHdrPdu::ref_from_prefix(spdm_msg).map_err(|_| SPDM_INVALID_REQUEST)?;
    abort_chunk_reassembly_if_interrupted(state, pal, io, vdm, spdm_hdr.code).await;
    let session_state = sessions.find(session_id).ok_or(SPDM_UNSPECIFIED)?.state;
    if session_state == SessionState::Established
        && negotiated.restored_from_hfu
        && !pal.retain_session(session_id)
    {
        return Err(if version >= SpdmVersion::V14 {
            SPDM_REQUEST_SESSION_TERMINATED
        } else {
            SPDM_REQUEST_RESYNCH
        });
    }
    let response_key_type = validate_message_allowed_phase(spdm_hdr.code, session_state)?;

    // After decoding secure inner SPDM code, ensure stale large-message reassembly/response state is cleared.
    let code = spdm_hdr.code;
    if code != ReqRespCode::CHUNK_GET
        && code != ReqRespCode::CHUNK_SEND
        && state.large_msg_ctx.response_in_progress()
    {
        state.large_msg_ctx.reset();
    }

    let head = pal.header_size();
    let mut small_rsp = [0u8; finish::FINISH_RSP_MAX_SPDM_SIZE];
    let mut response = None;
    let spdm_rsp: &[u8] = match code {
        ReqRespCode::FINISH => {
            let session = sessions.find_mut(session_id).ok_or(SPDM_UNSPECIFIED)?;
            let (finish_rsp, finish_rsp_len) =
                finish::handle_finish::<Pal>(version, session, pal, io, spdm_msg).await?;
            small_rsp = finish_rsp;
            &small_rsp[..finish_rsp_len]
        }
        ReqRespCode::END_SESSION => {
            let end_session_ack = end_session::handle_end_session(version, spdm_msg)?;
            small_rsp[..end_session::END_SESSION_ACK_SPDM_SIZE].copy_from_slice(&end_session_ack);
            &small_rsp[..end_session::END_SESSION_ACK_SPDM_SIZE]
        }
        // Without the feature HBEAT_CAP is not advertised, so HEARTBEAT is an
        // unsupported request rather than one to acknowledge.
        #[cfg(not(feature = "spdm-set-heartbeat"))]
        ReqRespCode::HEARTBEAT => return Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
        // With the feature, HEARTBEAT is still unsupported on a connection where
        // the Requester did not set HBEAT_CAP (HeartbeatPeriod is then 0). This
        // matches the libspdm responder.
        #[cfg(feature = "spdm-set-heartbeat")]
        ReqRespCode::HEARTBEAT if !state.heartbeat_enabled() => {
            return Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0))
        }
        #[cfg(feature = "spdm-set-heartbeat")]
        ReqRespCode::HEARTBEAT => {
            const _: () =
                assert!(heartbeat::HEARTBEAT_ACK_SPDM_SIZE <= finish::FINISH_RSP_MAX_SPDM_SIZE);
            let heartbeat_ack = heartbeat::handle_heartbeat(version, spdm_msg)?;
            small_rsp[..heartbeat::HEARTBEAT_ACK_SPDM_SIZE].copy_from_slice(&heartbeat_ack);
            &small_rsp[..heartbeat::HEARTBEAT_ACK_SPDM_SIZE]
        }
        _ => {
            let inner_res = match code {
                ReqRespCode::GET_DIGESTS => {
                    digests::handle_get_digests(state, pal, io, spdm_msg).await
                }
                ReqRespCode::GET_CERTIFICATE => {
                    certificate::handle_get_certificate(state, pal, io, spdm_msg).await
                }
                ReqRespCode::GET_MEASUREMENTS => {
                    measurements::handle_get_measurements_req(state, pal, io, spdm_msg).await
                }
                ReqRespCode::VENDOR_DEFINED_REQUEST => {
                    vendor_defined::handle_vendor_defined_request(
                        vdm, state, pal, io, spdm_msg, true,
                    )
                    .await
                }
                ReqRespCode::CHUNK_GET => {
                    match chunk::handle_chunk_get(state, pal, io, spdm_msg).await {
                        Ok(chunk_rsp) => {
                            let spdm_len =
                                chunk_rsp.len().checked_sub(head).ok_or(SPDM_UNSPECIFIED)?;
                            Ok((chunk_rsp, spdm_len))
                        }
                        Err(e) => Err(e),
                    }
                }
                ReqRespCode::CHUNK_SEND => {
                    match chunk::handle_chunk_send(
                        state,
                        sessions,
                        pal,
                        io,
                        vdm,
                        spdm_msg,
                        Some(session_id),
                        session_state == SessionState::Established,
                    )
                    .await
                    {
                        Ok(chunk_send_ack) => {
                            let spdm_len = chunk_send_ack
                                .len()
                                .checked_sub(head)
                                .ok_or(SPDM_UNSPECIFIED)?;
                            Ok((chunk_send_ack, spdm_len))
                        }
                        Err(e) => Err(e),
                    }
                }
                _ => Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
            };
            let (rsp_buf, spdm_len) = inner_res?;
            let end = head.checked_add(spdm_len).ok_or(SPDM_UNSPECIFIED)?;
            response
                .insert(rsp_buf)
                .get(head..end)
                .ok_or(SPDM_UNSPECIFIED)?
        }
    };

    let session = sessions.find_mut(session_id).ok_or(SPDM_UNSPECIFIED)?;
    let rsp = encrypt_secured_spdm_response(
        pal,
        io,
        session,
        session_id,
        version,
        response_key_type,
        spdm_rsp,
    )
    .await?;
    match code {
        ReqRespCode::FINISH => {
            session.key_schedule.destroy_handshake_secrets();
            session.state = SessionState::Established;
            // Arm the liveness watchdog at the FINISH_RSP transmission point
            // (DSP0274 1.3.0 section 10.20). When the negotiated period is zero
            // (heartbeat disabled / feature off) this clears the deadline. This
            // also replaces the handshake timeout armed at KEY_EXCHANGE.
            session.arm_heartbeat(pal.now().0);
            persist_established_session(state, session, pal, session_id);
        }
        ReqRespCode::END_SESSION => {
            terminate_session(sessions, pal, session_id);
        }
        _ => {
            #[cfg(feature = "spdm-set-heartbeat")]
            if code == ReqRespCode::HEARTBEAT {
                session.touch_heartbeat(pal.now().0);
            }
            if !try_sync_session_seqs(sessions, pal, session_id) {
                return Err(SpdmError::no_response());
            }
        }
    }
    Ok(rsp)
}

fn validate_message_allowed_phase(
    code: ReqRespCode,
    session_state: SessionState,
) -> SpdmResult<SessionKeyType> {
    let application_key = || {
        if session_state == SessionState::Established {
            Ok(SessionKeyType::ResponseDataKey)
        } else {
            Err(SPDM_UNEXPECTED_REQUEST)
        }
    };
    let current_key = || match session_state {
        SessionState::HandshakeInProgress => Ok(SessionKeyType::ResponseHandshakeKey),
        SessionState::Established => Ok(SessionKeyType::ResponseDataKey),
    };

    match code {
        ReqRespCode(0) => Err(SPDM_INVALID_REQUEST),
        ReqRespCode::GET_VERSION
        | ReqRespCode::GET_CAPABILITIES
        | ReqRespCode::NEGOTIATE_ALGORITHMS
        | ReqRespCode::CHALLENGE
        | ReqRespCode::KEY_EXCHANGE => Err(SPDM_UNEXPECTED_REQUEST),
        ReqRespCode::GET_DIGESTS
        | ReqRespCode::GET_CERTIFICATE
        | ReqRespCode::GET_MEASUREMENTS
        | ReqRespCode::END_SESSION => application_key(),
        // HEARTBEAT is only valid in an established secure session, and only
        // supported with the feature (see dispatch).
        #[cfg(feature = "spdm-set-heartbeat")]
        ReqRespCode::HEARTBEAT => application_key(),
        #[cfg(not(feature = "spdm-set-heartbeat"))]
        ReqRespCode::HEARTBEAT => Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
        ReqRespCode::SET_CERTIFICATE => Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
        ReqRespCode::FINISH => {
            if session_state == SessionState::HandshakeInProgress {
                Ok(SessionKeyType::ResponseHandshakeKey)
            } else {
                Err(SPDM_UNEXPECTED_REQUEST)
            }
        }
        ReqRespCode::VENDOR_DEFINED_REQUEST | ReqRespCode::CHUNK_GET | ReqRespCode::CHUNK_SEND => {
            current_key()
        }
        _ => Err(SPDM_UNSUPPORTED_REQUEST.with_data(code.0)),
    }
}

async fn encrypt_secured_spdm_response<'a, Pal: SpdmPal>(
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    session: &mut crate::session::SessionInfo<<Pal as SpdmPalSessionCrypto>::Key, Pal::State>,
    session_id: u32,
    version: SpdmVersion,
    key_type: SessionKeyType,
    spdm_response: &[u8],
) -> SpdmResult<PalBytes<'a, Pal>> {
    let rsp_pt_len = 2 + spdm_response.len();
    let rsp_ct_len = rsp_pt_len;
    let rsp_length_len = rsp_ct_len + AES_256_GCM_TAG_SIZE;
    if rsp_length_len > u16::MAX as usize {
        return Err(SPDM_UNSPECIFIED);
    }

    let mut rsp_plaintext = pal.alloc_bytes(io, rsp_pt_len)?;
    let (len, body) = rsp_plaintext
        .split_first_chunk_mut::<2>()
        .ok_or(SPDM_UNSPECIFIED)?;
    *len = (spdm_response.len() as u16).to_le_bytes();
    copy_exact(body, spdm_response).map_err(|_| SPDM_UNSPECIFIED)?;

    let rsp_length = rsp_length_len as u16;
    let wire_body_len = SECURED_MSG_HDR_SIZE + rsp_length_len;
    let raw_len = pal.header_size() + wire_body_len;
    let mut buf = alloc_padded(pal, io, raw_len).map_err(|_| SPDM_UNSPECIFIED)?;
    let hdr_off = pal.header_size();
    let wire = buf.get_mut(hdr_off..raw_len).ok_or(SPDM_UNSPECIFIED)?;
    let (rsp_aad, body) = wire
        .split_first_chunk_mut::<SECURED_MSG_HDR_SIZE>()
        .ok_or(SPDM_UNSPECIFIED)?;
    encode_aad(session_id, rsp_length, rsp_aad).map_err(|_| SPDM_UNSPECIFIED)?;
    let (rsp_ct, tag_out) = body.split_at_mut(rsp_ct_len);

    let (rsp_written, rsp_tag) = session
        .key_schedule
        .encrypt(
            pal,
            io,
            key_type,
            version.to_u8(),
            rsp_aad,
            &rsp_plaintext,
            rsp_ct,
        )
        .await
        .map_err(|_| SPDM_UNSPECIFIED)?;
    if rsp_written != rsp_ct_len {
        return Err(SPDM_UNSPECIFIED);
    }
    *tag_out
        .first_chunk_mut::<AES_256_GCM_TAG_SIZE>()
        .ok_or(SPDM_UNSPECIFIED)? = rsp_tag;

    Ok(buf)
}

fn copy_exact(dst: &mut [u8], src: &[u8]) -> Result<(), ()> {
    if dst.len() != src.len() {
        return Err(());
    }
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
    Ok(())
}
/// Decodes the SPDM common header from a raw request buffer.
///
/// # Parameters
///
/// * `req` — Raw request bytes as returned by `SpdmPalIo::request()`.
///
/// # Returns
///
/// A `(code, version)` pair. If decoding fails, returns
/// `(ReqRespCode(0), SpdmVersion::V12)` — the dispatcher will then
/// reject the request with [`SPDM_INVALID_REQUEST`] and reply at the
/// current connection version (V1.2 by default).
fn decode_header(req: &[u8]) -> (ReqRespCode, SpdmVersion) {
    match SpdmMsgHdrPdu::ref_from_prefix(req) {
        Ok((hdr, _)) => (
            hdr.code,
            SpdmVersion::from_u8(hdr.version).unwrap_or(SpdmVersion::V12),
        ),
        Err(_) => (ReqRespCode(0), SpdmVersion::V12),
    }
}

#[cfg(all(test, feature = "set-certificate"))]
#[path = "tests/stack_set_certificate.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/version.rs"]
mod version_tests;

#[cfg(test)]
#[path = "tests/secured_session.rs"]
mod secured_session_tests;

#[cfg(test)]
#[path = "tests/capabilities.rs"]
mod capabilities_tests;

#[cfg(test)]
#[path = "tests/certificate.rs"]
mod certificate_tests;

#[cfg(test)]
#[path = "tests/vendor_defined.rs"]
mod vendor_defined_tests;

#[cfg(test)]
#[path = "tests/heartbeat_liveness.rs"]
mod heartbeat_liveness_tests;
