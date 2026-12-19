// Licensed under the Apache-2.0 license

//! SPDM secure session management.
//!
//! Owns the fixed-size session table ([`SessionManager`]) and
//! per-session state ([`SessionInfo`]). Session lifecycle:
//!
//! 1. KEY_EXCHANGE → [`SessionManager::create_session`] →
//!    `HandshakeInProgress`
//! 2. FINISH → state = `Established`, handshake keys destroyed
//! 3. Session used for secured message framing
//! 4. GET_VERSION or error → [`SessionManager::remove_all_and_destroy`]

use caliptra_mcu_spdm_codec::{CapFlags, HeartBeatPeriod, OtherParamSupport, SpdmVersion};
use caliptra_mcu_spdm_traits::{McuResult, SpdmPalAsymAlgo, SpdmPalHash, SpdmPalIo};
use core::ops::{Deref, DerefMut};

use crate::error::{SpdmResult, SPDM_SESSION_LIMIT_EXCEEDED};
use crate::key_schedule::{spdm_version_str, KeySchedule};

// ── Session state ───────────────────────────────────────────────────

/// Session lifecycle state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// KEY_EXCHANGE_RSP sent, waiting for FINISH.
    HandshakeInProgress,
    /// FINISH done, data keys active.
    Established,
}

/// Per-session negotiated connection parameters.
///
/// Captured when the session is created during `KEY_EXCHANGE` and persisted
/// across hitless firmware updates when `termination_policy` is `true`.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct SessionNegotiatedState {
    /// Negotiated SPDM version (`V12`, `V13`, `V14`).
    pub version: SpdmVersion,
    /// Negotiated asymmetric signing algorithm (`EccP384` or `MlDsa87`).
    pub asym_algo: SpdmPalAsymAlgo,
    /// Negotiated `OtherParamsSelection` bitmap (`MULTI_KEY_CONN`, etc.).
    pub other_param_sel: OtherParamSupport,
    /// Whether this session is retained in persistent storage (`TerminationPolicy == 1`
    /// and allowed by the Responder's `retain_session` policy).
    pub termination_policy: bool,
    /// Whether this session was restored from persistent storage after a hitless update.
    pub restored_from_hfu: bool,
    /// Peer-advertised capability flags (`CHUNK`, `LARGE_RESP`, etc.).
    pub peer_cap_flags: CapFlags,
    /// Peer-advertised `DataTransferSize`.
    pub peer_data_transfer_size: u32,
    /// Peer-advertised `MaxSPDMmsgSize`.
    pub peer_max_spdm_msg_size: u32,
}

impl SessionNegotiatedState {
    /// Construct default per-session parameters for a given SPDM version.
    #[inline]
    pub const fn default_for_version(version: SpdmVersion) -> Self {
        Self {
            version,
            asym_algo: SpdmPalAsymAlgo::EccP384,
            other_param_sel: OtherParamSupport::EMPTY,
            termination_policy: false,
            restored_from_hfu: false,
            peer_cap_flags: CapFlags::EMPTY,
            peer_data_transfer_size: 0,
            peer_max_spdm_msg_size: 0,
        }
    }
}

// ── Per-session TH transcript ───────────────────────────────────────

/// Per-session TH transcript hash state.
///
/// Wraps the PAL's running-hash state (`S`) with methods that enforce
/// the correct TH feeding order.
///
/// The TH is started by **forking** (cloning) the connection's
/// running VCA hash state via [`init_from_running`](Self::init_from_running).
/// This ensures the raw VCA message bytes are already consumed in
/// the hash, producing `TH = hash(raw_VCA ‖ …)` as SPDM
/// requires. Handlers then append cert_chain_hash,
/// KEY_EXCHANGE_REQ, KEY_EXCHANGE_RSP, signature, FINISH_REQ, and
/// FINISH_RSP.
///
/// # Heap allocation
///
/// When `S = HashState` (the caliptra-api backend), each
/// `Option<S>` allocates 200 bytes on the global heap via `Box`.
/// One instance exists per session, so N concurrent sessions add
/// `N × 200` bytes of heap for TH. The owning [`SessionInfo`] is also
/// heap-allocated by [`SessionManager::create_session`], so secure
/// session state does not inflate the responder task future while no
/// session is active.
pub struct SessionTranscript<S> {
    th: Option<S>,
}

impl<S> Default for SessionTranscript<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> SessionTranscript<S> {
    pub const fn new() -> Self {
        Self { th: None }
    }

    /// Fork the running VCA hash state into this session's TH.
    ///
    /// The cloned state already contains the raw VCA message bytes
    /// (GET_VERSION ‖ VERSION ‖ … ‖ ALGORITHMS). Subsequent
    /// [`Self::append`] calls add cert_chain_hash, KEY_EXCHANGE_REQ,
    /// KEY_EXCHANGE_RSP, etc., producing the correct TH input:
    ///
    /// ```text
    /// TH = hash(raw_VCA ‖ cert_chain_hash ‖ req ‖ rsp_partial)
    /// ```
    ///
    /// **Do not** feed `hash(VCA)` into a fresh hash — that would
    /// produce `hash(hash(VCA) ‖ …)`, which is incorrect per
    /// SPDM
    pub fn init_from_running<H: SpdmPalHash<State = S>>(
        &mut self,
        hash: &H,
        io: &impl SpdmPalIo,
        running: &S,
    ) -> McuResult<()> {
        self.th = Some(hash.hash_clone(io, running)?);
        Ok(())
    }

    /// Append data to the running TH.
    pub fn append<'a, H: SpdmPalHash<State = S> + 'a>(
        &'a mut self,
        hash: &'a H,
        io: &'a impl SpdmPalIo,
        data: &'a [u8],
    ) -> impl core::future::Future<Output = McuResult<()>> + 'a {
        crate::transcript::NoInlineFut(async move {
            let state = self.th.as_mut().ok_or(mcu_error::codes::INVARIANT)?;
            hash.hash_update(io, state, data).await
        })
    }

    /// Clone the running state and finalize the clone to produce a
    /// digest, leaving the original state intact for further appending.
    ///
    /// Used for TH1 (signing) and TH1' (HMAC) snapshots.
    pub fn clone_and_finalize<'a, H: SpdmPalHash<State = S> + 'a>(
        &'a self,
        hash: &'a H,
        io: &'a impl SpdmPalIo,
        out: &'a mut [u8],
    ) -> impl core::future::Future<Output = McuResult<()>> + 'a {
        crate::transcript::NoInlineFut(async move {
            let state = self.th.as_ref().ok_or(mcu_error::codes::INVARIANT)?;
            let mut clone = hash.hash_clone(io, state)?;
            hash.hash_finish(io, &mut clone, out).await
        })
    }

    /// Finalize destructively (last use — e.g. TH2).
    pub async fn finalize<H: SpdmPalHash<State = S>>(
        &mut self,
        hash: &H,
        io: &impl SpdmPalIo,
        out: &mut [u8],
    ) -> McuResult<()> {
        let state = self.th.as_mut().ok_or(mcu_error::codes::INVARIANT)?;
        hash.hash_finish(io, state, out).await?;
        self.th = None;
        Ok(())
    }
}

// ── SessionInfo ─────────────────────────────────────────────────────

/// Per-session state.
///
/// `K` = [`SpdmPalSessionCrypto::Key`], `S` = [`SpdmPalHash::State`].
pub struct SessionInfo<K: Clone, S> {
    /// Combined session ID: `(rsp_session_id << 16) | req_session_id`.
    pub session_id: u32,
    /// Persistent store slot index when retained in persistent storage.
    pub persistent_slot: Option<u16>,
    /// Lifecycle state.
    pub state: SessionState,
    /// Per-session negotiated connection parameters.
    pub negotiated: SessionNegotiatedState,
    /// Key schedule (owns all CMK handles for this session).
    pub key_schedule: KeySchedule<K>,
    /// Per-session TH transcript hash state.
    pub transcript: SessionTranscript<S>,
    /// HeartbeatPeriod negotiated for this session; `DISABLED` (zero) disables
    /// the watchdog.
    pub heartbeat_period: HeartBeatPeriod,
    /// Absolute watchdog deadline (monotonic ms); `None` while unarmed.
    pub deadline_ms: Option<u64>,
}

impl<K: Clone, S> Drop for SessionInfo<K, S> {
    fn drop(&mut self) {
        self.key_schedule.destroy_all();
        // NOTE: The physical backing memory slot of this SessionInfo structure in the coordinator pool
        // is guaranteed to be securely zeroized/wiped inside `ScratchBox::drop()` upon slot reclamation.
    }
}

impl<K: Clone, S> SessionInfo<K, S> {
    /// Construct a new `SessionInfo` value. Caller is responsible for
    /// wrapping it in the appropriate box type via the PAL allocator.
    pub fn new(session_id: u32, version: SpdmVersion) -> Self {
        Self::with_negotiated(
            session_id,
            SessionNegotiatedState::default_for_version(version),
        )
    }

    /// Construct a new `SessionInfo` with explicit per-session negotiated parameters.
    pub fn with_negotiated(session_id: u32, negotiated: SessionNegotiatedState) -> Self {
        Self {
            session_id,
            persistent_slot: None,
            state: SessionState::HandshakeInProgress,
            negotiated,
            key_schedule: KeySchedule::new(spdm_version_str(negotiated.version)),
            transcript: SessionTranscript::new(),
            heartbeat_period: HeartBeatPeriod::DISABLED,
            deadline_ms: None,
        }
    }

    /// Construct an established `SessionInfo` from restored persistence state.
    pub fn from_restored(
        session_id: u32,
        persistent_slot: u16,
        negotiated: SessionNegotiatedState,
        request_data_secret: K,
        response_data_secret: K,
        request_seq: u64,
        response_seq: u64,
    ) -> Self {
        Self {
            session_id,
            persistent_slot: Some(persistent_slot),
            state: SessionState::Established,
            negotiated,
            key_schedule: KeySchedule::from_restored_data_keys(
                spdm_version_str(negotiated.version),
                request_data_secret,
                response_data_secret,
                request_seq,
                response_seq,
            ),
            transcript: SessionTranscript::new(),
            heartbeat_period: HeartBeatPeriod::DISABLED,
            deadline_ms: None,
        }
    }

    /// Arm the liveness watchdog at session establishment. Sets the deadline to
    /// `now_ms + HEARTBEAT_TIMEOUT_MULTIPLIER * period` (the DSP0274 "terminate
    /// after two successive missed HeartbeatPeriods" rule). When the negotiated
    /// period is zero (heartbeat disabled for this session) it clears the
    /// deadline, which also drops the handshake timeout armed at KEY_EXCHANGE.
    pub fn arm_heartbeat(&mut self, now_ms: u64) {
        self.deadline_ms = self.heartbeat_deadline(now_ms);
    }

    /// Restart the liveness watchdog on any secured traffic. Only re-arms an
    /// already-armed watchdog; a session with heartbeat disabled stays inert.
    pub fn touch_heartbeat(&mut self, now_ms: u64) {
        // A HandshakeInProgress session's deadline is the fixed handshake
        // timeout; traffic before FINISH must not extend or clear it.
        if self.state == SessionState::Established && self.deadline_ms.is_some() {
            self.deadline_ms = self.heartbeat_deadline(now_ms);
        }
    }

    fn heartbeat_deadline(&self, now_ms: u64) -> Option<u64> {
        if !self.heartbeat_period.is_enabled() {
            return None;
        }
        let window_ms = crate::heartbeat::HEARTBEAT_TIMEOUT_MULTIPLIER
            .saturating_mul(self.heartbeat_period.secs() as u64)
            .saturating_mul(1000);
        Some(now_ms.saturating_add(window_ms))
    }

    /// Arm the handshake-completion timeout when KEY_EXCHANGE_RSP is built:
    /// deadline `now_ms + HANDSHAKE_TIMEOUT_MS`, whatever the HeartbeatPeriod.
    /// [`Self::arm_heartbeat`] at FINISH replaces it with the heartbeat
    /// deadline, or clears it when the period is zero. Until then
    /// [`SessionManager::expire_due`] tears the session down at the deadline.
    pub fn arm_handshake_timeout(&mut self, now_ms: u64) {
        if self.state == SessionState::HandshakeInProgress {
            self.deadline_ms = Some(now_ms.saturating_add(crate::heartbeat::HANDSHAKE_TIMEOUT_MS));
        }
    }
}

// ── SessionManager ──────────────────────────────────────────────────

/// Fixed-size session table.
///
/// `K` = key handle, `S` = hash state, `B` = box type wrapping
/// `SessionInfo<K, S>`, `N` = max concurrent sessions.
pub struct SessionManager<K: Clone, S, B, const N: usize> {
    sessions: [Option<B>; N],
    next_rsp_session_id: u16,
    _phantom: core::marker::PhantomData<(K, S)>,
}

impl<K: Clone, S, B, const N: usize> Default for SessionManager<K, S, B, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Clone, S, B, const N: usize> SessionManager<K, S, B, N> {
    pub fn new() -> Self {
        Self {
            sessions: core::array::from_fn(|_| None),
            next_rsp_session_id: 1,
            _phantom: core::marker::PhantomData,
        }
    }
}

impl<K: Clone, S, B: Deref<Target = SessionInfo<K, S>> + DerefMut, const N: usize>
    SessionManager<K, S, B, N>
{
    /// Allocate a new session slot.
    ///
    /// `alloc_fn` is called to wrap the constructed `SessionInfo` in the
    /// platform box type (e.g., `ScratchBox` from bitmap, or `Box` in tests).
    ///
    /// Returns the combined session ID on success. The session starts
    /// in [`SessionState::HandshakeInProgress`].
    pub fn create_session(
        &mut self,
        req_session_id: u16,
        version: SpdmVersion,
        alloc_fn: impl FnOnce(SessionInfo<K, S>) -> McuResult<B>,
    ) -> SpdmResult<u32> {
        self.create_session_with_negotiated(
            req_session_id,
            SessionNegotiatedState::default_for_version(version),
            alloc_fn,
        )
    }

    /// Allocate a new session slot with explicit per-session negotiated parameters.
    pub fn create_session_with_negotiated(
        &mut self,
        req_session_id: u16,
        negotiated: SessionNegotiatedState,
        alloc_fn: impl FnOnce(SessionInfo<K, S>) -> McuResult<B>,
    ) -> SpdmResult<u32> {
        let rsp_id = self.alloc_rsp_session_id(req_session_id)?;
        let session_id = ((rsp_id as u32) << 16) | (req_session_id as u32);
        self.insert_with_negotiated(session_id, negotiated, alloc_fn)?;
        Ok(session_id)
    }

    pub(crate) fn insert_with_negotiated(
        &mut self,
        session_id: u32,
        negotiated: SessionNegotiatedState,
        alloc_fn: impl FnOnce(SessionInfo<K, S>) -> McuResult<B>,
    ) -> SpdmResult<&mut SessionInfo<K, S>> {
        let slot = self
            .sessions
            .iter()
            .position(|s| s.is_none())
            .ok_or(SPDM_SESSION_LIMIT_EXCEEDED)?;
        let entry = &mut self.sessions[slot];
        *entry = Some(alloc_fn(SessionInfo::with_negotiated(
            session_id, negotiated,
        ))?);
        entry
            .as_mut()
            .map(|b| &mut **b)
            .ok_or(SPDM_SESSION_LIMIT_EXCEEDED)
    }

    /// Insert an already-established restored session into the session table.
    pub fn restore_session(
        &mut self,
        info: SessionInfo<K, S>,
        alloc_fn: impl FnOnce(SessionInfo<K, S>) -> McuResult<B>,
    ) -> McuResult<()> {
        let rsp_id = (info.session_id >> 16) as u16;
        if rsp_id == 0 || self.has_rsp_id(rsp_id) {
            return Err(mcu_error::codes::INVARIANT);
        }
        let slot = self
            .sessions
            .iter()
            .position(|s| s.is_none())
            .ok_or(mcu_error::codes::INVARIANT)?;
        self.sessions[slot] = Some(alloc_fn(info)?);
        self.advance_past_rsp_id(rsp_id);
        Ok(())
    }

    pub(crate) fn has_rsp_id(&self, rsp_id: u16) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|s| (s.session_id >> 16) as u16 == rsp_id)
    }

    pub(crate) fn advance_past_rsp_id(&mut self, rsp_id: u16) {
        if self.next_rsp_session_id == rsp_id {
            self.next_rsp_session_id = self.next_rsp_session_id.wrapping_add(1);
            if self.next_rsp_session_id == 0 {
                self.next_rsp_session_id = 1;
            }
        }
    }

    /// Look up a session by combined ID.
    pub fn find(&self, session_id: u32) -> Option<&SessionInfo<K, S>> {
        self.sessions
            .iter()
            .flatten()
            .find(|s| s.session_id == session_id)
            .map(|b| &**b)
    }

    /// Look up a session by combined ID (mutable).
    pub fn find_mut(&mut self, session_id: u32) -> Option<&mut SessionInfo<K, S>> {
        self.sessions
            .iter_mut()
            .flatten()
            .find(|s| s.session_id == session_id)
            .map(|b| &mut **b)
    }

    /// Remove a session and clear all local key blobs.
    pub fn remove_and_destroy(&mut self, session_id: u32) {
        for slot in self.sessions.iter_mut() {
            if slot.as_ref().is_some_and(|s| s.session_id == session_id) {
                if let Some(info) = slot.as_mut() {
                    info.key_schedule.destroy_all();
                }
                *slot = None;
                return;
            }
        }
    }

    /// Nearest liveness-watchdog deadline (monotonic ms) across all armed
    /// sessions, or `None` if no session has an armed watchdog. The run loop
    /// uses this to schedule its timeout wake.
    pub fn nearest_deadline_ms(&self) -> Option<u64> {
        self.sessions
            .iter()
            .flatten()
            .filter_map(|s| s.deadline_ms)
            .min()
    }

    /// Tear down every session whose liveness watchdog has expired at `now_ms`
    /// (deadline reached). Keys are erased via the same path as
    /// [`Self::remove_and_destroy`]. Returns the number of sessions cleared.
    pub fn expire_due(&mut self, now_ms: u64) -> usize {
        let mut cleared = 0;
        for slot in self.sessions.iter_mut() {
            let expired = slot
                .as_ref()
                .and_then(|s| s.deadline_ms)
                .is_some_and(|d| now_ms >= d);
            if expired {
                if let Some(info) = slot.as_mut() {
                    info.key_schedule.destroy_all();
                }
                *slot = None;
                cleared += 1;
            }
        }
        cleared
    }

    /// Remove all sessions and clear all local key blobs.
    pub fn remove_all_and_destroy(&mut self) {
        for slot in self.sessions.iter_mut() {
            if let Some(info) = slot.as_mut() {
                info.key_schedule.destroy_all();
            }
            *slot = None;
        }
    }

    /// Check if any session is in the handshake phase.
    pub fn has_handshake_in_progress(&self) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|s| s.state == SessionState::HandshakeInProgress)
    }

    /// Allocate a responder session ID that doesn't collide with
    /// existing sessions. Skips ID 0.
    pub(crate) fn alloc_rsp_session_id(&mut self, _req_id: u16) -> SpdmResult<u16> {
        // Try up to N+1 IDs (to handle wrap-around)
        for _ in 0..=N {
            let rsp_id = self.next_rsp_session_id;
            self.next_rsp_session_id = self.next_rsp_session_id.wrapping_add(1);
            if self.next_rsp_session_id == 0 {
                self.next_rsp_session_id = 1;
            }

            if !self.has_rsp_id(rsp_id) {
                return Ok(rsp_id);
            }
        }
        Err(SPDM_SESSION_LIMIT_EXCEEDED)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use caliptra_mcu_spdm_traits::{SpdmPalHashAlgo, SpdmPalIoKind};
    use futures::executor::block_on;
    use std::boxed::Box;
    use std::vec::Vec;

    struct TestIo;

    impl SpdmPalIo for TestIo {
        fn kind(&self) -> SpdmPalIoKind {
            SpdmPalIoKind::Message
        }

        fn request(&self) -> &[u8] {
            &[]
        }
    }

    struct RecordingHash;

    impl SpdmPalHash for RecordingHash {
        type State = Vec<u8>;

        async fn hash_init(
            &self,
            _io: &impl SpdmPalIo,
            _algo: SpdmPalHashAlgo,
            seed: &[u8],
        ) -> McuResult<Self::State> {
            Ok(seed.to_vec())
        }

        async fn hash_update(
            &self,
            _io: &impl SpdmPalIo,
            state: &mut Self::State,
            data: &[u8],
        ) -> McuResult<()> {
            state.extend_from_slice(data);
            Ok(())
        }

        fn hash_clone(&self, _io: &impl SpdmPalIo, state: &Self::State) -> McuResult<Self::State> {
            Ok(state.clone())
        }

        async fn hash_finish(
            &self,
            _io: &impl SpdmPalIo,
            state: &mut Self::State,
            out: &mut [u8],
        ) -> McuResult<()> {
            out[..state.len()].copy_from_slice(state);
            Ok(())
        }
    }

    type TestManager<const N: usize> = SessionManager<u8, (), Box<SessionInfo<u8, ()>>, N>;

    fn create<const N: usize>(sessions: &mut TestManager<N>, requester_id: u16) -> SpdmResult<u32> {
        sessions.create_session(requester_id, SpdmVersion::V12, |info| Ok(Box::new(info)))
    }

    #[test]
    fn capacity_is_enforced_and_released_slot_is_reusable() {
        let mut sessions = TestManager::<2>::new();
        let first = create(&mut sessions, 0x1001).unwrap();
        let second = create(&mut sessions, 0x1002).unwrap();

        assert!(sessions.find(first).is_some());
        assert!(sessions.find(second).is_some());
        assert_eq!(
            create(&mut sessions, 0x1003),
            Err(SPDM_SESSION_LIMIT_EXCEEDED)
        );

        sessions.remove_and_destroy(first);
        let replacement = create(&mut sessions, 0x1003).unwrap();
        assert!(sessions.find(first).is_none());
        assert!(sessions.find(second).is_some());
        assert!(sessions.find(replacement).is_some());
    }

    #[test]
    fn recreated_session_does_not_accept_stale_session_id() {
        let mut sessions = TestManager::<1>::new();
        let old_session = create(&mut sessions, 0x1234).unwrap();

        sessions.remove_and_destroy(old_session);
        let new_session = create(&mut sessions, 0x1234).unwrap();

        assert_ne!(new_session, old_session);
        assert!(sessions.find(old_session).is_none());
        assert!(sessions.find(new_session).is_some());
    }

    #[test]
    fn remove_all_clears_handshake_and_established_sessions() {
        let mut sessions = TestManager::<2>::new();
        let handshake = create(&mut sessions, 0x1001).unwrap();
        let established = create(&mut sessions, 0x1002).unwrap();
        sessions.find_mut(established).unwrap().state = SessionState::Established;

        assert!(sessions.has_handshake_in_progress());
        sessions.remove_all_and_destroy();

        assert!(!sessions.has_handshake_in_progress());
        assert!(sessions.find(handshake).is_none());
        assert!(sessions.find(established).is_none());
        assert!(create(&mut sessions, 0x1003).is_ok());
    }

    #[test]
    fn transcript_preserves_order_and_snapshot_does_not_consume_state() {
        let hash = RecordingHash;
        let io = TestIo;
        let running_vca = Vec::from(&b"VCA"[..]);
        let mut transcript = SessionTranscript::new();
        transcript
            .init_from_running(&hash, &io, &running_vca)
            .unwrap();

        block_on(transcript.append(&hash, &io, b"CERT")).unwrap();
        block_on(transcript.append(&hash, &io, b"KEY_EXCHANGE")).unwrap();

        let mut snapshot = [0u8; 64];
        block_on(transcript.clone_and_finalize(&hash, &io, &mut snapshot)).unwrap();
        let expected_snapshot = b"VCACERTKEY_EXCHANGE";
        assert_eq!(&snapshot[..expected_snapshot.len()], expected_snapshot);

        block_on(transcript.append(&hash, &io, b"FINISH")).unwrap();
        let mut final_transcript = [0u8; 64];
        block_on(transcript.finalize(&hash, &io, &mut final_transcript)).unwrap();
        let expected_final = b"VCACERTKEY_EXCHANGEFINISH";
        assert_eq!(&final_transcript[..expected_final.len()], expected_final);
        assert!(transcript.th.is_none());
    }
}
