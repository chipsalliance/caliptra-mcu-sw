// Licensed under the Apache-2.0 license

//! Session persistence abstraction for the SPDM stack.
//!
//! Defines [`SpdmPalSessionStore`] and [`PersistedSession`] so the SPDM
//! stack can save, update, remove, clear, and restore established secure
//! sessions across hitless firmware updates without coupling the protocol
//! stack to platform-specific key formats or SRAM layouts.

use super::*;

/// Key exchange algorithm negotiated for the SPDM connection.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum SpdmPalKeyExAlgo {
    #[default]
    None,
    Dhe,
    Kem,
}

/// Snapshot of an established SPDM session for persistence across hitless updates.
///
/// Generic over the platform's opaque key handle `K` ([`SpdmPalSessionCrypto::Key`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedSession<K: Clone> {
    /// Persistent store slot index assigned by the PAL.
    pub slot: u16,
    /// Combined session ID: `(rsp_session_id << 16) | req_session_id`.
    pub session_id: u32,
    /// Next expected request sequence number.
    pub request_seq: u64,
    /// Next outbound response sequence number.
    pub response_seq: u64,
    /// Peer-advertised `DataTransferSize`.
    pub peer_data_transfer_size: u32,
    /// Peer-advertised `MaxSPDMmsgSize`.
    pub peer_max_spdm_msg_size: u32,
    /// Peer-advertised capability flags (raw `u32` bitmask).
    pub peer_cap_flags: u32,
    /// Negotiated SPDM version byte (`0x12`, `0x13`, `0x14`).
    pub version: u8,
    /// Negotiated asymmetric signing algorithm.
    pub asym_algo: SpdmPalAsymAlgo,
    /// Negotiated `OtherParamsSelection` bitmap (`MULTI_KEY_CONN`, `OPAQUE_DATA_FMT1`, etc.).
    pub other_param_sel: u8,
    /// Negotiated key exchange algorithm (`Dhe` or `Kem`).
    pub key_ex_algo: SpdmPalKeyExAlgo,
    /// Opaque handle for `request_data_secret`.
    pub request_data_secret: K,
    /// Opaque handle for `response_data_secret`.
    pub response_data_secret: K,
}

/// Platform session-store interface for retaining established SPDM sessions
/// across hitless firmware updates.
///
/// All methods provide default no-op implementations so platforms or test
/// harnesses that do not persist sessions require no additional boilerplate.
pub trait SpdmPalSessionStore: SpdmPalSessionCrypto + SpdmPalHash {
    /// Responder policy hook for retaining a session (`TerminationPolicy == 1`)
    /// across hitless firmware updates.
    ///
    /// * At `FINISH`: if `true`, the session is persisted; if `false`, the
    ///   session remains in volatile RAM only and is not persisted.
    /// * After HFU restoration: if `false`, the restored session is terminated
    ///   on the next secured request with `RequestResynch` (SPDM <= 1.3) or
    ///   `RequestSessionTerminated` (SPDM 1.4+).
    fn retain_session(&self, _session_id: u32) -> bool {
        false
    }

    /// Persist a newly established session record when `TerminationPolicy == 1`,
    /// returning the assigned persistent slot index.
    fn save_session(&self, _session: &PersistedSession<Self::Key>) -> McuResult<u16> {
        Err(mcu_error::codes::NOT_IMPLEMENTED)
    }

    /// Persist the connection's running `VCA` transcript hash state.
    fn save_vca(&self, _vca: &Self::State) -> McuResult<()> {
        Ok(())
    }

    /// Update the persisted sequence numbers for an established retained session at `slot`.
    fn update_seq_numbers(
        &self,
        _slot: u16,
        _request_seq: u64,
        _response_seq: u64,
    ) -> McuResult<()> {
        Ok(())
    }

    /// Remove a single retained session record at `slot` matching `session_id`
    /// on `END_SESSION`, `DecryptError`, or Responder policy termination.
    fn remove_session(&self, _slot: u16, _session_id: u32) -> McuResult<()> {
        Ok(())
    }

    /// Clear all retained session records for this responder's transport (e.g. on `GET_VERSION`).
    fn clear_sessions(&self) -> McuResult<()> {
        Ok(())
    }

    /// Load retained sessions for this responder's transport into `out`.
    ///
    /// Returns the number of restored sessions written to `out[..count]`.
    fn restore_sessions(
        &self,
        _out: &mut [Option<PersistedSession<Self::Key>>],
    ) -> McuResult<usize> {
        Ok(0)
    }

    /// Restore the connection's running `VCA` transcript hash state, if persisted.
    fn restore_vca(&self) -> McuResult<Option<Self::State>> {
        Ok(None)
    }
}
