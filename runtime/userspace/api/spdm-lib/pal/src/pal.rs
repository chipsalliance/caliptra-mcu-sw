// Licensed under the Apache-2.0 license

//! Concrete MCU implementation of the SPDM Platform Abstraction Layer.
//!
//! This module defines [`McuSpdmPal`], the MCU-side type that satisfies
//! the [`SpdmPal`](caliptra_mcu_spdm_traits::SpdmPal) super-trait by
//! wrapping a boxed
//! [`SpdmPalTransport`](caliptra_mcu_spdm_traits::SpdmPalTransport)
//! implementation (e.g.,
//! [`McuMctpTransport`](../../../transports/src/mctp.rs)) and re-exposing
//! it as a framed
//! [`SpdmIoTransport`](caliptra_mcu_spdm_traits::SpdmIoTransport) via the
//! companion [`io`](super::io) module.
//!
//! The MCU SPDM stack consumes `McuSpdmPal` as its single entry
//! point for platform-specific I/O.

use super::*;

extern crate alloc;

use alloc::boxed::Box;
use core::cell::UnsafeCell;

use super::measurements::MeasurementProvider;
#[cfg(feature = "spdm-session-retention")]
use super::session_store::McuSpdmSessionStore;
use caliptra_mcu_cert_store::{
    EndorsementStorage, NoEndorsementStorage, SharedCertStore, TaskCertStore,
};
#[cfg(feature = "spdm-session-retention")]
use mcu_caliptra_api::{Cmk, HashState, SHA_CONTEXT_SIZE};

/// MCU implementation of the SPDM Platform Abstraction Layer.
///
/// Generic over `M: MeasurementProvider` and `S: EndorsementStorage` so all
/// measurement and storage dispatch is monomorphized (no dyn).
///
/// Owns the underlying byte-oriented PAL transport (held behind an
/// [`UnsafeCell`] for interior mutability — the SPDM responder is
/// strictly single-task, so we never observe concurrent access) plus a
/// single [`BitmapAllocator`](caliptra_mcu_scratch_alloc::BitmapAllocator) backed by
/// a caller-supplied scratch region. The allocator serves both
/// per-request scratch allocations and any large-message buffer
/// retained on connection state across exchanges.
pub struct McuSpdmPal<M: MeasurementProvider, S: EndorsementStorage = NoEndorsementStorage> {
    /// The wrapped byte-oriented PAL transport.
    pub(crate) transport: UnsafeCell<Box<dyn SpdmPalTransport>>,

    /// Per-task scratch allocator. Lifted to `'static` so its lifetime is
    /// independent of the PAL — long-lived allocations (the in-flight large
    /// SPDM message owned by `LargeTransfer` state) can outlive any single
    /// SPDM request cycle without needing a `'pal` lifetime parameter
    /// threaded through the stack.
    pub(crate) allocator: &'static BitmapAllocator,

    /// Per-task cert store and cache wrapper.
    pub(crate) cert_store: TaskCertStore<S>,

    /// Measurement data provider (monomorphized).
    pub(crate) meas_provider: M,

    /// Endpoint-wide logical request limit advertised as `MaxSPDMmsgSize`.
    ///
    /// This is the maximum across buffered and streamed request paths.
    pub(crate) max_inbound_spdm_request_size: usize,

    /// Scratch-backed capacity for a complete buffered request or response.
    pub(crate) large_buffered_msg_capacity: u16,

    /// Optional persistent session store (wired on DOE, `None` on MCTP).
    #[cfg(feature = "spdm-session-retention")]
    pub(crate) session_store: Option<McuSpdmSessionStore>,
}

impl<M: MeasurementProvider, S: EndorsementStorage> McuSpdmPal<M, S> {
    /// Creates a new `McuSpdmPal` with a measurement provider.
    ///
    /// # Safety
    ///
    /// * `allocator` — A `&'static BitmapAllocator` obtained from
    ///   [`StaticBitmapAllocatorCell::init_once`]. Must be exclusively used
    ///   by the task owning this `McuSpdmPal` (the underlying allocator is
    ///   `!Sync`; using it from multiple tasks is undefined behavior).
    /// * The constructed `McuSpdmPal` must only be driven from a single
    ///   task; calling `recv_request` / `send_response` concurrently is
    ///   undefined behavior (interior mutability is not synchronized).
    ///
    /// # Parameters
    ///
    /// * `max_inbound_spdm_request_size` — Advertised logical request limit across
    ///   buffered and streamed receive paths.
    /// * `large_buffered_msg_capacity` — Scratch-backed buffered-message limit.
    pub unsafe fn new(
        transport: Box<dyn SpdmPalTransport>,
        allocator: &'static BitmapAllocator,
        cert_store: &'static SharedCertStore<S>,
        meas_provider: M,
        max_inbound_spdm_request_size: usize,
        large_buffered_msg_capacity: usize,
    ) -> Self {
        Self {
            transport: UnsafeCell::new(transport),
            allocator,
            cert_store: TaskCertStore::new(cert_store),
            meas_provider,
            max_inbound_spdm_request_size,
            large_buffered_msg_capacity: u16::try_from(large_buffered_msg_capacity)
                .unwrap_or(u16::MAX),
            #[cfg(feature = "spdm-session-retention")]
            session_store: None,
        }
    }

    /// Attaches a persistent session store (used by the DOE SPDM responder).
    #[cfg(feature = "spdm-session-retention")]
    pub fn with_session_store(mut self, session_store: McuSpdmSessionStore) -> Self {
        self.session_store = Some(session_store);
        self
    }

    /// Returns a reference to the attached persistent session store, if any.
    #[cfg(feature = "spdm-session-retention")]
    pub fn session_store(&self) -> Option<&McuSpdmSessionStore> {
        self.session_store.as_ref()
    }

    /// Returns an exclusive reference to the wrapped transport.
    ///
    /// # Safety
    ///
    /// Caller asserts no other reference to the transport is live.
    /// Upheld by the single-task responder invariant.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub(crate) unsafe fn transport_mut(&self) -> &mut Box<dyn SpdmPalTransport> {
        &mut *self.transport.get()
    }

    /// Reports the transport MTU without taking a mutable borrow.
    pub(crate) fn transport_mtu(&self) -> usize {
        unsafe { (*self.transport.get()).mtu() }
    }

    /// Reports whether the transport supports Secured Messages.
    pub(crate) fn transport_secure_supported(&self) -> bool {
        unsafe { (*self.transport.get()).secure_message_supported() }
    }

    /// Secured Message overhead reported by the transport.
    pub(crate) fn transport_sec_msg_overhead(&self) -> usize {
        unsafe { (*self.transport.get()).secured_message_overhead() }
    }

    /// Number of transport-framing header bytes.
    pub(crate) fn transport_header_size(&self) -> usize {
        unsafe { (*self.transport.get()).header_size() }
    }

    pub(crate) fn transport_frame_len_alignment(&self) -> usize {
        unsafe { (*self.transport.get()).frame_len_alignment() }
    }
}

#[cfg(feature = "spdm-session-retention")]
impl<M: MeasurementProvider, S: EndorsementStorage> SpdmPalSessionStore for McuSpdmPal<M, S> {
    fn retain_session(&self, session_id: u32) -> bool {
        match &self.session_store {
            Some(store) => store.retain_session(session_id),
            None => false,
        }
    }

    fn save_session(&self, session: &PersistedSession<Cmk>) -> McuResult<u16> {
        match &self.session_store {
            Some(store) => store.save_session(session),
            None => Err(mcu_error::codes::NOT_IMPLEMENTED),
        }
    }

    fn save_vca(&self, vca: &Self::State) -> McuResult<()> {
        match &self.session_store {
            Some(store) => store.save_vca(vca.context_bytes()?),
            None => Ok(()),
        }
    }

    fn update_seq_numbers(&self, slot: u16, request_seq: u64, response_seq: u64) -> McuResult<()> {
        match &self.session_store {
            Some(store) => store.update_seq_numbers(slot, request_seq, response_seq),
            None => Ok(()),
        }
    }

    fn remove_session(&self, slot: u16, session_id: u32) -> McuResult<()> {
        match &self.session_store {
            Some(store) => store.remove_session(slot, session_id),
            None => Ok(()),
        }
    }

    fn clear_sessions(&self) -> McuResult<()> {
        match &self.session_store {
            Some(store) => store.clear_sessions(),
            None => Ok(()),
        }
    }

    fn restore_sessions(&self, out: &mut [Option<PersistedSession<Cmk>>]) -> McuResult<usize> {
        match &self.session_store {
            Some(store) => store.restore_sessions(out),
            None => Ok(0),
        }
    }

    fn restore_vca(&self) -> McuResult<Option<Self::State>> {
        let Some(store) = &self.session_store else {
            return Ok(None);
        };
        let mut buf = self.allocator.alloc_bytes(SHA_CONTEXT_SIZE)?;
        if store.restore_vca(&mut buf)? {
            Ok(Some(HashState::from_buf(buf)))
        } else {
            Ok(None)
        }
    }
}

#[cfg(not(feature = "spdm-session-retention"))]
impl<M: MeasurementProvider, S: EndorsementStorage> SpdmPalSessionStore for McuSpdmPal<M, S> {}

impl<M: MeasurementProvider, S: EndorsementStorage> SpdmPal for McuSpdmPal<M, S> {
    fn max_inbound_spdm_request_size(&self) -> usize {
        self.max_inbound_spdm_request_size
    }

    async fn generate_nonce(&self, _io: &Self::Io<'_>, out: &mut [u8]) -> McuResult<()> {
        mcu_caliptra_api::rng_generate(self.allocator, out).await
    }
}
