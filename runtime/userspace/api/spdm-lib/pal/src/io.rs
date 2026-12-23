// Licensed under the Apache-2.0 license

//! MCU-side [`SpdmPalIo`] / [`SpdmPalIoTransport`] implementations.
//!
//! This module bridges the framed-request/response interface that the
//! SPDM stack drives
//! ([`SpdmPalIoTransport`](caliptra_mcu_spdm_traits::SpdmPalIoTransport))
//! onto the byte-oriented platform transport
//! ([`SpdmPalTransport`](caliptra_mcu_spdm_traits::SpdmPalTransport))
//! held inside [`McuSpdmPal`].
//!
//! # Buffer flow
//!
//! On every `recv_request`:
//!
//! 1. A single `header_size + mtu` buffer is allocated, plus
//!    `SECURED_MSG_OVERHEAD` when the transport carries secured messages
//!    (`DataTransferSize` excludes that overhead); the transport writes
//!    both its framing header *and* the SPDM payload into it (no shift /
//!    copy is performed afterwards).
//! 2. The buffer is shrunk to the actual frame length, releasing the
//!    trailing slots back to the pool.
//! 3. The resulting [`McuSpdmIo`] is returned to the stack and keeps
//!    the frame alive until it is dropped.
//!
//! On `send_response`, the caller-provided `msg` already has the
//! SPDM payload at offset `header_size()`; the transport fills
//! `msg[0..header_size()]` in place.
//!
//! # Soundness
//!
//! `McuSpdmPal::transport_mut` is the only `&mut` borrow of the
//! inner transport, and the SPDM responder is strictly single-task,
//! so the `UnsafeCell`-based interior mutability is never observed
//! concurrently. See [`McuSpdmPal::transport_mut`] for the contract.

use super::measurements::MeasurementProvider;
use super::*;
use caliptra_mcu_cert_store::EndorsementStorage;
use caliptra_mcu_spdm_codec::SECURED_MSG_OVERHEAD;

/// Per-IO handle returned by [`McuSpdmPal::recv_request`].
///
/// Holds the received SPDM frame (transport header + SPDM payload)
/// and its [`SpdmPalIoKind`] (plain vs. secured) as classified by
/// the underlying [`SpdmPalTransport`]. The transport-framing bytes
/// occupy the first `header_size` bytes of `frame`;
/// [`SpdmPalIo::request`] returns the SPDM-only suffix.
///
/// Sized to be small (`BitmapBytes` + `u8` + `SpdmPalIoKind`) so it
/// can live cheaply across `.await` points in the stack's run loop.
pub struct McuSpdmIo<'a> {
    /// RAII handle to the received frame. Borrows from the
    /// allocator on [`McuSpdmPal`]; the underlying slots are
    /// released when this `McuSpdmIo` is dropped.
    frame: BitmapBytes<'a>,
    /// Number of transport-framing bytes at the start of `frame`.
    /// Stored as `u8` because no real transport uses > 255 bytes of
    /// framing.
    header_size: u8,
    /// Whether the frame is plain SPDM or an SPDM Secured Message,
    /// as reported by the transport.
    kind: SpdmPalIoKind,
}

impl SpdmPalIo for McuSpdmIo<'_> {
    /// Returns the message kind classified by the transport.
    ///
    /// # Returns
    ///
    /// [`SpdmPalIoKind::Message`] for a plain SPDM frame or
    /// [`SpdmPalIoKind::SecuredMessage`] for a Secured Message.
    fn kind(&self) -> SpdmPalIoKind {
        self.kind
    }

    /// Returns the SPDM payload (transport header stripped).
    ///
    /// # Returns
    ///
    /// `frame[header_size..]` — the SPDM message bytes, ready to
    /// be decoded by the stack.
    fn request(&self) -> &[u8] {
        &self.frame[self.header_size as usize..]
    }
}

impl<M: MeasurementProvider, S: EndorsementStorage> SpdmPalIoTransport for McuSpdmPal<M, S> {
    type Io<'a>
        = McuSpdmIo<'a>
    where
        Self: 'a;

    /// Reports whether the underlying transport supports SPDM
    /// Secured Messages.
    ///
    /// # Returns
    ///
    /// `true` if the transport can frame and deliver Secured
    /// Messages; `false` if only plain SPDM is supported.
    fn secure_message_supported(&self) -> bool {
        self.transport_secure_supported()
    }

    /// Number of transport-framing bytes reserved at the start of
    /// every send / receive buffer.
    ///
    /// # Returns
    ///
    /// Byte count to skip when reading an SPDM payload and to leave
    /// uninitialised when building a response (the transport fills
    /// those bytes in place inside [`Self::send_response`]).
    fn header_size(&self) -> usize {
        self.transport_header_size()
    }

    fn send_len_alignment(&self) -> usize {
        self.transport_send_len_alignment()
    }

    /// Maximum SPDM payload the transport will carry in a single
    /// message, excluding [`Self::header_size`].
    ///
    /// # Returns
    ///
    /// The transport MTU in bytes — used by the stack to populate
    /// `DataTransferSize` / `MaxSPDMmsgSize` in `CAPABILITIES`.
    fn mtu(&self) -> usize {
        self.transport_mtu()
    }

    /// Blocks until the next SPDM request arrives from the peer.
    ///
    /// Resets the per-IO allocator, reserves a single
    /// `header_size + mtu` scratch buffer (plus secured-message
    /// overhead on secure-capable transports), lets the transport fill
    /// it in place, and shrinks the buffer to the actual frame
    /// length. The returned [`McuSpdmIo`] owns the slots backing
    /// the frame for the duration of the exchange.
    ///
    /// # Returns
    ///
    /// * `Ok(McuSpdmIo)` — RAII handle to the received frame.
    ///
    /// # Errors
    ///
    /// * `OUT_OF_MEMORY` — the scratch region is too small for the
    ///   receive buffer (configuration error at construction time).
    /// * Any [`McuErrorCode`] surfaced by the underlying
    ///   [`SpdmPalTransport::recv_request`].
    async fn recv_request(&self) -> McuResult<Self::Io<'_>> {
        // Transient allocations are released by RAII. The persistent large-message
        // buffer (if any) lives on ConnectionState and survives across cycles.

        // Need room for header + MTU; the transport writes both into the
        // same buffer (no shifting). A secured request may carry a full
        // MTU of SPDM plus the secured-message overhead.
        let header = self.transport_header_size();
        let mtu = self.transport_mtu();
        let secured_overhead = if self.transport_secure_supported() {
            SECURED_MSG_OVERHEAD
        } else {
            0
        };
        let mut buf = self
            .allocator
            .alloc_bytes(header + mtu + secured_overhead)?;

        // SAFETY: single-task responder; no other `&mut` borrow exists.
        let transport = unsafe { self.transport_mut() };
        let (kind, len) = transport.recv_request(buf.as_mut_slice()).await?;
        // Plain messages keep the previous `header + mtu` bound.
        let len = match kind {
            SpdmPalIoKind::Message => len.min(header + mtu),
            SpdmPalIoKind::SecuredMessage => len,
        };
        buf.shrink(len)?;

        Ok(McuSpdmIo {
            frame: buf,
            header_size: header as u8,
            kind,
        })
    }

    /// Sends an already-encoded SPDM response back to the peer.
    ///
    /// The caller must have written the SPDM payload into
    /// `msg[header_size()..]`; the transport fills
    /// `msg[0..header_size()]` in place before forwarding.
    ///
    /// # Parameters
    ///
    /// * `_io` — The handle returned by [`Self::recv_request`].
    ///   Borrowed (not consumed) so the stack can keep the request
    ///   buffer alive for transcript-hashing in parallel with the
    ///   response send. Not used directly here.
    /// * `kind` — Whether to frame as plain SPDM or as an SPDM
    ///   Secured Message.
    /// * `msg` — Full response buffer (transport header reserved at
    ///   the front, SPDM payload at offset `header_size()`).
    ///   Mutable so the transport can stamp its framing bytes in
    ///   place.
    ///
    /// # Returns
    ///
    /// * `Ok(())` — The frame was handed off to the transport.
    ///
    /// # Errors
    ///
    /// * Any [`McuErrorCode`] surfaced by the underlying
    ///   [`SpdmPalTransport::send_response`].
    async fn send_response(
        &self,
        _io: &Self::Io<'_>,
        kind: SpdmPalIoKind,
        msg: &mut [u8],
    ) -> McuResult<()> {
        // SAFETY: single-task responder; `recv_request` has returned
        // and no overlapping send is in flight.
        let transport = unsafe { self.transport_mut() };
        transport.send_response(kind, msg).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::boxed::Box;
    use alloc::vec;
    use async_trait::async_trait;
    use caliptra_mcu_cert_store::SharedCertStore;
    use core::ptr::NonNull;
    use futures::executor::block_on;

    const HEADER: usize = 8;
    const MTU: usize = 64;

    struct NoMeasurements;

    impl MeasurementProvider for NoMeasurements {
        const SCRATCH_SIZE: usize = 0;

        fn measurement_info(&self) -> &[MeasurementInfo] {
            &[]
        }

        async fn get_measurement_value(
            &self,
            _index: u8,
            _nonce: Option<&[u8; SPDM_NONCE_LEN]>,
            _asym_algo: SpdmPalAsymAlgo,
            _out: &mut [u8],
            _scratch: &mut [u8],
            _alloc: &BitmapAllocator,
        ) -> McuResult<usize> {
            Ok(0)
        }
    }

    /// Delivers one frame of `frame_len` bytes, truncated to the receive
    /// buffer like the DOE capsule does.
    struct FrameTransport {
        kind: SpdmPalIoKind,
        frame_len: usize,
    }

    #[async_trait]
    impl SpdmPalTransport for FrameTransport {
        fn secure_message_supported(&self) -> bool {
            true
        }

        fn mtu(&self) -> usize {
            MTU
        }

        fn header_size(&self) -> usize {
            HEADER
        }

        async fn recv_request(&mut self, buf: &mut [u8]) -> McuResult<(SpdmPalIoKind, usize)> {
            let len = self.frame_len.min(buf.len());
            buf[..len].fill(0xa5);
            Ok((self.kind, len))
        }

        async fn send_response(&mut self, _kind: SpdmPalIoKind, _msg: &mut [u8]) -> McuResult<()> {
            Ok(())
        }
    }

    fn pal_receiving(kind: SpdmPalIoKind, frame_len: usize) -> McuSpdmPal<NoMeasurements> {
        static CERTS: SharedCertStore = SharedCertStore::new();
        const CAPACITY: usize = 1024;
        let buf = vec![0u8; CAPACITY + BITMAP_SLOT_SIZE].leak();
        let off = (buf.as_ptr() as usize).wrapping_neg() & (BITMAP_SLOT_SIZE - 1);
        let ptr = NonNull::new(buf[off..].as_mut_ptr()).unwrap();
        let allocator = Box::leak(Box::new(unsafe { BitmapAllocator::new(ptr, CAPACITY) }));
        let transport = Box::new(FrameTransport { kind, frame_len });
        unsafe { McuSpdmPal::new(transport, allocator, &CERTS, NoMeasurements, MTU, MTU) }
    }

    #[test]
    fn secured_request_with_full_mtu_payload_is_not_truncated() {
        let frame_len = HEADER + MTU + SECURED_MSG_OVERHEAD;
        let pal = pal_receiving(SpdmPalIoKind::SecuredMessage, frame_len);
        let io = block_on(pal.recv_request()).unwrap();
        assert_eq!(io.request().len(), MTU + SECURED_MSG_OVERHEAD);
    }

    #[test]
    fn plain_request_stays_bounded_by_mtu() {
        let frame_len = HEADER + MTU + SECURED_MSG_OVERHEAD;
        let pal = pal_receiving(SpdmPalIoKind::Message, frame_len);
        let io = block_on(pal.recv_request()).unwrap();
        assert_eq!(io.request().len(), MTU);
    }
}
