// Licensed under the Apache-2.0 license

//! MCU-side [`SpdmPalAlloc`] implementation.
//!
//! The underlying pool lives in
//! [`caliptra_mcu_scratch_alloc`](caliptra_mcu_scratch_alloc); this module
//! binds it to the SPDM stack by handing out [`ScratchBox`] / [`BitmapBytes`]
//! from the caller-supplied scratch region attached to [`McuSpdmPal`].

use super::measurements::MeasurementProvider;
use super::*;
use caliptra_mcu_cert_store::EndorsementStorage;

impl<M: MeasurementProvider, S: EndorsementStorage> SpdmPalAlloc for McuSpdmPal<M, S> {
    type Box<'a, T>
        = ScratchBox<'a, T>
    where
        Self: 'a,
        T: 'a;

    type Bytes<'a>
        = BitmapBytes<'a>
    where
        Self: 'a;

    /// Allocates space for a `T` from the per-IO pool and moves
    /// `value` into it.
    ///
    /// # Parameters
    ///
    /// * `_io` — Ignored; the allocator is already scoped to the
    ///   current exchange (it is reset by `recv_request`).
    /// * `value` — The value moved into the freshly-reserved slots.
    ///
    /// # Returns
    ///
    /// * `Ok(ScratchBox<T>)` — RAII handle that derefs to `T` and
    ///   releases the slots on drop.
    /// * `Err(BAD_ALIGNMENT)` — `align_of::<T>()` exceeds
    ///   [`BITMAP_SLOT_SIZE`].
    /// * `Err(OUT_OF_MEMORY)` — no contiguous run of free slots of
    ///   the required size exists.
    fn alloc<T: Sized>(&self, _io: &impl SpdmPalIo, value: T) -> McuResult<Self::Box<'_, T>> {
        self.allocator.alloc(value)
    }

    /// Allocates a `len`-byte buffer from the per-IO pool.
    ///
    /// # Parameters
    ///
    /// * `_io` — Ignored; see [`Self::alloc`].
    /// * `len` — Requested buffer length in bytes. Rounded up to whole
    ///   slots internally.
    ///
    /// # Returns
    ///
    /// * `Ok(BitmapBytes)` — RAII handle that derefs to `[u8]` of
    ///   exactly `len` bytes (capacity may be larger).
    /// * `Err(OUT_OF_MEMORY)` — `len == 0`, `len > BitmapBytes::MAX_LEN`,
    ///   or no contiguous free run exists.
    fn alloc_bytes(&self, _io: &impl SpdmPalIo, len: usize) -> McuResult<Self::Bytes<'_>> {
        self.allocator.alloc_bytes(len)
    }

    fn large_buffered_msg_capacity(&self) -> usize {
        self.large_buffered_msg_capacity as usize
    }

    type LargeBuf = BitmapBytes<'static>;

    fn alloc_large_buf(&self, len: usize) -> McuResult<Self::LargeBuf> {
        self.allocator.alloc_bytes(len)
    }

    fn large_buf_into_bytes(
        &self,
        mut buf: Self::LargeBuf,
        len: usize,
    ) -> McuResult<Self::Bytes<'_>> {
        buf.shrink(len)?;
        Ok(buf)
    }

    type PersistentBox<T: Sized + 'static> = ScratchBox<'static, T>;

    fn alloc_persistent<T: Sized + 'static>(&self, value: T) -> McuResult<Self::PersistentBox<T>> {
        self.allocator.alloc(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::vec;
    use core::ptr::NonNull;

    /// Construct a fresh allocator over a heap-backed buffer for tests.
    fn make_alloc(capacity: usize) -> (BitmapAllocator, alloc::vec::Vec<u8>) {
        // Heap-backed buffer keeps the test target-independent. The Vec is
        // returned alongside so the caller can keep it alive for the
        // allocator's borrow.
        let mut buf = vec![0u8; capacity + BITMAP_SLOT_SIZE];
        // Round the base up to BITMAP_SLOT_SIZE alignment.
        let raw = buf.as_mut_ptr();
        let off = (raw as usize).wrapping_neg() & (BITMAP_SLOT_SIZE - 1);
        let ptr = unsafe { NonNull::new_unchecked(raw.add(off)) };
        let alloc = unsafe { BitmapAllocator::new(ptr, capacity) };
        (alloc, buf)
    }

    /// Validates the *shipping* emulator configuration: a 19 KiB pool must be
    /// able to hand out a buffered allocation large enough for a full PCR quote
    /// while the session working set is live, after sustained request churn,
    /// and accommodate the concurrent ML-DSA-87 signing working set.
    ///
    /// This is the empirical counterpart to the platform's `required_scratch()`
    /// build assertion. The assertion proves the arithmetic; this proves the
    /// allocator can actually place the run.
    ///
    /// Mirrors `platforms/emulator/.../spdm/mod.rs`:
    ///   * pool            = `SPDM_SCRATCH_SIZE`              = 19 KiB
    ///   * large buffer    = full PCR quote rounded to KiB    =  9 KiB
    ///   * session set     = `SESSION_WORKING_SET`            = ~2.3 KiB live throughout
    ///   * inline response = `MAX_TRANSPORT_MTU`              =  1 KiB, concurrent with
    ///     the large buffer
    ///   * pqc signing     = `PQC_SIGNING_PEAK`               = ~5.6 KiB
    ///
    /// If this fails, either `SPDM_SCRATCH_SIZE` must grow or
    /// `MAX_BUFFERED_SPDM_MSG_SIZE` must shrink.
    #[test]
    fn buffered_large_message_capacity_is_allocatable_from_shipping_pool() {
        const POOL: usize = 19 * 1024;
        const MAX_BUFFERED_SPDM_MSG_SIZE: usize = 9 * 1024;
        const MAX_TRANSPORT_MTU: usize = 1024;

        // DPE ML-DSA-87 signing, split into its two non-overlapping phases.
        const PUBKEY: usize = mcu_caliptra_api::CERTIFY_KEY_MLDSA87_PUBKEY_SIZE;
        const CERTIFY_KEY_REQ: usize = 92;
        const CERTIFY_KEY_RSP: usize = 32 + 2624;
        const SIGN_REQ: usize = 168;
        const SIGN_RSP: usize = 4668;

        let (alloc, _buf) = make_alloc(POOL);

        // Long-lived session working set: SessionInfo box (~1.3 KiB: nine
        // 128-byte CMKs plus the version string and sequence counters) and the
        // VCA / M1 / L1 / TH hash contexts (200 bytes each).
        let _session_info = alloc.alloc_bytes(1312).expect("session info alloc");
        let _vca = alloc.alloc_bytes(200).expect("vca alloc");
        let _m1 = alloc.alloc_bytes(200).expect("m1 alloc");
        let _l1 = alloc.alloc_bytes(200).expect("l1 alloc");
        let _th = alloc.alloc_bytes(200).expect("th alloc");

        let baseline_live = alloc.live_slots();

        // Sustained churn: alternate the crypto/certificate path and the
        // plain request path so the bitmap sees varied run sizes.
        for cycle in 0..50 {
            {
                let _recv = alloc
                    .alloc_bytes(MAX_TRANSPORT_MTU)
                    .unwrap_or_else(|_| panic!("recv alloc failed at cycle {}", cycle));
                let _mailbox = alloc
                    .alloc_bytes(2560)
                    .unwrap_or_else(|_| panic!("mailbox alloc failed at cycle {}", cycle));
                let _rsp_pt = alloc
                    .alloc_bytes(MAX_TRANSPORT_MTU)
                    .unwrap_or_else(|_| panic!("rsp plaintext alloc failed at cycle {}", cycle));
                let _rsp_ct = alloc
                    .alloc_bytes(MAX_TRANSPORT_MTU)
                    .unwrap_or_else(|_| panic!("rsp ciphertext alloc failed at cycle {}", cycle));
            }
            assert_eq!(
                alloc.live_slots(),
                baseline_live,
                "transient leak at cycle {}",
                cycle
            );
        }

        // The large-message path: inline response buffer and the rented large
        // buffer must coexist on top of the live session working set.
        let _inline = alloc
            .alloc_bytes(MAX_TRANSPORT_MTU)
            .expect("inline response buffer must fit alongside the session set");

        let largest_run_bytes = alloc.largest_free_run() * BITMAP_SLOT_SIZE;
        let large = alloc.alloc_bytes(MAX_BUFFERED_SPDM_MSG_SIZE);

        let _large = match large {
            Ok(buf) => {
                assert_eq!(buf.len(), MAX_BUFFERED_SPDM_MSG_SIZE);
                buf
            }
            Err(_) => panic!(
                "buffered large-message allocation is not deliverable: {} B allocation failed \
                 from a {} B pool after 50 cycles. baseline_live={} slots, \
                 largest_free_run={} bytes. Raise SPDM_SCRATCH_SIZE or lower \
                 MAX_BUFFERED_SPDM_MSG_SIZE in the platform SPDM config.",
                MAX_BUFFERED_SPDM_MSG_SIZE, POOL, baseline_live, largest_run_bytes
            ),
        };

        // Phase 1: CertifyKey working set.
        {
            let _pubkey = alloc
                .alloc_bytes(PUBKEY)
                .expect("ML-DSA public key must fit alongside the rented large buffer");
            let _ck_req = alloc
                .alloc_bytes(CERTIFY_KEY_REQ)
                .expect("CertifyKey request must fit during PQC signing");
            let _ck_rsp = alloc
                .alloc_bytes(CERTIFY_KEY_RSP)
                .expect("CertifyKey response must fit during PQC signing");
        }

        // Phase 2: Sign request and response buffers.
        let run_before_sign = alloc.largest_free_run() * BITMAP_SLOT_SIZE;
        let _sign_req = alloc
            .alloc_bytes(SIGN_REQ)
            .expect("DPE Sign request must fit during PQC signing");
        assert!(
            alloc.alloc_bytes(SIGN_RSP).is_ok(),
            "DPE Sign response ({} B) is not placeable while a {} B large buffer is rented: \
             largest_free_run={} bytes before the request. Raise SPDM_SCRATCH_SIZE.",
            SIGN_RSP,
            MAX_BUFFERED_SPDM_MSG_SIZE,
            run_before_sign
        );
    }

    #[test]
    fn chunked_key_exchange_fits_shipping_pool() {
        const POOL: usize = 19 * 1024;
        const MAX_TRANSPORT_MTU: usize = 1024;
        const MAX_KEY_EXCHANGE_REQ_LEN: usize = caliptra_mcu_spdm_codec::SpdmMsgHdrPdu::SIZE
            + core::mem::size_of::<caliptra_mcu_spdm_codec::KeyExchangeReqBodyFixed>()
            + caliptra_mcu_spdm_codec::MAX_EXCHANGE_DATA_SIZE
            + 2
            + caliptra_mcu_spdm_codec::MAX_SUPPORTED_VERSION_LIST_OPAQUE_SIZE;
        const MAX_KEY_EXCHANGE_RSP_LEN: usize = caliptra_mcu_spdm_codec::SpdmMsgHdrPdu::SIZE
            + caliptra_mcu_spdm_codec::KEY_EXCHANGE_RSP_FIXED_BODY_SIZE
            + caliptra_mcu_spdm_codec::MAX_EXCHANGE_DATA_SIZE
            + caliptra_mcu_spdm_codec::SHA384_HASH_SIZE
            + 2
            + caliptra_mcu_spdm_codec::OPAQUE_VERSION_SELECTION_SIZE
            + caliptra_mcu_spdm_codec::MLDSA87_SIGNATURE_SIZE
            + caliptra_mcu_spdm_codec::SHA384_HASH_SIZE;
        const KEY_EXCHANGE_WORKSPACE_SIZE: usize = caliptra_mcu_spdm_codec::SHA384_HASH_SIZE
            + caliptra_mcu_spdm_codec::KEY_EXCHANGE_RANDOM_DATA_LEN
            + caliptra_mcu_spdm_codec::OPAQUE_VERSION_SELECTION_SIZE;
        const MEASUREMENT_BLOCK_SIZE: usize = caliptra_mcu_spdm_codec::MEAS_BLOCK_METADATA_SIZE
            + caliptra_mcu_attestation_evidence::SIGNED_OCP_EAT_MAX_SIZE;
        const CERTIFY_KEY_REQ: usize = 92;
        const CERTIFY_KEY_RSP: usize = 32 + 2624;
        const SIGN_REQ: usize = 168;
        const SIGN_RSP: usize = 4668;
        const SHA_INIT_REQ: usize = 12 + 512;
        const SHA_CTX_RSP: usize = 4 + 4 + mcu_caliptra_api::SHA_CONTEXT_SIZE;

        let (alloc, _buf) = make_alloc(POOL);

        let _session_info = alloc.alloc_bytes(1312).expect("session info alloc");
        let _vca = alloc.alloc_bytes(200).expect("vca alloc");
        let _m1 = alloc.alloc_bytes(200).expect("m1 alloc");
        let _l1 = alloc.alloc_bytes(200).expect("l1 alloc");
        let _th = alloc.alloc_bytes(200).expect("th alloc");

        let request = alloc
            .alloc_bytes(MAX_KEY_EXCHANGE_REQ_LEN)
            .expect("chunked KEY_EXCHANGE request alloc");
        let _recv = alloc
            .alloc_bytes(MAX_TRANSPORT_MTU)
            .expect("final receive frame alloc");

        let measurement_summary = alloc
            .alloc_bytes(caliptra_mcu_spdm_codec::SHA384_HASH_SIZE)
            .expect("measurement summary hash alloc");
        {
            let _block = alloc
                .alloc_bytes(MEASUREMENT_BLOCK_SIZE)
                .expect("signed OCP EAT measurement block alloc");

            {
                let _sign_req = alloc
                    .alloc_bytes(SIGN_REQ)
                    .expect("OCP EAT DPE Sign request alloc");
                let _sign_rsp = alloc
                    .alloc_bytes(SIGN_RSP)
                    .expect("OCP EAT DPE Sign response alloc");
            }

            {
                let _hash_state = alloc
                    .alloc_bytes(mcu_caliptra_api::SHA_CONTEXT_SIZE)
                    .expect("measurement summary hash state alloc");
                let _hash_req = alloc
                    .alloc_bytes(SHA_INIT_REQ)
                    .expect("measurement summary SHA request alloc");
                let _hash_rsp = alloc
                    .alloc_bytes(SHA_CTX_RSP)
                    .expect("measurement summary SHA response alloc");
            }
        }

        let _response = alloc
            .alloc_bytes(MAX_KEY_EXCHANGE_RSP_LEN)
            .expect("KEY_EXCHANGE response alloc");

        {
            let _mlkem_req = alloc
                .alloc_bytes(mcu_caliptra_api::MLKEM_ENCAPSULATE_REQ_SIZE)
                .expect("ML-KEM request alloc");
            let _mlkem_rsp = alloc
                .alloc_bytes(mcu_caliptra_api::MLKEM_ENCAPSULATE_RSP_SIZE)
                .expect("ML-KEM response alloc");
        }

        let _workspace = alloc
            .alloc_bytes(KEY_EXCHANGE_WORKSPACE_SIZE)
            .expect("KEY_EXCHANGE workspace alloc");
        drop(request);
        drop(measurement_summary);

        {
            let _pubkey = alloc
                .alloc_bytes(mcu_caliptra_api::CERTIFY_KEY_MLDSA87_PUBKEY_SIZE)
                .expect("ML-DSA public key alloc");
            let _ck_req = alloc
                .alloc_bytes(CERTIFY_KEY_REQ)
                .expect("CertifyKey request alloc");
            let _ck_rsp = alloc
                .alloc_bytes(CERTIFY_KEY_RSP)
                .expect("CertifyKey response alloc");
        }

        let _sign_req = alloc.alloc_bytes(SIGN_REQ).expect("DPE Sign request alloc");
        let _sign_rsp = alloc
            .alloc_bytes(SIGN_RSP)
            .expect("DPE Sign response must fit after releasing the chunked request");
    }

    /// Validates signed OCP EAT and PCR quote GET_MEASUREMENTS over MCTP on
    /// the shipping 19 KiB pool, following a chunked CHALLENGE_AUTH.
    ///
    /// MCTP carries no secured messages, and CHALLENGE has released M1, so
    /// only the VCA hash context persists. The receive frame is allocated
    /// before dispatch releases the retained CHALLENGE_AUTH response, so the
    /// shrunken frame splits the pool. The rented MEASUREMENTS response then
    /// stays live while the provider signs the OCP EAT and the responder signs
    /// the L1 transcript.
    ///
    /// This is the empirical counterpart to the platform's
    /// `MCTP_SIGNED_MEASUREMENTS_PEAK` build assertion.
    #[test]
    fn signed_measurements_fit_mctp_shipping_pool() {
        for measurement_value_size in [
            caliptra_mcu_attestation_evidence::SIGNED_OCP_EAT_MAX_SIZE,
            mcu_caliptra_api::PCR_QUOTE_MAX_BUF_LEN,
        ] {
            const POOL: usize = 19 * 1024;
            const MAX_TRANSPORT_MTU: usize = 1024;
            const MCTP_HEADER: usize = 1;
            const GET_MEASUREMENTS_REQ_LEN: usize = caliptra_mcu_spdm_codec::SpdmMsgHdrPdu::SIZE
                + 2
                + caliptra_mcu_spdm_traits::SPDM_NONCE_LEN
                + 1
                + caliptra_mcu_spdm_codec::REQUESTER_CONTEXT_LEN;
            const CHALLENGE_AUTH_RSP_LEN: usize = caliptra_mcu_spdm_codec::SpdmMsgHdrPdu::SIZE
                + 2
                + caliptra_mcu_spdm_codec::SHA384_HASH_SIZE
                + caliptra_mcu_spdm_traits::SPDM_NONCE_LEN
                + caliptra_mcu_spdm_codec::SHA384_HASH_SIZE
                + 2
                + caliptra_mcu_spdm_codec::REQUESTER_CONTEXT_LEN
                + caliptra_mcu_spdm_codec::MLDSA87_SIGNATURE_SIZE;
            let max_measurements_rsp_len = caliptra_mcu_spdm_codec::SpdmMsgHdrPdu::SIZE
                + 6
                + caliptra_mcu_spdm_codec::MEAS_BLOCK_METADATA_SIZE
                + measurement_value_size
                + caliptra_mcu_spdm_traits::SPDM_NONCE_LEN
                + 2
                + caliptra_mcu_spdm_codec::REQUESTER_CONTEXT_LEN
                + caliptra_mcu_spdm_codec::MLDSA87_SIGNATURE_SIZE;
            const CERTIFY_KEY_REQ: usize = 92;
            const CERTIFY_KEY_RSP: usize = 32 + 2624;
            const SIGN_RSP: usize = 4668;
            const SHA_UPDATE_REQ: usize = 4 + mcu_caliptra_api::SHA_CONTEXT_SIZE + 4 + 512;
            const SHA_CTX_RSP: usize = 4 + 4 + mcu_caliptra_api::SHA_CONTEXT_SIZE;

            let (alloc, _buf) = make_alloc(POOL);

            let _vca = alloc
                .alloc_bytes(mcu_caliptra_api::SHA_CONTEXT_SIZE)
                .expect("vca alloc");
            let challenge_auth = alloc
                .alloc_bytes(MCTP_HEADER + CHALLENGE_AUTH_RSP_LEN)
                .expect("retained CHALLENGE_AUTH response alloc");
            let mut recv = alloc
                .alloc_bytes(MCTP_HEADER + MAX_TRANSPORT_MTU)
                .expect("receive frame alloc");
            recv.shrink(MCTP_HEADER + GET_MEASUREMENTS_REQ_LEN)
                .expect("receive frame shrink");
            drop(challenge_auth);

            let largest_run_bytes = alloc.largest_free_run() * BITMAP_SLOT_SIZE;
            let _response = alloc
                .alloc_bytes(MCTP_HEADER + max_measurements_rsp_len)
                .unwrap_or_else(|_| {
                    panic!(
                        "MEASUREMENTS response ({} B) is not placeable beside the receive frame: \
                     largest_free_run={} bytes. Raise MCTP_SPDM_SCRATCH_SIZE.",
                        MCTP_HEADER + max_measurements_rsp_len,
                        largest_run_bytes
                    )
                });

            // The provider signs the OCP EAT in place in the response.
            {
                let _ck_req = alloc
                    .alloc_bytes(CERTIFY_KEY_REQ)
                    .expect("OCP EAT CertifyKey request alloc");
                let _ck_rsp = alloc
                    .alloc_bytes(CERTIFY_KEY_RSP)
                    .expect("OCP EAT CertifyKey response alloc");
                let _shake = alloc
                    .alloc_bytes(mcu_caliptra_api::SHAKE256_CONTEXT_SIZE)
                    .expect("OCP EAT SHAKE256 context alloc");
            }
            let run_before_sign = alloc.largest_free_run() * BITMAP_SLOT_SIZE;
            assert!(
                alloc.alloc_bytes(SIGN_RSP).is_ok(),
                "OCP EAT DPE Sign ({} B) is not placeable while the MEASUREMENTS response is \
             rented: largest_free_run={} bytes. Raise MCTP_SPDM_SCRATCH_SIZE.",
                SIGN_RSP,
                run_before_sign
            );

            // The responder hashes the request and response into L1, then signs it.
            {
                let _l1 = alloc
                    .alloc_bytes(mcu_caliptra_api::SHA_CONTEXT_SIZE)
                    .expect("l1 alloc");
                let _sha_req = alloc
                    .alloc_bytes(SHA_UPDATE_REQ)
                    .expect("L1 SHA update request alloc");
                let _sha_rsp = alloc
                    .alloc_bytes(SHA_CTX_RSP)
                    .expect("L1 SHA update response alloc");
            }
            {
                let _ck_req = alloc
                    .alloc_bytes(CERTIFY_KEY_REQ)
                    .expect("L1 CertifyKey request alloc");
                let _ck_rsp = alloc
                    .alloc_bytes(CERTIFY_KEY_RSP)
                    .expect("L1 CertifyKey response alloc");
                let _shake = alloc
                    .alloc_bytes(mcu_caliptra_api::SHAKE256_CONTEXT_SIZE)
                    .expect("L1 SHAKE256 context alloc");
            }
            let _sign_rsp = alloc
                .alloc_bytes(SIGN_RSP)
                .expect("L1 DPE Sign must fit while the MEASUREMENTS response is rented");
        }
    }
}
