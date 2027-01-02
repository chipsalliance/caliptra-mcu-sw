// Licensed under the Apache-2.0 license

//! `NEGOTIATE_ALGORITHMS` → `ALGORITHMS` handler.
//!
//! The responder picks **at most one** algorithm per family. The
//! selection rule is "intersect local-supported with peer-offered";
//! since our local profile only sets one bit per family, the
//! intersection is either that bit or `EMPTY` (= unsupported).
//!
//! The wire body decomposes into:
//!
//! ```text
//!   [ fixed prefix | ext-asym entries | ext-hash entries | AlgStruct[] ]
//!   SIZE bytes   ext_asym_count*4  ext_hash_count*4  num_alg_struct * SIZE
//! ```
//!
//! Extended (vendor-defined) asym/hash entries are present in the
//! wire format but unused by this responder; we validate their
//! length contribution and skip them. The `AlgStruct` array is
//! walked once, with monotonically-increasing `alg_type` and the
//! per-family bitmaps captured into `peer_dhe` / `peer_aead` /
//! `peer_key_schedule`. Anything else (e.g. `ReqBaseAsymAlg`) is
//! accepted but ignored.

use caliptra_mcu_spdm_codec::{
    alg_type, AeadAlgos, AlgStructEntry, AlgorithmsRsp, AsymAlgos, CapFlags, DheAlgos, KemAlgos,
    KeyExSel, KeyScheduleAlgos, NegotiateAlgorithmsReqBodyFixed, OtherParamSupport, PqcAsymAlgos,
    ResponseBody, SpdmMsgHdrPdu, SpdmVersion,
};
use caliptra_mcu_spdm_traits::{
    PalBytes, SpdmPal, SpdmPalAlloc, SpdmPalAsymAlgo, SpdmPalIo, SpdmPalIoTransport,
};
use zerocopy::FromBytes;

use crate::build::build_response;
use crate::error::{SpdmResult, SPDM_INVALID_REQUEST, SPDM_UNEXPECTED_REQUEST, SPDM_UNSPECIFIED};
use crate::stack::{ConnectionState, Phase};

/// Peer-advertised algorithm bitmaps, one per family the responder
/// actually consumes.
struct PeerAlgs {
    dhe: DheAlgos,
    kem: KemAlgos,
    aead: AeadAlgos,
    key_schedule: KeyScheduleAlgos,
}

/// Handles a `NEGOTIATE_ALGORITHMS` request.
///
/// # Parameters
///
/// * `state` — Mutable connection state. Read for local-policy bits
///   and current negotiated version; on success, `phase` advances to
///   [`Phase::AfterAlgorithms`].
/// * `pal` — Borrowed PAL used to allocate the response buffer.
/// * `io` — The I/O handle for the current request.
///
/// # Returns
///
/// * `Ok(PalBytes)` — Fully-encoded `ALGORITHMS` response containing
///   the responder's selections (single-bit per family or `EMPTY` if
///   no overlap with the peer).
///
/// # Errors
///
/// * [`SPDM_UNEXPECTED_REQUEST`] — connection is not in
///   [`Phase::AfterCapabilities`].
/// * [`SPDM_INVALID_REQUEST`] — header undecodable or body violates
///   the corresponding table (see [`locate_alg_structs`] / [`parse_peer_algs`]
///   for the exact rules).
pub(crate) async fn handle_negotiate_algorithms<'a, Pal: SpdmPal>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
) -> SpdmResult<PalBytes<'a, Pal>> {
    if state.phase != Phase::AfterCapabilities {
        return Err(SPDM_UNEXPECTED_REQUEST);
    }

    let req = io.request();
    let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(req).map_err(|_| SPDM_INVALID_REQUEST)?;
    if hdr.version != state.version.to_u8() {
        return Err(crate::error::SPDM_VERSION_MISMATCH);
    }
    let fixed = NegotiateAlgorithmsReqBodyFixed::ref_from_bytes(
        body.get(..NegotiateAlgorithmsReqBodyFixed::SIZE)
            .ok_or(SPDM_INVALID_REQUEST)?,
    )
    .map_err(|_| SPDM_INVALID_REQUEST)?;

    // Keep negotiation-only values out of the async state carried across
    // transcript hashing. The encoded response itself is scratch-backed.
    let (resp, spdm_len) = {
        let alg_structs = locate_alg_structs(fixed, body)?;
        let peer = parse_peer_algs(alg_structs, state.version)?;
        let pqc = if state.version >= SpdmVersion::V14 {
            state.pqc_asym_sel & fixed.pqc_asym_algo
        } else {
            PqcAsymAlgos::EMPTY
        };
        let base = state.base_asym_sel & fixed.base_asym_algo;
        let prefer_pqc = !pqc.is_empty()
            && (base.is_empty()
                || pal.provisioned_slots(SpdmPalAsymAlgo::MlDsa87) != 0
                || pal.provisioned_slots(SpdmPalAsymAlgo::EccP384) == 0);
        (
            state.negotiated_base_asym_sel,
            state.negotiated_pqc_asym_sel,
        ) = if prefer_pqc {
            (AsymAlgos::EMPTY, pqc)
        } else {
            (base, PqcAsymAlgos::EMPTY)
        };
        let (rsp_body, key_ex_sel) =
            build_response_body(state, fixed, &peer, pal.secure_message_supported());
        let spdm_len = rsp_body.encoded_size();
        state.other_param_sel = rsp_body.other_param_support;
        state.negotiated_base_hash_sel = rsp_body.base_hash_sel;
        state.negotiated_key_ex_sel = key_ex_sel;

        let resp = build_response(pal, io, state.version, &rsp_body)?;
        (resp, spdm_len)
    };

    // SPDM: NEGOTIATE_ALGORITHMS + ALGORITHMS contribute to VCA.
    let head = pal.header_size();
    // Trim transport padding (e.g. PCIe-VDM DWORD alignment): NEGOTIATE_ALGORITHMS
    // carries its own total request length (including the SPDM header) in the
    // fixed body's Length field (DSP0274 Table 18); feed exactly that to VCA so
    // it matches what the requester hashes.
    let req_len = fixed.length.get() as usize;
    let req_msg = req.get(..req_len).ok_or(SPDM_INVALID_REQUEST)?;
    state.transcript.append_vca(pal, io, req_msg).await?;
    let end = head.checked_add(spdm_len).ok_or(SPDM_UNSPECIFIED)?;
    let response = resp.get(head..end).ok_or(SPDM_UNSPECIFIED)?;
    state.transcript.append_vca(pal, io, response).await?;

    state.phase = Phase::AfterAlgorithms;
    Ok(resp)
}

/// Validates the fixed-prefix length fields and returns the
/// `AlgStruct[]` slice within `body`.
///
/// # Parameters
///
/// * `fixed` — Already-decoded fixed prefix; reserved fields and
///   `length` are validated here.
/// * `body` — The full request body (everything after the SPDM
///   common header).
///
/// # Returns
///
/// A slice covering exactly `num_alg_struct * AlgStructEntry::SIZE`
/// bytes inside `body`.
///
/// # Errors
///
/// * [`SPDM_INVALID_REQUEST`] — a fixed-prefix field used by this responder is
///   invalid, `length` exceeds the supported maximum, the extended-asym /
///   extended-hash entries overflow the body, or the trailing
///   `AlgStruct[]` does not consume the remaining bytes exactly.
fn locate_alg_structs<'a>(
    fixed: &NegotiateAlgorithmsReqBodyFixed,
    body: &'a [u8],
) -> SpdmResult<&'a [u8]> {
    // `length` is the full request size including the 2-byte SPDM
    // common header — `body` starts after it.
    let total = fixed.length.get();
    if total > NegotiateAlgorithmsReqBodyFixed::MAX_REQUEST_LENGTH {
        return Err(SPDM_INVALID_REQUEST);
    }
    let body_len = total
        .checked_sub(SpdmMsgHdrPdu::SIZE as u16)
        .ok_or(SPDM_INVALID_REQUEST)? as usize;
    if body_len < NegotiateAlgorithmsReqBodyFixed::SIZE || body_len > body.len() {
        return Err(SPDM_INVALID_REQUEST);
    }

    // We don't support extended (vendor) algorithms but must skip
    // over any the requester sent.
    let ext_bytes = (fixed.ext_asym_count as usize + fixed.ext_hash_count as usize) * 4;
    let after_ext = NegotiateAlgorithmsReqBodyFixed::SIZE
        .checked_add(ext_bytes)
        .ok_or(SPDM_INVALID_REQUEST)?;

    let alg_bytes = fixed.num_alg_struct as usize * AlgStructEntry::SIZE;
    if after_ext.checked_add(alg_bytes) != Some(body_len) {
        return Err(SPDM_INVALID_REQUEST);
    }
    Ok(&body[after_ext..after_ext + alg_bytes])
}

/// Walks a validated `AlgStruct[]` slice and returns the peer's
/// per-family bitmaps.
///
/// # Parameters
///
/// * `slice` — Byte slice whose length is an exact multiple of
///   [`AlgStructEntry::SIZE`] (typically produced by
///   [`locate_alg_structs`]).
/// * `version` - Negotiated SPDM version
///
/// # Returns
///
/// A [`PeerAlgs`] with `dhe` / `aead` / `key_schedule` populated for
/// every family the peer advertised. Families the responder doesn't
/// consume (e.g. `ReqBaseAsymAlg`) are accepted but discarded.
///
/// # Errors
///
/// * [`SPDM_INVALID_REQUEST`] — any entry fails the per-entry
///   rules: `alg_type` must monotonically increase across the array,
///   `FixedAlgCount` must equal 2, `ExtAlgCount` must be 0, and
///   `AlgSupported` must be non-zero.
fn parse_peer_algs(slice: &[u8], version: SpdmVersion) -> SpdmResult<PeerAlgs> {
    let mut peer = PeerAlgs {
        dhe: DheAlgos::EMPTY,
        aead: AeadAlgos::EMPTY,
        key_schedule: KeyScheduleAlgos::EMPTY,
        kem: KemAlgos::EMPTY,
    };
    let mut prev_alg_type: u8 = 0;

    for (i, chunk) in slice.chunks_exact(AlgStructEntry::SIZE).enumerate() {
        let entry = AlgStructEntry::ref_from_bytes(chunk).map_err(|_| SPDM_INVALID_REQUEST)?;

        if i > 0 && entry.alg_type <= prev_alg_type {
            return Err(SPDM_INVALID_REQUEST);
        }
        prev_alg_type = entry.alg_type;

        let fixed_count = entry.alg_count_etc >> 4;
        let ext_count = entry.alg_count_etc & 0x0F;
        let bits = entry.alg_supported.get();
        if fixed_count != 2 || ext_count != 0 || bits == 0 {
            return Err(SPDM_INVALID_REQUEST);
        }

        match entry.alg_type {
            alg_type::DHE => peer.dhe = DheAlgos::from_bits(bits),
            alg_type::AEAD => peer.aead = AeadAlgos::from_bits(bits),
            alg_type::KEY_SCHEDULE => peer.key_schedule = KeyScheduleAlgos::from_bits(bits),
            alg_type::KEM_ALG => {
                if version < SpdmVersion::V14 {
                    return Err(SPDM_INVALID_REQUEST);
                }
                peer.kem = KemAlgos::from_bits(bits)
            }
            // Other types (ReqBaseAsymAlg, ReqPqcAsymAlg) are
            // accepted but unused by this responder.
            _ => {}
        }
    }
    Ok(peer)
}

/// Builds the `ALGORITHMS` response body by intersecting the
/// responder's fixed policy with the peer-offered bitmaps.
///
/// Because local profiles set at most one bit per family, every
/// `state.X & peer.X` is either the responder's single bit or
/// `EMPTY` (= no agreement).
///
/// # Parameters
///
/// * `state` — Connection state holding the responder's fixed policy.
/// * `fixed` — Decoded fixed prefix of the request, including the
///   requester's base and PQC signing algorithms.
/// * `peer` — Peer-offered DHE / AEAD / KeySchedule bitmaps from the
///   `AlgStruct[]` tail.
///
/// # Returns
///
/// An [`AlgorithmsRsp`] ready to hand to [`build_response`]. Families
/// with no overlap are omitted from `alg_structs` (encoded as `None`).
fn build_response_body<S, L>(
    state: &ConnectionState<S, L>,
    fixed: &NegotiateAlgorithmsReqBodyFixed,
    peer: &PeerAlgs,
    secure_message_supported: bool,
) -> (AlgorithmsRsp, KeyExSel) {
    let mut other_param_support = state.other_param_support & fixed.other_param_support;
    let (dhe, aead, key_schedule, kem) = if secure_message_supported {
        (
            state.dhe & peer.dhe,
            state.aead & peer.aead,
            state.key_schedule & peer.key_schedule,
            state.kem & peer.kem,
        )
    } else {
        (
            DheAlgos::EMPTY,
            AeadAlgos::EMPTY,
            KeyScheduleAlgos::EMPTY,
            KemAlgos::EMPTY,
        )
    };
    if state.version < SpdmVersion::V13
        || !multi_key_cap_allows_connection(state.advertised_cap_flags, state.peer_cap_flags)
    {
        other_param_support = OtherParamSupport::from_bits(
            other_param_support.into_bits() & !OtherParamSupport::MULTI_KEY_CONN.into_bits(),
        );
    }

    // Select ML-KEM if available, DHE otherwise.
    let key_ex_sel = if !kem.is_empty() {
        KeyExSel::Kem
    } else if !dhe.is_empty() {
        KeyExSel::Dhe
    } else {
        KeyExSel::None
    };

    (
        AlgorithmsRsp {
            measurement_spec_sel: state.measurement_spec & fixed.measurement_spec,
            other_param_support,
            // MeasurementHashAlgo has no peer bitmap to intersect — the
            // requester relies on the responder's choice.
            meas_hash_algo: state.meas_hash_algo,
            base_asym_sel: state.negotiated_base_asym_sel,
            base_hash_sel: state.base_hash_sel & fixed.base_hash_algo,
            pqc_asym_sel: state.negotiated_pqc_asym_sel,
            // Although DHE and KEM are mutually exclusive, we place them at two distinct indices
            // to perserve ordering requirements (`AlgType` has to be monotonically rising).
            // A more sophisicated approach might be necessary if the space is needed otherwise.
            alg_structs: [
                (key_ex_sel == KeyExSel::Dhe)
                    .then(|| AlgStructEntry::dhe(dhe))
                    .or_else(|| {
                        // Spec-compliant workaround to comply with libspdm.
                        (key_ex_sel == KeyExSel::Kem)
                            .then_some(AlgStructEntry::dhe(DheAlgos::EMPTY))
                    }),
                (!aead.is_empty()).then(|| AlgStructEntry::aead(aead)),
                (!key_schedule.is_empty()).then(|| AlgStructEntry::key_schedule(key_schedule)),
                (key_ex_sel == KeyExSel::Kem).then(|| AlgStructEntry::kem(kem)),
            ],
        },
        key_ex_sel,
    )
}

fn multi_key_cap_allows_connection(local: CapFlags, peer: CapFlags) -> bool {
    matches!(local.multi_key_field(), 0b01 | 0b10) && matches!(peer.multi_key_field(), 0b01 | 0b10)
}

#[cfg(test)]
pub(crate) mod tests {
    extern crate std;

    use super::*;
    use crate::stack::ConnectionState;
    use caliptra_mcu_spdm_codec::{
        alg_type, AlgorithmsRspBodyFixed, AsymAlgos, HashAlgos, MeasHashAlgos, MeasSpec,
        ReqRespCode,
    };
    use caliptra_mcu_spdm_traits::SpdmPalHash;
    use futures::executor::block_on;
    use std::vec;
    use std::vec::Vec;
    use zerocopy::{little_endian::U16, FromBytes, IntoBytes};

    use crate::measurements::support;
    use support::{test_digest, TestHashState, TestIo, TestPal};

    pub(crate) fn negotiate_request(
        version: SpdmVersion,
        pqc_asym_algo: PqcAsymAlgos,
        base_asym_algo: AsymAlgos,
        include_req_base_asym: bool,
    ) -> Vec<u8> {
        let mut alg_structs = vec![
            AlgStructEntry::dhe(DheAlgos::SECP_384_R1),
            AlgStructEntry::aead(AeadAlgos::AES_256_GCM),
        ];
        if include_req_base_asym {
            alg_structs.push(AlgStructEntry {
                alg_type: alg_type::REQ_BASE_ASYM,
                alg_count_etc: AlgStructEntry::FIXED_ALG_COUNT_ETC,
                alg_supported: U16::new(AsymAlgos::ECDSA_ECC_NIST_P384.into_bits() as u16),
            });
        }
        alg_structs.push(AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM));

        let total_len = SpdmMsgHdrPdu::SIZE
            + NegotiateAlgorithmsReqBodyFixed::SIZE
            + alg_structs.len() * AlgStructEntry::SIZE;
        let fixed = NegotiateAlgorithmsReqBodyFixed {
            num_alg_struct: alg_structs.len() as u8,
            param2: 0,
            length: U16::new(total_len as u16),
            measurement_spec: MeasSpec::DMTF,
            other_param_support: OtherParamSupport::OPAQUE_DATA_FMT1,
            base_asym_algo,
            base_hash_algo: HashAlgos::SHA_384,
            pqc_asym_algo,
            reserved1: [0; 8],
            ext_asym_count: 0,
            ext_hash_count: 0,
            reserved2: 0,
            mel_spec_or_reserved: 0,
        };

        let mut request = Vec::with_capacity(total_len);
        request.extend_from_slice(
            SpdmMsgHdrPdu::new(version, ReqRespCode::NEGOTIATE_ALGORITHMS).as_bytes(),
        );
        request.extend_from_slice(fixed.as_bytes());
        for entry in &alg_structs {
            request.extend_from_slice(entry.as_bytes());
        }
        assert_eq!(request.len(), total_len);
        request
    }

    #[test]
    fn doe_and_mctp_algorithms_append_exact_logical_transcript_bytes() {
        let request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        let mut baseline = None;
        for (header_size, send_len_alignment) in [(1, 1), (8, 4)] {
            let pal = TestPal {
                header_size,
                send_len_alignment,
                ..TestPal::default()
            };
            let mut state = ConnectionState {
                phase: Phase::AfterCapabilities,
                version: SpdmVersion::V14,
                ..ConnectionState::default()
            };
            let io = TestIo::message(request.clone());
            block_on(state.transcript.append_vca(&pal, &io, b"VCA")).unwrap();
            let response = block_on(handle_negotiate_algorithms(&mut state, &pal, &io)).unwrap();
            let length =
                u16::from_le_bytes([response[header_size + 4], response[header_size + 5]]) as usize;
            let payload = &response[header_size..header_size + length];
            let expected = [b"VCA".as_slice(), request.as_slice(), payload].concat();
            assert_eq!(state.transcript.vca.as_ref().unwrap().bytes, expected);
            assert!(response[header_size + length..]
                .iter()
                .all(|&byte| byte == 0));
            if let Some(expected) = &baseline {
                assert_eq!(&state.transcript.vca.as_ref().unwrap().bytes, expected);
            } else {
                baseline = Some(state.transcript.vca.as_ref().unwrap().bytes.clone());
            }
        }
    }

    /// Trailing transport padding on the request (here the 3 bytes a PCIe VDM
    /// binding can leave on a DWORD-sized message) must not reach VCA.
    #[test]
    fn negotiate_algorithms_request_padding_is_not_hashed() {
        let request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        let vca_after = |request: Vec<u8>| {
            let pal = TestPal::default();
            let mut state = ConnectionState {
                phase: Phase::AfterCapabilities,
                version: SpdmVersion::V14,
                ..ConnectionState::default()
            };
            let io = TestIo::message(request);
            block_on(state.transcript.append_vca(&pal, &io, b"VCA")).unwrap();
            block_on(handle_negotiate_algorithms(&mut state, &pal, &io)).unwrap();
            state.transcript.vca.as_ref().unwrap().bytes.clone()
        };
        let padded = [request.as_slice(), &[0u8; 3]].concat();
        assert_eq!(vca_after(padded), vca_after(request));
    }

    fn run_negotiate(request: Vec<u8>) -> (ConnectionState<TestHashState, Vec<u8>>, Vec<u8>) {
        let pal = TestPal::default();
        let version = SpdmVersion::from_u8(request[0]).unwrap();
        let mut state = ConnectionState {
            phase: Phase::AfterCapabilities,
            version,
            ..ConnectionState::default()
        };
        let io = TestIo::message(request);
        let response = block_on(handle_negotiate_algorithms(&mut state, &pal, &io)).unwrap();
        (state, response[..].to_vec())
    }

    fn append_alg_structs(request: &mut Vec<u8>, entries: &[AlgStructEntry]) {
        let fixed_offset = SpdmMsgHdrPdu::SIZE;
        request[fixed_offset] += entries.len() as u8;
        let new_len = request.len() + entries.len() * AlgStructEntry::SIZE;
        request[fixed_offset + 2..fixed_offset + 4]
            .copy_from_slice(&(new_len as u16).to_le_bytes());
        for entry in entries {
            request.extend_from_slice(entry.as_bytes());
        }
    }

    fn assert_algorithms_response(
        response: &[u8],
        expected_version: SpdmVersion,
        expected_base_asym: AsymAlgos,
        expected_entries: &[AlgStructEntry],
    ) {
        let expected_len = SpdmMsgHdrPdu::SIZE
            + AlgorithmsRspBodyFixed::SIZE
            + expected_entries.len() * AlgStructEntry::SIZE;
        assert_eq!(response.len(), expected_len);

        let (header, body) = SpdmMsgHdrPdu::ref_from_prefix(response).unwrap();
        assert_eq!(header.version, expected_version.to_u8());
        assert_eq!(header.code, ReqRespCode::ALGORITHMS);
        let fixed = AlgorithmsRspBodyFixed::ref_from_bytes(
            body.get(..AlgorithmsRspBodyFixed::SIZE).unwrap(),
        )
        .unwrap();
        assert_eq!(fixed.num_alg_struct as usize, expected_entries.len());
        assert_eq!(fixed.length.get() as usize, response.len());
        assert_eq!(
            fixed.measurement_spec_sel.into_bits(),
            MeasSpec::DMTF.into_bits()
        );
        assert_eq!(
            fixed.other_param_support.into_bits(),
            OtherParamSupport::OPAQUE_DATA_FMT1.into_bits()
        );
        assert_eq!(
            fixed.meas_hash_algo.into_bits(),
            MeasHashAlgos::SHA_384.into_bits()
        );
        assert_eq!(
            fixed.base_asym_sel.into_bits(),
            expected_base_asym.into_bits()
        );
        assert_eq!(
            fixed.base_hash_sel.into_bits(),
            HashAlgos::SHA_384.into_bits()
        );
        assert_eq!(fixed.pqc_asym_sel.into_bits(), 0);
        assert_eq!(fixed.reserved3, [0; 7]);
        assert_eq!(fixed.mel_specification_sel, 0);
        assert_eq!(fixed.ext_asym_sel_count, 0);
        assert_eq!(fixed.ext_hash_sel_count, 0);
        assert_eq!(fixed.reserved4, [0; 2]);

        let mut expected_struct_bytes = Vec::new();
        for entry in expected_entries {
            expected_struct_bytes.extend_from_slice(entry.as_bytes());
        }
        assert_eq!(
            body.get(AlgorithmsRspBodyFixed::SIZE..).unwrap(),
            expected_struct_bytes.as_slice()
        );
    }

    fn assert_response_was_appended_to_vca(
        state: &mut ConnectionState<TestHashState, Vec<u8>>,
        response: &[u8],
    ) {
        let pal = TestPal::default();
        let io = TestIo::message(Vec::new());
        let mut digest = [0; support::SHA384_DIGEST_SIZE];
        block_on(pal.hash_finish(&io, state.transcript.vca.as_mut().unwrap(), &mut digest))
            .unwrap();
        assert_eq!(digest, test_digest(response));
    }

    fn selected_alg(response: &[u8], alg_type: u8) -> Option<u16> {
        let (_, body) = SpdmMsgHdrPdu::ref_from_prefix(response).unwrap();
        body[AlgorithmsRspBodyFixed::SIZE..]
            .chunks_exact(AlgStructEntry::SIZE)
            .find_map(|entry| {
                let entry = AlgStructEntry::ref_from_bytes(entry).unwrap();
                (entry.alg_type == alg_type).then(|| entry.alg_supported.get())
            })
    }

    #[test]
    fn algorithms_omits_peer_only_req_base_asym_structure_from_response_and_vca() {
        let request = negotiate_request(
            SpdmVersion::V12,
            PqcAsymAlgos::EMPTY,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            true,
        );
        let (mut state, response) = run_negotiate(request);
        let expected_entries = [
            AlgStructEntry::dhe(DheAlgos::SECP_384_R1),
            AlgStructEntry::aead(AeadAlgos::AES_256_GCM),
            AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM),
        ];

        assert_algorithms_response(
            &response,
            SpdmVersion::V12,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            &expected_entries,
        );
        assert_eq!(
            state.negotiated_base_asym_sel.into_bits(),
            AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
        );
        assert_eq!(state.phase, Phase::AfterAlgorithms);
        assert_response_was_appended_to_vca(&mut state, &response);
    }

    #[test]
    fn algorithms_keeps_zero_base_asym_selection_and_advances_state_without_common_algorithm() {
        let request = negotiate_request(
            SpdmVersion::V12,
            PqcAsymAlgos::EMPTY,
            AsymAlgos::EMPTY,
            false,
        );
        let (mut state, response) = run_negotiate(request);
        let expected_entries = [
            AlgStructEntry::dhe(DheAlgos::SECP_384_R1),
            AlgStructEntry::aead(AeadAlgos::AES_256_GCM),
            AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM),
        ];

        assert_algorithms_response(
            &response,
            SpdmVersion::V12,
            AsymAlgos::EMPTY,
            &expected_entries,
        );
        assert_eq!(
            state.negotiated_base_asym_sel.into_bits(),
            AsymAlgos::EMPTY.into_bits()
        );
        assert_eq!(state.phase, Phase::AfterAlgorithms);
        assert_response_was_appended_to_vca(&mut state, &response);
    }

    #[test]
    fn algorithms_selects_no_p256_signing_or_dhe() {
        let p256 = AsymAlgos::ECDSA_ECC_NIST_P256;
        let p384 = AsymAlgos::ECDSA_ECC_NIST_P384;
        let dhe256 = DheAlgos::SECP_256_R1;
        let dhe384 = DheAlgos::SECP_384_R1;
        for (base_offer, dhe_offer, expected_base, expected_key_ex) in [
            (p256, dhe256, AsymAlgos::EMPTY, KeyExSel::None),
            (p256 | p384, dhe256 | dhe384, p384, KeyExSel::Dhe),
        ] {
            let version = SpdmVersion::V14;
            let mut request = negotiate_request(version, PqcAsymAlgos::EMPTY, base_offer, false);
            let dhe_offset = SpdmMsgHdrPdu::SIZE + NegotiateAlgorithmsReqBodyFixed::SIZE;
            request[dhe_offset..dhe_offset + AlgStructEntry::SIZE]
                .copy_from_slice(AlgStructEntry::dhe(dhe_offer).as_bytes());

            let (state, response) = run_negotiate(request);
            let mut expected_entries = Vec::new();
            if expected_key_ex == KeyExSel::Dhe {
                expected_entries.push(AlgStructEntry::dhe(dhe384));
            }
            expected_entries.extend([
                AlgStructEntry::aead(AeadAlgos::AES_256_GCM),
                AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM),
            ]);
            assert_algorithms_response(&response, version, expected_base, &expected_entries);
            assert_eq!(
                state.negotiated_base_asym_sel.into_bits(),
                expected_base.into_bits()
            );
            assert!(state.negotiated_key_ex_sel == expected_key_ex);
        }
    }

    #[test]
    fn v14_accepts_unsupported_pqc_offer_and_selects_classical_algorithms_only() {
        let request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_44,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        let (mut state, response) = run_negotiate(request);
        let expected_entries = [
            AlgStructEntry::dhe(DheAlgos::SECP_384_R1),
            AlgStructEntry::aead(AeadAlgos::AES_256_GCM),
            AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM),
        ];

        assert_algorithms_response(
            &response,
            SpdmVersion::V14,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            &expected_entries,
        );
        assert_eq!(state.phase, Phase::AfterAlgorithms);
        assert_response_was_appended_to_vca(&mut state, &response);
    }

    #[test]
    fn algorithms_ignores_reserved_fixed_fields() {
        let mut request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::EMPTY,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        let fixed_offset = SpdmMsgHdrPdu::SIZE;
        request[fixed_offset + 1] = 0xa5;
        request[fixed_offset + 18..fixed_offset + 26].fill(0xa5);
        request[fixed_offset + 28] = 0xa5;

        let (state, _) = run_negotiate(request);
        assert_eq!(state.phase, Phase::AfterAlgorithms);
    }

    #[test]
    fn v14_ignores_reserved_pqc_asym_bits() {
        let request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::from_bits(1 << 31),
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );

        let (state, _) = run_negotiate(request);
        assert_eq!(state.phase, Phase::AfterAlgorithms);
        assert_eq!(
            state.negotiated_base_asym_sel.into_bits(),
            AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
        );
    }

    #[test]
    fn pre_v14_ignores_pqc_asym_field() {
        let request = negotiate_request(
            SpdmVersion::V13,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );

        let (state, _) = run_negotiate(request);
        assert_eq!(state.phase, Phase::AfterAlgorithms);
        assert_eq!(
            state.negotiated_base_asym_sel.into_bits(),
            AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
        );
    }

    #[test]
    fn v14_accepts_and_ignores_pqc_alg_structs() {
        let mut request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::EMPTY,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        append_alg_structs(
            &mut request,
            &[
                AlgStructEntry {
                    alg_type: alg_type::REQ_PQC_ASYM_ALG,
                    alg_count_etc: AlgStructEntry::FIXED_ALG_COUNT_ETC,
                    alg_supported: U16::new(1),
                },
                AlgStructEntry {
                    alg_type: alg_type::KEM_ALG,
                    alg_count_etc: AlgStructEntry::FIXED_ALG_COUNT_ETC,
                    alg_supported: U16::new(1),
                },
            ],
        );

        let (state, response) = run_negotiate(request);
        let expected_entries = [
            AlgStructEntry::dhe(DheAlgos::SECP_384_R1),
            AlgStructEntry::aead(AeadAlgos::AES_256_GCM),
            AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM),
        ];
        assert_algorithms_response(
            &response,
            SpdmVersion::V14,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            &expected_entries,
        );
        assert_eq!(state.phase, Phase::AfterAlgorithms);
    }

    #[test]
    fn v14_ecc_only_provisioned_falls_back_to_ecc_and_gets_digests() {
        let req = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );

        let pal = TestPal {
            mldsa_provisioned_slots: Some(0),
            ..TestPal::default()
        };
        let mut state = ConnectionState {
            version: SpdmVersion::V14,
            phase: Phase::AfterCapabilities,
            ..ConnectionState::default()
        };
        let io = TestIo::message(req);
        let response = block_on(handle_negotiate_algorithms(&mut state, &pal, &io)).unwrap();

        assert_eq!(
            state.negotiated_base_asym_sel.into_bits(),
            AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
        );
        assert_eq!(
            state.negotiated_pqc_asym_sel.into_bits(),
            PqcAsymAlgos::EMPTY.into_bits()
        );
        assert_eq!(state.asym_algo(), SpdmPalAsymAlgo::EccP384);
        assert_eq!(state.phase, Phase::AfterAlgorithms);

        let (_hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(&response[..]).unwrap();
        let fixed = AlgorithmsRspBodyFixed::ref_from_bytes(
            body.get(..AlgorithmsRspBodyFixed::SIZE).unwrap(),
        )
        .unwrap();
        assert_eq!(
            fixed.base_asym_sel.into_bits(),
            AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
        );
        assert_eq!(
            fixed.pqc_asym_sel.into_bits(),
            PqcAsymAlgos::EMPTY.into_bits()
        );

        let digests_req = [SpdmVersion::V14.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0];
        let digests_io = TestIo::message(digests_req.to_vec());
        let (digests_rsp, spdm_len) = block_on(crate::digests::handle_get_digests(
            &mut state,
            &pal,
            &digests_io,
            &digests_req,
        ))
        .unwrap();
        assert_eq!(state.phase, Phase::AfterDigests);
        assert_eq!(digests_rsp[1], ReqRespCode::DIGESTS.0);
        assert_eq!(digests_rsp[3], 0b0000_0001);
        assert_eq!(spdm_len, 4 + 48);

        // If the requester offers only ML-DSA-87, it is still selected even when
        // only ECC is currently provisioned.
        let mut mldsa_only_state = ConnectionState {
            version: SpdmVersion::V14,
            phase: Phase::AfterCapabilities,
            ..ConnectionState::default()
        };
        let mldsa_only_io = TestIo::message(negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::EMPTY,
            false,
        ));
        block_on(handle_negotiate_algorithms(
            &mut mldsa_only_state,
            &pal,
            &mldsa_only_io,
        ))
        .unwrap();
        assert!(mldsa_only_state.negotiated_base_asym_sel.is_empty());
        assert_eq!(
            mldsa_only_state.negotiated_pqc_asym_sel.into_bits(),
            PqcAsymAlgos::ML_DSA_87.into_bits()
        );
    }

    #[test]
    fn v14_has_no_match_when_requester_offers_no_supported_signing_algorithm() {
        let pal = TestPal::default();
        let mut state = ConnectionState {
            version: SpdmVersion::V14,
            phase: Phase::AfterCapabilities,
            ..ConnectionState::default()
        };
        let io = TestIo::message(negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::EMPTY,
            AsymAlgos::EMPTY,
            false,
        ));
        let response = block_on(handle_negotiate_algorithms(&mut state, &pal, &io)).unwrap();
        let (_, body) = SpdmMsgHdrPdu::ref_from_prefix(&response).unwrap();
        let (fixed, _) = AlgorithmsRspBodyFixed::ref_from_prefix(body).unwrap();
        assert!(fixed.base_asym_sel.is_empty() && fixed.pqc_asym_sel.is_empty());
        assert!(
            state.negotiated_base_asym_sel.is_empty() && state.negotiated_pqc_asym_sel.is_empty()
        );
    }

    #[cfg(feature = "set-certificate")]
    #[test]
    fn v14_set_certificate_installs_the_first_chain_for_the_negotiated_algorithm() {
        let pal = TestPal {
            supported_slots: 1,
            provisioned_slots: 0,
            ..TestPal::default()
        };
        let mut state = ConnectionState {
            version: SpdmVersion::V14,
            phase: Phase::AfterCapabilities,
            advertised_cap_flags: CapFlags::SET_CERT | CapFlags::ALIAS_CERT,
            ..ConnectionState::default()
        };
        let io = TestIo::message(negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        ));
        block_on(handle_negotiate_algorithms(&mut state, &pal, &io)).unwrap();
        assert!(state.negotiated_base_asym_sel.is_empty());
        assert_eq!(
            state.negotiated_pqc_asym_sel.into_bits(),
            PqcAsymAlgos::ML_DSA_87.into_bits()
        );

        let payload = support::cert_payload(pal.cert_chain, test_digest(&pal.cert_chain[..5]));
        let io = support::set_certificate_io(SpdmVersion::V14, 0, 0, &payload);
        let response = block_on(crate::set_certificate::handle_set_certificate(
            &mut state, &pal, &io,
        ))
        .unwrap();
        assert_eq!(response[1], ReqRespCode::SET_CERTIFICATE_RSP.0);
        assert_eq!(
            pal.write_algo.get(),
            Some(caliptra_mcu_spdm_traits::SpdmPalAsymAlgo::MlDsa87)
        );
    }

    #[test]
    fn test_algorithms_v12_omits_pqc_asym_algo() {
        let req = negotiate_request(
            SpdmVersion::V12,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        let pal = TestPal {
            provisioned_slots: 0,
            ..TestPal::default()
        };
        let mut state = ConnectionState {
            version: SpdmVersion::V12,
            phase: Phase::AfterCapabilities,
            ..ConnectionState::default()
        };
        let io = TestIo::message(req);
        let response = block_on(handle_negotiate_algorithms(&mut state, &pal, &io)).unwrap();

        assert_eq!(
            state.negotiated_pqc_asym_sel.into_bits(),
            PqcAsymAlgos::EMPTY.into_bits()
        );
        assert_eq!(
            state.asym_algo(),
            caliptra_mcu_spdm_traits::SpdmPalAsymAlgo::EccP384
        );

        let (_hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(&response[..]).unwrap();
        let fixed = AlgorithmsRspBodyFixed::ref_from_bytes(
            body.get(..AlgorithmsRspBodyFixed::SIZE).unwrap(),
        )
        .unwrap();
        assert_eq!(
            fixed.base_asym_sel.into_bits(),
            AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
        );
        assert_eq!(
            fixed.pqc_asym_sel.into_bits(),
            PqcAsymAlgos::EMPTY.into_bits()
        );
    }

    #[test]
    fn v14_prefers_ml_kem1024_over_offered_dhe() {
        let mut request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::EMPTY,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        append_alg_structs(&mut request, &[AlgStructEntry::kem(KemAlgos::ML_KEM1024)]);

        let (state, response) = run_negotiate(request);
        let expected_entries = [
            AlgStructEntry::dhe(DheAlgos::EMPTY),
            AlgStructEntry::aead(AeadAlgos::AES_256_GCM),
            AlgStructEntry::key_schedule(KeyScheduleAlgos::SPDM),
            AlgStructEntry::kem(KemAlgos::ML_KEM1024),
        ];

        assert!(matches!(state.negotiated_key_ex_sel, KeyExSel::Kem));
        assert_algorithms_response(
            &response,
            SpdmVersion::V14,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            &expected_entries,
        );
    }

    #[test]
    fn v14_falls_back_to_secp384r1_when_kem_is_not_offered() {
        let request = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );

        let (state, _) = run_negotiate(request);

        assert!(matches!(state.negotiated_key_ex_sel, KeyExSel::Dhe));
    }

    #[test]
    fn malformed_negotiation_preserves_state_for_valid_retry() {
        let pal = TestPal::default();
        let mut state = ConnectionState {
            version: SpdmVersion::V14,
            phase: Phase::AfterCapabilities,
            ..ConnectionState::default()
        };
        let mut malformed = negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        );
        malformed.pop();

        let malformed_io = TestIo::message(malformed);
        assert_eq!(
            block_on(handle_negotiate_algorithms(&mut state, &pal, &malformed_io)),
            Err(SPDM_INVALID_REQUEST)
        );
        assert_eq!(state.phase, Phase::AfterCapabilities);
        assert!(state.transcript.vca.is_none());
        assert_eq!(
            state.negotiated_base_asym_sel.into_bits(),
            AsymAlgos::EMPTY.into_bits()
        );
        assert!(matches!(state.negotiated_key_ex_sel, KeyExSel::None));

        let valid_io = TestIo::message(negotiate_request(
            SpdmVersion::V14,
            PqcAsymAlgos::ML_DSA_87,
            AsymAlgos::ECDSA_ECC_NIST_P384,
            false,
        ));
        block_on(handle_negotiate_algorithms(&mut state, &pal, &valid_io)).unwrap();

        assert_eq!(state.phase, Phase::AfterAlgorithms);
        assert_eq!(
            state.negotiated_pqc_asym_sel.into_bits(),
            PqcAsymAlgos::ML_DSA_87.into_bits()
        );
        assert!(matches!(state.negotiated_key_ex_sel, KeyExSel::Dhe));
        assert!(state.transcript.vca.is_some());
    }

    #[test]
    fn supported_signature_and_key_exchange_tuples_select_required_algorithms() {
        for (pqc, base, offer_kem, expected_key_ex) in [
            (
                PqcAsymAlgos::EMPTY,
                AsymAlgos::ECDSA_ECC_NIST_P384,
                false,
                KeyExSel::Dhe,
            ),
            (
                PqcAsymAlgos::EMPTY,
                AsymAlgos::ECDSA_ECC_NIST_P384,
                true,
                KeyExSel::Kem,
            ),
            (
                PqcAsymAlgos::ML_DSA_87,
                AsymAlgos::ECDSA_ECC_NIST_P384,
                false,
                KeyExSel::Dhe,
            ),
            (
                PqcAsymAlgos::ML_DSA_87,
                AsymAlgos::ECDSA_ECC_NIST_P384,
                true,
                KeyExSel::Kem,
            ),
        ] {
            let mut request = negotiate_request(SpdmVersion::V14, pqc, base, false);
            if offer_kem {
                append_alg_structs(&mut request, &[AlgStructEntry::kem(KemAlgos::ML_KEM1024)]);
            }

            let (state, response) = run_negotiate(request);
            let (_, body) = SpdmMsgHdrPdu::ref_from_prefix(&response).unwrap();
            let fixed = AlgorithmsRspBodyFixed::ref_from_bytes(
                body.get(..AlgorithmsRspBodyFixed::SIZE).unwrap(),
            )
            .unwrap();

            assert!(state.negotiated_key_ex_sel == expected_key_ex);
            assert_eq!(
                fixed.base_hash_sel.into_bits(),
                HashAlgos::SHA_384.into_bits()
            );
            assert_eq!(
                fixed.base_asym_sel.into_bits(),
                if pqc.is_empty() {
                    AsymAlgos::ECDSA_ECC_NIST_P384.into_bits()
                } else {
                    AsymAlgos::EMPTY.into_bits()
                }
            );
            assert_eq!(
                fixed.pqc_asym_sel.into_bits(),
                if pqc.is_empty() {
                    PqcAsymAlgos::EMPTY.into_bits()
                } else {
                    PqcAsymAlgos::ML_DSA_87.into_bits()
                }
            );
            assert_eq!(
                selected_alg(&response, alg_type::AEAD),
                Some(AeadAlgos::AES_256_GCM.into_bits())
            );
            assert_eq!(
                selected_alg(&response, alg_type::KEY_SCHEDULE),
                Some(KeyScheduleAlgos::SPDM.into_bits())
            );
            match expected_key_ex {
                KeyExSel::Dhe => assert_eq!(
                    selected_alg(&response, alg_type::DHE),
                    Some(DheAlgos::SECP_384_R1.into_bits())
                ),
                KeyExSel::Kem => assert_eq!(
                    selected_alg(&response, alg_type::KEM_ALG),
                    Some(KemAlgos::ML_KEM1024.into_bits())
                ),
                KeyExSel::None => unreachable!(),
            }
        }
    }
}
