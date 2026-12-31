// Licensed under the Apache-2.0 license

extern crate std;

use super::*;
use crate::error::{SPDM_BUSY, SPDM_OPERATION_FAILED, SPDM_RESET_REQUIRED, SPDM_UNSPECIFIED};
use caliptra_mcu_spdm_codec::PqcAsymAlgos;
use caliptra_mcu_spdm_errors::SUBDOMAIN_PAL;
use caliptra_mcu_spdm_traits::SpdmPalAsymAlgo;
use futures::executor::block_on;
use mcu_error::domain;
use std::vec::Vec;

const PAL_CERT_BUSY: McuErrorCode = McuErrorCode::new(domain::SPDM, SUBDOMAIN_PAL, 0x0003);
const PAL_CERT_RESET_REQUIRED: McuErrorCode =
    McuErrorCode::new(domain::SPDM, SUBDOMAIN_PAL, 0x000C);
const PAL_CERT_OPERATION_FAILED: McuErrorCode =
    McuErrorCode::new(domain::SPDM, SUBDOMAIN_PAL, 0x0044);

#[path = "support.rs"]
mod support;
use support::*;

fn state(version: SpdmVersion) -> ConnectionState<TestHashState, Vec<u8>> {
    negotiated_state(version)
}

fn state_v13_multi_key() -> ConnectionState<TestHashState, Vec<u8>> {
    let mut state = state(SpdmVersion::V13);
    // MULTI_KEY_CONN_RSP as NEGOTIATE_ALGORITHMS resolves it.
    state.multi_key_conn_rsp = true;
    state.peer_cap_flags = CapFlags::MULTI_KEY_CONN_RSP;
    state
}

#[test]
fn test_handle_set_certificate_v12_writes_cert_chain() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V12);
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let rsp = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::SET_CERTIFICATE_RSP.0,
            1,
            0
        ]
    );
    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 1,
            key_pair_id: 0,
            cert_model: CERT_MODEL_ALIAS_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}

#[test]
fn test_handle_set_certificate_v12_uses_device_cert_without_alias_cap() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V12);
    state.advertised_cap_flags =
        CapFlags::CERT | CapFlags::CHAL | CapFlags::MEAS_SIG | CapFlags::SET_CERT;
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 1,
            key_pair_id: 0,
            cert_model: CERT_MODEL_DEVICE_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}

#[test]
fn test_handle_set_certificate_v13_non_multi_key_uses_alias_cert() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V13);
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);
    let io = set_certificate_io(SpdmVersion::V13, 2, 0, &payload);

    block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 2,
            key_pair_id: 0,
            cert_model: CERT_MODEL_ALIAS_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}

#[test]
fn test_handle_set_certificate_v13_rejects_multikey_when_not_advertised() {
    let pal = TestPal::default();
    // A multi-key Requester against a Responder that does not advertise
    // MULTI_KEY_CAP: the connection stays single-key, as negotiated.
    let mut state = state(SpdmVersion::V13);
    state.peer_cap_flags = CapFlags::MULTI_KEY_CONN_RSP;
    state.advertised_cap_flags = CapFlags::CERT
        | CapFlags::CHAL
        | CapFlags::MEAS_SIG
        | CapFlags::ALIAS_CERT
        | CapFlags::SET_CERT;
    // Table 32 gives single-key for MULTI_KEY_CAP = 00b, and that is the state
    // SET_CERTIFICATE sees, so a KeyPairID / CertModel request is invalid.
    assert_eq!(
        crate::stack::multi_key_conn_value(SpdmVersion::V13, state.advertised_cap_flags, false),
        Ok(false)
    );
    assert!(!crate::stack::multi_key_conn_rsp(&state).unwrap());
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);
    let attributes = 2 | (CERT_MODEL_GENERIC_CERT << 4);
    let io = set_certificate_io(SpdmVersion::V13, attributes, 7, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_INVALID_REQUEST);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_v13_multi_key_writes_cert_chain() {
    let pal = TestPal::default();
    let mut state = state_v13_multi_key();
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);
    let attributes = 2 | (CERT_MODEL_GENERIC_CERT << 4);
    let io = set_certificate_io(SpdmVersion::V13, attributes, 7, &payload);

    let rsp = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V13.to_u8(),
            ReqRespCode::SET_CERTIFICATE_RSP.0,
            2,
            0,
        ]
    );
    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 2,
            key_pair_id: 7,
            cert_model: CERT_MODEL_GENERIC_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}

#[test]
fn test_handle_set_certificate_v13_multi_key_cap_one_writes_cert_chain() {
    let pal = TestPal::default();
    let mut state = state_v13_multi_key();
    state.advertised_cap_flags = CapFlags::from_bits(
        (state.advertised_cap_flags.into_bits() & !(0b11 << 26)) | (0b01 << 26),
    );
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);
    let attributes = 2 | (CERT_MODEL_GENERIC_CERT << 4);
    let io = set_certificate_io(SpdmVersion::V13, attributes, 7, &payload);

    block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 2,
            key_pair_id: 7,
            cert_model: CERT_MODEL_GENERIC_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}

#[test]
fn test_handle_set_certificate_v13_erase_succeeds() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V13);
    let io = set_certificate_io(SpdmVersion::V13, 3 | (1 << 7), 0, &[]);

    let rsp = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V13.to_u8(),
            ReqRespCode::SET_CERTIFICATE_RSP.0,
            3,
            0,
        ]
    );
    assert_eq!(pal.op.take(), Some(StoreOp::Erase { slot: 3 }));
}

#[test]
fn test_handle_set_certificate_rejects_unadvertised_capability() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V12);
    state.advertised_cap_flags = CapFlags::from_bits(
        state.advertised_cap_flags.into_bits() & !CapFlags::SET_CERT.into_bits(),
    );
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, unsupported_set_certificate());
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_rejects_request_larger_than_mtu() {
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);
    let pal = TestPal {
        mtu: io.request.len() - 1,
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V12);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_INVALID_REQUEST);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_rejects_unsupported_slot() {
    let pal = TestPal {
        supported_slots: u8::MAX ^ (1u8 << 2),
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V12);
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 2, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_INVALID_REQUEST);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_rejects_erase_for_unsupported_slot() {
    let pal = TestPal {
        supported_slots: u8::MAX ^ (1u8 << 3),
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V13);
    let io = set_certificate_io(SpdmVersion::V13, 3 | (1 << 7), 0, &[]);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_INVALID_REQUEST);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_rejects_unnegotiated_hash_algo() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V12);
    state.negotiated_base_hash_sel = HashAlgos::EMPTY;
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_UNSPECIFIED);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_rejects_unnegotiated_base_asym_algo() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V12);
    state.negotiated_base_asym_sel = AsymAlgos::EMPTY;
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_INVALID_REQUEST);
    assert_eq!(pal.op.take(), None);
}

/// In SPDM 1.4 a PQC selection clears `base_asym_sel`, so the only
/// evidence of a usable signing algorithm is `pqc_asym_sel`. Managed
/// slots now have per-algorithm storage, so this must be accepted and
/// the write routed to the ML-DSA region rather than the ECC one.
#[test]
fn test_handle_set_certificate_accepts_mldsa_negotiation() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V14);
    state.negotiated_base_asym_sel = AsymAlgos::EMPTY;
    state.negotiated_pqc_asym_sel = PqcAsymAlgos::ML_DSA_87;
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);
    let io = set_certificate_io(SpdmVersion::V14, 1, 0, &payload);

    block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(pal.write_algo.get(), Some(SpdmPalAsymAlgo::MlDsa87));
    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 1,
            key_pair_id: 0,
            cert_model: CERT_MODEL_ALIAS_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}

/// A 1.4 connection with neither an ECC nor a PQC selection still has
/// no signing algorithm, and must be rejected.
#[test]
fn test_handle_set_certificate_rejects_v14_with_no_asym_selection() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V14);
    state.negotiated_base_asym_sel = AsymAlgos::EMPTY;
    state.negotiated_pqc_asym_sel = PqcAsymAlgos::EMPTY;
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V14, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_INVALID_REQUEST);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_checks_authorization_before_algorithms() {
    let pal = TestPal {
        authorized: false,
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V12);
    state.negotiated_base_hash_sel = HashAlgos::EMPTY;
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_SESSION_REQUIRED);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_reset_negotiation_clears_selected_algorithms() {
    let mut state = state(SpdmVersion::V13);

    state.reset_negotiation();

    assert_eq!(
        state.negotiated_base_hash_sel.into_bits(),
        HashAlgos::EMPTY.into_bits()
    );
    assert_eq!(
        state.negotiated_base_asym_sel.into_bits(),
        AsymAlgos::EMPTY.into_bits()
    );
    assert_eq!(
        state.advertised_cap_flags.into_bits(),
        CapFlags::EMPTY.into_bits()
    );
}

#[test]
fn test_handle_set_certificate_rejects_unauthorized_request() {
    let pal = TestPal {
        authorized: false,
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V12);
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_SESSION_REQUIRED);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_passes_root_hash_through_without_recomputing() {
    let pal = TestPal::default();
    let mut state = state(SpdmVersion::V12);
    let der = der_chain();
    let root_hash = [0xa5; support::SHA384_DIGEST_SIZE];
    let payload = cert_payload(&der, root_hash);
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap();

    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 1,
            key_pair_id: 0,
            cert_model: CERT_MODEL_ALIAS_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}

#[test]
fn test_validate_der_chain_rejects_trailing_garbage() {
    assert!(validate_der_chain(&[0x30, 0x01, 0x00, 0xff]).is_err());
}

#[test]
fn test_handle_set_certificate_calls_pal_validation_before_write() {
    let pal = TestPal {
        validate_error: Some(mcu_error::codes::INVARIANT),
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V12);
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_INVALID_REQUEST);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_preserves_wire_validation_error() {
    let pal = TestPal {
        validate_error: Some(PAL_CERT_OPERATION_FAILED),
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V12);
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_OPERATION_FAILED);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_preserves_wire_write_error() {
    let pal = TestPal {
        write_error: Some(PAL_CERT_BUSY),
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V12);
    let der = der_chain();
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let io = set_certificate_io(SpdmVersion::V12, 1, 0, &payload);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_BUSY);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_preserves_wire_erase_error() {
    let pal = TestPal {
        erase_error: Some(PAL_CERT_RESET_REQUIRED),
        ..TestPal::default()
    };
    let mut state = state(SpdmVersion::V13);
    let io = set_certificate_io(SpdmVersion::V13, 3 | (1 << 7), 0, &[]);

    let err = block_on(handle_set_certificate(&mut state, &pal, &io)).unwrap_err();

    assert_eq!(err, SPDM_RESET_REQUIRED);
    assert_eq!(pal.op.take(), None);
}

#[test]
fn test_handle_set_certificate_slot_0_delegates_to_pal_authorization() {
    let der = der_chain();
    let root_hash = test_digest(&der[..5]);
    let payload = cert_payload(&der, root_hash);

    // Unauthorized slot 0 returns SPDM_SESSION_REQUIRED.
    let unauthorized_pal = TestPal {
        supported_slots: 0b0000_0111,
        authorized: false,
        ..TestPal::default()
    };
    let mut conn = state(SpdmVersion::V12);
    let io = set_certificate_io(SpdmVersion::V12, 0, 0, &payload);
    let err = block_on(handle_set_certificate(&mut conn, &unauthorized_pal, &io)).unwrap_err();
    assert_eq!(err, SPDM_SESSION_REQUIRED);
    assert_eq!(unauthorized_pal.op.take(), None);

    // Authorized slot 0 writes the endorsement chain.
    let authorized_pal = TestPal {
        supported_slots: 0b0000_0111,
        authorized: true,
        ..TestPal::default()
    };
    let mut conn = state(SpdmVersion::V12);
    let io = set_certificate_io(SpdmVersion::V12, 0, 0, &payload);
    let rsp = block_on(handle_set_certificate(&mut conn, &authorized_pal, &io)).unwrap();
    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::SET_CERTIFICATE_RSP.0,
            0,
            0,
        ]
    );
    assert_eq!(
        authorized_pal.op.take(),
        Some(StoreOp::Write {
            slot: 0,
            key_pair_id: 0,
            cert_model: CERT_MODEL_ALIAS_CERT,
            root_hash,
            cert_chain: der,
        })
    );
}
