// Licensed under the Apache-2.0 license

extern crate std;

use super::*;
use caliptra_mcu_spdm_codec::{SetCertificateReqBody, CHUNK_ACK_ATTR_EARLY_ERROR};
use caliptra_mcu_spdm_traits::NoVdmBackend;
use futures::executor::block_on;
use std::vec;
use std::vec::Vec;

#[path = "support.rs"]
mod support;
use support::*;

const CHUNKED_TEST_CERT_CHAIN: &[u8] = &[
    0x30, 0x03, 1, 2, 3, 0x30, 0x01, 4, 0x30, 0x03, 1, 2, 3, 0x30, 0x01, 4, 0x30, 0x03, 1, 2, 3,
    0x30, 0x01, 4,
];

fn chunked_set_certificate_pal() -> TestPal {
    TestPal {
        mtu: 76,
        cert_chain: CHUNKED_TEST_CERT_CHAIN,
        ..TestPal::default()
    }
}

fn send_secured_chunk(
    state: &mut ConnectionState<TestHashState, Vec<u8>>,
    sessions: &mut Sessions<TestPal, 1>,
    pal: &TestPal,
    session_id: u32,
    chunk_send: &[u8],
) -> Vec<u8> {
    let io = secured_io(session_id, chunk_send);
    block_on(handle_secured_request(
        state,
        sessions,
        pal,
        &io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap()
}

fn send_plaintext_chunk(
    state: &mut ConnectionState<TestHashState, Vec<u8>>,
    sessions: &mut Sessions<TestPal, 1>,
    pal: &TestPal,
    chunk_send: &[u8],
) -> Vec<u8> {
    let io = TestIo::message(chunk_send.to_vec());
    block_on(dispatch(
        state,
        sessions,
        pal,
        &io,
        ReqRespCode::CHUNK_SEND,
        &NoVdmBackend,
    ))
    .unwrap()
}

#[test]
fn plaintext_chunked_set_certificate_succeeds() {
    let pal = chunked_set_certificate_pal();
    let mut state = chunking_state();
    let mut sessions = crate::session::SessionManager::new();
    let large_req = set_certificate_request(&pal);
    let (first, second) = split_large_request(&large_req);
    let first_chunk = chunk_send_request(7, 0, false, Some(large_req.len()), first);
    let second_chunk = chunk_send_request(7, 1, true, None, second);

    let rsp = send_plaintext_chunk(&mut state, &mut sessions, &pal, &first_chunk);
    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::CHUNK_SEND_ACK.0,
            0,
            7,
            0,
            0
        ]
    );
    assert!(state.large_msg_ctx.request_in_progress());
    assert!(state.large_msg_ctx.get_buffer().is_none());

    let rsp = send_plaintext_chunk(&mut state, &mut sessions, &pal, &second_chunk);
    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::CHUNK_SEND_ACK.0,
            0,
            7,
            1,
            0,
            SpdmVersion::V12.to_u8(),
            ReqRespCode::SET_CERTIFICATE_RSP.0,
            1,
            0,
        ]
    );
    assert!(!state.large_msg_ctx.request_in_progress());
    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 1,
            key_pair_id: 0,
            cert_model: 2,
            root_hash: test_digest(&pal.cert_chain[..5]),
            cert_chain: pal.cert_chain.to_vec(),
        })
    );
}

#[test]
fn plaintext_chunked_set_certificate_can_stream_beyond_8k_buffer() {
    let pal = TestPal {
        large_buffered_msg_capacity: 8 * 1024,
        max_inbound_spdm_request_size: SpdmMsgHdrPdu::SIZE
            + SetCertificateReqBody::SIZE
            + u16::MAX as usize,
        ..TestPal::default()
    };
    let mut state = chunking_state();
    let mut sessions = crate::session::SessionManager::new();

    let mut der = Vec::new();
    for _ in 0..8185 {
        der.extend_from_slice(TEST_CERT_CHAIN);
    }
    der.extend_from_slice(&[0x30, 0x01, 4]);
    let payload = cert_payload(&der, test_digest(&der[..5]));
    let mut large_req = vec![
        SpdmVersion::V12.to_u8(),
        ReqRespCode::SET_CERTIFICATE.0,
        1,
        0,
    ];
    large_req.extend_from_slice(&payload);

    assert!(large_req.len() > pal.large_buffered_msg_capacity());
    assert_eq!(large_req.len(), pal.max_inbound_spdm_request_size());

    let mut offset = 0;
    let mut seq = 0u16;
    while offset < large_req.len() {
        let overhead = SpdmMsgHdrPdu::SIZE
            + caliptra_mcu_spdm_codec::ChunkSendReqBody::SIZE
            + usize::from(seq == 0) * 4;
        let end = (offset + pal.mtu() - overhead).min(large_req.len());
        let last = end == large_req.len();
        let chunk = chunk_send_request(
            7,
            seq,
            last,
            (seq == 0).then_some(large_req.len()),
            &large_req[offset..end],
        );
        let rsp = send_plaintext_chunk(&mut state, &mut sessions, &pal, &chunk);
        if last {
            assert_eq!(
                &rsp[6..],
                &[
                    SpdmVersion::V12.to_u8(),
                    ReqRespCode::SET_CERTIFICATE_RSP.0,
                    1,
                    0,
                ]
            );
        } else {
            assert!(state.large_msg_ctx.request_in_progress());
            assert!(state.large_msg_ctx.get_buffer().is_none());
        }
        offset = end;
        seq += 1;
    }

    assert!(!state.large_msg_ctx.request_in_progress());
    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 1,
            key_pair_id: 0,
            cert_model: 2,
            root_hash: test_digest(&der[..5]),
            cert_chain: der,
        })
    );
}

#[test]
fn get_version_aborts_chunked_set_certificate_stream() {
    let pal = chunked_set_certificate_pal();
    let mut state = chunking_state();
    let mut sessions = crate::session::SessionManager::new();
    let large_req = set_certificate_request(&pal);
    let first_chunk = chunk_send_request(7, 0, false, Some(large_req.len()), &large_req[..60]);

    send_plaintext_chunk(&mut state, &mut sessions, &pal, &first_chunk);
    assert!(state.large_msg_ctx.request_in_progress());

    let io = TestIo::message(Vec::from([
        SpdmVersion::V10.to_u8(),
        ReqRespCode::GET_VERSION.0,
        0,
        0,
    ]));
    block_on(dispatch(
        &mut state,
        &mut sessions,
        &pal,
        &io,
        ReqRespCode::GET_VERSION,
        &NoVdmBackend,
    ))
    .unwrap();

    assert_eq!(pal.stream_aborts.get(), 1);
    assert!(!state.large_msg_ctx.request_in_progress());
    assert_eq!(state.phase, Phase::AfterVersion);
}

#[test]
fn chunked_set_certificate_rejects_context_switch_without_resetting() {
    let pal = chunked_set_certificate_pal();
    let (mut state, mut sessions, session_id) = handshake_session(&pal);
    let large_req = set_certificate_request(&pal);
    let (first, second) = split_large_request(&large_req);
    let first_chunk = chunk_send_request(7, 0, false, Some(large_req.len()), first);
    let second_chunk = chunk_send_request(7, 1, true, None, second);

    send_plaintext_chunk(&mut state, &mut sessions, &pal, &first_chunk);
    let rsp = send_secured_chunk(&mut state, &mut sessions, &pal, session_id, &second_chunk);
    assert_eq!(
        secured_spdm_response(&rsp),
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_UNEXPECTED_REQUEST.spec_byte(),
            0,
        ]
    );
    assert!(state.large_msg_ctx.request_in_progress());
    assert_eq!(pal.stream_aborts.get(), 0);
    assert_eq!(pal.op.take(), None);

    let rsp = send_plaintext_chunk(&mut state, &mut sessions, &pal, &second_chunk);
    assert_eq!(
        &rsp[6..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::SET_CERTIFICATE_RSP.0,
            1,
            0,
        ]
    );
    assert!(!state.large_msg_ctx.request_in_progress());
    assert!(pal.op.take().is_some());
}

#[test]
fn secured_chunked_set_certificate_succeeds() {
    let pal = chunked_set_certificate_pal();
    let (mut state, mut sessions, session_id) = established_session(&pal);
    let large_req = set_certificate_request(&pal);
    let (first, second) = split_large_request(&large_req);
    let first_chunk = chunk_send_request(7, 0, false, Some(large_req.len()), first);
    let second_chunk = chunk_send_request(7, 1, true, None, second);

    let rsp = send_secured_chunk(&mut state, &mut sessions, &pal, session_id, &first_chunk);
    assert_eq!(
        secured_spdm_response(&rsp),
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::CHUNK_SEND_ACK.0,
            0,
            7,
            0,
            0
        ]
    );
    assert!(state.large_msg_ctx.request_in_progress());
    assert!(state.large_msg_ctx.get_buffer().is_none());

    let rsp = send_secured_chunk(&mut state, &mut sessions, &pal, session_id, &second_chunk);
    assert_eq!(
        secured_spdm_response(&rsp),
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::CHUNK_SEND_ACK.0,
            0,
            7,
            1,
            0,
            SpdmVersion::V12.to_u8(),
            ReqRespCode::SET_CERTIFICATE_RSP.0,
            1,
            0,
        ]
    );
    assert!(!state.large_msg_ctx.request_in_progress());
    assert_eq!(
        pal.op.take(),
        Some(StoreOp::Write {
            slot: 1,
            key_pair_id: 0,
            cert_model: 2,
            root_hash: test_digest(&pal.cert_chain[..5]),
            cert_chain: pal.cert_chain.to_vec(),
        })
    );
}

#[test]
fn handshake_session_chunked_set_certificate_is_rejected() {
    let pal = chunked_set_certificate_pal();
    let (mut state, mut sessions, session_id) = handshake_session(&pal);
    let large_req = set_certificate_request(&pal);
    let (first, _) = split_large_request(&large_req);
    let first_chunk = chunk_send_request(7, 0, false, Some(large_req.len()), first);

    let rsp = send_secured_chunk(&mut state, &mut sessions, &pal, session_id, &first_chunk);
    assert_eq!(
        secured_spdm_response(&rsp),
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::CHUNK_SEND_ACK.0,
            CHUNK_ACK_ATTR_EARLY_ERROR,
            7,
            0,
            0,
            SpdmVersion::V12.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_UNEXPECTED_REQUEST.spec_byte(),
            0,
        ]
    );
    assert!(!state.large_msg_ctx.request_in_progress());
    assert_eq!(pal.op.take(), None);
}

#[test]
fn plaintext_chunked_set_certificate_bad_root_hash_does_not_commit() {
    let pal = chunked_set_certificate_pal();
    let mut state = chunking_state();
    let mut sessions = crate::session::SessionManager::new();
    let mut large_req = set_certificate_request(&pal);
    // SPDM header (4) + cert-chain length/reserved (4) = root hash starts at 8.
    large_req[8] ^= 0x55;
    let (first, second) = split_large_request(&large_req);
    let first_chunk = chunk_send_request(8, 0, false, Some(large_req.len()), first);
    let second_chunk = chunk_send_request(8, 1, true, None, second);

    let rsp = send_plaintext_chunk(&mut state, &mut sessions, &pal, &first_chunk);
    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::CHUNK_SEND_ACK.0,
            0,
            8,
            0,
            0
        ]
    );
    assert!(state.large_msg_ctx.request_in_progress());
    assert!(state.large_msg_ctx.get_buffer().is_none());

    let rsp = send_plaintext_chunk(&mut state, &mut sessions, &pal, &second_chunk);
    assert_eq!(
        &rsp[..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::CHUNK_SEND_ACK.0,
            0,
            8,
            1,
            0,
            SpdmVersion::V12.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_INVALID_REQUEST.spec_byte(),
            0,
        ]
    );
    assert!(!state.large_msg_ctx.request_in_progress());
    assert_eq!(pal.stream_aborts.get(), 1);
    assert!(pal.stream_cert.borrow().is_empty());
    assert_eq!(pal.op.take(), None);
}

#[test]
fn plaintext_chunked_set_certificate_truncated_final_der_aborts() {
    let pal = chunked_set_certificate_pal();
    let mut state = chunking_state();
    let mut sessions = crate::session::SessionManager::new();
    let mut large_req = set_certificate_request(&pal);
    // The final DER sequence declares two content bytes but supplies one.
    let final_der_len = large_req.len() - 2;
    large_req[final_der_len] = 2;
    let (first, second) = split_large_request(&large_req);
    let first_chunk = chunk_send_request(9, 0, false, Some(large_req.len()), first);
    let second_chunk = chunk_send_request(9, 1, true, None, second);

    send_plaintext_chunk(&mut state, &mut sessions, &pal, &first_chunk);
    let rsp = send_plaintext_chunk(&mut state, &mut sessions, &pal, &second_chunk);
    assert_eq!(
        &rsp[6..],
        &[
            SpdmVersion::V12.to_u8(),
            ReqRespCode::ERROR.0,
            SPDM_INVALID_REQUEST.spec_byte(),
            0,
        ]
    );
    assert!(!state.large_msg_ctx.request_in_progress());
    assert_eq!(pal.stream_aborts.get(), 1);
    assert!(pal.stream_cert.borrow().is_empty());
    assert_eq!(pal.op.take(), None);
}
