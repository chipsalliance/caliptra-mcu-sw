// Licensed under the Apache-2.0 license

extern crate std;

use super::*;
use caliptra_mcu_spdm_codec::{ReqRespCode, SpdmVersion};
use caliptra_mcu_spdm_traits::{NoVdmBackend, SpdmPalAlloc};
use futures::executor::block_on;

#[path = "support.rs"]
mod support;
use support::{established_session, secured_io, secured_spdm_response, TestIo, TestPal};

#[test]
fn short_plaintext_allocation_returns_error_before_decryption() {
    for shortfall in [1, usize::MAX] {
        let mut pal = TestPal::default();
        let (mut state, mut sessions, session_id) = established_session(&pal);
        pal.byte_alloc_shortfall = shortfall;
        let io = secured_io(
            session_id,
            &[SpdmVersion::V12.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0],
        );
        let error = block_on(handle_secured_inner(
            &mut state,
            &mut sessions,
            &pal,
            &io,
            session_id,
            &NoVdmBackend,
        ))
        .unwrap_err();
        assert_eq!(error.spec_byte(), SPDM_UNSPECIFIED.spec_byte());
        assert_eq!(pal.last_aead_decrypt_sequence.get(), None);
        assert!(sessions.find(session_id).is_some());
    }
}

#[test]
fn replay_authentication_failure_destroys_session_and_rejects_stale_record() {
    for (header_size, send_len_alignment) in [(0, 1), (1, 1), (8, 4)] {
        replay_authentication_failure(header_size, send_len_alignment);
    }
}

fn replay_authentication_failure(header_size: usize, send_len_alignment: usize) {
    let pal = TestPal {
        header_size,
        send_len_alignment,
        ..TestPal::default()
    };
    let (mut state, mut sessions, session_id) = established_session(&pal);
    let seed_io = TestIo::message(std::vec::Vec::new());
    block_on(state.transcript.append_vca(&pal, &seed_io, b"VCA")).unwrap();
    let request = [SpdmVersion::V12.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0];
    let io = secured_io(session_id, &request);

    let response = block_on(handle_secured_request(
        &mut state,
        &mut sessions,
        &pal,
        &io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&response[header_size..])[1],
        ReqRespCode::DIGESTS.0
    );
    assert!(sessions.find(session_id).is_some());

    pal.aead_decrypt_error
        .set(Some(mcu_error::codes::INVARIANT));
    let replay_response = block_on(handle_secured_request(
        &mut state,
        &mut sessions,
        &pal,
        &io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&replay_response[header_size..])[1],
        ReqRespCode::ERROR.0
    );
    assert!(sessions.find(session_id).is_none());

    assert!(block_on(handle_secured_request(
        &mut state,
        &mut sessions,
        &pal,
        &io,
        &NoVdmBackend,
    ))
    .unwrap()
    .is_none());
}

#[test]
fn invalid_end_session_preserves_session_for_valid_teardown_and_reuse() {
    for (header_size, send_len_alignment) in [(0, 1), (1, 1), (8, 4)] {
        invalid_end_session_and_reuse(header_size, send_len_alignment);
    }
}

fn invalid_end_session_and_reuse(header_size: usize, send_len_alignment: usize) {
    let pal = TestPal {
        header_size,
        send_len_alignment,
        ..TestPal::default()
    };
    let (mut state, mut sessions, session_id) = established_session(&pal);
    let invalid_io = secured_io(
        session_id,
        &[SpdmVersion::V12.to_u8(), ReqRespCode::END_SESSION.0, 0],
    );

    let error_response = block_on(handle_secured_request(
        &mut state,
        &mut sessions,
        &pal,
        &invalid_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&error_response[header_size..])[1],
        ReqRespCode::ERROR.0
    );
    assert!(sessions.find(session_id).is_some());

    let valid_io = secured_io(
        session_id,
        &[SpdmVersion::V12.to_u8(), ReqRespCode::END_SESSION.0, 0, 0],
    );
    let response = block_on(handle_secured_request(
        &mut state,
        &mut sessions,
        &pal,
        &valid_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&response[header_size..]),
        [
            SpdmVersion::V12.to_u8(),
            ReqRespCode::END_SESSION_ACK.0,
            0,
            0,
        ]
    );
    assert!(sessions.find(session_id).is_none());
    assert!(block_on(handle_secured_request(
        &mut state,
        &mut sessions,
        &pal,
        &valid_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .is_none());

    let replacement = sessions
        .create_session(0x4321, SpdmVersion::V12, |info| pal.alloc_persistent(info))
        .unwrap();
    assert_ne!(replacement, session_id);
    assert!(sessions.find(replacement).is_some());
}

#[test]
fn invalid_finish_releases_session_for_fresh_finish_and_teardown_on_both_layouts() {
    let mut baseline = None;
    for (header_size, send_len_alignment) in [(1, 1), (8, 4)] {
        let pal = TestPal {
            header_size,
            send_len_alignment,
            ..TestPal::default()
        };
        let (mut state, mut sessions, session_id) = support::handshake_session(&pal);
        let seed = TestIo::message(std::vec::Vec::new());
        block_on(state.transcript.append_vca(&pal, &seed, b"VCA")).unwrap();
        sessions
            .find_mut(session_id)
            .unwrap()
            .transcript
            .init_from_running(&pal, &seed, state.transcript.vca.as_ref().unwrap())
            .unwrap();
        let prefix = [SpdmVersion::V12.to_u8(), ReqRespCode::FINISH.0, 0, 0];
        let mut request = prefix.to_vec();
        request.extend_from_slice(&[0xff; support::SHA384_DIGEST_SIZE]);
        let invalid = secured_io(session_id, &request);
        let response = block_on(handle_secured_request(
            &mut state,
            &mut sessions,
            &pal,
            &invalid,
            &NoVdmBackend,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            secured_spdm_response(&response[header_size..])[1],
            ReqRespCode::ERROR.0
        );
        assert_eq!(
            secured_spdm_response(&response[header_size..])[2],
            crate::error::SPDM_DECRYPT_ERROR.spec_byte()
        );
        assert!(sessions.find(session_id).is_none());
        assert!(block_on(handle_secured_request(
            &mut state,
            &mut sessions,
            &pal,
            &invalid,
            &NoVdmBackend,
        ))
        .unwrap()
        .is_none());

        let fresh_id = sessions
            .create_session(0x1234, SpdmVersion::V12, |info| pal.alloc_persistent(info))
            .unwrap();
        assert_ne!(fresh_id, session_id);
        let session = sessions.find_mut(fresh_id).unwrap();
        session
            .transcript
            .init_from_running(&pal, &seed, state.transcript.vca.as_ref().unwrap())
            .unwrap();
        session.key_schedule.set_shared_secret(1);
        block_on(session.key_schedule.generate_handshake_keys(
            &pal,
            &invalid,
            &[0; support::SHA384_DIGEST_SIZE],
        ))
        .unwrap();
        let mut request = prefix.to_vec();
        request.extend_from_slice(&support::test_digest(&prefix));
        let valid = secured_io(fresh_id, &request);
        let response = block_on(handle_secured_request(
            &mut state,
            &mut sessions,
            &pal,
            &valid,
            &NoVdmBackend,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            secured_spdm_response(&response[header_size..]),
            [SpdmVersion::V12.to_u8(), ReqRespCode::FINISH_RSP.0, 0, 0]
        );
        assert!(
            sessions.find(fresh_id).unwrap().state == crate::session::SessionState::Established
        );

        let end = secured_io(
            fresh_id,
            &[SpdmVersion::V12.to_u8(), ReqRespCode::END_SESSION.0, 0, 0],
        );
        let response = block_on(handle_secured_request(
            &mut state,
            &mut sessions,
            &pal,
            &end,
            &NoVdmBackend,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            secured_spdm_response(&response[header_size..]),
            [
                SpdmVersion::V12.to_u8(),
                ReqRespCode::END_SESSION_ACK.0,
                0,
                0
            ]
        );
        assert!(sessions.find(fresh_id).is_none());
        let transcript_inputs = pal.hash_finishes.borrow().clone();
        assert!(transcript_inputs
            .iter()
            .any(|bytes| bytes.starts_with(b"VCA") && bytes.ends_with(&prefix)));
        if let Some(expected) = &baseline {
            assert_eq!(&transcript_inputs, expected);
        } else {
            baseline = Some(transcript_inputs);
        }
    }
}

#[test]
fn end_session_ignores_reserved_fields_and_removes_session() {
    for (attributes, reserved) in [(0x02, 0), (0, 1)] {
        let pal = TestPal::default();
        let (mut state, mut sessions, session_id) = established_session(&pal);
        let io = secured_io(
            session_id,
            &[
                SpdmVersion::V12.to_u8(),
                ReqRespCode::END_SESSION.0,
                attributes,
                reserved,
            ],
        );

        let response = block_on(handle_secured_request(
            &mut state,
            &mut sessions,
            &pal,
            &io,
            &NoVdmBackend,
        ))
        .unwrap()
        .unwrap();

        assert_eq!(
            secured_spdm_response(&response),
            [
                SpdmVersion::V12.to_u8(),
                ReqRespCode::END_SESSION_ACK.0,
                0,
                0,
            ]
        );
        assert!(sessions.find(session_id).is_none());
    }
}

fn build_key_exchange_req(
    version: SpdmVersion,
    req_session_id: u16,
    session_policy: u8,
) -> std::vec::Vec<u8> {
    let mut req = std::vec![
        version.to_u8(),
        ReqRespCode::KEY_EXCHANGE.0,
        0, // No measurement summary hash
        0, // slot 0
    ];
    req.extend_from_slice(&req_session_id.to_le_bytes());
    req.push(session_policy);
    req.push(0); // reserved
    req.extend_from_slice(&[0x11; 32]); // random_data
    req.extend_from_slice(&[0x22; caliptra_mcu_spdm_codec::ECDH_P384_EXCHANGE_DATA_SIZE]);
    req.extend_from_slice(&0u16.to_le_bytes()); // opaque_data_len = 0
    req
}

#[test]
fn session_retention_lifecycle_and_post_hfu_restore() {
    use caliptra_mcu_spdm_codec::{CapFlags, KeyExSel, SESSION_POLICY_TERMINATION_POLICY};
    use caliptra_mcu_spdm_traits::{MeasurementInfo, SpdmPalAsymAlgo};

    static MEAS_INFO: [MeasurementInfo; 1] = [MeasurementInfo {
        index: 1,
        value_type: 0x01,
        is_raw: true,
        is_tcb: true,
        value_size: 4,
    }];

    let pal = TestPal {
        measurement_info: &MEAS_INFO,
        measurement_value: &[0xAA, 0xBB, 0xCC, 0xDD],
        ..TestPal::default()
    };
    let mut stack = SpdmStack::<TestPal, 2>::new(pal);
    stack.state.phase = Phase::AfterAlgorithms;
    stack.state.version = SpdmVersion::V13;
    stack.state.other_param_sel = caliptra_mcu_spdm_codec::OtherParamSupport::OPAQUE_DATA_FMT1;
    stack.state.peer_cap_flags = CapFlags::CHUNK | CapFlags::ENCRYPT | CapFlags::MAC;
    stack.state.peer_data_transfer_size = 1024;
    stack.state.peer_max_spdm_msg_size = 4096;
    stack.state.negotiated_base_asym_sel = caliptra_mcu_spdm_codec::AsymAlgos::ECDSA_ECC_NIST_P384;
    stack.state.negotiated_key_ex_sel = KeyExSel::Dhe;
    let seed = TestIo::message(std::vec::Vec::new());
    block_on(
        stack
            .state
            .transcript
            .append_vca(&stack.pal, &seed, b"VCA-13"),
    )
    .unwrap();

    // 1. Session with TerminationPolicy = 0 is NOT persisted on FINISH.
    let ke_req_0 = build_key_exchange_req(SpdmVersion::V13, 0x1111, 0);
    let ke_io_0 = TestIo::message(ke_req_0);
    let ke_rsp_0 = block_on(dispatch(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &ke_io_0,
        ReqRespCode::KEY_EXCHANGE,
        &NoVdmBackend,
    ))
    .unwrap();
    let rsp_session_id_0 = u16::from_le_bytes([ke_rsp_0[4], ke_rsp_0[5]]);
    let session_id_0 = ((rsp_session_id_0 as u32) << 16) | 0x1111;

    let finish_prefix = [SpdmVersion::V13.to_u8(), ReqRespCode::FINISH.0, 0, 0];
    let mut finish_req = finish_prefix.to_vec();
    finish_req.extend_from_slice(&support::test_digest(&finish_prefix));
    let finish_io_0 = secured_io(session_id_0, &finish_req);
    let finish_rsp_0 = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &finish_io_0,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&finish_rsp_0),
        [SpdmVersion::V13.to_u8(), ReqRespCode::FINISH_RSP.0, 0, 0]
    );
    assert!(stack.pal.persisted_sessions.borrow().is_empty());

    // 2. Session with TerminationPolicy = 1 IS persisted on FINISH.
    let ke_req_1 =
        build_key_exchange_req(SpdmVersion::V13, 0x2222, SESSION_POLICY_TERMINATION_POLICY);
    let ke_io_1 = TestIo::message(ke_req_1);
    let ke_rsp_1 = block_on(dispatch(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &ke_io_1,
        ReqRespCode::KEY_EXCHANGE,
        &NoVdmBackend,
    ))
    .unwrap();
    let rsp_session_id_1 = u16::from_le_bytes([ke_rsp_1[4], ke_rsp_1[5]]);
    let session_id_1 = ((rsp_session_id_1 as u32) << 16) | 0x2222;

    let finish_io_1 = secured_io(session_id_1, &finish_req);
    let finish_rsp_1 = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &finish_io_1,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&finish_rsp_1),
        [SpdmVersion::V13.to_u8(), ReqRespCode::FINISH_RSP.0, 0, 0]
    );
    assert_eq!(stack.pal.persisted_sessions.borrow().len(), 1);
    assert!(stack.pal.persisted_vca.borrow().is_some());
    {
        let p = &stack.pal.persisted_sessions.borrow()[0];
        assert_eq!(p.session_id, session_id_1);
        assert_eq!(p.version, SpdmVersion::V13.to_u8());
        assert_eq!(p.asym_algo, SpdmPalAsymAlgo::EccP384);
        assert_eq!(
            p.key_ex_algo,
            caliptra_mcu_spdm_traits::SpdmPalKeyExAlgo::Dhe
        );
        assert_eq!(
            p.other_param_sel,
            caliptra_mcu_spdm_codec::OtherParamSupport::OPAQUE_DATA_FMT1.into_bits()
        );
        assert_eq!(p.request_seq, 0);
        assert_eq!(p.response_seq, 0);
    }

    // 3. Secured GET_DIGESTS increments and persists sequence numbers.
    let digests_io = secured_io(
        session_id_1,
        &[SpdmVersion::V13.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0],
    );
    let digests_rsp = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &digests_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&digests_rsp)[1],
        ReqRespCode::DIGESTS.0
    );
    {
        let p = &stack.pal.persisted_sessions.borrow()[0];
        assert_eq!(p.request_seq, 1);
        assert_eq!(p.response_seq, 1);
    }

    // 4. Simulate HFU: construct a brand-new SpdmStack in Phase::Start and restore sessions + VCA.
    let saved_sessions = stack.pal.persisted_sessions.borrow().clone();
    let saved_vca = stack.pal.persisted_vca.borrow().clone();
    let post_hfu_pal = TestPal {
        measurement_info: &MEAS_INFO,
        measurement_value: &[0xAA, 0xBB, 0xCC, 0xDD],
        persisted_sessions: std::cell::RefCell::new(saved_sessions),
        persisted_vca: std::cell::RefCell::new(saved_vca),
        ..TestPal::default()
    };
    let mut post_hfu_stack = SpdmStack::<TestPal, 2>::new(post_hfu_pal);
    assert_eq!(post_hfu_stack.state.phase, Phase::Start);
    assert_eq!(post_hfu_stack.restore_retained_sessions().unwrap(), 1);
    assert_eq!(post_hfu_stack.state.phase, Phase::AfterAlgorithms);
    assert!(post_hfu_stack.state.transcript.vca.is_some());
    assert!(post_hfu_stack.sessions.find(session_id_0).is_none());
    assert!(post_hfu_stack.sessions.find(session_id_1).is_some());

    // Secured signed GET_MEASUREMENTS on the restored session succeeds because
    // the connection's VCA running hash state was persisted and restored across HFU.
    let mut signed_meas_req = std::vec![
        SpdmVersion::V13.to_u8(),
        ReqRespCode::GET_MEASUREMENTS.0,
        0x01, // signature requested
        0xFF, // all measurements
    ];
    signed_meas_req.extend_from_slice(&[0x33; 32]); // Nonce
    signed_meas_req.push(0x00); // SlotIDParam = 0
    signed_meas_req.extend_from_slice(&[0x44; 8]); // V1.3 RequesterContext
    let signed_meas_io = secured_io(session_id_1, &signed_meas_req);
    let signed_meas_rsp = block_on(handle_secured_request(
        &mut post_hfu_stack.state,
        &mut post_hfu_stack.sessions,
        &post_hfu_stack.pal,
        &signed_meas_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&signed_meas_rsp)[1],
        ReqRespCode::MEASUREMENTS.0
    );
    assert!(post_hfu_stack.sessions.find(session_id_1).is_some());
    {
        let p = &post_hfu_stack.pal.persisted_sessions.borrow()[0];
        assert_eq!(p.request_seq, 2);
        assert_eq!(p.response_seq, 2);
    }

    // Secured unsigned GET_MEASUREMENTS on the restored session succeeds with seq=2.
    let meas_req = std::vec![
        SpdmVersion::V13.to_u8(),
        ReqRespCode::GET_MEASUREMENTS.0,
        0x00, // no signature
        0xFF, // all measurements
        0x44,
        0x44,
        0x44,
        0x44,
        0x44,
        0x44,
        0x44,
        0x44, // V1.3 RequesterContext
    ];
    let meas_io = secured_io(session_id_1, &meas_req);
    let meas_rsp = block_on(handle_secured_request(
        &mut post_hfu_stack.state,
        &mut post_hfu_stack.sessions,
        &post_hfu_stack.pal,
        &meas_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&meas_rsp)[1],
        ReqRespCode::MEASUREMENTS.0
    );
    assert_eq!(post_hfu_stack.pal.last_aead_decrypt_sequence.get(), Some(2));
    assert_eq!(post_hfu_stack.state.phase, Phase::AfterAlgorithms);
    {
        let p = &post_hfu_stack.pal.persisted_sessions.borrow()[0];
        assert_eq!(p.request_seq, 3);
        assert_eq!(p.response_seq, 3);
    }

    // 5. Establish a new session after HFU via KEY_EXCHANGE -> FINISH without GET_VERSION,
    //    keeping the retained pre-HFU session active.
    let ke_req_2 =
        build_key_exchange_req(SpdmVersion::V13, 0x3333, SESSION_POLICY_TERMINATION_POLICY);
    let ke_io_2 = TestIo::message(ke_req_2);
    let ke_rsp_2 = block_on(dispatch(
        &mut post_hfu_stack.state,
        &mut post_hfu_stack.sessions,
        &post_hfu_stack.pal,
        &ke_io_2,
        ReqRespCode::KEY_EXCHANGE,
        &NoVdmBackend,
    ))
    .unwrap();
    let rsp_session_id_2 = u16::from_le_bytes([ke_rsp_2[4], ke_rsp_2[5]]);
    let session_id_2 = ((rsp_session_id_2 as u32) << 16) | 0x3333;

    let finish_io_2 = secured_io(session_id_2, &finish_req);
    let finish_rsp_2 = block_on(handle_secured_request(
        &mut post_hfu_stack.state,
        &mut post_hfu_stack.sessions,
        &post_hfu_stack.pal,
        &finish_io_2,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&finish_rsp_2),
        [SpdmVersion::V13.to_u8(), ReqRespCode::FINISH_RSP.0, 0, 0]
    );
    assert!(post_hfu_stack.sessions.find(session_id_1).is_some());
    assert!(post_hfu_stack.sessions.find(session_id_2).is_some());
    assert_eq!(post_hfu_stack.pal.persisted_sessions.borrow().len(), 2);

    // 6. END_SESSION removes the retained session from persistent storage.
    let end_io = secured_io(
        session_id_1,
        &[SpdmVersion::V13.to_u8(), ReqRespCode::END_SESSION.0, 0, 0],
    );
    let end_rsp = block_on(handle_secured_request(
        &mut post_hfu_stack.state,
        &mut post_hfu_stack.sessions,
        &post_hfu_stack.pal,
        &end_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&end_rsp),
        [
            SpdmVersion::V13.to_u8(),
            ReqRespCode::END_SESSION_ACK.0,
            0,
            0
        ]
    );
    assert!(post_hfu_stack.sessions.find(session_id_1).is_none());
    assert!(post_hfu_stack.sessions.find(session_id_2).is_some());
    assert_eq!(post_hfu_stack.pal.persisted_sessions.borrow().len(), 1);
}

#[test]
fn decrypt_error_and_get_version_remove_persisted_sessions() {
    use caliptra_mcu_spdm_codec::SESSION_POLICY_EVENT_ALL_POLICY;
    use caliptra_mcu_spdm_traits::{
        PersistedSession, SpdmPalAsymAlgo, SpdmPalKeyExAlgo, SpdmPalSessionStore,
    };

    let pal = TestPal::default();
    let session_id = 0x0001_2222;
    pal.save_session(&PersistedSession {
        slot: 0,
        session_id,
        version: SpdmVersion::V13.to_u8(),
        asym_algo: SpdmPalAsymAlgo::EccP384,
        other_param_sel: 0,
        key_ex_algo: SpdmPalKeyExAlgo::Dhe,
        peer_cap_flags: (caliptra_mcu_spdm_codec::CapFlags::ENCRYPT
            | caliptra_mcu_spdm_codec::CapFlags::MAC)
            .into_bits(),
        peer_data_transfer_size: 1024,
        peer_max_spdm_msg_size: 1024,
        request_data_secret: 1,
        response_data_secret: 1,
        request_seq: 5,
        response_seq: 5,
    })
    .unwrap();

    let mut stack = SpdmStack::<TestPal, 1>::new(pal);
    assert_eq!(stack.restore_retained_sessions().unwrap(), 1);

    // DecryptError on a restored session removes it from both RAM and persistent store.
    stack
        .pal
        .aead_decrypt_error
        .set(Some(mcu_error::codes::INVARIANT));
    let digests_io = secured_io(
        session_id,
        &[SpdmVersion::V13.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0],
    );
    let _ = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &digests_io,
        &NoVdmBackend,
    ))
    .unwrap();
    assert!(stack.sessions.find(session_id).is_none());
    assert!(stack.pal.persisted_sessions.borrow().is_empty());

    // Re-seed store and verify GET_VERSION clears persisted sessions.
    stack
        .pal
        .save_session(&PersistedSession {
            slot: 0,
            session_id,
            version: SpdmVersion::V13.to_u8(),
            asym_algo: SpdmPalAsymAlgo::EccP384,
            other_param_sel: 0,
            key_ex_algo: SpdmPalKeyExAlgo::Dhe,
            peer_cap_flags: caliptra_mcu_spdm_codec::CapFlags::EMPTY.into_bits(),
            peer_data_transfer_size: 1024,
            peer_max_spdm_msg_size: 1024,
            request_data_secret: 1,
            response_data_secret: 1,
            request_seq: 0,
            response_seq: 0,
        })
        .unwrap();
    assert_eq!(stack.restore_retained_sessions().unwrap(), 1);

    let get_ver_io = TestIo::message(std::vec![
        SpdmVersion::V10.to_u8(),
        ReqRespCode::GET_VERSION.0,
        0,
        0,
    ]);
    let _ = block_on(dispatch(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &get_ver_io,
        ReqRespCode::GET_VERSION,
        &NoVdmBackend,
    ))
    .unwrap();
    assert!(stack.sessions.find(session_id).is_none());
    assert!(stack.pal.persisted_sessions.borrow().is_empty());

    // Responder policy termination returns RequestResynch (0x43) on V1.3 and RequestSessionTerminated (0x46) on V1.4.
    stack.pal.aead_decrypt_error.set(None);
    stack.pal.retain_session.set(false);
    for (ver, expected_err) in [
        (
            SpdmVersion::V13,
            crate::error::SPDM_REQUEST_RESYNCH.spec_byte(),
        ),
        (
            SpdmVersion::V14,
            crate::error::SPDM_REQUEST_SESSION_TERMINATED.spec_byte(),
        ),
    ] {
        stack
            .pal
            .save_session(&PersistedSession {
                slot: 0,
                session_id,
                version: ver.to_u8(),
                asym_algo: SpdmPalAsymAlgo::EccP384,
                other_param_sel: 0,
                key_ex_algo: SpdmPalKeyExAlgo::Dhe,
                peer_cap_flags: caliptra_mcu_spdm_codec::CapFlags::EMPTY.into_bits(),
                peer_data_transfer_size: 1024,
                peer_max_spdm_msg_size: 1024,
                request_data_secret: 1,
                response_data_secret: 1,
                request_seq: 0,
                response_seq: 0,
            })
            .unwrap();
        assert_eq!(stack.restore_retained_sessions().unwrap(), 1);
        let req_io = secured_io(session_id, &[ver.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0]);
        let rsp = block_on(handle_secured_request(
            &mut stack.state,
            &mut stack.sessions,
            &stack.pal,
            &req_io,
            &NoVdmBackend,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            secured_spdm_response(&rsp),
            [ver.to_u8(), ReqRespCode::ERROR.0, expected_err, 0]
        );
        assert!(stack.sessions.find(session_id).is_none());
        assert!(stack.pal.persisted_sessions.borrow().is_empty());
    }

    // Verify EventAllPolicy (bit 1) in SPDM 1.3 is rejected with InvalidRequest when EVENT_CAP == 0.
    stack.state.phase = Phase::AfterAlgorithms;
    stack.state.version = SpdmVersion::V13;
    stack.state.negotiated_base_asym_sel = caliptra_mcu_spdm_codec::AsymAlgos::ECDSA_ECC_NIST_P384;
    stack.state.negotiated_key_ex_sel = caliptra_mcu_spdm_codec::KeyExSel::Dhe;
    let ke_event_all =
        build_key_exchange_req(SpdmVersion::V13, 0x3333, SESSION_POLICY_EVENT_ALL_POLICY);
    let ke_io = TestIo::message(ke_event_all);
    let err = block_on(dispatch(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &ke_io,
        ReqRespCode::KEY_EXCHANGE,
        &NoVdmBackend,
    ))
    .unwrap_err();
    assert_eq!(
        err.spec_byte(),
        crate::error::SPDM_INVALID_REQUEST.spec_byte()
    );
}

#[test]
fn persistence_failure_and_vdm_no_response_keep_store_consistent() {
    use caliptra_mcu_spdm_codec::{CapFlags, KeyExSel, SESSION_POLICY_TERMINATION_POLICY};
    use caliptra_mcu_spdm_traits::{
        PersistedSession, SpdmPalAsymAlgo, SpdmPalKeyExAlgo, SpdmPalSessionStore, SpdmVdmBackend,
        VdmRegistry, VdmResponse, VdmResponseBuffer,
    };

    struct NoResponseVdm;
    impl SpdmVdmBackend for NoResponseVdm {
        fn match_id(&self, _registry: &VdmRegistry<'_>) -> bool {
            true
        }
        async fn handle_request<Alloc, Io>(
            &self,
            _req: &[u8],
            _rsp: VdmResponseBuffer<'_, Alloc, Io>,
        ) -> McuResult<VdmResponse>
        where
            Alloc: caliptra_mcu_spdm_traits::SpdmPalAlloc,
            Io: caliptra_mcu_spdm_traits::SpdmPalIo,
        {
            Err(mcu_error::McuErrorCode::new(
                mcu_error::domain::SPDM,
                caliptra_mcu_spdm_errors::SUBDOMAIN_VDM,
                0,
            ))
        }
    }

    let pal = TestPal::default();
    let mut stack = SpdmStack::<TestPal, 2>::new(pal);
    stack.state.phase = Phase::AfterAlgorithms;
    stack.state.version = SpdmVersion::V13;
    stack.state.peer_cap_flags = CapFlags::ENCRYPT | CapFlags::MAC;
    stack.state.peer_data_transfer_size = 1024;
    stack.state.peer_max_spdm_msg_size = 1024;
    stack.state.negotiated_base_asym_sel = caliptra_mcu_spdm_codec::AsymAlgos::ECDSA_ECC_NIST_P384;
    stack.state.negotiated_key_ex_sel = KeyExSel::Dhe;
    let seed = TestIo::message(std::vec::Vec::new());
    block_on(
        stack
            .state
            .transcript
            .append_vca(&stack.pal, &seed, b"VCA-13"),
    )
    .unwrap();

    // 1. save_session failure during FINISH demotes termination_policy to false.
    stack
        .pal
        .save_session_error
        .set(Some(mcu_error::codes::INVARIANT));
    let ke_req =
        build_key_exchange_req(SpdmVersion::V13, 0x4444, SESSION_POLICY_TERMINATION_POLICY);
    let ke_io = TestIo::message(ke_req);
    let ke_rsp = block_on(dispatch(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &ke_io,
        ReqRespCode::KEY_EXCHANGE,
        &NoVdmBackend,
    ))
    .unwrap();
    let rsp_id = u16::from_le_bytes([ke_rsp[4], ke_rsp[5]]);
    let demoted_id = ((rsp_id as u32) << 16) | 0x4444;

    let finish_prefix = [SpdmVersion::V13.to_u8(), ReqRespCode::FINISH.0, 0, 0];
    let mut finish_req = finish_prefix.to_vec();
    finish_req.extend_from_slice(&support::test_digest(&finish_prefix));
    let finish_io = secured_io(demoted_id, &finish_req);
    let finish_rsp = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &finish_io,
        &NoVdmBackend,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        secured_spdm_response(&finish_rsp),
        [SpdmVersion::V13.to_u8(), ReqRespCode::FINISH_RSP.0, 0, 0]
    );
    assert!(
        !stack
            .sessions
            .find(demoted_id)
            .unwrap()
            .negotiated
            .termination_policy
    );
    assert!(stack.pal.persisted_sessions.borrow().is_empty());
    stack.sessions.remove_and_destroy(demoted_id);
    stack.pal.save_session_error.set(None);

    // 2. VDM NoResponse increments request_seq and persists it in SRAM.
    let session_id = 0x0002_5555;
    stack
        .pal
        .save_session(&PersistedSession {
            slot: 0,
            session_id,
            version: SpdmVersion::V13.to_u8(),
            asym_algo: SpdmPalAsymAlgo::EccP384,
            other_param_sel: 0,
            key_ex_algo: SpdmPalKeyExAlgo::Dhe,
            peer_cap_flags: (CapFlags::ENCRYPT | CapFlags::MAC).into_bits(),
            peer_data_transfer_size: 1024,
            peer_max_spdm_msg_size: 1024,
            request_data_secret: 1,
            response_data_secret: 1,
            request_seq: 3,
            response_seq: 3,
        })
        .unwrap();
    assert_eq!(stack.restore_retained_sessions().unwrap(), 1);

    let vdm_req = [
        SpdmVersion::V13.to_u8(),
        ReqRespCode::VENDOR_DEFINED_REQUEST.0,
        0,
        0,
        0x03, // StandardID lo (PCI-SIG)
        0x00, // StandardID hi
        0x00, // VendorID len = 0
        0x02, // ReqLen lo = 2
        0x00, // ReqLen hi
        0xAA,
        0xBB,
    ];
    let vdm_io = secured_io(session_id, &vdm_req);
    let vdm_rsp = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &vdm_io,
        &NoResponseVdm,
    ))
    .unwrap();
    assert!(vdm_rsp.is_none());
    {
        let p = &stack.pal.persisted_sessions.borrow()[0];
        assert_eq!(p.request_seq, 4);
        assert_eq!(p.response_seq, 3);
    }

    // 3. update_seq_numbers failure on normal response drops response and evicts session.
    stack
        .pal
        .update_seq_error
        .set(Some(mcu_error::codes::INVARIANT));
    let digests_io = secured_io(
        session_id,
        &[SpdmVersion::V13.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0],
    );
    let rsp = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &digests_io,
        &NoVdmBackend,
    ))
    .unwrap();
    assert!(rsp.is_none());
    assert!(stack.sessions.find(session_id).is_none());
    assert!(stack.pal.persisted_sessions.borrow().is_empty());

    // 4. update_seq_numbers failure on recoverable error path also evicts session.
    stack.pal.update_seq_error.set(None);
    stack
        .pal
        .save_session(&PersistedSession {
            slot: 0,
            session_id,
            version: SpdmVersion::V13.to_u8(),
            asym_algo: SpdmPalAsymAlgo::EccP384,
            other_param_sel: 0,
            key_ex_algo: SpdmPalKeyExAlgo::Dhe,
            peer_cap_flags: (CapFlags::ENCRYPT | CapFlags::MAC).into_bits(),
            peer_data_transfer_size: 1024,
            peer_max_spdm_msg_size: 1024,
            request_data_secret: 1,
            response_data_secret: 1,
            request_seq: 0,
            response_seq: 0,
        })
        .unwrap();
    assert_eq!(stack.restore_retained_sessions().unwrap(), 1);
    stack
        .pal
        .update_seq_error
        .set(Some(mcu_error::codes::INVARIANT));
    let bad_req_io = secured_io(
        session_id,
        &[SpdmVersion::V13.to_u8(), ReqRespCode::GET_VERSION.0, 0, 0],
    );
    let err_rsp = block_on(handle_secured_request(
        &mut stack.state,
        &mut stack.sessions,
        &stack.pal,
        &bad_req_io,
        &NoVdmBackend,
    ))
    .unwrap();
    assert!(err_rsp.is_none());
    assert!(stack.sessions.find(session_id).is_none());
    assert!(stack.pal.persisted_sessions.borrow().is_empty());
}
