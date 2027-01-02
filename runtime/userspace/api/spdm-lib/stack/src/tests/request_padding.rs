// Licensed under the Apache-2.0 license

//! Transport padding on requests must not reach the VCA / M1 transcripts.
//!
//! The requester hashes the exact SPDM message. A transport that hands the
//! stack its payload rounded up (for example MCTP over PCIe VDM, where the
//! 1-byte MCTP message type plus the SPDM message is padded to a DWORD, so a
//! binding that keeps the pad delivers up to 3 trailing bytes) must not change
//! what the responder hashes. Each test runs the same request with and without
//! 3 trailing zero bytes and checks that the transcript bytes are identical.

extern crate std;

use super::*;
use caliptra_mcu_spdm_codec::{CapFlags, SPDM_NONCE_LEN};
use caliptra_mcu_spdm_traits::NoVdmBackend;
use futures::executor::block_on;
use std::vec;
use std::vec::Vec;

#[path = "support.rs"]
mod support;
use support::*;

/// Pad bytes a PCIe VDM binding adds to a DWORD-sized SPDM message (the
/// 1-byte MCTP message type makes the MCTP message 1 byte longer).
const VDM_PAD: [u8; 3] = [0; 3];

fn padded(request: &[u8]) -> Vec<u8> {
    [request, &VDM_PAD].concat()
}

fn run(
    state: &mut ConnectionState<TestHashState, Vec<u8>>,
    pal: &TestPal,
    request: Vec<u8>,
    code: ReqRespCode,
) {
    let mut sessions: Sessions<TestPal, 1> = crate::session::SessionManager::new();
    let io = TestIo::message(request);
    block_on(dispatch(
        state,
        &mut sessions,
        pal,
        &io,
        code,
        &NoVdmBackend,
    ))
    .unwrap_or_else(|e| {
        panic!(
            "{code:?} ({} bytes) refused: 0x{:02x}",
            io.request().len(),
            e.spec_byte()
        )
    });
}

fn vca_bytes(state: &ConnectionState<TestHashState, Vec<u8>>) -> Vec<u8> {
    state
        .transcript
        .vca
        .as_ref()
        .expect("VCA started")
        .bytes
        .clone()
}

fn m1_bytes(state: &ConnectionState<TestHashState, Vec<u8>>) -> Vec<u8> {
    state
        .transcript
        .m1
        .as_ref()
        .expect("M1 started")
        .bytes
        .clone()
}

/// A connection through VCA, with the VCA hash seeded as a real exchange would.
fn after_vca(pal: &TestPal, version: SpdmVersion) -> ConnectionState<TestHashState, Vec<u8>> {
    let mut state = negotiated_state(version);
    let seed_io = TestIo::message(Vec::new());
    block_on(state.transcript.append_vca(pal, &seed_io, b"vca")).unwrap();
    state
}

#[test]
fn get_version_padding_is_not_hashed() {
    let request = vec![SpdmVersion::V10.to_u8(), ReqRespCode::GET_VERSION.0, 0, 0];
    let pal = TestPal::default();

    let mut exact = ConnectionState::default();
    run(&mut exact, &pal, request.clone(), ReqRespCode::GET_VERSION);
    let mut pad = ConnectionState::default();
    run(&mut pad, &pal, padded(&request), ReqRespCode::GET_VERSION);

    assert_eq!(vca_bytes(&pad), vca_bytes(&exact));
    assert!(vca_bytes(&exact).starts_with(&request));
}

#[test]
fn get_capabilities_padding_is_not_hashed() {
    let request = super::capabilities_tests::capabilities_request(
        SpdmVersion::V12,
        0,
        0,
        CapFlags::CERT | CapFlags::CHUNK,
        4096,
        4096,
    );
    let pal = TestPal {
        max_inbound_spdm_request_size: 4096,
        ..TestPal::default()
    };
    let start = || {
        let mut state: ConnectionState<TestHashState, Vec<u8>> = ConnectionState {
            phase: Phase::AfterVersion,
            ..ConnectionState::default()
        };
        let seed_io = TestIo::message(Vec::new());
        block_on(state.transcript.append_vca(&pal, &seed_io, b"version")).unwrap();
        state
    };

    let mut exact = start();
    run(
        &mut exact,
        &pal,
        request.clone(),
        ReqRespCode::GET_CAPABILITIES,
    );
    let mut pad = start();
    run(
        &mut pad,
        &pal,
        padded(&request),
        ReqRespCode::GET_CAPABILITIES,
    );

    assert_eq!(vca_bytes(&pad), vca_bytes(&exact));
}

#[test]
fn get_digests_padding_is_not_hashed() {
    let request = vec![SpdmVersion::V13.to_u8(), ReqRespCode::GET_DIGESTS.0, 0, 0];
    let pal = TestPal::default();

    let mut exact = after_vca(&pal, SpdmVersion::V13);
    run(&mut exact, &pal, request.clone(), ReqRespCode::GET_DIGESTS);
    let mut pad = after_vca(&pal, SpdmVersion::V13);
    run(&mut pad, &pal, padded(&request), ReqRespCode::GET_DIGESTS);

    assert_eq!(m1_bytes(&pad), m1_bytes(&exact));
}

#[test]
fn challenge_padding_is_not_hashed() {
    for version in [SpdmVersion::V12, SpdmVersion::V13] {
        let mut request = vec![version.to_u8(), ReqRespCode::CHALLENGE.0, 0, 0];
        request.extend_from_slice(&[0xAB; SPDM_NONCE_LEN]);
        if version >= SpdmVersion::V13 {
            request.extend_from_slice(&[0x11; 8]); // RequesterContext
        }
        let (pal_exact, pal_pad) = (TestPal::default(), TestPal::default());

        let mut exact = after_vca(&pal_exact, version);
        run(
            &mut exact,
            &pal_exact,
            request.clone(),
            ReqRespCode::CHALLENGE,
        );
        let mut pad = after_vca(&pal_pad, version);
        run(&mut pad, &pal_pad, padded(&request), ReqRespCode::CHALLENGE);

        // M1 is finalized into the CHALLENGE_AUTH signature; compare the bytes
        // each run hashed when it finalized M1.
        let finished = |pal: &TestPal| pal.hash_finishes.borrow().clone();
        assert_eq!(finished(&pal_pad), finished(&pal_exact), "{version:?}");
    }
}
