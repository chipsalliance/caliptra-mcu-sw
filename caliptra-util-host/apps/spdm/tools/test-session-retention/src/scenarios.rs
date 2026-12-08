// Licensed under the Apache-2.0 license

//! Portable SPDM 1.3+ Secure Session Retention Test Suite (PCIe DOE).
//!
//! Exercises an SPDM responder's runtime-update session retention across
//! out-of-band Hitless Firmware Updates (HFU) using a standard SPDM requester
//! implementation (`SessionRetentionRequester`), decoupled from any
//! Caliptra-specific crates so this suite can be moved directly to
//! `caliptra-spdm-emu` or `caliptra-spdm-rs` if needed.
//!
//! Scenarios verified:
//! 1. Cold boot VCA + `GET_DIGESTS` + `GET_CERTIFICATE`, establish retained
//!    Session 1 (`TerminationPolicy = 1`) and non-retained Session A
//!    (`TerminationPolicy = 0`), advance sequence numbers (`req_seq`/`rsp_seq > 0`)
//!    via in-session `GET_DIGESTS`.
//! 2. HFU #1: transparent Session 1 continuity (in-session `GET_DIGESTS` without
//!    `GET_VERSION` or `KEY_EXCHANGE`) and silent drop of non-retained Session A.
//! 3. Post-HFU signed `GET_MEASUREMENTS` inside Session 1 without `GET_VERSION`,
//!    with standard `libspdm` cryptographic verification over the restored VCA
//!    + L1/L2 transcript.
//! 4. Post-HFU concurrent retained Session 2 (`KEY_EXCHANGE` + `FINISH` without
//!    `GET_VERSION`), verifying both Session 1 (with advanced sequence numbers)
//!    and Session 2 survive HFU #2.
//! 5. Negative and termination isolation checks:
//!    - **5a. Replay protection**: replaying a captured stale Session 2 DOE
//!      secured frame yields SPDM `ERROR(DecryptError)` (decrypted and
//!      authenticated via `libspdm`) and terminates Session 2 while leaving
//!      Session 1 intact.
//!    - **5b. `END_SESSION` isolation across HFU #3**: Session 3 is explicitly
//!      ended before HFU #3; afterward Session 1 survives while a probe for
//!      Session 3 is silently dropped (not `DecryptError`).
//!    - **5c. `GET_VERSION` full clear across HFU #4**: sending `GET_VERSION`
//!      before HFU #4 clears Session 1 across the update; afterward a fresh VCA
//!      + session succeeds cleanly.

use anyhow::{anyhow, bail, Context, Result};
use caliptra_spdm_requester::{SpdmConfig, SpdmRequester, SpdmSocketDeviceIo, SpdmTransport};

const SPDM_RESPONSE_ERROR: u8 = 0x7F;
const SPDM_ERROR_DECRYPT_ERROR: u8 = 0x06;

/// Summary of an SPDM `MEASUREMENTS` response verified by the requester.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementSummary {
    pub number_of_blocks: u8,
    pub record_len: usize,
}

/// Standard SPDM requester backend abstraction for the session-retention suite.
///
/// Keeping scenarios expressed purely in terms of this trait allows swapping
/// the underlying requester stack (e.g. DMTF `libspdm` via `SPDM-Utils` vs
/// `spdm-rs` in `caliptra-spdm-rs`) without changing test logic.
pub trait SessionRetentionRequester {
    fn connect_vca(&mut self) -> Result<()>;
    fn get_digests(&mut self, session_id: Option<u32>) -> Result<u8>;
    fn get_certificate(&mut self, slot_id: u8) -> Result<Vec<u8>>;
    fn start_session(&mut self, slot_id: u8, retain_across_runtime_update: bool) -> Result<u32>;
    fn get_signed_measurements(
        &mut self,
        session_id: u32,
        slot_id: u8,
    ) -> Result<MeasurementSummary>;
    fn end_session(&mut self, session_id: u32) -> Result<()>;
    /// Send a standard SPDM `GET_VERSION` without discarding the primary
    /// requester's local session contexts.
    fn send_reset_get_version(&mut self) -> Result<()>;
    /// Trigger an out-of-band Hitless Firmware Update (HFU) and wait for the
    /// responder to come back online.
    fn trigger_hitless_update(&mut self) -> Result<()>;
    /// Return the raw transport frame transmitted by the most recent request.
    fn last_sent_frame(&self) -> Option<Vec<u8>>;
    /// Send a raw transport frame and return the raw response bytes (empty if
    /// the responder silently dropped the frame).
    fn exchange_raw_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>>;
    /// Decode (and decrypt if secured) a raw transport response frame into
    /// `(optional_session_id, spdm_message_bytes)`.
    fn decode_response(&mut self, frame: &[u8]) -> Result<(Option<u32>, Vec<u8>)>;
    /// Establish a brand-new connection and retained session after a full
    /// connection reset + HFU to prove clean recovery.
    fn reconnect_and_verify_fresh_session(&mut self, slot_id: u8) -> Result<u32>;
}

/// Validate that a decoded SPDM response is `ERROR(DecryptError = 0x06)` for
/// `expected_session_id` (encrypted within that session per SPDM 1.3+).
pub fn assert_spdm_decrypt_error(
    decoded_session_id: Option<u32>,
    spdm_msg: &[u8],
    expected_session_id: u32,
) -> Result<()> {
    if decoded_session_id != Some(expected_session_id) {
        bail!(
            "Expected DecryptError protected under session {:#010x}, got session {:?}",
            expected_session_id,
            decoded_session_id
        );
    }
    if spdm_msg.len() < 4 {
        bail!(
            "Expected SPDM ERROR(DecryptError) (>= 4 bytes), got {} bytes: {:02x?}",
            spdm_msg.len(),
            spdm_msg
        );
    }
    let code = spdm_msg[1];
    let error_code = spdm_msg[2];
    if code != SPDM_RESPONSE_ERROR || error_code != SPDM_ERROR_DECRYPT_ERROR {
        bail!(
            "Expected SPDM ERROR(DecryptError=0x06), got code={:#04x} param1={:#04x} (spdm={:02x?})",
            code,
            error_code,
            &spdm_msg[..4]
        );
    }
    Ok(())
}

fn check_slot_present(slot_mask: u8, slot_id: u8, ctx: &str) -> Result<()> {
    if slot_mask & (1u8 << slot_id) == 0 {
        bail!(
            "{}: responder slot_mask {:#04x} does not include slot {}",
            ctx,
            slot_mask,
            slot_id
        );
    }
    Ok(())
}

/// Execute all five SPDM 1.3+ secure session retention scenarios.
pub fn run_session_retention_suite<R: SessionRetentionRequester>(
    req: &mut R,
    slot_id: u8,
) -> Result<()> {
    println!(
        "=== Scenario 1: Cold boot VCA, certs, retained Session 1 & non-retained Session A ==="
    );
    req.connect_vca().context("Scenario 1: VCA negotiation")?;

    let slot_mask = req
        .get_digests(None)
        .context("Scenario 1: plaintext GET_DIGESTS")?;
    check_slot_present(slot_mask, slot_id, "Scenario 1: plaintext GET_DIGESTS")?;
    let cert_chain = req
        .get_certificate(slot_id)
        .context("Scenario 1: GET_CERTIFICATE")?;
    if cert_chain.is_empty() {
        bail!("Scenario 1: empty certificate chain for slot {}", slot_id);
    }
    println!(
        "  Slot {} authenticated cert chain retrieved ({} bytes)",
        slot_id,
        cert_chain.len()
    );

    let session_1 = req
        .start_session(slot_id, true)
        .context("Scenario 1: start retained Session 1")?;
    println!("  Retained Session 1 established: {:#010x}", session_1);

    let session_a = req
        .start_session(slot_id, false)
        .context("Scenario 1: start non-retained Session A")?;
    println!("  Non-retained Session A established: {:#010x}", session_a);

    // Advance Session 1 sequence numbers beyond 0 and verify Session A is live.
    let s1_mask1 = req
        .get_digests(Some(session_1))
        .context("Scenario 1: Session 1 in-session GET_DIGESTS #1")?;
    check_slot_present(s1_mask1, slot_id, "Scenario 1: Session 1 GET_DIGESTS #1")?;
    let s1_mask2 = req
        .get_digests(Some(session_1))
        .context("Scenario 1: Session 1 in-session GET_DIGESTS #2")?;
    check_slot_present(s1_mask2, slot_id, "Scenario 1: Session 1 GET_DIGESTS #2")?;
    let sa_mask = req
        .get_digests(Some(session_a))
        .context("Scenario 1: Session A in-session GET_DIGESTS")?;
    check_slot_present(sa_mask, slot_id, "Scenario 1: Session A GET_DIGESTS")?;
    println!("  Scenario 1 PASSED");

    println!("=== Scenario 2: HFU #1 — transparent Session 1 continuity & Session A drop ===");
    req.trigger_hitless_update()
        .context("Scenario 2: trigger HFU #1")?;

    // No GET_VERSION / KEY_EXCHANGE: Session 1 must work transparently across HFU #1.
    let s1_post_hfu1 = req
        .get_digests(Some(session_1))
        .context("Scenario 2: post-HFU #1 Session 1 in-session GET_DIGESTS")?;
    check_slot_present(s1_post_hfu1, slot_id, "Scenario 2: post-HFU #1 Session 1")?;
    println!(
        "  Post-HFU #1 Session 1 ({:#010x}) in-session GET_DIGESTS succeeded transparently",
        session_1
    );

    // Non-retained Session A must have been dropped on HFU #1.
    if req.get_digests(Some(session_a)).is_ok() {
        bail!(
            "Scenario 2: non-retained Session A ({:#010x}) unexpectedly survived HFU #1",
            session_a
        );
    }
    println!(
        "  Post-HFU #1 non-retained Session A ({:#010x}) silently dropped as expected",
        session_a
    );
    println!("  Scenario 2 PASSED");

    println!("=== Scenario 3: Post-HFU signed GET_MEASUREMENTS inside Session 1 ===");
    let meas = req
        .get_signed_measurements(session_1, slot_id)
        .context("Scenario 3: signed GET_MEASUREMENTS inside Session 1")?;
    if meas.number_of_blocks == 0 || meas.record_len == 0 {
        bail!(
            "Scenario 3: empty measurements (blocks={}, record_len={})",
            meas.number_of_blocks,
            meas.record_len
        );
    }
    println!(
        "  Signed GET_MEASUREMENTS verified by requester (blocks={}, record={} bytes)",
        meas.number_of_blocks, meas.record_len
    );
    println!("  Scenario 3 PASSED");

    println!("=== Scenario 4: Post-HFU concurrent Session 2 across HFU #2 ===");
    // Advance Session 1 sequence numbers post-HFU #1 before establishing Session 2.
    let s1_pre_hfu2 = req
        .get_digests(Some(session_1))
        .context("Scenario 4: Session 1 pre-HFU #2 GET_DIGESTS")?;
    check_slot_present(s1_pre_hfu2, slot_id, "Scenario 4: Session 1 pre-HFU #2")?;

    // Establish retained Session 2 post-HFU without GET_VERSION.
    let session_2 = req
        .start_session(slot_id, true)
        .context("Scenario 4: start retained Session 2 post-HFU")?;
    let s2_pre_hfu2 = req
        .get_digests(Some(session_2))
        .context("Scenario 4: Session 2 pre-HFU #2 GET_DIGESTS")?;
    check_slot_present(s2_pre_hfu2, slot_id, "Scenario 4: Session 2 pre-HFU #2")?;
    println!(
        "  Concurrent retained Session 2 established: {:#010x}",
        session_2
    );

    req.trigger_hitless_update()
        .context("Scenario 4: trigger HFU #2")?;

    let s1_post_hfu2 = req
        .get_digests(Some(session_1))
        .context("Scenario 4: Session 1 GET_DIGESTS after HFU #2")?;
    check_slot_present(s1_post_hfu2, slot_id, "Scenario 4: Session 1 post-HFU #2")?;
    let s2_post_hfu2 = req
        .get_digests(Some(session_2))
        .context("Scenario 4: Session 2 GET_DIGESTS after HFU #2")?;
    check_slot_present(s2_post_hfu2, slot_id, "Scenario 4: Session 2 post-HFU #2")?;
    println!("  Both Session 1 and Session 2 survived HFU #2");
    println!("  Scenario 4 PASSED");

    println!("=== Scenario 5a: Replay protection (stale seqnum -> DecryptError + isolation) ===");
    req.get_digests(Some(session_2))
        .context("Scenario 5a: Session 2 GET_DIGESTS to capture frame")?;
    let stale_s2_frame = req
        .last_sent_frame()
        .ok_or_else(|| anyhow!("Scenario 5a: missing captured Session 2 frame"))?;
    // Advance Session 2 sequence number so `stale_s2_frame` is now behind responder's seqnum.
    req.get_digests(Some(session_2))
        .context("Scenario 5a: Session 2 GET_DIGESTS to advance seqnum")?;

    let replay_resp = req
        .exchange_raw_frame(&stale_s2_frame)
        .context("Scenario 5a: replay stale Session 2 frame")?;
    let (err_sid, err_spdm) = req
        .decode_response(&replay_resp)
        .context("Scenario 5a: decode/decrypt ERROR(DecryptError) response")?;
    assert_spdm_decrypt_error(err_sid, &err_spdm, session_2)
        .context("Scenario 5a: verify ERROR(DecryptError) on replay")?;
    println!(
        "  Stale Session 2 replay returned authenticated SPDM ERROR(DecryptError) under {:#010x}",
        session_2
    );

    if req.get_digests(Some(session_2)).is_ok() {
        bail!(
            "Scenario 5a: Session 2 ({:#010x}) unexpectedly accepted request after DecryptError",
            session_2
        );
    }
    let s1_after_replay = req
        .get_digests(Some(session_1))
        .context("Scenario 5a: Session 1 must remain intact after Session 2 termination")?;
    check_slot_present(s1_after_replay, slot_id, "Scenario 5a: Session 1 intact")?;
    println!("  Session 2 terminated on replay; Session 1 remained intact");
    println!("  Scenario 5a PASSED");

    println!("=== Scenario 5b: END_SESSION isolation across HFU #3 ===");
    let session_3 = req
        .start_session(slot_id, true)
        .context("Scenario 5b: start retained Session 3")?;
    req.get_digests(Some(session_3))
        .context("Scenario 5b: Session 3 GET_DIGESTS to capture probe frame")?;
    let s3_probe_frame = req
        .last_sent_frame()
        .ok_or_else(|| anyhow!("Scenario 5b: missing captured Session 3 frame"))?;
    req.end_session(session_3)
        .context("Scenario 5b: END_SESSION for Session 3")?;
    println!("  Session 3 ({:#010x}) explicitly ended", session_3);

    req.trigger_hitless_update()
        .context("Scenario 5b: trigger HFU #3")?;

    let s1_post_hfu3 = req
        .get_digests(Some(session_1))
        .context("Scenario 5b: Session 1 must survive HFU #3")?;
    check_slot_present(s1_post_hfu3, slot_id, "Scenario 5b: Session 1 post-HFU #3")?;
    // If Session 3 had erroneously survived HFU #3, replaying its captured frame
    // would return ERROR(DecryptError). A genuine silent drop yields 0 bytes.
    let s3_after_hfu = req
        .exchange_raw_frame(&s3_probe_frame)
        .context("Scenario 5b: probe ended Session 3 after HFU #3")?;
    if !s3_after_hfu.is_empty() {
        bail!(
            "Scenario 5b: ended Session 3 ({:#010x}) received non-empty response after HFU #3: {:02x?}",
            session_3,
            s3_after_hfu
        );
    }
    println!("  Session 1 survived HFU #3; ended Session 3 silently dropped");
    println!("  Scenario 5b PASSED");

    println!("=== Scenario 5c: GET_VERSION full clear across HFU #4 ===");
    req.send_reset_get_version()
        .context("Scenario 5c: send GET_VERSION to clear responder sessions")?;
    req.trigger_hitless_update()
        .context("Scenario 5c: trigger HFU #4")?;

    if req.get_digests(Some(session_1)).is_ok() {
        bail!(
            "Scenario 5c: Session 1 ({:#010x}) unexpectedly survived GET_VERSION + HFU #4",
            session_1
        );
    }
    println!(
        "  Session 1 ({:#010x}) silently dropped after GET_VERSION + HFU #4",
        session_1
    );

    let fresh_session = req
        .reconnect_and_verify_fresh_session(slot_id)
        .context("Scenario 5c: fresh VCA + session after GET_VERSION + HFU #4")?;
    println!(
        "  Fresh post-wipe session ({:#010x}) established and verified",
        fresh_session
    );
    println!("  Scenario 5c PASSED");

    Ok(())
}

/// DMTF `libspdm` (via `caliptra-spdm-requester` / `SPDM-Utils`) backend for
/// [`SessionRetentionRequester`] over the standard 12-byte PCIe DOE socket
/// bridge protocol.
pub struct LibspdmDoeSessionRetentionClient {
    requester: SpdmRequester,
    control_io: SpdmSocketDeviceIo,
    slot_id: u8,
}

impl LibspdmDoeSessionRetentionClient {
    /// Connect to a PCIe DOE SPDM bridge at `addr`, perform the `TEST`
    /// handshake, and initialize the `libspdm` requester context.
    pub fn connect(addr: &str, slot_id: u8) -> Result<Self> {
        let mut device_io = SpdmSocketDeviceIo::connect_doe(addr)
            .with_context(|| format!("connect to DOE SPDM bridge at {}", addr))?;
        device_io
            .handshake()
            .context("DOE SPDM bridge TEST handshake")?;
        let control_io = device_io
            .try_clone()
            .context("clone DOE bridge control handle")?;

        let requester = SpdmRequester::new(Self::doe_config(slot_id), Box::new(device_io))
            .context("initialize libspdm DOE requester")?;

        Ok(Self {
            requester,
            control_io,
            slot_id,
        })
    }

    fn doe_config(slot_id: u8) -> SpdmConfig {
        SpdmConfig {
            slot_id,
            transport: SpdmTransport::Doe,
            enable_session_caps: true,
            // Test IDevID certificates in the emulator use a non-self-signed
            // test CA; bypass trust-anchor verification while libspdm still
            // parses the chain and cryptographically verifies KEY_EXCHANGE,
            // FINISH, and MEASUREMENTS signatures against the leaf key.
            accept_unverified_peer_cert_chain: true,
            ..SpdmConfig::default()
        }
    }

    /// Gracefully shut down the bridge by sending `SOCKET_SPDM_COMMAND_STOP`.
    pub fn send_stop(&mut self) -> Result<()> {
        self.control_io.send_stop()
    }
}

impl SessionRetentionRequester for LibspdmDoeSessionRetentionClient {
    fn connect_vca(&mut self) -> Result<()> {
        self.requester.connect()
    }

    fn get_digests(&mut self, session_id: Option<u32>) -> Result<u8> {
        self.requester.get_digests(session_id)
    }

    fn get_certificate(&mut self, slot_id: u8) -> Result<Vec<u8>> {
        self.requester.get_certificate(None, slot_id)
    }

    fn start_session(&mut self, slot_id: u8, retain_across_runtime_update: bool) -> Result<u32> {
        self.requester
            .start_session(slot_id, retain_across_runtime_update)
    }

    fn get_signed_measurements(
        &mut self,
        session_id: u32,
        slot_id: u8,
    ) -> Result<MeasurementSummary> {
        let resp = self
            .requester
            .get_measurements(Some(session_id), slot_id, true)?;
        Ok(MeasurementSummary {
            number_of_blocks: resp.number_of_blocks,
            record_len: resp.measurement_record.len(),
        })
    }

    fn end_session(&mut self, session_id: u32) -> Result<()> {
        self.requester.stop_session(session_id)
    }

    fn send_reset_get_version(&mut self) -> Result<()> {
        // Use an independent libspdm context sharing the same bridge socket so
        // `self.requester` preserves Session 1's keys and next sequence number
        // for the post-HFU silent-drop check.
        let io = self
            .control_io
            .try_clone()
            .context("clone bridge socket for GET_VERSION context")?;
        let mut reset_req = SpdmRequester::new(Self::doe_config(self.slot_id), Box::new(io))
            .context("initialize secondary libspdm context for GET_VERSION")?;
        reset_req.send_get_version()
    }

    fn trigger_hitless_update(&mut self) -> Result<()> {
        self.control_io.trigger_hitless_update()
    }

    fn last_sent_frame(&self) -> Option<Vec<u8>> {
        self.control_io.last_sent_normal_frame()
    }

    fn exchange_raw_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        self.control_io.exchange_raw_normal(frame)
    }

    fn decode_response(&mut self, frame: &[u8]) -> Result<(Option<u32>, Vec<u8>)> {
        self.requester.decode_doe_response(frame)
    }

    fn reconnect_and_verify_fresh_session(&mut self, slot_id: u8) -> Result<u32> {
        let io = self
            .control_io
            .try_clone()
            .context("clone bridge socket for post-wipe fresh context")?;
        let mut fresh = SpdmRequester::new(Self::doe_config(slot_id), Box::new(io))
            .context("initialize fresh libspdm context")?;
        fresh.connect()?;
        let _slot_mask = fresh.get_digests(None)?;
        let _cert = fresh.get_certificate(None, slot_id)?;
        let session_id = fresh.start_session(slot_id, true)?;
        let _in_session_mask = fresh.get_digests(Some(session_id))?;
        Ok(session_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn assert_spdm_decrypt_error_accepts_valid_secured_error() {
        let spdm_err = [0x13, 0x7F, 0x06, 0x00];
        assert_spdm_decrypt_error(Some(0x0002_fffe), &spdm_err, 0x0002_fffe).unwrap();
    }

    #[test]
    fn assert_spdm_decrypt_error_rejects_wrong_session_or_code() {
        let spdm_err = [0x13, 0x7F, 0x06, 0x00];
        assert!(assert_spdm_decrypt_error(None, &spdm_err, 0x0002_fffe).is_err());
        assert!(assert_spdm_decrypt_error(Some(0x0001_ffff), &spdm_err, 0x0002_fffe).is_err());

        let wrong_code = [0x13, 0x7F, 0x01, 0x00];
        assert!(assert_spdm_decrypt_error(Some(0x0002_fffe), &wrong_code, 0x0002_fffe).is_err());
    }

    struct MockResponder {
        next_sid: u32,
        sessions: HashMap<u32, (bool, u64)>, // session_id -> (retained, expected_seq)
        last_frame: Option<Vec<u8>>,
        hfu_count: usize,
    }

    impl MockResponder {
        fn new() -> Self {
            Self {
                next_sid: 0x1000_0001,
                sessions: HashMap::new(),
                last_frame: None,
                hfu_count: 0,
            }
        }
    }

    impl SessionRetentionRequester for MockResponder {
        fn connect_vca(&mut self) -> Result<()> {
            self.sessions.clear();
            Ok(())
        }
        fn get_digests(&mut self, session_id: Option<u32>) -> Result<u8> {
            if let Some(sid) = session_id {
                let (_, seq) = self
                    .sessions
                    .get_mut(&sid)
                    .ok_or_else(|| anyhow!("unknown session"))?;
                let mut frame = Vec::new();
                frame.extend_from_slice(&sid.to_le_bytes());
                frame.extend_from_slice(&seq.to_le_bytes());
                *seq += 1;
                self.last_frame = Some(frame);
            }
            Ok(0x01)
        }
        fn get_certificate(&mut self, _slot_id: u8) -> Result<Vec<u8>> {
            Ok(vec![0x30, 0x00])
        }
        fn start_session(&mut self, _slot_id: u8, retain: bool) -> Result<u32> {
            let sid = self.next_sid;
            self.next_sid += 1;
            self.sessions.insert(sid, (retain, 0));
            Ok(sid)
        }
        fn get_signed_measurements(
            &mut self,
            session_id: u32,
            _slot_id: u8,
        ) -> Result<MeasurementSummary> {
            if !self.sessions.contains_key(&session_id) {
                bail!("unknown session");
            }
            Ok(MeasurementSummary {
                number_of_blocks: 3,
                record_len: 128,
            })
        }
        fn end_session(&mut self, session_id: u32) -> Result<()> {
            self.sessions
                .remove(&session_id)
                .ok_or_else(|| anyhow!("unknown session"))?;
            Ok(())
        }
        fn send_reset_get_version(&mut self) -> Result<()> {
            self.sessions.clear();
            Ok(())
        }
        fn trigger_hitless_update(&mut self) -> Result<()> {
            self.hfu_count += 1;
            self.sessions.retain(|_, (retained, _)| *retained);
            Ok(())
        }
        fn last_sent_frame(&self) -> Option<Vec<u8>> {
            self.last_frame.clone()
        }
        fn exchange_raw_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
            let sid = u32::from_le_bytes(frame[0..4].try_into().unwrap());
            let seq = u64::from_le_bytes(frame[4..12].try_into().unwrap());
            match self.sessions.get(&sid) {
                None => Ok(Vec::new()),
                Some((_, expected)) if *expected != seq => {
                    self.sessions.remove(&sid);
                    let mut resp = Vec::with_capacity(8);
                    resp.extend_from_slice(&sid.to_le_bytes());
                    resp.extend_from_slice(&[0x13, 0x7F, 0x06, 0x00]);
                    Ok(resp)
                }
                Some(_) => {
                    let mut resp = Vec::with_capacity(8);
                    resp.extend_from_slice(&sid.to_le_bytes());
                    resp.extend_from_slice(&[0x13, 0x01, 0x01, 0x01]);
                    Ok(resp)
                }
            }
        }
        fn decode_response(&mut self, frame: &[u8]) -> Result<(Option<u32>, Vec<u8>)> {
            if frame.len() < 8 {
                bail!("short mock frame");
            }
            let sid = u32::from_le_bytes(frame[0..4].try_into().unwrap());
            Ok((Some(sid), frame[4..].to_vec()))
        }
        fn reconnect_and_verify_fresh_session(&mut self, slot_id: u8) -> Result<u32> {
            self.connect_vca()?;
            let sid = self.start_session(slot_id, true)?;
            self.get_digests(Some(sid))?;
            Ok(sid)
        }
    }

    #[test]
    fn suite_passes_against_conforming_mock_responder() {
        let mut mock = MockResponder::new();
        run_session_retention_suite(&mut mock, 0).unwrap();
        assert_eq!(mock.hfu_count, 4);
    }
}
