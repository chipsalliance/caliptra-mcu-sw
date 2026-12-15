// Licensed under the Apache-2.0 license

//! End-to-end DOE SPDM 1.3 secure session retention test bridge.
//!
//! Boots the real MCU ROM, MCU runtime (`user-app`), Caliptra Core CMK
//! wrapping, and persistent SRAM session storage, then exposes the emulator's
//! PCIe DOE mailbox over a localhost TCP socket using the standard 12-byte
//! big-endian SPDM socket framing plus `SOCKET_SPDM_COMMAND_OOB_HITLESS_UPDATE`
//! (`0x8010`), and spawns the DMTF `libspdm`-based `spdm-test-session-retention`
//! requester tool against it.

use crate::emulator::TestResetCmd;
use caliptra_mcu_testing_common::{
    is_emulator_running, sleep_emulator_ticks, spawn_with_emulator_state, stop_emulator,
    wait_for_spdm_responder_ready, SpdmResponderTransport,
};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{exit, Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

const TEST_NAME: &str = "DOE-SPDM-SESSION-RETENTION";

const SOCKET_TRANSPORT_TYPE_PCI_DOE: u32 = 0x02;
const SOCKET_SPDM_COMMAND_NORMAL: u32 = 0x0001;
const SOCKET_SPDM_COMMAND_OOB_HITLESS_UPDATE: u32 = 0x8010;
const SOCKET_SPDM_COMMAND_TEST: u32 = 0xDEAD;
const SOCKET_SPDM_COMMAND_STOP: u32 = 0xFFFE;
const MAX_SOCKET_PAYLOAD: usize = 65_536;

const DOE_HEADER_SIZE: usize = 8;
const DOE_TYPE_SECURED_SPDM: u8 = 0x02;

const HFU_ACK_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_STEP_TICKS: u32 = 100_000;
/// 80M emulator ticks for plaintext requests (mirrors `DoeUtil::receive_raw_data_object`,
/// covering Caliptra 2.1 certificate/key-exchange latency).
const PLAIN_RESPONSE_POLL_ITERS: usize = 800;
/// 20M emulator ticks for secured requests so silent drops on unknown,
/// terminated, or non-retained sessions return promptly while leaving plenty of
/// margin for in-session signed `GET_MEASUREMENTS`.
const SECURED_RESPONSE_POLL_ITERS: usize = 200;

/// Spawns the DOE SPDM session retention socket bridge and requester tool.
pub(crate) fn run_test(tx: Sender<Vec<u8>>, rx: Receiver<Vec<u8>>, reset_tx: Sender<TestResetCmd>) {
    spawn_with_emulator_state(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_bridge(tx, rx, reset_tx)
        }));
        match result {
            Ok(Ok(())) => {
                println!("[{TEST_NAME}] ALL SPDM SESSION RETENTION SCENARIOS PASSED");
                stop_emulator();
            }
            Ok(Err(err)) => {
                eprintln!("[{TEST_NAME}] FAILED: {err}");
                stop_emulator();
                exit(1);
            }
            Err(payload) => {
                eprintln!("[{TEST_NAME}] PANICKED: {payload:?}");
                stop_emulator();
                exit(1);
            }
        }
    });
}

fn wait_doe_ready(label: &str) {
    println!("[{TEST_NAME}] Waiting for DOE SPDM responder ready ({label})...");
    wait_for_spdm_responder_ready(SpdmResponderTransport::Doe);
    // Allow `spdm_doe_responder` to enter `stack.run().await` and arm the
    // DOE kernel driver into `RxWait` after asserting the ready bit.
    sleep_emulator_ticks(5_000_000);
    println!("[{TEST_NAME}] DOE SPDM responder ready ({label})");
}

fn run_bridge(
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
    reset_tx: Sender<TestResetCmd>,
) -> Result<(), String> {
    let tool_bin = find_session_retention_tool()?;
    wait_doe_ready("cold boot");

    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to bind DOE SPDM bridge socket: {e}"))?;
    let bridge_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bridge socket addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set bridge listener nonblocking: {e}"))?;
    println!("[{TEST_NAME}] Bridge listening on {bridge_addr}");

    let mut child = Command::new(&tool_bin)
        .arg("--server")
        .arg(bridge_addr.to_string())
        .arg("--slot-id")
        .arg("0")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", tool_bin.display()))?;

    let bridge_result = serve_client(&listener, &mut child, &tx, &rx, &reset_tx);
    let child_result = wait_for_child(&mut child);

    bridge_result?;
    child_result
}

fn accept_client(listener: &TcpListener, child: &mut Child) -> Result<TcpStream, String> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    while is_emulator_running() {
        match listener.accept() {
            Ok((stream, peer)) => {
                println!("[{TEST_NAME}] Accepted requester connection from {peer}");
                stream
                    .set_nonblocking(false)
                    .map_err(|e| format!("set blocking failed: {e}"))?;
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = child
                    .try_wait()
                    .map_err(|e| format!("failed to poll requester tool: {e}"))?
                {
                    return Err(format!(
                        "requester tool exited before connecting (status: {status})"
                    ));
                }
                if Instant::now() >= deadline {
                    return Err("timed out waiting for requester tool to connect".into());
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(format!("accept failed: {err}")),
        }
    }
    Err("emulator stopped while waiting for requester connection".into())
}

fn serve_client(
    listener: &TcpListener,
    child: &mut Child,
    tx: &Sender<Vec<u8>>,
    rx: &Receiver<Vec<u8>>,
    reset_tx: &Sender<TestResetCmd>,
) -> Result<(), String> {
    let mut stream = accept_client(listener, child)?;
    let mut hfu_count = 0usize;

    while is_emulator_running() {
        let Some((command, transport_type, payload)) = read_socket_message(&mut stream)? else {
            return Err("requester disconnected before sending STOP".into());
        };

        match command {
            SOCKET_SPDM_COMMAND_TEST => {
                write_socket_message(
                    &mut stream,
                    SOCKET_SPDM_COMMAND_TEST,
                    SOCKET_TRANSPORT_TYPE_PCI_DOE,
                    &[],
                )?;
            }
            SOCKET_SPDM_COMMAND_STOP => {
                write_socket_message(
                    &mut stream,
                    SOCKET_SPDM_COMMAND_STOP,
                    SOCKET_TRANSPORT_TYPE_PCI_DOE,
                    &[],
                )?;
                println!("[{TEST_NAME}] Received STOP from requester");
                return Ok(());
            }
            SOCKET_SPDM_COMMAND_OOB_HITLESS_UPDATE => {
                hfu_count += 1;
                let label = format!("HFU #{hfu_count}");
                println!("[{TEST_NAME}] Triggering Hitless Firmware Update ({label})...");
                let (ack_tx, ack_rx) = std::sync::mpsc::channel();
                reset_tx
                    .send(TestResetCmd::HitlessUpdate(ack_tx))
                    .map_err(|e| format!("failed to send HitlessUpdate command: {e}"))?;
                ack_rx.recv_timeout(HFU_ACK_TIMEOUT).map_err(|e| {
                    format!("timed out waiting for HitlessUpdate ack ({label}): {e}")
                })?;
                while rx.try_recv().is_ok() {}
                wait_doe_ready(&label);
                write_socket_message(
                    &mut stream,
                    SOCKET_SPDM_COMMAND_OOB_HITLESS_UPDATE,
                    SOCKET_TRANSPORT_TYPE_PCI_DOE,
                    &[],
                )?;
            }
            SOCKET_SPDM_COMMAND_NORMAL => {
                if transport_type != SOCKET_TRANSPORT_TYPE_PCI_DOE {
                    return Err(format!(
                        "unexpected socket transport_type 0x{transport_type:x} (expected PCI_DOE)"
                    ));
                }
                let resp = exchange_doe(tx, rx, &payload)?;
                write_socket_message(
                    &mut stream,
                    SOCKET_SPDM_COMMAND_NORMAL,
                    SOCKET_TRANSPORT_TYPE_PCI_DOE,
                    &resp,
                )?;
            }
            other => {
                return Err(format!("unsupported socket command 0x{other:04x}"));
            }
        }
    }

    Err("emulator stopped before requester completed".into())
}

fn exchange_doe(
    tx: &Sender<Vec<u8>>,
    rx: &Receiver<Vec<u8>>,
    doe_req: &[u8],
) -> Result<Vec<u8>, String> {
    if doe_req.len() < DOE_HEADER_SIZE || !doe_req.len().is_multiple_of(4) {
        return Err(format!(
            "invalid DOE request length {} (must be >= 8 and 4-byte aligned)",
            doe_req.len()
        ));
    }

    // Give the MCU kernel time to complete the previous `send_done` upcall and
    // re-arm the DOE mailbox into `RxWait` before injecting the next request.
    sleep_emulator_ticks(POLL_STEP_TICKS);
    tx.send(doe_req.to_vec())
        .map_err(|e| format!("failed to inject DOE request: {e}"))?;

    let is_secured = doe_req[2] == DOE_TYPE_SECURED_SPDM;
    let max_polls = if is_secured {
        SECURED_RESPONSE_POLL_ITERS
    } else {
        PLAIN_RESPONSE_POLL_ITERS
    };

    for _ in 0..max_polls {
        match rx.try_recv() {
            Ok(resp) if !resp.is_empty() => return Ok(resp),
            Ok(_) | Err(TryRecvError::Empty) => {
                if !is_emulator_running() {
                    return Err("emulator stopped while waiting for DOE response".into());
                }
                sleep_emulator_ticks(POLL_STEP_TICKS);
            }
            Err(TryRecvError::Disconnected) => {
                return Err("DOE response channel disconnected".into());
            }
        }
    }

    // No response within the poll window: return an empty payload so the
    // requester observes a silent drop (expected for non-retained, terminated,
    // or cleared sessions) or fails on an unexpected timeout.
    Ok(Vec::new())
}

fn read_socket_message(stream: &mut TcpStream) -> Result<Option<(u32, u32, Vec<u8>)>, String> {
    let mut hdr = [0u8; 12];
    match stream.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(format!("socket header read error: {err}")),
    }

    let command = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let transport_type = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let payload_size = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if payload_size > MAX_SOCKET_PAYLOAD {
        return Err(format!("socket payload size {payload_size} exceeds limit"));
    }

    let mut payload = vec![0u8; payload_size];
    if payload_size > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| format!("socket payload read error: {e}"))?;
    }
    Ok(Some((command, transport_type, payload)))
}

fn write_socket_message(
    stream: &mut TcpStream,
    command: u32,
    transport_type: u32,
    payload: &[u8],
) -> Result<(), String> {
    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&command.to_be_bytes());
    hdr[4..8].copy_from_slice(&transport_type.to_be_bytes());
    hdr[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream
        .write_all(&hdr)
        .map_err(|e| format!("socket header write error: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("socket payload write error: {e}"))?;
    }
    stream
        .flush()
        .map_err(|e| format!("socket flush error: {e}"))
}

fn wait_for_child(child: &mut Child) -> Result<(), String> {
    let deadline = Instant::now() + CHILD_EXIT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("requester tool exited with status: {status}"))
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("timed out waiting for requester tool to exit".into());
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(err) => {
                let _ = child.kill();
                return Err(format!("failed waiting for requester tool: {err}"));
            }
        }
    }
}

fn find_session_retention_tool() -> Result<PathBuf, String> {
    if let Ok(path) = std::env::var("SPDM_TEST_SESSION_RETENTION_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "SPDM_TEST_SESSION_RETENTION_BIN does not point to a file: {}",
            path.display()
        ));
    }

    let binary_name = if cfg!(windows) {
        "spdm-test-session-retention.exe"
    } else {
        "spdm-test-session-retention"
    };

    let mut candidates = Vec::new();
    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            candidates.push(dir.join(binary_name));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join(binary_name));
            }
        }
    }

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("emulator/app has repo root ancestor");
    for profile in ["debug", "release"] {
        candidates.push(
            repo_root
                .join("target")
                .join("caliptra-util-host")
                .join(profile)
                .join(binary_name),
        );
    }

    if let Some(found) = candidates.iter().find(|p| p.is_file()) {
        return Ok(found.clone());
    }

    let searched = candidates
        .iter()
        .map(|p| format!("  - {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n");
    Err(format!(
        "SPDM_TEST_SESSION_RETENTION_BIN env var not set and {binary_name} was not found.\n\
         Searched:\n{searched}\n\
         Build it with: cd caliptra-util-host && LIBSPDM_LIB_DIR=$PWD/target/libspdm-lib cargo build -p spdm-test-session-retention"
    ))
}
