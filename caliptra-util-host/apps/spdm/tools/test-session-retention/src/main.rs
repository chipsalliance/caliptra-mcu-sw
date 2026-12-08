// Licensed under the Apache-2.0 license

//! Standalone SPDM 1.3+ Secure Session Retention Requester Tool (PCIe DOE).
//!
//! Connects to an SPDM PCIe DOE socket bridge (`SOCKET_TRANSPORT_TYPE_PCI_DOE`,
//! standard 12-byte big-endian socket protocol plus OOB HFU command `0x8010`),
//! runs the five SPDM 1.3+ session retention scenarios using DMTF `libspdm`
//! (negotiating the highest version supported by the linked `libspdm`,
//! currently SPDM 1.3 with pinned `SPDM-Utils v0.7.1`), sends `STOP`, and exits
//! with code 0 on pass or non-zero on failure.

mod scenarios;

use anyhow::Result;
use clap::Parser;
use scenarios::{run_session_retention_suite, LibspdmDoeSessionRetentionClient};

#[derive(Parser, Debug)]
#[command(name = "spdm-test-session-retention")]
#[command(about = "SPDM 1.3+ PCIe DOE Secure Session Retention Requester Test Tool (libspdm)")]
struct Args {
    /// Server address (host:port) of the PCIe DOE SPDM bridge
    #[arg(long, default_value = "127.0.0.1:2323")]
    server: String,

    /// SPDM certificate slot ID (0-7)
    #[arg(long, default_value_t = 0)]
    slot_id: u8,
}

fn main() -> Result<()> {
    simple_logger::SimpleLogger::new()
        .with_level(log::LevelFilter::Info)
        .env()
        .init()
        .ok();

    let args = Args::parse();
    println!(
        "[spdm-test-session-retention] Connecting to DOE SPDM bridge at {} (slot {})",
        args.server, args.slot_id
    );

    let mut client = LibspdmDoeSessionRetentionClient::connect(&args.server, args.slot_id)?;
    let suite_result = run_session_retention_suite(&mut client, args.slot_id);
    let _ = client.send_stop();

    suite_result?;
    println!("[spdm-test-session-retention] ALL SPDM SESSION RETENTION SCENARIOS PASSED");
    Ok(())
}
