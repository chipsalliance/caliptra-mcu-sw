// Licensed under the Apache-2.0 license

mod scenarios;

use anyhow::{bail, ensure, Context, Result};
use caliptra_mcu_testing_common::signer_context_bridge as wire;
use clap::Parser;
use scenarios::SignerContextRequester;
use std::{net::TcpStream, time::Duration};

#[derive(Parser)]
#[command(about = "Run exported-CDI signer integration scenarios A1–A10")]
struct Args {
    /// Address of the signer-context test bridge
    #[arg(long)]
    server: String,

    /// Run A1–A9 on platforms that do not provide the EKP fixture
    #[arg(long)]
    mailbox_only: bool,
}

struct Client(TcpStream);

impl Client {
    fn request(&mut self, op: u8, request: &[u8]) -> Result<Vec<u8>> {
        wire::write_frame(&mut self.0, op, request)?;
        let (status, response) = wire::read_frame(&mut self.0)?;
        match status {
            wire::OK => Ok(response),
            wire::FIRMWARE_ERROR => bail!("firmware error: {}", String::from_utf8(response)?),
            wire::BRIDGE_ERROR => bail!("bridge failure: {:?}", String::from_utf8(response)?),
            _ => bail!("unexpected bridge response status {status}"),
        }
    }

    fn mailbox(&mut self, op: u8, cmd: u32, data: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut request = cmd.to_le_bytes().to_vec();
        request.extend_from_slice(data);
        let response = self.request(op, &request)?;
        Ok((!response.is_empty()).then_some(response))
    }
}

impl SignerContextRequester for Client {
    fn boot(&mut self, ekp: bool) -> Result<(Vec<u32>, Vec<u32>)> {
        let response = self.request(if ekp { wire::BOOT_EKP } else { wire::BOOT }, &[])?;
        let (&pl0_count, users) = response.split_first().context("missing AXI user list")?;
        ensure!(users.len() % 4 == 0, "unaligned AXI user list");
        let users: Vec<_> = users
            .chunks_exact(4)
            .map(|user| u32::from_le_bytes(user.try_into().unwrap()))
            .collect();
        let count = usize::from(pl0_count);
        ensure!(count > 0 && count < users.len(), "missing PL0 or PL1 users");
        let (pl0, pl1) = users.split_at(count);
        Ok((pl0.to_vec(), pl1.to_vec()))
    }

    fn mailbox_execute(&mut self, cmd: u32, data: &[u8]) -> Result<Option<Vec<u8>>> {
        self.mailbox(wire::MCU_MAILBOX, cmd, data)
    }

    fn caliptra_mailbox_execute(&mut self, cmd: u32, data: &[u8]) -> Result<Option<Vec<u8>>> {
        self.mailbox(wire::CORE_MAILBOX, cmd, data)
    }

    fn set_mcu_mbox_axi_user(&mut self, user: u32) -> Result<()> {
        self.request(wire::SET_AXI_USER, &user.to_le_bytes())?;
        Ok(())
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let stream = TcpStream::connect(&args.server).with_context(|| {
        format!(
            "could not connect to signer-context bridge at {}",
            args.server
        )
    })?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(300)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    let mut client = Client(stream);
    scenarios::run_suite(&mut client, args.mailbox_only)?;
    client.request(wire::STOP, &[])?;
    let cases = if args.mailbox_only {
        "A1–A9"
    } else {
        "A1–A10"
    };
    println!("[test-signer-context-retention] ALL {cases} SCENARIOS PASSED");
    Ok(())
}
