// Licensed under the Apache-2.0 license

use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
use anyhow::{bail, ensure, Context, Result};
use caliptra_api::mailbox::CommandId as CoreCommand;
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel};
use caliptra_mcu_mbox_common::messages::{CommandId as McuCommand, GetOcpLockEpochKeyReportReq};
use caliptra_mcu_romtime::McuBootMilestones;
use caliptra_mcu_testing_common::signer_context_bridge as wire;
use std::{
    env, io,
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};
use zerocopy::FromBytes;

#[cfg(not(feature = "fpga_realtime"))]
use caliptra_mcu_config_emulator::EMULATOR_MCU_MBOX0_PL0_AXI_USERS as PL0_USERS;
#[cfg(feature = "fpga_realtime")]
use caliptra_mcu_config_fpga::FPGA_MCU_MBOX0_PL0_AXI_USERS as PL0_USERS;

#[cfg(not(feature = "fpga_realtime"))]
const PL1_USERS: &[u32] = &[2, 0xeeee_eeee];
#[cfg(feature = "fpga_realtime")]
const PL1_USERS: &[u32] = &[2];

const PROCESS_TIMEOUT: Duration = Duration::from_secs(30);

// This bridge lives at the hardware-model boundary because A1, A4, and A6
// require direct Core mailbox, raw frame, and AXI user access respectively.
#[test]
#[ignore = "requires the test-signer-context-retention host binary"]
fn test_signer_context_retention() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let tool = env::var_os("SIGNER_CONTEXT_RETENTION_BIN")
        .context("set SIGNER_CONTEXT_RETENTION_BIN to the built host tool")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let mut command = Command::new(&tool);
    command
        .arg("--server")
        .arg(listener.local_addr()?.to_string());
    if cfg!(feature = "fpga_realtime") {
        command.arg("--mailbox-only");
    }
    let mut child = Requester(
        command
            .spawn()
            .with_context(|| format!("starting {tool:?}"))?,
    );

    let bridge_result = accept(&listener, &mut child.0).and_then(serve);
    if let Err(error) = bridge_result {
        if let Some(status) = child.0.try_wait()? {
            return Err(error.context(format!("signer requester exited with {status}")));
        }
        return Err(error);
    }

    let deadline = Instant::now() + PROCESS_TIMEOUT;
    loop {
        if let Some(status) = child.0.try_wait()? {
            ensure!(status.success(), "signer requester exited with {status}");
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "signer requester did not exit after STOP"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

struct Requester(Child);

impl Drop for Requester {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            if let Err(error) = self.0.kill().and_then(|()| self.0.wait().map(|_| ())) {
                eprintln!("could not clean up signer requester: {error}");
            }
        }
    }
}

fn accept(listener: &TcpListener, child: &mut Child) -> Result<TcpStream> {
    let deadline = Instant::now() + PROCESS_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = child.try_wait()? {
                    bail!("signer requester exited before connecting: {status}");
                }
                ensure!(
                    Instant::now() < deadline,
                    "signer requester did not connect"
                );
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn serve(mut stream: TcpStream) -> Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(PROCESS_TIMEOUT))?;
    stream.set_write_timeout(Some(PROCESS_TIMEOUT))?;
    let mut hw = None;
    loop {
        let (op, request) = wire::read_frame(&mut stream)
            .context("signer requester disconnected or timed out before STOP")?;
        if op == wire::STOP {
            ensure!(request.is_empty(), "unexpected STOP payload");
            wire::write_frame(&mut stream, wire::OK, &[])?;
            return Ok(());
        }
        match dispatch(&mut hw, op, &request) {
            Ok((status, response)) => wire::write_frame(&mut stream, status, &response)?,
            Err(error) => {
                wire::write_frame(
                    &mut stream,
                    wire::BRIDGE_ERROR,
                    error.to_string().as_bytes(),
                )?;
                return Err(error);
            }
        }
    }
}

fn dispatch(hw: &mut Option<DefaultHwModel>, op: u8, request: &[u8]) -> Result<(u8, Vec<u8>)> {
    if matches!(op, wire::BOOT | wire::BOOT_EKP) {
        ensure!(request.is_empty(), "unexpected BOOT payload");
        drop(hw.take());
        *hw = Some(boot(op == wire::BOOT_EKP)?);
        let mut users = vec![u8::try_from(PL0_USERS.len())?];
        for &user in PL0_USERS.iter().chain(PL1_USERS) {
            users.extend_from_slice(&user.to_le_bytes());
        }
        return Ok((wire::OK, users));
    }

    let hw = hw.as_mut().context("signer requester must boot first")?;
    if op == wire::SET_AXI_USER {
        let user = u32::from_le_bytes(request.try_into().context("invalid AXI user request")?);
        ensure!(
            PL0_USERS.contains(&user) || PL1_USERS.contains(&user),
            "unsupported AXI user"
        );
        hw.set_mcu_mbox_axi_user(user);
        return Ok((wire::OK, vec![]));
    }

    let (cmd, payload) = request
        .split_first_chunk()
        .context("missing mailbox command")?;
    let cmd = u32::from_le_bytes(*cmd);
    let result = match op {
        wire::MCU_MAILBOX => {
            match McuCommand(cmd) {
                McuCommand::MC_DPE_SIGNER_CONTEXT_CERT
                | McuCommand::MC_DPE_SIGNER_CONTEXT_SIGN
                | McuCommand::MC_GET_DPE_CERTIFICATE_CHAIN => {}
                McuCommand::MC_OCP_LOCK => {
                    let req = GetOcpLockEpochKeyReportReq::read_from_bytes(payload)
                        .map_err(|_| anyhow::anyhow!("invalid EKP request size"))?;
                    ensure!(
                        req.subcommand == McuCommand::MC_GET_OCP_LOCK_EPOCH_KEY_REPORT.0,
                        "only EKP is supported on this bridge"
                    );
                }
                _ => bail!("unsupported MCU mailbox command {cmd:#010x}"),
            }
            hw.mailbox_execute(cmd, payload)
        }
        wire::CORE_MAILBOX => {
            ensure!(
                [
                    CoreCommand::GET_RT_ALIAS_MLDSA87_CERT,
                    CoreCommand::GET_FMC_ALIAS_MLDSA87_CERT,
                    CoreCommand::GET_LDEV_MLDSA87_CERT,
                ]
                .map(u32::from)
                .contains(&cmd),
                "unsupported Core mailbox command {cmd:#010x}"
            );
            hw.caliptra_mailbox_execute(cmd, payload)
                .map_err(Into::into)
        }
        _ => bail!("unsupported signer bridge operation {op}"),
    };
    match result {
        Ok(data) => Ok((wire::OK, data.unwrap_or_default())),
        Err(error)
            if op == wire::MCU_MAILBOX
                && error.to_string().contains("firmware error")
                && hw.mci_fw_fatal_error().is_none() =>
        {
            Ok((wire::FIRMWARE_ERROR, error.to_string().into_bytes()))
        }
        Err(error) => Err(error.context(format!("executing mailbox command {cmd:#010x}"))),
    }
}

fn boot(ekp: bool) -> Result<DefaultHwModel> {
    let params = if ekp {
        #[cfg(feature = "fpga_realtime")]
        bail!("EKP fixture is only supported in the emulator");
        #[cfg(not(feature = "fpga_realtime"))]
        TestParams {
            otp_memory: Some(crate::test_ekp::test::setup_ekp_test_otp(false)),
            ocp_lock_en: true,
            feature: Some("test-ekp"),
            rom_feature: Some("ocp-lock"),
            ..Default::default()
        }
    } else {
        TestParams {
            feature: Some("test-mcu-mbox-cmds"),
            ocp_lock_en: true,
            ..Default::default()
        }
    };
    let mut hw = start_runtime_hw_model(params);
    let start = hw.cycle_count();
    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
            || hw.mci_fw_fatal_error().is_some()
            || hw.cycle_count() - start >= 100_000_000
    });
    ensure!(
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY),
        "signer mailbox did not become ready (firmware fatal error: {:?})",
        hw.mci_fw_fatal_error()
    );
    Ok(hw)
}
