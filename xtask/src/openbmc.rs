// Licensed under the Apache-2.0 license

//! Runs OpenBMC's `ocp-recovery-tool` as the BMC of the emulator or the FPGA.

use anyhow::{bail, Context, Result};
use caliptra_mcu_builder::PROJECT_ROOT;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

/// Branch of phosphor-bmc-code-mgmt with libocp, the recovery tool and its
/// transport for the I3C socket.
const REPO: &str = "https://github.com/swenson/openbmc";
const BRANCH: &str = "caliptra-ocp-recovery";

const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Fetch the recovery tool and compile it for the host. Returns its path.
pub(crate) fn build() -> Result<PathBuf> {
    build_with("ocp-recovery-tool", "g++", &[])
}

/// Fetch the recovery tool and compile it as `name` with the compiler in `CXX`,
/// or else `compiler`. Returns its path.
///
/// Uses the last fetched sources if the fetch fails.
pub(crate) fn build_with(name: &str, compiler: &str, flags: &[&str]) -> Result<PathBuf> {
    let dir = PROJECT_ROOT.join("target").join("openbmc");
    let src = dir.join("src");
    fetch(&src)?;

    let libocp = src.join("libocp");
    let mut sources = vec![libocp.join("tools/ocp_recovery_tool.cpp")];
    for entry in std::fs::read_dir(libocp.join("src"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "cpp") {
            sources.push(path);
        }
    }

    let tool = dir.join(name);
    let compiler = std::env::var("CXX").unwrap_or_else(|_| compiler.into());
    println!("Building {}", tool.display());
    run(Command::new(compiler)
        .args(flags)
        .args(["-std=c++23", "-O2", "-Wall", "-I"])
        .arg(libocp.join("include"))
        .arg("-isystem")
        .arg(libocp.join("third_party"))
        .args(sources)
        .arg("-o")
        .arg(&tool))?;
    Ok(tool)
}

/// Check out the head of the branch in `src`. Fails instead of overwriting
/// local edits.
fn fetch(src: &Path) -> Result<()> {
    let git = || {
        let mut git = Command::new("git");
        git.arg("-C").arg(src);
        git
    };
    std::fs::create_dir_all(src)?;
    // Without its own repository, git would operate on the enclosing one.
    run(git().args(["init", "--quiet"]))?;

    println!("Fetching {BRANCH} from {REPO}");
    let fetched = run(git()
        .args(["fetch", "--quiet", "--depth=1", REPO])
        .arg(format!("refs/heads/{BRANCH}")));
    match fetched {
        Ok(()) => run(git().args(["checkout", "--quiet", "--detach", "FETCH_HEAD"])),
        Err(err) if src.join("libocp").exists() => {
            println!("{err:#}; using the sources in {}", src.display());
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Start the emulator and have the tool send it `images`, in order. Returns
/// when the emulator exits, and stops it if the recovery fails.
pub(crate) fn boot(
    tool: &Path,
    emulator: &mut Command,
    port: u16,
    images: &[&Path],
) -> Result<ExitStatus> {
    // The tool would otherwise talk to whatever is listening there.
    TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .with_context(|| format!("I3C port {port} is not available"))?;

    let mut emulator = KillOnDrop(emulator.spawn().context("failed to start the emulator")?);
    while !ready_for_recovery(tool, port)? {
        if let Some(status) = emulator.0.try_wait()? {
            bail!("the emulator exited before it was ready for recovery: {status}");
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    run(tool_command(tool, port)
        .args(["PerformOCPRecovery", "--image"])
        .args(images))?;
    println!("OpenBMC sent all images; press Ctrl-C to stop the emulator.");
    Ok(emulator.0.wait()?)
}

fn ready_for_recovery(tool: &Path, port: u16) -> Result<bool> {
    let output = tool_command(tool, port)
        .arg("GetDeviceStatus")
        .output()
        .with_context(|| format!("failed to run {}", tool.display()))?;
    Ok(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("recovery mode"),
    )
}

fn tool_command(tool: &Path, port: u16) -> Command {
    let mut command = Command::new(tool);
    command
        .arg("--emulator-port")
        .arg(port.to_string())
        .stdin(Stdio::null());
    command
}

fn run(command: &mut Command) -> Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    let status = command
        .status()
        .with_context(|| format!("failed to run {program}"))?;
    if !status.success() {
        bail!("{program} failed: {status}");
    }
    Ok(())
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
