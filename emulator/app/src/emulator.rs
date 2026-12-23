/*++

Licensed under the Apache-2.0 license.

File Name:

    emulator.rs

Abstract:

    File contains the Emulator struct implementation.

--*/

use crate::dis;
use crate::doe_mbox_fsm;
use crate::elf;
use crate::tests;
use caliptra_api_types::DeviceLifecycle;
use caliptra_emu_bus::BusMmio;
use caliptra_emu_bus::{Bus, Clock, Timer, TimerAction};
use caliptra_emu_cpu::{Cpu, Pic, RvInstr, StepAction};
use caliptra_emu_periph::CaliptraRootBus as CaliptraMainRootBus;
use caliptra_emu_periph::MailboxRequester;
use caliptra_hw_model_types::DEFAULT_CPTRA_OBF_KEY;
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_mcu_config_emulator::DEFAULT_MCU_MBOX_AXI_PAUSER;
use caliptra_mcu_emulator_bmc::Bmc;
use caliptra_mcu_emulator_caliptra::BytesOrPath;
use caliptra_mcu_emulator_caliptra::{start_caliptra, StartCaliptraArgs};
use caliptra_mcu_emulator_consts::{DEFAULT_CPU_ARGS, NETWORK_CPU_ARGS, RAM_ORG, ROM_SIZE};
#[allow(unused_imports)]
use caliptra_mcu_emulator_periph::MciMailboxRequester;
use caliptra_mcu_emulator_periph::{
    CaliptraToExtBus, DoeMboxPeriph, DummyDoeMbox, DummyFlashCtrl, I3c, I3cController, LcCtrl, Mci,
    McuRootBus, McuRootBusArgs, McuRootBusOffsets, NetworkRootBus, NetworkRootBusArgs,
    NetworkRootBusOffsets, Otp, OtpArgs,
};
use caliptra_mcu_emulator_registers_generated::axicdma::AxicdmaPeripheral;
use caliptra_mcu_emulator_registers_generated::root_bus::{AutoRootBus, AutoRootBusOffsets};
use caliptra_mcu_pldm_fw_pkg::FirmwareManifest;
use caliptra_mcu_pldm_ua::daemon::PldmDaemon;
use caliptra_mcu_pldm_ua::transport::{EndpointId, PldmTransport};
use caliptra_mcu_romtime::McuBootMilestones;
use caliptra_mcu_testing_common::i3c_socket;
use caliptra_mcu_testing_common::i3c_socket_server::start_i3c_socket;
use caliptra_mcu_testing_common::mctp_transport::MctpTransport;
use caliptra_mcu_testing_common::mctp_util::base_protocol::LOCAL_TEST_ENDPOINT_EID;
use caliptra_mcu_testing_common::spdm_responder_validator::SpdmTestType;
use caliptra_mcu_testing_common::{EmulatorState, SpdmResponderTransport};
use clap::{ArgAction, Parser};
use clap_num::maybe_hex;
use crossterm::event::{Event, KeyCode, KeyEvent};
use std::cell::Cell;
use std::cell::RefCell;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tests::pldm_request_response_test::PldmRequestResponseTest;

/// Test-only reset commands sent from a host integration-test thread to the
/// emulator main loop so resets execute with exclusive CPU/bus ownership.
pub(crate) enum TestResetCmd {
    /// Trigger a combined Caliptra Core + MCU hitless firmware update:
    /// reload Caliptra Core via `EXTERNAL_MAILBOX_CMD(FIRMWARE_LOAD)` from
    /// `TEST_SRAM` (preserving Caliptra's `cmb_aes_key` and rebuilding its
    /// DPE cert chains without IDevID), then trigger MCU `FW_HITLESS_UPD_RESET`
    /// preserving `_sstorage.._estorage`.
    HitlessUpdate(Sender<()>),
}

enum PendingHitlessUpdate {
    /// `EXTERNAL_MAILBOX_CMD(FIRMWARE_LOAD)` submitted; waiting for Caliptra
    /// ROM's `UpdateResetFlow` to complete the mailbox transaction.
    WaitingCaliptraFwLoad(Sender<()>),
    /// `FIRMWARE_LOAD` completed and mailbox unlocked; waiting for the reloaded
    /// Caliptra RT to reach `RtReadyForCommands` before resetting MCU.
    WaitingCaliptraRtReady(Sender<()>),
}

const STREAMING_BOOT_UA_EID: u8 = 11;

// Type aliases for external shim callbacks
pub type ExternalReadCallback =
    Box<dyn Fn(caliptra_emu_types::RvSize, caliptra_emu_types::RvAddr, &mut u32) -> bool>;
pub type ExternalWriteCallback = Box<
    dyn Fn(
        caliptra_emu_types::RvSize,
        caliptra_emu_types::RvAddr,
        caliptra_emu_types::RvData,
    ) -> bool,
>;

fn parse_vendor_pqc_type(s: &str) -> Result<FwVerificationPqcKeyType, String> {
    match s.to_lowercase().trim() {
        "mldsa" => Ok(FwVerificationPqcKeyType::MLDSA),
        "lms" => Ok(FwVerificationPqcKeyType::LMS),
        _ => Err(format!(
            "Invalid vendor PQC type: {}. Supported types are 'mldsa' and 'lms'.",
            s
        )),
    }
}

/// Map an LC state index (0–20) to the Caliptra device lifecycle string per the HW spec.
/// TestUnlocked* → "unprovisioned", Dev → "manufacturing", all others → "production".
fn lc_state_to_device_lifecycle_str(lc_state_index: u32) -> &'static str {
    match lc_state_index {
        // TestUnlocked0..TestUnlocked7 = indices 1,3,5,7,9,11,13,15
        1 | 3 | 5 | 7 | 9 | 11 | 13 | 15 => "unprovisioned",
        // Dev = index 16
        16 => "manufacturing",
        // Raw, TestLocked*, Prod, ProdEnd, Rma, Scrap, PostTransition → production
        _ => "production",
    }
}

#[derive(Parser, Debug, Clone)]
#[command(version, about, long_about = None, name = "Caliptra MCU Emulator")]
pub struct EmulatorArgs {
    /// ROM binary path
    #[arg(short, long)]
    pub rom: PathBuf,

    #[arg(short, long)]
    pub firmware: PathBuf,

    /// Optional file to store OTP / fuses between runs.
    #[arg(short, long)]
    pub otp: Option<PathBuf>,

    /// GDB Debugger Port
    #[arg(short, long)]
    pub gdb_port: Option<u16>,

    /// Directory in which to log execution artifacts.
    #[arg(short, long)]
    pub log_dir: Option<PathBuf>,

    /// Directory for persistent primary and secondary flash backing files.
    #[arg(long)]
    pub flash_storage_dir: Option<PathBuf>,

    /// Trace instructions.
    #[arg(short, long, default_value_t = false)]
    pub trace_instr: bool,

    // These look backwards, but this is necessary so that the default is to capture stdin.
    /// Pass stdin to the MCU UART Rx.
    #[arg(long = "no-stdin-uart", action = ArgAction::SetFalse)]
    pub stdin_uart: bool,

    // this is used only to set stdin_uart to false
    #[arg(long = "stdin-uart", overrides_with = "stdin_uart")]
    pub _no_stdin_uart: bool,

    /// Allow writing to the ROM while the emulator is running.
    #[arg(long, action = ArgAction::SetTrue, default_value_t = false)]
    pub allow_sideloaded_rom: bool,

    /// Enable flash based boot (default false).
    #[arg(long, default_value_t = false)]
    pub flash_based_boot: bool,

    /// Route Caliptra recovery register/DMA events through LPCIP Device 0.
    /// Firmware must initialize USB; no host images are injected automatically.
    #[cfg(hw_rev = "latest")]
    #[arg(long, conflicts_with_all = ["flash_based_boot", "network_rom"])]
    pub usb_recovery: bool,

    /// Export Device 0 through the loopback USB/IP bridge; Linux owns enumeration.
    #[cfg(hw_rev = "latest")]
    #[arg(long, requires = "usb_recovery", conflicts_with = "gdb_port")]
    pub usbip_listen: Option<std::net::SocketAddr>,

    /// The ROM path for the Caliptra CPU.
    #[arg(long)]
    pub caliptra_rom: PathBuf,

    /// The Firmware path for the Caliptra CPU.
    #[arg(long)]
    pub caliptra_firmware: PathBuf,

    /// Optional ROM path for the Network Coprocessor CPU.
    /// When provided, enables the Network Coprocessor for network boot recovery.
    #[arg(long)]
    pub network_rom: Option<PathBuf>,

    #[arg(long)]
    pub soc_manifest: PathBuf,

    #[arg(long)]
    pub i3c_port: Option<u16>,

    /// Device lifecycle value (0=Unprovisioned, 1=Manufacturing, 2=Reserved, 3=Production).
    #[arg(long, value_parser = maybe_hex::<u32>, default_value_t = DeviceLifecycle::Production as u32)]
    pub device_security_state: u32,

    #[arg(long)]
    pub vendor_pk_hash: Option<String>,

    #[arg(long)]
    pub owner_pk_hash: Option<String>,

    /// mldsa or lms (default)
    #[arg(long, value_parser = parse_vendor_pqc_type, default_value = "lms")]
    pub vendor_pqc_type: FwVerificationPqcKeyType,

    /// Path to the streaming boot PLDM firmware package
    #[arg(long)]
    pub streaming_boot: Option<PathBuf>,

    #[arg(long)]
    pub primary_flash_image: Option<PathBuf>,

    #[arg(long)]
    pub secondary_flash_image: Option<PathBuf>,

    /// Enable OCP LOCK support (default false, or true if built with ocp-lock feature).
    #[arg(long, default_value_t = cfg!(feature = "ocp-lock"))]
    pub ocp_lock: bool,

    /// Runtime HW contract; must match the compiled register snapshot (currently 2.1.0).
    #[arg(long, value_parser = semver::Version::parse, default_value = "2.1.0")]
    pub hw_revision: semver::Version,

    /// Override ROM offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub rom_offset: Option<u32>,
    /// Override ROM size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub rom_size: Option<u32>,
    /// Override UART offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub uart_offset: Option<u32>,
    /// Override UART size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub uart_size: Option<u32>,
    /// Override emulator control offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub ctrl_offset: Option<u32>,
    /// Override emulator control size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub ctrl_size: Option<u32>,
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub sram_offset: Option<u32>,
    /// Override SRAM size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub sram_size: Option<u32>,
    /// Override PIC offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub pic_offset: Option<u32>,
    /// Override external test SRAM offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub external_test_sram_offset: Option<u32>,
    /// Override external test SRAM size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub external_test_sram_size: Option<u32>,
    /// Override DCCM offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub dccm_offset: Option<u32>,
    /// Override DCCM size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub dccm_size: Option<u32>,
    /// Override I3C offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub i3c_offset: Option<u32>,
    /// Override I3C size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub i3c_size: Option<u32>,
    /// Override primary flash offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub primary_flash_offset: Option<u32>,
    /// Override primary flash size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub primary_flash_size: Option<u32>,
    /// Override secondary flash offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub secondary_flash_offset: Option<u32>,
    /// Override secondary flash size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub secondary_flash_size: Option<u32>,
    /// Override MCI offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub mci_offset: Option<u32>,
    /// Override MCI size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub mci_size: Option<u32>,
    /// Override DMA offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub dma_offset: Option<u32>,
    /// Override DMA size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub dma_size: Option<u32>,
    /// Override Caliptra mailbox offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub mbox_offset: Option<u32>,
    /// Override Caliptra mailbox size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub mbox_size: Option<u32>,
    /// Override Caliptra SoC interface offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub soc_offset: Option<u32>,
    /// Override Caliptra SoC interface size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub soc_size: Option<u32>,
    /// Override OTP offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub otp_offset: Option<u32>,
    /// Override OTP size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub otp_size: Option<u32>,
    /// Override LC offset
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub lc_offset: Option<u32>,
    /// Override LC size
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub lc_size: Option<u32>,
    /// SoC Manifest SVN Fuse Value
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub fuse_soc_manifest_svn: Option<u32>,
    /// MCU Runtime SVN Fuse Value (0..=128)
    #[arg(long, value_parser=maybe_hex::<u32>)]
    pub fuse_mcu_runtime_svn: Option<u32>,
    #[arg(long, value_parser=maybe_hex::<u32>)]
    /// Soc Manifest Max SVN Fuse Value
    pub fuse_soc_manifest_max_svn: Option<u32>,
    #[arg(long)]
    pub fuse_vendor_hashes_prod_partition: Option<String>,
    #[arg(long)]
    pub fuse_vendor_test_partition: Option<String>,

    /// Enable warning prints when auto-generated register stubs handle a read/write.
    #[arg(long, default_value_t = false)]
    pub stub_warnings: bool,

    /// Test feature to enable at runtime.
    #[arg(long)]
    pub test_feature: Option<String>,

    /// Selects which I3C core is used for MCTP transport.
    #[arg(long, default_value_t = false)]
    pub active_i3c1: bool,
}

#[cfg(all(test, hw_rev = "latest"))]
mod usb_recovery_args_tests {
    use super::*;
    use clap::{error::ErrorKind, CommandFactory};

    const ARGS: [&str; 11] = [
        "emulator",
        "--rom",
        "mcu.bin",
        "--firmware",
        "mcu-fw.bin",
        "--caliptra-rom",
        "core.bin",
        "--caliptra-firmware",
        "core-fw.bin",
        "--soc-manifest",
        "soc.bin",
    ];

    #[test]
    fn usb_recovery_is_explicit_and_does_not_change_boot_defaults() {
        EmulatorArgs::command().debug_assert();
        assert!(!EmulatorArgs::try_parse_from(ARGS).unwrap().usb_recovery);
        assert!(EmulatorArgs::try_parse_from(ARGS)
            .unwrap()
            .usbip_listen
            .is_none());
        assert!(
            EmulatorArgs::try_parse_from(ARGS.into_iter().chain(["--usb-recovery"]))
                .unwrap()
                .usb_recovery
        );
    }

    #[test]
    fn usb_recovery_rejects_competing_i3c_transports() {
        for extra in [
            vec!["--flash-based-boot"],
            vec!["--network-rom", "network.bin"],
        ] {
            let error = EmulatorArgs::try_parse_from(
                ARGS.into_iter().chain(["--usb-recovery"]).chain(extra),
            )
            .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn usbip_export_requires_hardware_recovery_and_free_run() {
        let error =
            EmulatorArgs::try_parse_from(ARGS.into_iter().chain(["--usbip-listen", "127.0.0.1:0"]))
                .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        let error = EmulatorArgs::try_parse_from(ARGS.into_iter().chain([
            "--usb-recovery",
            "--usbip-listen",
            "127.0.0.1:0",
            "--gdb-port",
            "3333",
        ]))
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        let args = EmulatorArgs::try_parse_from(ARGS.into_iter().chain([
            "--usb-recovery",
            "--usbip-listen",
            "127.0.0.1:0",
        ]))
        .unwrap();
        assert_eq!(args.usbip_listen, Some("127.0.0.1:0".parse().unwrap()));
    }
}

pub struct Emulator {
    pub mcu_cpu: Cpu<AutoRootBus>,
    pub caliptra_cpu: Cpu<CaliptraMainRootBus>,
    /// Optional Network Coprocessor CPU for network boot recovery.
    /// This CPU runs the Network ROM firmware which implements DHCP/TFTP clients.
    pub network_cpu: Option<Cpu<NetworkRootBus>>,
    pub bmc: Option<Bmc>,
    pub timer: Timer,
    pub trace_file: Option<File>,
    pub stdin_uart: Option<Arc<Mutex<Option<u8>>>>,
    pub sram_range: Range<u32>,
    #[allow(dead_code)]
    pub clock: Rc<Clock>,
    #[allow(dead_code)]
    pub pic: Rc<Pic>,
    #[allow(dead_code)]
    pub uart_output: Option<Rc<RefCell<Vec<u8>>>>,
    #[allow(dead_code)]
    pub i3c_controller: I3cController,
    #[allow(dead_code)]
    pub doe_mbox_fsm: doe_mbox_fsm::DoeMboxFsm,
    pub i3c_address: Option<u8>,
    pub i3c_controller_join_handle: Option<JoinHandle<()>>,
    // Synchronizes cross-thread timer scheduling (I3C / DOE controller
    // threads) with the CPU step that advances the clock.
    pub step_lock: Arc<Mutex<()>>,
    #[allow(dead_code)]
    pub usb_host_controller: caliptra_mcu_emulator_periph::UsbHostController,
    #[cfg(hw_rev = "latest")]
    pub lpcip_usb_host_controller: caliptra_mcu_emulator_periph::LpcipUsbHostController,
    #[cfg(hw_rev = "latest")]
    pub lpcip_usb_hub_host_controller: caliptra_mcu_emulator_periph::LpcipUsbHubHostController,
    #[cfg(hw_rev = "latest")]
    pub usbip_server: Option<caliptra_mcu_emulator_periph::UsbIpServer>,
    #[cfg(hw_rev = "latest")]
    pub usbip_error: Option<io::Error>,
    /// Caliptra CPU is held until MCU ROM writes CPTRA_BOOT_GO
    pub cptra_boot_go: Rc<Cell<bool>>,
    mci_regs: Rc<RefCell<caliptra_emu_periph::mci::MciRegs>>,
    soc_offset: u32,
    caliptra_firmware: Option<Vec<u8>>,
    test_reset_rx: Option<Receiver<TestResetCmd>>,
    pending_hitless_update: Option<PendingHitlessUpdate>,
    /// Per-instance emulator state. Multi-instance setups each get their
    /// own state so stopping one does not stop the other.
    /// The current thread's thread-local is set to this on construction.
    pub state: Arc<EmulatorState>,
}

impl Emulator {
    /// Create an Emulator from command line arguments without external callbacks
    pub fn from_args(cli: EmulatorArgs, capture_uart_output: bool) -> std::io::Result<Self> {
        Self::from_args_with_callbacks(cli, capture_uart_output, None, None)
    }

    /// Create an Emulator from command line arguments with optional external callbacks
    pub fn from_args_with_callbacks(
        cli: EmulatorArgs,
        capture_uart_output: bool,
        external_read_callback: Option<ExternalReadCallback>,
        external_write_callback: Option<ExternalWriteCallback>,
    ) -> std::io::Result<Self> {
        let revision = caliptra_mcu_hw_revision::HardwareRevision::parse(
            caliptra_mcu_emulator_registers_generated::HARDWARE_REVISION,
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        revision
            .validate_emulator_version(&cli.hw_revision.to_string())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        // Install per-instance state on the calling thread BEFORE any worker
        // thread is spawned below (start_i3c_socket, doe_mbox_fsm.start, etc.
        // all spawn via spawn_with_emulator_state and inherit state from this
        // thread). The same Arc is later handed to Self::new so the emulator
        // step loop writes the same state the workers read.
        let state = EmulatorState::new_arc();
        caliptra_mcu_testing_common::init_emulator_state(state.clone());

        let test_feature = cli.test_feature.as_deref().unwrap_or("");
        let is_flash_based_boot = cli.flash_based_boot
            || test_feature == "test-flash-based-boot"
            || test_feature == "test-firmware-update-flash"
            || test_feature == "test-firmware-update-axi-staging";

        // Configure stub warnings based on CLI flag
        caliptra_mcu_emulator_registers_generated::stub_warnings::set_stub_warnings(
            cli.stub_warnings,
        );

        let args_rom = &cli.rom;
        let args_log_dir = &cli.log_dir.unwrap_or_else(|| PathBuf::from("/tmp"));

        if !Path::new(&args_rom).exists() {
            println!("ROM File {:?} does not exist", args_rom);
            exit(-1);
        }

        let device_lifecycle = DeviceLifecycle::try_from(cli.device_security_state).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Invalid device lifecycle {} (expected 0=Unprovisioned, 1=Manufacturing, 2=Reserved, 3=Production)",
                    cli.device_security_state
                ),
            )
        })?;
        if device_lifecycle == DeviceLifecycle::Reserved2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Reserved device lifecycle value (2) is not supported by the emulator",
            ));
        }

        // Determine lifecycle state from OTP fuses (source of truth) or CLI arg.
        // If OTP file has lifecycle fuses, decode the state from them.
        // Otherwise, generate fuse data from the --device-security-state CLI arg.
        let (lc_state_index, lc_transition_cnt, lifecycle_fuse_data) = if let Some(lc_bytes) = cli
            .otp
            .as_ref()
            .and_then(|p| Otp::read_lifecycle_from_file(p))
        {
            let mem: [u8; caliptra_mcu_otp_lifecycle::LIFECYCLE_MEM_SIZE] =
                lc_bytes.try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "OTP lifecycle partition has wrong size",
                    )
                })?;
            let (state, count) =
                caliptra_mcu_otp_lifecycle::lc_decode_memory(&mem).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Failed to decode lifecycle from OTP fuses: {e}"),
                    )
                })?;
            (state as u32, count as u32, None)
        } else {
            // No existing fuses — generate from CLI arg.
            let (idx, cnt) = match device_lifecycle {
                DeviceLifecycle::Unprovisioned => (1u8, 1u8), // TestUnlocked0
                DeviceLifecycle::Manufacturing => (16u8, 1u8), // Dev
                DeviceLifecycle::Production => (17u8, 1u8),   // Prod
                _ => (17u8, 1u8),
            };
            let fuse_data =
                caliptra_mcu_otp_lifecycle::lc_generate_memory(idx, cnt).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Failed to generate lifecycle fuses: {e}"),
                    )
                })?;
            (idx as u32, cnt as u32, Some(fuse_data.to_vec()))
        };

        // Map LC state index to Caliptra device lifecycle string per the HW spec.
        let device_lifecycle_str: Option<String> =
            Some(lc_state_to_device_lifecycle_str(lc_state_index).into());

        let req_idevid_csr: Option<bool> = if lc_state_index == 16 {
            // Dev state → manufacturing
            Some(true)
        } else {
            None
        };

        #[cfg(hw_rev = "latest")]
        let usb_recovery = cli.usb_recovery;
        #[cfg(not(hw_rev = "latest"))]
        let usb_recovery = false;
        let use_mcu_recovery_interface = is_flash_based_boot || usb_recovery;

        let (mut caliptra_cpu, soc_to_caliptra, _, ext_mci) = start_caliptra(StartCaliptraArgs {
            rom: BytesOrPath::Path(cli.caliptra_rom),
            device_lifecycle: device_lifecycle_str,
            req_idevid_csr,
            use_mcu_recovery_interface,
            extra_soc_bus: None,
            ocp_lock_en: cli.ocp_lock,
            debug_intent: true, // Emulator app defaults to debug intent enabled
            prod_dbg_unlock_keypairs: vec![],
            cptra_obf_key: DEFAULT_CPTRA_OBF_KEY,
            tb_services_cb: None,
        })
        .expect("Failed to start Caliptra CPU");

        let rom_buffer = read_binary(args_rom, 0)?;
        if rom_buffer.len() > ROM_SIZE as usize {
            println!("ROM File Size must not exceed {} bytes", ROM_SIZE);
            exit(-1);
        }
        println!(
            "Loaded ROM File {:?} of size {}",
            args_rom,
            rom_buffer.len(),
        );

        let mcu_firmware = read_binary(&cli.firmware, 0x4000_0000)?;

        let clock = Rc::new(Clock::new());

        let uart_output = if capture_uart_output {
            Some(Rc::new(RefCell::new(Vec::new())))
        } else {
            None
        };

        let stdin_uart = if cli.stdin_uart && std::io::stdin().is_terminal() {
            Some(Arc::new(Mutex::new(None)))
        } else {
            None
        };
        let pic = Rc::new(Pic::new());

        let mut mcu_root_bus_offsets = McuRootBusOffsets::default();
        let mut auto_root_bus_offsets = AutoRootBusOffsets::default();

        // Apply all the CLI offset overrides
        if let Some(rom_offset) = cli.rom_offset {
            mcu_root_bus_offsets.rom_offset = rom_offset;
        }
        if let Some(rom_size) = cli.rom_size {
            mcu_root_bus_offsets.rom_size = rom_size;
        }
        if let Some(sram_offset) = cli.sram_offset {
            mcu_root_bus_offsets.ram_offset = sram_offset;
        }
        if let Some(uart_offset) = cli.uart_offset {
            mcu_root_bus_offsets.uart_offset = uart_offset;
        }
        if let Some(uart_size) = cli.uart_size {
            mcu_root_bus_offsets.uart_size = uart_size;
        }
        if let Some(ctrl_offset) = cli.ctrl_offset {
            mcu_root_bus_offsets.ctrl_offset = ctrl_offset;
        }
        if let Some(ctrl_size) = cli.ctrl_size {
            mcu_root_bus_offsets.ctrl_size = ctrl_size;
        }
        if let Some(pic_offset) = cli.pic_offset {
            mcu_root_bus_offsets.pic_offset = pic_offset;
            auto_root_bus_offsets.el2_pic_offset = pic_offset;
        }
        if let Some(external_test_sram_offset) = cli.external_test_sram_offset {
            mcu_root_bus_offsets.external_test_sram_offset = external_test_sram_offset;
        }
        if let Some(external_test_sram_size) = cli.external_test_sram_size {
            mcu_root_bus_offsets.external_test_sram_size = external_test_sram_size;
        }
        if let Some(sram_size) = cli.sram_size {
            mcu_root_bus_offsets.ram_size = sram_size;
        }
        if let Some(dccm_offset) = cli.dccm_offset {
            mcu_root_bus_offsets.rom_dedicated_ram_offset = dccm_offset;
        }
        if let Some(dccm_size) = cli.dccm_size {
            mcu_root_bus_offsets.rom_dedicated_ram_size = dccm_size;
        }
        if let Some(i3c_offset) = cli.i3c_offset {
            auto_root_bus_offsets.i3c_offset = i3c_offset;
        }
        if let Some(i3c_size) = cli.i3c_size {
            auto_root_bus_offsets.i3c_size = i3c_size;
        }
        if let Some(primary_flash_offset) = cli.primary_flash_offset {
            auto_root_bus_offsets.primary_flash_offset = primary_flash_offset;
        }
        if let Some(primary_flash_size) = cli.primary_flash_size {
            auto_root_bus_offsets.primary_flash_size = primary_flash_size;
        }
        if let Some(secondary_flash_offset) = cli.secondary_flash_offset {
            auto_root_bus_offsets.secondary_flash_offset = secondary_flash_offset;
        }
        if let Some(secondary_flash_size) = cli.secondary_flash_size {
            auto_root_bus_offsets.secondary_flash_size = secondary_flash_size;
        }
        if let Some(mci_offset) = cli.mci_offset {
            auto_root_bus_offsets.mci_offset = mci_offset;
        }
        if let Some(mci_size) = cli.mci_size {
            auto_root_bus_offsets.mci_size = mci_size;
        }
        if let Some(mbox_offset) = cli.mbox_offset {
            auto_root_bus_offsets.mbox_offset = mbox_offset;
        }
        if let Some(mbox_size) = cli.mbox_size {
            auto_root_bus_offsets.mbox_size = mbox_size;
        }
        if let Some(soc_offset) = cli.soc_offset {
            auto_root_bus_offsets.soc_offset = soc_offset;
        }
        if let Some(soc_size) = cli.soc_size {
            auto_root_bus_offsets.soc_size = soc_size;
        }
        if let Some(otp_offset) = cli.otp_offset {
            auto_root_bus_offsets.otp_offset = otp_offset;
        }
        if let Some(otp_size) = cli.otp_size {
            auto_root_bus_offsets.otp_size = otp_size;
        }
        if let Some(lc_offset) = cli.lc_offset {
            auto_root_bus_offsets.lc_offset = lc_offset;
        }
        if let Some(lc_size) = cli.lc_size {
            auto_root_bus_offsets.lc_size = lc_size;
        }

        let mut straps = caliptra_mcu_config_emulator::EMULATOR_MCU_STRAPS;
        if cli.active_i3c1 {
            straps.active_i3c = 1;
        }

        let bus_args = McuRootBusArgs {
            offsets: mcu_root_bus_offsets.clone(),
            rom: rom_buffer,
            log_dir: args_log_dir.clone(),
            uart_output: uart_output.clone(),
            uart_rx: stdin_uart.clone(),
            pic: pic.clone(),
            clock: clock.clone(),
            allow_sideloaded_rom: cli.allow_sideloaded_rom,
            straps,
        };
        let root_bus = McuRootBus::new(bus_args).unwrap();

        // Set test_mcu_mbox_driver if requested
        if test_feature == "test-mcu-mbox-driver" {
            root_bus
                .mcu_mailbox0
                .regs
                .lock()
                .unwrap()
                .test_mcu_mbox_driver = true;
            root_bus
                .mcu_mailbox1
                .regs
                .lock()
                .unwrap()
                .test_mcu_mbox_driver = true;
        }

        // Create external communication bus
        let mut caliptra_to_ext = CaliptraToExtBus::new();

        // Set external callbacks if provided
        if let Some(read_callback) = external_read_callback {
            caliptra_to_ext.set_read_callback(read_callback);
        }
        if let Some(write_callback) = external_write_callback {
            caliptra_to_ext.set_write_callback(write_callback);
        }

        let dma_ram = root_bus.ram.clone();
        let dma_rom_sram = root_bus.rom_sram.clone();

        let i3c_irq = pic.register_irq(McuRootBus::I3C_IRQ);

        println!("Starting I3C Socket, port {}", cli.i3c_port.unwrap_or(0));

        let mut i3c_controller = if let Some(i3c_port) = cli.i3c_port {
            let (rx, tx) = start_i3c_socket(i3c_port);
            I3cController::new(rx, tx)
        } else {
            I3cController::default()
        };

        let step_lock = Arc::new(Mutex::new(()));

        let i3c = I3c::new(
            &clock.clone(),
            &mut i3c_controller,
            i3c_irq,
            cli.hw_revision.clone(),
            step_lock.clone(),
        );

        let i3c_dynamic_address = i3c.get_dynamic_address().unwrap();

        let doe_event_irq = pic.register_irq(McuRootBus::DOE_MBOX_EVENT_IRQ);
        let doe_mbox_periph = DoeMboxPeriph::default();

        let mut doe_mbox_fsm = doe_mbox_fsm::DoeMboxFsm::new(doe_mbox_periph.clone());

        let doe_mbox = DummyDoeMbox::new(
            &clock.clone(),
            doe_event_irq,
            doe_mbox_periph,
            step_lock.clone(),
        );

        println!("Starting DOE mailbox transport thread");

        let mut i3c_controller_join_handle = None;
        let mut test_reset_rx = None;

        // Feature flag based test setup
        if test_feature == "test-doe-transport-loopback" {
            let (test_rx, test_tx) = doe_mbox_fsm.start();
            println!("Starting DOE transport loopback test thread");
            let tests = tests::doe_transport_loopback::generate_tests();
            doe_mbox_fsm::run_doe_transport_tests(test_tx, test_rx, tests);
        }
        if test_feature == "test-doe-discovery" {
            let (test_rx, test_tx) = doe_mbox_fsm.start();
            println!("Starting DOE discovery test thread");
            let tests = tests::doe_discovery::DoeDiscoveryTest::generate_tests();
            doe_mbox_fsm::run_doe_transport_tests(test_tx, test_rx, tests);
        }
        if test_feature == "test-doe-user-loopback" {
            let (test_rx, test_tx) = doe_mbox_fsm.start();
            println!("Starting DOE user loopback test thread");
            let tests = tests::doe_user_loopback::generate_tests();
            doe_mbox_fsm::run_doe_transport_tests(test_tx, test_rx, tests);
        }
        if test_feature == "test-spdm-session-retention" {
            let (test_rx, test_tx) = doe_mbox_fsm.start();
            let (reset_tx, reset_rx) = std::sync::mpsc::channel::<TestResetCmd>();
            test_reset_rx = Some(reset_rx);
            println!("Starting DOE SPDM session retention test thread");
            tests::doe_spdm_session_retention::run_test(test_tx, test_rx, reset_tx);
        }
        if test_feature == "test-mctp-ctrl-cmds" {
            i3c_controller_join_handle = Some(i3c_controller.start());
            println!(
                "Starting test-mctp-ctrl-cmds test thread for testing target {:?}",
                i3c.get_dynamic_address().unwrap()
            );

            let tests = tests::mctp_ctrl_cmd::MCTPCtrlCmdTests::generate_tests();
            i3c_socket::run_tests(
                cli.i3c_port.unwrap(),
                i3c.get_dynamic_address().unwrap(),
                tests,
                None,
            );
        }
        if test_feature == "test-mctp-user-loopback" {
            i3c_controller_join_handle = Some(i3c_controller.start());
            println!(
                "Starting loopback test thread for testing target {:?}",
                i3c.get_dynamic_address().unwrap()
            );

            let spdm_loopback_tests = tests::mctp_user_loopback::MctpUserAppTests::generate_tests(
                caliptra_mcu_testing_common::mctp_util::base_protocol::MctpMsgType::Caliptra as u8,
            );

            i3c_socket::run_tests(
                cli.i3c_port.unwrap(),
                i3c.get_dynamic_address().unwrap(),
                spdm_loopback_tests,
                None,
            );
        }
        if test_feature.starts_with("test-mctp-spdm-attestation") {
            i3c_controller_join_handle = Some(i3c_controller.start());
            println!(
                "Starting external MCTP SPDM attestation test transport for target {:?}",
                i3c.get_dynamic_address().unwrap()
            );
        }
        if test_feature == "test-doe-spdm-responder-conformance" {
            if std::env::var("SPDM_VALIDATOR_DIR").is_err() {
                println!("SPDM_VALIDATOR_DIR environment variable is not set. Skipping test");
                exit(0);
            }
            let (test_rx, test_tx) = doe_mbox_fsm.start();
            caliptra_mcu_testing_common::spdm_responder_validator::doe::run_doe_spdm_conformance_test(
                test_tx,
                test_rx,
                SpdmTestType::SpdmResponderConformance,
                std::time::Duration::from_secs(9000), // timeout in seconds
            );
        }
        if test_feature == "test-doe-spdm-tdisp-ide-validator" {
            if std::env::var("SPDM_VALIDATOR_DIR").is_err() {
                println!("SPDM_VALIDATOR_DIR environment variable is not set. Skipping test");
                exit(0);
            }
            let (test_rx, test_tx) = doe_mbox_fsm.start();
            caliptra_mcu_testing_common::spdm_responder_validator::doe::run_doe_spdm_conformance_test(
                test_tx,
                test_rx,
                SpdmTestType::SpdmTeeIoValidator,
                std::time::Duration::from_secs(9000), // timeout in seconds
            );
        }

        if test_feature == "test-pldm-request-response"
            || test_feature == "test-pldm-discovery"
            || test_feature == "test-pldm-fw-update"
        {
            i3c_controller_join_handle = Some(i3c_controller.start());
            let pldm_transport =
                MctpTransport::new(cli.i3c_port.unwrap(), i3c.get_dynamic_address().unwrap());
            let pldm_socket = pldm_transport
                .create_socket(EndpointId(0), EndpointId(1))
                .unwrap();
            PldmRequestResponseTest::run(pldm_socket, test_feature.to_string());
        }

        let create_flash_controller =
            |default_path: &str, error_irq: u8, event_irq: u8, initial_content: Option<&[u8]>| {
                // Use a temporary file for flash storage if we're running a test
                let is_test = test_feature == "test-flash-ctrl-init"
                    || test_feature == "test-flash-ctrl-read-write-page"
                    || test_feature == "test-flash-ctrl-erase-page"
                    || test_feature == "test-flash-storage-read-write"
                    || test_feature == "test-flash-storage-erase"
                    || test_feature == "test-flash-usermode"
                    || test_feature == "test-mcu-rom-flash-access"
                    || test_feature == "test-log-flash-usermode";

                let flash_file = if is_test {
                    Some(
                        tempfile::NamedTempFile::new()
                            .unwrap()
                            .into_temp_path()
                            .to_path_buf(),
                    )
                } else {
                    Some(
                        cli.flash_storage_dir
                            .as_deref()
                            .unwrap_or_else(|| std::path::Path::new("."))
                            .join(default_path),
                    )
                };

                DummyFlashCtrl::new(
                    &clock.clone(),
                    flash_file,
                    pic.register_irq(error_irq),
                    pic.register_irq(event_irq),
                    initial_content,
                )
                .unwrap()
            };

        let primary_flash_initial_content =
            if let Some(flash_image_path) = cli.primary_flash_image.as_ref() {
                println!("Loading flash image from {}", flash_image_path.display());
                const FLASH_SIZE: usize =
                    DummyFlashCtrl::PAGE_SIZE * DummyFlashCtrl::MAX_PAGES as usize;
                let mut flash_image = vec![0; FLASH_SIZE];
                let mut file = File::open(flash_image_path)?;
                let bytes_read = file.read(&mut flash_image)?;
                if bytes_read > FLASH_SIZE {
                    println!("Flash image size exceeds {} bytes", FLASH_SIZE);
                    exit(-1);
                }

                Some(flash_image[..bytes_read].to_vec())
            } else {
                None
            };

        let primary_flash_controller = create_flash_controller(
            "primary_flash",
            McuRootBus::PRIMARY_FLASH_CTRL_ERROR_IRQ,
            McuRootBus::PRIMARY_FLASH_CTRL_EVENT_IRQ,
            primary_flash_initial_content.as_deref(),
        );

        let secondary_flash_initial_content =
            if let Some(flash_image_path) = cli.secondary_flash_image.as_ref() {
                const FLASH_SIZE: usize =
                    DummyFlashCtrl::PAGE_SIZE * DummyFlashCtrl::MAX_PAGES as usize;
                let mut flash_image = vec![0; FLASH_SIZE];
                let mut file = File::open(flash_image_path)?;
                let bytes_read = file.read(&mut flash_image)?;
                if bytes_read > FLASH_SIZE {
                    println!("Flash image size exceeds {} bytes", FLASH_SIZE);
                    exit(-1);
                }

                Some(flash_image[..bytes_read].to_vec())
            } else {
                None
            };

        let secondary_flash_controller = create_flash_controller(
            "secondary_flash",
            McuRootBus::SECONDARY_FLASH_CTRL_ERROR_IRQ,
            McuRootBus::SECONDARY_FLASH_CTRL_EVENT_IRQ,
            secondary_flash_initial_content.as_deref(),
        );

        let mut dma_ctrl = caliptra_mcu_emulator_periph::AxiCDMA::new(
            &clock.clone(),
            pic.register_irq(McuRootBus::DMA_ERROR_IRQ),
            pic.register_irq(McuRootBus::DMA_EVENT_IRQ),
            Some(root_bus.external_test_sram.clone()),
            Some(root_bus.mcu_mailbox0.clone()),
            Some(root_bus.mcu_mailbox1.clone()),
        )
        .unwrap();

        caliptra_mcu_emulator_periph::AxiCDMA::set_dma_ram(&mut dma_ctrl, dma_ram.clone());
        let mci_irq = root_bus.mci_irq.clone();

        let mcu_mailbox0 = root_bus.mcu_mailbox0.clone();
        let mcu_mailbox1 = root_bus.mcu_mailbox1.clone();

        let delegates: Vec<Box<dyn Bus>> = vec![
            Box::new(root_bus),
            Box::new(soc_to_caliptra),
            Box::new(caliptra_to_ext),
        ];

        let vendor_pk_hash = cli.vendor_pk_hash.map(|hash| {
            let v = hex::decode(hash).unwrap();
            v.try_into().unwrap()
        });
        let owner_pk_hash = cli.owner_pk_hash.map(|hash| {
            let v = hex::decode(hash).unwrap();
            v.try_into().unwrap()
        });
        let fuse_vendor_hashes_prod_partition = cli
            .fuse_vendor_hashes_prod_partition
            .map(|fuse| hex::decode(fuse).expect("Invalid hex in vendor_hashes_prod_partition"));
        let fuse_vendor_test_partition = cli
            .fuse_vendor_test_partition
            .map(|fuse| hex::decode(fuse).expect("Invalid hex in vendor_test_partition"));

        // Map DeviceLifecycle to LC state index per the Caliptra SS HW spec
        // (caliptra-ss docs/CaliptraSSHardwareSpecification.md, LCC state table).
        // The lifecycle state was already resolved above from fuses or CLI arg.
        let lc = LcCtrl::with_state(lc_state_index, lc_transition_cnt);

        let fuse_mcu_runtime_svn = cli
            .fuse_mcu_runtime_svn
            .map(|v| {
                if v > 128 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("MCU runtime SVN fuse {} exceeds maximum 128", v),
                    ))
                } else {
                    Ok(v as u8)
                }
            })
            .transpose()?;

        let otp = Otp::new(
            &clock.clone(),
            OtpArgs {
                file_name: cli.otp,
                owner_pk_hash,
                vendor_pk_hash,
                vendor_pqc_type: Some(cli.vendor_pqc_type),
                soc_manifest_svn: cli.fuse_soc_manifest_svn.map(|v| v as u8),
                mcu_runtime_svn: fuse_mcu_runtime_svn,
                soc_manifest_max_svn: cli.fuse_soc_manifest_max_svn.map(|v| v as u8),
                vendor_hashes_prod_partition: fuse_vendor_hashes_prod_partition,
                vendor_test_partition: fuse_vendor_test_partition,
                idevid_manufacturer_serial_number: Some(
                    caliptra_mcu_config_emulator::EMULATOR_UEID_SERIAL_NUMBER,
                ),
                lifecycle_state: lifecycle_fuse_data,
                ..Default::default()
            },
        )?;

        // Share OTP partition data with the LC controller for transitions.
        let mut lc = lc;
        lc.set_otp_partitions(otp.partitions_ref());

        let ext_mcu_mailbox0 =
            mcu_mailbox0.as_external(MciMailboxRequester::SocAgent(DEFAULT_MCU_MBOX_AXI_PAUSER));
        let soc_ifc = unsafe {
            caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
                cli.soc_offset.unwrap_or(0x3003_0000) as *mut u32,
                BusMmio::new(
                    caliptra_cpu
                        .bus
                        .soc_to_caliptra_bus(MailboxRequester::Caliptra),
                ),
            )
        };

        let cptra_boot_go = Rc::new(Cell::new(false));

        let mci_regs = ext_mci.regs.clone();
        let mci = Mci::new(
            &clock.clone(),
            ext_mci,
            mci_irq,
            Some(mcu_mailbox0),
            Some(mcu_mailbox1),
            Some(soc_ifc),
            [0, 0],
            false,
            cptra_boot_go.clone(),
        );

        let usb_irq = pic.register_irq(McuRootBus::USB_IRQ);
        let usb_periph = caliptra_mcu_emulator_periph::UsbDevPeriph::new_with_irq(usb_irq);
        let usb_host_controller = usb_periph.host_controller();
        #[cfg(hw_rev = "latest")]
        let usb_combo = caliptra_mcu_emulator_periph::UsbCombo::new_with_irq(
            &clock,
            pic.register_irq(McuRootBus::USB_IRQ),
            usb_host_controller.clone(),
        );
        #[cfg(hw_rev = "latest")]
        let lpcip_usb_host_controller = usb_combo.host_controller();
        #[cfg(hw_rev = "latest")]
        let usb_dev0_memory = usb_combo.device0_memory();
        #[cfg(hw_rev = "latest")]
        let usb_dev1 = usb_combo.device1();
        #[cfg(hw_rev = "latest")]
        let usb_dev1_memory = usb_combo.device1_memory();
        #[cfg(hw_rev = "latest")]
        let lpcip_usb_hub_host_controller = usb_combo.hub_host_controller();

        let mut auto_root_bus = AutoRootBus::new(
            delegates,
            Some(auto_root_bus_offsets),
            Some(Box::new(usb_periph)),
            #[cfg(hw_rev = "latest")]
            Some(Box::new(usb_combo)),
            #[cfg(hw_rev = "latest")]
            Some(Box::new(usb_dev1)),
            Some(Box::new(i3c)),
            Some(Box::new(caliptra_mcu_emulator_periph::StubI3c1::new())),
            Some(Box::new(primary_flash_controller)),
            Some(Box::new(secondary_flash_controller)),
            None,
            Some(Box::new(mci)),
            Some(Box::new(doe_mbox)),
            #[cfg(hw_rev = "latest")]
            Some(Box::new(usb_dev0_memory)),
            #[cfg(hw_rev = "latest")]
            Some(Box::new(usb_dev1_memory)),
            None,
            Some(Box::new(otp)),
            Some(Box::new(lc)),
            None,
            None,
            None,
            Some(Box::new(dma_ctrl)),
        );

        // Set the DMA RAM for Primary Flash Controller
        auto_root_bus
            .primary_flash_periph
            .as_mut()
            .unwrap()
            .periph
            .set_dma_ram(dma_ram.clone());

        // Set DMA RAM for ROM access to Primary Flash Controller
        auto_root_bus
            .primary_flash_periph
            .as_mut()
            .unwrap()
            .periph
            .set_dma_rom_sram(dma_rom_sram.clone());

        // Set the DMA RAM for Secondary Flash Controller
        auto_root_bus
            .secondary_flash_periph
            .as_mut()
            .unwrap()
            .periph
            .set_dma_ram(dma_ram);

        // Set the DMA RAM for ROM access to Secondary Flash Controller
        auto_root_bus
            .secondary_flash_periph
            .as_mut()
            .unwrap()
            .periph
            .set_dma_rom_sram(dma_rom_sram.clone());

        let mut cpu_args = DEFAULT_CPU_ARGS;
        // Ensure CPU reset vector tracks the configured ROM base so resets return to ROM entry
        cpu_args.org.reset_vector = mcu_root_bus_offsets.rom_offset;
        cpu_args.org.rom = mcu_root_bus_offsets.rom_offset;

        let mut cpu = Cpu::new(
            auto_root_bus,
            clock.clone(),
            pic.clone(),
            cpu_args,
            Rc::new(Cell::new(0)),
        );
        cpu.write_pc(mcu_root_bus_offsets.rom_offset);
        cpu.register_events();

        // Create the Network Coprocessor CPU if network_rom is provided
        let network_cpu = if let Some(ref network_rom_path) = cli.network_rom {
            if !Path::new(network_rom_path).exists() {
                println!("Network ROM File {:?} does not exist", network_rom_path);
                exit(-1);
            }

            let network_rom_buffer = read_binary(network_rom_path, 0)?;
            if network_rom_buffer.len() > caliptra_mcu_emulator_consts::NETWORK_ROM_SIZE as usize {
                println!(
                    "Network ROM File Size must not exceed {} bytes",
                    caliptra_mcu_emulator_consts::NETWORK_ROM_SIZE
                );
                exit(-1);
            }
            println!(
                "Loaded Network ROM File {:?} of size {}",
                network_rom_path,
                network_rom_buffer.len(),
            );

            let network_pic = Rc::new(Pic::new());
            let network_bus_args = NetworkRootBusArgs {
                offsets: NetworkRootBusOffsets::default(),
                rom: network_rom_buffer,
                log_dir: args_log_dir.clone(),
                uart_output: None, // Network Coprocessor has separate UART output
                uart_rx: None,
                tap_device: None,
                pic: network_pic.clone(),
                clock: clock.clone(),
                network_mbox: None,
            };
            let network_root_bus = NetworkRootBus::new(network_bus_args).unwrap();

            let network_cpu_args = NETWORK_CPU_ARGS;
            let mut network_cpu = Cpu::new(
                network_root_bus,
                clock.clone(),
                network_pic.clone(),
                network_cpu_args,
                Rc::new(Cell::new(0)),
            );
            network_cpu.write_pc(caliptra_mcu_emulator_consts::NETWORK_ROM_ORG);
            network_cpu.register_events();

            println!("Network Coprocessor CPU initialized");
            Some(network_cpu)
        } else {
            None
        };

        let mut bmc;
        if usb_recovery {
            bmc = None;
            #[cfg(hw_rev = "latest")]
            {
                let (caliptra_event_sender, caliptra_event_receiver) =
                    caliptra_cpu.register_events();
                let (mcu_event_sender, mcu_event_receiver) = cpu.register_events();
                cpu.bus
                    .usb_combo_periph
                    .as_mut()
                    .unwrap()
                    .periph
                    .register_event_channels(
                        caliptra_event_sender,
                        caliptra_event_receiver,
                        mcu_event_sender,
                        mcu_event_receiver,
                    );
            }
        } else if is_flash_based_boot {
            println!("Emulator is using MCU recovery interface");
            bmc = None;
            let (caliptra_event_sender, caliptra_event_receiver) = caliptra_cpu.register_events();
            let (mcu_event_sender, mcu_event_receiver) = cpu.register_events();
            cpu.bus
                .i3c_periph
                .as_mut()
                .unwrap()
                .periph
                .register_event_channels(
                    caliptra_event_sender,
                    caliptra_event_receiver,
                    mcu_event_sender,
                    mcu_event_receiver,
                );
        } else {
            let (caliptra_event_sender, caliptra_event_receiver) = caliptra_cpu.register_events();
            let (mcu_event_sender, mcu_event_reciever) = cpu.register_events();
            // prepare the BMC recovery interface emulator
            bmc = Some(Bmc::new(
                caliptra_event_sender,
                caliptra_event_receiver,
                mcu_event_sender,
                mcu_event_reciever,
            ));

            // load the firmware images and SoC manifest into the recovery interface emulator
            let caliptra_firmware = read_binary(&cli.caliptra_firmware, RAM_ORG).unwrap();
            let soc_manifest = read_binary(&cli.soc_manifest, 0).unwrap();
            let bmc = bmc.as_mut().unwrap();
            bmc.push_recovery_image(caliptra_firmware);
            bmc.push_recovery_image(soc_manifest);
            bmc.push_recovery_image(mcu_firmware);
            println!("Active mode enabled with 3 recovery images");
        }

        if test_feature == "test-mcu-mbox-soc-requester-loopback"
            || test_feature == "test-mcu-mbox-usermode"
            || test_feature == "test-mcu-mbox-cmds"
        {
            use caliptra_mcu_emulator_mcu_mbox::mcu_mailbox_transport::McuMailboxTransport;
            let transport = McuMailboxTransport::new(ext_mcu_mailbox0.clone(), step_lock.clone());
            let test = crate::tests::emulator_mcu_mailbox_test::RequestResponseTest::new(transport);
            test.run(test_feature.to_string());
        }

        if test_feature == "test-caliptra-util-host-validator" {
            use caliptra_mcu_emulator_mcu_mbox::mcu_mailbox_transport::McuMailboxTransport;
            let transport = McuMailboxTransport::new(ext_mcu_mailbox0.clone(), step_lock.clone());
            crate::tests::caliptra_util_host_validator::run_mbox_responder(transport);
            crate::tests::caliptra_util_host_validator::run_caliptra_util_host_validator();
        }

        if let Some(pldm_fw_pkg_path) = cli.streaming_boot.as_ref() {
            let _ = simple_logger::SimpleLogger::new()
                .with_level(log::LevelFilter::Info)
                .init();
            println!(
                "Starting streaming boot using PLDM package {}",
                pldm_fw_pkg_path.display()
            );

            // Parse PLDM Firmware Package
            let pldm_fw_pkg = FirmwareManifest::decode_firmware_package(
                &pldm_fw_pkg_path.to_str().unwrap().to_string(),
                None,
            );
            if pldm_fw_pkg.is_err() {
                println!("Failed to parse PLDM firmware package");
                exit(-1);
            }

            // Start the PLDM Daemon
            i3c_controller_join_handle = Some(i3c_controller.start());
            let pldm_transport = MctpTransport::new(cli.i3c_port.unwrap(), i3c_dynamic_address);
            let ua_eid = if test_feature == "test-pldm-streaming-boot" {
                STREAMING_BOOT_UA_EID
            } else {
                LOCAL_TEST_ENDPOINT_EID
            };
            let pldm_socket = pldm_transport
                .create_socket(EndpointId(ua_eid), EndpointId(0))
                .unwrap();
            if test_feature == "test-pldm-streaming-boot" {
                // If we are running the PLDM daemon from an integration test,
                // we need to set the update state machine to exit on error
                let _ = PldmDaemon::run(
                    pldm_socket,
                    caliptra_mcu_pldm_ua::daemon::Options {
                        caliptra_mcu_pldm_fw_pkg: Some(pldm_fw_pkg.unwrap()),
                        discovery_sm_actions: caliptra_mcu_pldm_ua::discovery_sm::DefaultActions {},
                        update_sm_actions:
                            caliptra_mcu_pldm_ua::update_sm::DefaultActionsExitOnError {},
                        fd_tid: 0x01,
                        rerun_count: 0,
                    },
                );
            } else if test_feature == "test-firmware-update-reject" {
                let pldm_fw_pkg = pldm_fw_pkg.unwrap();
                PldmDaemon::run(
                    pldm_socket,
                    caliptra_mcu_pldm_ua::daemon::Options {
                        caliptra_mcu_pldm_fw_pkg: Some(pldm_fw_pkg),
                        discovery_sm_actions: caliptra_mcu_pldm_ua::discovery_sm::DefaultActions {},
                        update_sm_actions: caliptra_mcu_pldm_ua::update_sm::ExitOnRejectActions {},
                        fd_tid: 0x01,
                        rerun_count: 0,
                    },
                )
                .unwrap();
            } else if test_feature == "test-streaming-boot-flash-write-back" {
                // Single daemon with two update cycles:
                // first for streaming boot, then for firmware update write-back
                let pldm_fw_pkg = pldm_fw_pkg.unwrap();
                PldmDaemon::run(
                    pldm_socket,
                    caliptra_mcu_pldm_ua::daemon::Options {
                        caliptra_mcu_pldm_fw_pkg: Some(pldm_fw_pkg),
                        discovery_sm_actions: caliptra_mcu_pldm_ua::discovery_sm::DefaultActions {},
                        update_sm_actions: caliptra_mcu_pldm_ua::update_sm::DefaultActions {},
                        fd_tid: 0x01,
                        rerun_count: 1,
                    },
                )
                .unwrap();
            } else {
                let _ = PldmDaemon::run(
                    pldm_socket,
                    caliptra_mcu_pldm_ua::daemon::Options {
                        caliptra_mcu_pldm_fw_pkg: Some(pldm_fw_pkg.unwrap()),
                        discovery_sm_actions: caliptra_mcu_pldm_ua::discovery_sm::DefaultActions {},
                        update_sm_actions: caliptra_mcu_pldm_ua::update_sm::DefaultActions {},
                        fd_tid: 0x01,
                        rerun_count: 0,
                    },
                );
            };
        }

        let instr_trace = if cli.trace_instr {
            Some(args_log_dir.join("caliptra_instr_trace.txt"))
        } else {
            None
        };

        let sram_range = mcu_root_bus_offsets.ram_offset
            ..mcu_root_bus_offsets.ram_offset + mcu_root_bus_offsets.ram_size;

        // Create the emulator instance with the same per-instance state
        // we installed on this thread at the top of from_args_with_callbacks.
        #[allow(unused_mut)]
        let mut emulator = Self::new(
            cpu,
            caliptra_cpu,
            network_cpu,
            instr_trace,
            stdin_uart,
            bmc,
            sram_range,
            clock,
            pic,
            uart_output,
            i3c_controller,
            doe_mbox_fsm,
            Some(i3c_dynamic_address.into()),
            i3c_controller_join_handle,
            step_lock,
            usb_host_controller,
            #[cfg(hw_rev = "latest")]
            lpcip_usb_host_controller,
            #[cfg(hw_rev = "latest")]
            lpcip_usb_hub_host_controller,
            cptra_boot_go,
            mci_regs,
            state,
        );
        emulator.soc_offset = cli.soc_offset.unwrap_or(0x3003_0000);
        if test_reset_rx.is_some() {
            emulator.caliptra_firmware = Some(read_binary(&cli.caliptra_firmware, RAM_ORG)?);
        }
        emulator.test_reset_rx = test_reset_rx;
        #[cfg(hw_rev = "latest")]
        if let Some(address) = cli.usbip_listen {
            let server = caliptra_mcu_emulator_periph::UsbIpServer::bind(
                address,
                emulator.lpcip_usb_host_controller.clone(),
            )?;
            println!("USB/IP Device 0 listening at {}", server.local_addr()?);
            emulator.usbip_server = Some(server);
        }
        Ok(emulator)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mcu_cpu: Cpu<AutoRootBus>,
        caliptra_cpu: Cpu<CaliptraMainRootBus>,
        network_cpu: Option<Cpu<NetworkRootBus>>,
        trace_path: Option<PathBuf>,
        stdin_uart: Option<Arc<Mutex<Option<u8>>>>,
        bmc: Option<Bmc>,
        sram_range: Range<u32>,
        clock: Rc<Clock>,
        pic: Rc<Pic>,
        uart_output: Option<Rc<RefCell<Vec<u8>>>>,
        i3c_controller: I3cController,
        doe_mbox_fsm: doe_mbox_fsm::DoeMboxFsm,
        i3c_address: Option<u8>,
        i3c_controller_join_handle: Option<JoinHandle<()>>,
        step_lock: Arc<Mutex<()>>,
        usb_host_controller: caliptra_mcu_emulator_periph::UsbHostController,
        #[cfg(hw_rev = "latest")]
        lpcip_usb_host_controller: caliptra_mcu_emulator_periph::LpcipUsbHostController,
        #[cfg(hw_rev = "latest")]
        lpcip_usb_hub_host_controller: caliptra_mcu_emulator_periph::LpcipUsbHubHostController,
        cptra_boot_go: Rc<Cell<bool>>,
        mci_regs: Rc<RefCell<caliptra_emu_periph::mci::MciRegs>>,
        state: Arc<EmulatorState>,
    ) -> Self {
        // Note: the caller (from_args_with_callbacks, or a C-binding
        // consumer constructing an Emulator directly) is responsible for
        // having called init_emulator_state(state.clone()) on this thread
        // before any worker thread is spawned. Re-initing here would be a
        // no-op for from_args_with_callbacks and a footgun for direct
        // constructors that pre-spawn workers.

        // read from the console in a separate thread to prevent blocking
        let stdin_uart_clone = stdin_uart.clone();
        caliptra_mcu_testing_common::spawn_with_emulator_state(move || {
            read_console(stdin_uart_clone)
        });

        let timer = Timer::new(&mcu_cpu.clock.clone());
        let trace_file = trace_path.map(|path| File::create(path).unwrap());

        Self {
            mcu_cpu,
            caliptra_cpu,
            network_cpu,
            bmc,
            timer,
            trace_file,
            stdin_uart,
            sram_range,
            clock,
            pic,
            uart_output,
            i3c_controller,
            doe_mbox_fsm,
            i3c_address,
            i3c_controller_join_handle,
            step_lock,
            usb_host_controller,
            #[cfg(hw_rev = "latest")]
            lpcip_usb_host_controller,
            #[cfg(hw_rev = "latest")]
            lpcip_usb_hub_host_controller,
            #[cfg(hw_rev = "latest")]
            usbip_server: None,
            #[cfg(hw_rev = "latest")]
            usbip_error: None,
            cptra_boot_go,
            mci_regs,
            soc_offset: 0x3003_0000,
            caliptra_firmware: None,
            test_reset_rx: None,
            pending_hitless_update: None,
            state,
        }
    }

    pub fn get_i3c_addr(&self) -> Option<u8> {
        self.i3c_address
    }

    pub fn mcu_boot_milestones(&self) -> McuBootMilestones {
        McuBootMilestones::from((self.mci_regs.borrow().flow_status >> 16) as u16)
    }

    pub fn start_i3c_controller(&mut self) {
        if self.i3c_controller_join_handle.is_none() {
            self.i3c_controller_join_handle = Some(self.i3c_controller.start());
        }
    }

    fn handle_test_reset(&mut self, cmd: TestResetCmd) {
        match cmd {
            TestResetCmd::HitlessUpdate(ack) => {
                assert!(
                    self.pending_hitless_update.is_none(),
                    "Concurrent test hitless update requested"
                );
                // Match production combined update flow (`update_caliptra` then
                // `update_mcu`): stage the Caliptra firmware bundle in
                // Caliptra's DMA `TEST_SRAM` (isolated from MCU SRAM) and submit
                // `EXTERNAL_MAILBOX_CMD(FIRMWARE_LOAD)` as PL0 (`SocUser(1)`).
                let fw = self
                    .caliptra_firmware
                    .as_ref()
                    .expect("caliptra_firmware must be loaded for test hitless update");
                let sram = self
                    .caliptra_cpu
                    .bus
                    .dma
                    .axi
                    .test_sram
                    .get_or_insert_with(caliptra_emu_bus::ReadWriteMemory::new);
                sram.data_mut()[..fw.len()].copy_from_slice(fw);

                let mbox = unsafe {
                    caliptra_registers::mbox::RegisterBlock::new_with_mmio(
                        0x3002_0000 as *mut u32,
                        BusMmio::new(
                            self.caliptra_cpu
                                .bus
                                .soc_to_caliptra_bus(MailboxRequester::SocUser(1)),
                        ),
                    )
                };
                assert!(
                    !mbox.lock().read().lock(),
                    "Caliptra mailbox unexpectedly locked before test hitless reset"
                );
                // `CommandId::EXTERNAL_MAILBOX_CMD` ("EXTM", 0x4558_544D)
                // wrapping `CommandId::FIRMWARE_LOAD` ("FWLD", 0x4657_4C44).
                const CMD_EXTERNAL_MAILBOX_CMD: u32 = 0x4558_544D;
                const CMD_FIRMWARE_LOAD: u32 = 0x4657_4C44;
                const TEST_SRAM_OFFSET: u64 = 0x0000_0000_0050_0000;
                let payload_words: [u32; 4] = [
                    CMD_FIRMWARE_LOAD,
                    fw.len() as u32,
                    TEST_SRAM_OFFSET as u32,
                    (TEST_SRAM_OFFSET >> 32) as u32,
                ];
                let mut sum: u32 = CMD_EXTERNAL_MAILBOX_CMD
                    .to_le_bytes()
                    .iter()
                    .map(|&b| b as u32)
                    .sum();
                for word in payload_words {
                    sum =
                        sum.wrapping_add(word.to_le_bytes().iter().map(|&b| b as u32).sum::<u32>());
                }
                let checksum = 0u32.wrapping_sub(sum);

                mbox.cmd().write(|_| CMD_EXTERNAL_MAILBOX_CMD);
                mbox.dlen().write(|_| 20);
                mbox.datain().write(|_| checksum);
                for word in payload_words {
                    mbox.datain().write(|_| word);
                }
                mbox.execute().write(|w| w.execute(true));

                self.pending_hitless_update =
                    Some(PendingHitlessUpdate::WaitingCaliptraFwLoad(ack));
            }
        }
    }

    fn poll_pending_hitless_update(&mut self) {
        let Some(state) = self.pending_hitless_update.take() else {
            return;
        };
        match state {
            PendingHitlessUpdate::WaitingCaliptraFwLoad(ack) => {
                let mbox = unsafe {
                    caliptra_registers::mbox::RegisterBlock::new_with_mmio(
                        0x3002_0000 as *mut u32,
                        BusMmio::new(
                            self.caliptra_cpu
                                .bus
                                .soc_to_caliptra_bus(MailboxRequester::SocUser(1)),
                        ),
                    )
                };
                let status = mbox.status().read().status();
                if status.cmd_busy() {
                    self.pending_hitless_update =
                        Some(PendingHitlessUpdate::WaitingCaliptraFwLoad(ack));
                    return;
                }
                if !status.cmd_complete() {
                    let soc_ifc = unsafe {
                        caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
                            self.soc_offset as *mut u32,
                            BusMmio::new(
                                self.caliptra_cpu
                                    .bus
                                    .soc_to_caliptra_bus(MailboxRequester::Caliptra),
                            ),
                        )
                    };
                    panic!(
                        "Caliptra Core FIRMWARE_LOAD failed during test hitless update: \
                         mbox_status={:#x}, fw_non_fatal={:#x}, fw_fatal={:#x}, boot_status={:#x}",
                        status as u32,
                        soc_ifc.cptra_fw_error_non_fatal().read(),
                        soc_ifc.cptra_fw_error_fatal().read(),
                        soc_ifc.cptra_boot_status().read(),
                    );
                }
                // Release the `FIRMWARE_LOAD` mailbox transaction so reloaded
                // Caliptra RT can return to idle and accept commands.
                mbox.execute().write(|w| w.execute(false));
                self.pending_hitless_update =
                    Some(PendingHitlessUpdate::WaitingCaliptraRtReady(ack));
            }
            PendingHitlessUpdate::WaitingCaliptraRtReady(ack) => {
                const RT_READY_FOR_COMMANDS: u32 = 0x600;
                let soc_ifc = unsafe {
                    caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
                        self.soc_offset as *mut u32,
                        BusMmio::new(
                            self.caliptra_cpu
                                .bus
                                .soc_to_caliptra_bus(MailboxRequester::Caliptra),
                        ),
                    )
                };
                let boot_status = soc_ifc.cptra_boot_status().read();
                let ready = soc_ifc.cptra_flow_status().read().ready_for_runtime();
                if boot_status != RT_READY_FOR_COMMANDS || !ready {
                    self.pending_hitless_update =
                        Some(PendingHitlessUpdate::WaitingCaliptraRtReady(ack));
                    return;
                }

                // Now trigger MCU hitless update: submit a benign `VERSION`
                // command as MCU's PAUSER (`SocUser(1)`) so unmodified MCU ROM's
                // `FwHitlessUpdate::run` cleanly drains and unlocks the mailbox
                // before jumping back into MCU runtime.
                let mbox = unsafe {
                    caliptra_registers::mbox::RegisterBlock::new_with_mmio(
                        0x3002_0000 as *mut u32,
                        BusMmio::new(
                            self.caliptra_cpu
                                .bus
                                .soc_to_caliptra_bus(MailboxRequester::SocUser(1)),
                        ),
                    )
                };
                assert!(
                    !mbox.lock().read().lock(),
                    "Caliptra mailbox unexpectedly locked after Caliptra RT hitless update"
                );
                const CMD_VERSION: u32 = 0x4650_5652;
                let checksum = 0u32.wrapping_sub(
                    CMD_VERSION
                        .to_le_bytes()
                        .iter()
                        .map(|&b| b as u32)
                        .sum::<u32>(),
                );
                mbox.cmd().write(|_| CMD_VERSION);
                mbox.dlen().write(|_| 4);
                mbox.datain().write(|_| checksum);
                mbox.execute().write(|w| w.execute(true));

                {
                    let mut mci = self.mci_regs.borrow_mut();
                    mci.reset_reason =
                        caliptra_mcu_registers_generated::mci::bits::ResetReason::FwHitlessUpdReset::SET
                            .value;
                    let ready_bits = (u16::from(McuBootMilestones::FIRMWARE_SPDM_DOE_READY)
                        | u16::from(McuBootMilestones::FIRMWARE_SPDM_MCTP_READY))
                        as u32;
                    mci.flow_status &= !(ready_bits << 16);
                }
                self.state
                    .set_spdm_responder_ready(SpdmResponderTransport::Doe, false);
                self.state
                    .set_spdm_responder_ready(SpdmResponderTransport::Mctp, false);
                self.mcu_cpu
                    .clock
                    .timer()
                    .schedule_action_in(0, TimerAction::UpdateReset);
                let _ = ack.send(());
            }
        }
    }

    pub fn step(&mut self) -> StepAction {
        // Single source of truth: the per-instance running flag. Both
        // emulator_stop(handle) (cbinding) and the C-binding
        // emulator_trigger_exit() (which walks the cbinding registry of
        // weak EmulatorState refs) write this flag.
        if !self.state.running.load(Ordering::Relaxed) {
            return StepAction::Break;
        }

        let now = self.mcu_cpu.clock.now();
        self.state.ticks.store(now, Ordering::Relaxed);
        if now.is_multiple_of(1000) {
            #[cfg(hw_rev = "latest")]
            if let Some(server) = &mut self.usbip_server {
                if let Err(error) = server.poll() {
                    eprintln!("USB/IP bridge failed: {error}");
                    self.usbip_error = Some(error);
                    return StepAction::Fatal;
                }
            }
            self.state.tick_cond.notify_all();
            let milestones = self.mcu_boot_milestones();
            self.state.set_spdm_responder_ready(
                SpdmResponderTransport::Mctp,
                milestones.contains(McuBootMilestones::FIRMWARE_SPDM_MCTP_READY),
            );
            self.state.set_spdm_responder_ready(
                SpdmResponderTransport::Doe,
                milestones.contains(McuBootMilestones::FIRMWARE_SPDM_DOE_READY),
            );
            self.state
                .set_pldm_ready(milestones.contains(McuBootMilestones::FIRMWARE_PLDM_READY));
            self.poll_pending_hitless_update();
            if self.pending_hitless_update.is_none() {
                if let Some(cmd) = self
                    .test_reset_rx
                    .as_ref()
                    .and_then(|rx| rx.try_recv().ok())
                {
                    self.handle_test_reset(cmd);
                }
            }
        }

        if let Some(ref stdin_uart) = self.stdin_uart {
            if stdin_uart.lock().unwrap().is_some() {
                self.timer.schedule_poll_in(1);
            }
        }

        // Hold the step lock while advancing clocks so that cross-thread
        // callers (I3C / DOE PollScheduler::incoming) cannot observe a
        // mid-step clock value.
        let _step_guard = self.step_lock.lock().unwrap();

        let action = if let Some(ref mut trace_file) = self.trace_file {
            let trace_fn: &mut dyn FnMut(u32, RvInstr) = &mut |pc, instr| match instr {
                RvInstr::Instr32(instr32) => {
                    let _ = writeln!(trace_file, "{}", disassemble(pc, instr32));
                    println!("{{mcu cpu}}      {}", disassemble(pc, instr32));
                }
                RvInstr::Instr16(instr16) => {
                    let _ = writeln!(trace_file, "{}", disassemble(pc, instr16 as u32));
                    println!("{{mcu cpu}}      {}", disassemble(pc, instr16 as u32));
                }
            };
            self.mcu_cpu.step(Some(trace_fn))
        } else {
            self.mcu_cpu.step(None)
        };

        if action != StepAction::Continue {
            return action;
        }

        if self.sram_range.contains(&self.mcu_cpu.read_pc()) {
            self.state.runtime_started.store(true, Ordering::Relaxed);
        }

        if self.cptra_boot_go.get() {
            #[cfg(hw_rev = "latest")]
            caliptra_mcu_emulator_caliptra::complete_stash_measurements(&mut self.caliptra_cpu);

            let caliptra_action = if self.trace_file.is_some() {
                let caliptra_trace_fn: &mut dyn FnMut(u32, caliptra_emu_cpu::RvInstr) =
                    &mut |pc, instr| match instr {
                        caliptra_emu_cpu::RvInstr::Instr32(instr32) => {
                            println!("{{caliptra cpu}} {}", disassemble(pc, instr32));
                        }
                        caliptra_emu_cpu::RvInstr::Instr16(instr16) => {
                            println!("{{caliptra cpu}} {}", disassemble(pc, instr16 as u32));
                        }
                    };
                self.caliptra_cpu.step(Some(caliptra_trace_fn))
            } else {
                self.caliptra_cpu.step(None)
            };

            match caliptra_action {
                StepAction::Continue => {}
                _ => {
                    println!("Caliptra CPU Halted");
                }
            }
        }

        // Step the Network Coprocessor CPU if present
        if let Some(ref mut network_cpu) = self.network_cpu {
            let network_action = if self.trace_file.is_some() {
                let network_trace_fn: &mut dyn FnMut(u32, caliptra_emu_cpu::RvInstr) =
                    &mut |pc, instr| match instr {
                        caliptra_emu_cpu::RvInstr::Instr32(instr32) => {
                            println!("{{network cpu}}  {}", disassemble(pc, instr32));
                        }
                        caliptra_emu_cpu::RvInstr::Instr16(instr16) => {
                            println!("{{network cpu}}  {}", disassemble(pc, instr16 as u32));
                        }
                    };
                network_cpu.step(Some(network_trace_fn))
            } else {
                network_cpu.step(None)
            };

            match network_action {
                StepAction::Continue => {}
                _ => {
                    println!("Network Coprocessor CPU Halted");
                }
            }
        }

        if let Some(bmc) = self.bmc.as_mut() {
            bmc.step();
        }

        action
    }

    /// Get the current program counter (PC) of the MCU CPU
    pub fn get_pc(&self) -> u32 {
        self.mcu_cpu.read_pc()
    }
}

fn disassemble(pc: u32, instr: u32) -> String {
    let mut out = vec![];
    // TODO: we should replace this with something more efficient.
    let dis = dis::disasm_inst(dis::RvIsa::Rv32, pc as u64, instr as u64);
    write!(&mut out, "0x{:08x}   {}", pc, dis).unwrap();

    String::from_utf8(out).unwrap()
}

fn read_console(stdin_uart: Option<Arc<Mutex<Option<u8>>>>) {
    let mut buffer = vec![];
    if let Some(ref stdin_uart) = stdin_uart {
        while caliptra_mcu_testing_common::is_emulator_running() {
            if buffer.is_empty() {
                match crossterm::event::read() {
                    Ok(Event::Key(KeyEvent {
                        code: KeyCode::Char(ch),
                        ..
                    })) => {
                        buffer.extend_from_slice(ch.to_string().as_bytes());
                    }
                    Ok(Event::Key(KeyEvent {
                        code: KeyCode::Enter,
                        ..
                    })) => {
                        buffer.push(b'\n');
                    }
                    Ok(Event::Key(KeyEvent {
                        code: KeyCode::Backspace,
                        ..
                    })) => {
                        if !buffer.is_empty() {
                            buffer.pop();
                        } else {
                            buffer.push(8);
                        }
                    }
                    _ => {} // ignore other keys
                }
            } else {
                let mut stdin_uart = stdin_uart.lock().unwrap();
                if stdin_uart.is_none() {
                    *stdin_uart = Some(buffer.remove(0));
                }
            }
            std::thread::yield_now();
        }
    }
}

fn read_binary(path: &PathBuf, expect_load_addr: u32) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)?;

    // Check if this is an ELF
    if buffer.starts_with(&[0x7f, 0x45, 0x4c, 0x46]) {
        println!("Loading ELF executable {}", path.display());
        let elf = elf::ElfExecutable::new(&buffer).unwrap();
        if elf.load_addr() != expect_load_addr {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "ELF executable has non-0x{:x} load address, which is not supported (got 0x{:x})",
                    expect_load_addr, elf.load_addr()
                ),
            ))?;
        }
        // TBF files have an entry point offset by 0x20
        if elf.entry_point() != expect_load_addr && elf.entry_point() != elf.load_addr() + 0x20 {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("ELF executable has non-0x{:x} entry point, which is not supported (got 0x{:x})", expect_load_addr, elf.entry_point()),
            ))?;
        }
        buffer = elf.content().clone();
    }

    Ok(buffer)
}
