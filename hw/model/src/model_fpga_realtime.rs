// Licensed under the Apache-2.0 license

#![allow(clippy::mut_from_ref)]

use crate::{InitParams, McuHwModel, McuManager, NetworkManager};
use anyhow::{bail, Result};
use caliptra_api::SocManager;
use caliptra_emu_bus::{Bus, BusError, BusMmio, Event};
use caliptra_emu_periph::MailboxRequester;
use caliptra_emu_types::{RvAddr, RvData, RvSize};
use caliptra_hw_model::openocd::openocd_jtag_tap::{JtagParams, JtagTap, OpenOcdJtagTap};
use caliptra_hw_model::{
    CaliptraHwVersion, DeviceLifecycle, HwModel, InitParams as CaliptraInitParams,
    ModelFpgaSubsystem, Output, SecurityState, SubsystemInitParams, XI3CWrapper,
};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_mcu_emulator_registers_generated::network_mbox::NetworkMboxPeripheral;
use caliptra_mcu_romtime::LifecycleControllerState;
use caliptra_mcu_romtime::{McuBootMilestones, McuRomBootStatus};
use caliptra_mcu_testing_common::i3c::{
    I3cBusCommand, I3cBusResponse, I3cTcriCommand, I3cTcriResponseXfer, ResponseDescriptor,
};
use caliptra_mcu_testing_common::{update_ticks, EmulatorState, SpdmResponderTransport};
use caliptra_registers::i3ccsr::regs::StbyCrDeviceAddrWriteVal;
use std::collections::VecDeque;
use std::io::Write;
use std::marker::PhantomData;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tock_registers::interfaces::{Readable, Writeable};

const DEFAULT_AXI_PAUSER: u32 = 0x1;
const MCU_BOOT_FSM_READY_FOR_FUSES: u32 = 7;
const SPDM_READINESS_POLL_CYCLES: u64 = 10_000_000;

/// MCTP-over-I3C Mandatory Data Byte value. Only IBIs with this MDB
/// carry a pending-read length in bytes 1-2.
const MCTP_MDB: u8 = 0xAE;

/// Extends the 32 bit cycle counter of the FPGA wrapper to 64 bits.
///
/// The hardware counter wraps every 2^32 core clock cycles (240 s at 17.9 MHz, 72 s at 60 MHz)
/// and restarts from zero while the subsystem is held in reset. `update` must be called at
/// least once every 2^28 cycles to see each wrap.
#[derive(Default)]
struct CycleCounter {
    last_raw: u32,
    /// Cycles since the subsystem last left reset.
    since_reset: u64,
    /// Cycles counted since the model was created, across subsystem resets.
    total: u64,
}

impl CycleCounter {
    fn update(&mut self, raw: u32) {
        // A wrap takes the counter from the top sixteenth of its range to the bottom
        // sixteenth. Any other step backwards is a restart after a subsystem reset.
        const WRAP_FROM: u32 = 0xf000_0000;
        const WRAP_TO: u32 = 0x1000_0000;
        let last = self.last_raw;
        self.last_raw = raw;
        if raw >= last || (last >= WRAP_FROM && raw < WRAP_TO) {
            let delta = u64::from(raw.wrapping_sub(last));
            self.since_reset += delta;
            self.total += delta;
        } else {
            self.since_reset = u64::from(raw);
            self.total += u64::from(raw);
        }
    }
}

/// Default private-read length used when the client requests a read
/// but the IBI did not carry a length (non-MCTP flows).
const DEFAULT_PRIVATE_READ_LEN: u16 = 256;

/// Maximum number of step() calls to retry a client-requested private
/// read before giving up (target may not have data queued yet).
const CLIENT_READ_MAX_RETRIES: u32 = 5000;

/// How long the model's teardown waits for the threads spawned with the emulator state.
const HELPER_THREAD_EXIT_TIMEOUT: Duration = Duration::from_secs(5);

struct OtpBackdoor {
    ptr: *mut u32,
    map_size: usize,
}

impl OtpBackdoor {
    const SIZE: usize = 8192;

    fn new(base: &ModelFpgaSubsystem) -> Result<Self> {
        let map_size = base.devs[0]
            .map_size(4)
            .map_err(|error| anyhow::anyhow!("OTP mapping size: {error:?}"))?;
        anyhow::ensure!(map_size >= Self::SIZE, "OTP backdoor mapping is too small");
        let ptr = base.devs[0]
            .map_mapping(4)
            .map_err(|error| anyhow::anyhow!("map OTP backdoor: {error:?}"))?
            .cast::<u32>();
        Ok(Self { ptr, map_size })
    }

    fn read(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(Self::SIZE);
        for index in 0..Self::SIZE / 4 {
            // FPGA OTP RAM only supports word-wide MMIO, never byte/vector loads.
            data.extend_from_slice(&unsafe { self.ptr.add(index).read_volatile() }.to_ne_bytes());
        }
        data
    }

    fn write(&mut self, data: &[u8]) {
        assert_eq!(data.len(), Self::SIZE);
        for (index, chunk) in data.chunks_exact(4).enumerate() {
            unsafe {
                self.ptr
                    .add(index)
                    .write_volatile(u32::from_ne_bytes(chunk.try_into().unwrap()));
            }
        }
    }
}

impl Drop for OtpBackdoor {
    fn drop(&mut self) {
        if unsafe { libc::munmap(self.ptr.cast(), self.map_size) } != 0 {
            eprintln!(
                "Unmapping FPGA OTP backdoor failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Explicit vendor key parameters override `otp_memory`, as on the emulator.
fn apply_vendor_key_overrides(
    otp: &mut [u8],
    vendor_pk_hash: Option<[u8; 48]>,
    vendor_pqc_type: Option<FwVerificationPqcKeyType>,
) {
    use caliptra_mcu_registers_generated::fuses;
    if let Some(hash) = vendor_pk_hash {
        let offset = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0.byte_offset;
        for (dst, src) in otp[offset..offset + 48]
            .chunks_exact_mut(4)
            .zip(hash.chunks_exact(4))
        {
            dst.copy_from_slice(&[src[3], src[2], src[1], src[0]]);
        }
    }
    if let Some(pqc_type) = vendor_pqc_type {
        // Two-bit one-hot linear value, duplicated three times.
        let value: u8 = match pqc_type {
            FwVerificationPqcKeyType::MLDSA => 0x07,
            FwVerificationPqcKeyType::LMS => 0x3f,
        };
        let offset = fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0.byte_offset;
        otp[offset..offset + 4].copy_from_slice(&[value, 0, 0, 0]);
    }
}

struct CaliptraMmio {
    ptr: *mut u32,
}

impl CaliptraMmio {
    #[allow(unused)]
    fn mbox(&self) -> &mut caliptra_mcu_registers_generated::mbox::regs::Mbox {
        unsafe {
            &mut *(self.ptr.offset(0x2_0000 / 4)
                as *mut caliptra_mcu_registers_generated::mbox::regs::Mbox)
        }
    }
    #[allow(unused)]
    fn soc(&self) -> &mut caliptra_mcu_registers_generated::soc::regs::Soc {
        unsafe {
            &mut *(self.ptr.offset(0x3_0000 / 4)
                as *mut caliptra_mcu_registers_generated::soc::regs::Soc)
        }
    }
}

pub struct ModelFpgaRealtime {
    otp_backdoor: OtpBackdoor,
    pub base: ModelFpgaSubsystem,
    // TODO(timothytrippel): remove old mechanism of connecting to OpenOCD.
    openocd: Option<TcpStream>,
    i3c_port: Option<u16>,
    i3c_handle: Option<JoinHandle<()>>,
    i3c_tx: Option<mpsc::Sender<I3cBusResponse>>,
    i3c_next_private_read_len: Option<u16>,
    // queue of IBIs to handle, in order: (MDB, data_length)
    pending_ibi: VecDeque<(u8, u16)>,
    /// Shared queue for client-requested private reads (from socket rnw=1 cmds).
    i3c_read_requests: Arc<Mutex<VecDeque<u16>>>,
    /// Retry counter for current client-requested read.
    i3c_client_read_retries: u32,
    /// Number of IBI-triggered reads the model will perform. Each MCTP
    /// IBI queues one read; the client also sends a 256-byte read for
    /// each IBI it sees. We must discard those stale client reads.
    i3c_ibi_reads_pending: u32,
    flash_boot: bool,
    check_booted_to_runtime: bool,
    /// Extension of the 32 bit hardware cycle counter.
    cycles: CycleCounter,
    caliptra_firmware: Option<Vec<u8>>,
    soc_manifest: Option<Vec<u8>>,
    mcu_firmware: Option<Vec<u8>>,
    primary_flash_initial_contents: Option<Vec<u8>>,
    pub usb_host_controller: caliptra_mcu_emulator_periph::UsbHostController,
    /// Per-instance emulator coordination state. Kept alive for as long
    /// as this model exists so worker threads that captured an Arc clone
    /// observe writes from step()/boot().
    state: Arc<EmulatorState>,
    next_spdm_readiness_poll_cycle: u64,
    #[cfg(hw_rev = "latest")]
    itrng_mode_checked: bool,
}

impl ModelFpgaRealtime {
    pub fn primary_flash_initial_contents(&self) -> Option<&[u8]> {
        self.primary_flash_initial_contents.as_deref()
    }

    fn sync_spdm_responder_readiness(&mut self) {
        // Use the count that keeps running across subsystem resets, so that polling does not
        // pause after a reset.
        self.cycles
            .update(self.base.wrapper.regs().cycle_count.get());
        let cycle = self.cycles.total;
        if cycle < self.next_spdm_readiness_poll_cycle {
            return;
        }
        self.next_spdm_readiness_poll_cycle = cycle.saturating_add(SPDM_READINESS_POLL_CYCLES);

        let milestones = self.mci_boot_milestones();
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
    }

    /// Set or clear the FIPS zeroization PPD signal in the FPGA wrapper
    /// control register (bit 20).
    fn set_fips_zeroization_ppd(&mut self, val: bool) {
        let ctrl = self.base.wrapper.regs().control.get();
        const FIPS_ZEROIZATION_PPD_BIT: u32 = 1 << 20;
        if val {
            self.base
                .wrapper
                .regs()
                .control
                .set(ctrl | FIPS_ZEROIZATION_PPD_BIT);
        } else {
            self.base
                .wrapper
                .regs()
                .control
                .set(ctrl & !FIPS_ZEROIZATION_PPD_BIT);
        }
    }

    pub fn set_subsystem_reset(&mut self, reset: bool) {
        self.base.set_subsystem_reset(reset);
    }

    pub fn i3c_target_configured(&mut self) -> bool {
        self.base.i3c_target_configured()
    }

    pub fn start_recovery_bmc(&mut self) {
        self.base.start_recovery_bmc();
    }

    // send a recovery block write request to the I3C target
    pub fn send_i3c_write(&mut self, payload: &[u8]) {
        self.base.i3c_controller().unwrap().write(payload).unwrap();
    }

    pub fn recv_i3c(&mut self, len: u16) -> Vec<u8> {
        self.base.i3c_controller().unwrap().read(len).unwrap()
    }

    /// Connect to a JTAG TAP by spawning an OpenOCD process.
    pub fn jtag_tap_connect(
        &mut self,
        params: &JtagParams,
        tap: JtagTap,
    ) -> Result<Box<OpenOcdJtagTap>> {
        self.base.jtag_tap_connect(params, tap)
    }

    // TODO(timothytrippel): remove old mechanism of connecting to OpenOCD.
    pub fn open_openocd(&mut self, port: u16) -> Result<()> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let stream = TcpStream::connect(addr)?;
        self.openocd = Some(stream);
        Ok(())
    }

    pub fn close_openocd(&mut self) {
        self.openocd.take();
    }

    pub fn set_uds_req(&mut self) -> Result<()> {
        let Some(mut socket) = self.openocd.take() else {
            bail!("openocd socket is not open");
        };

        socket.write_all("riscv.cpu riscv dmi_write 0x70 4\n".as_bytes())?;

        self.openocd = Some(socket);
        Ok(())
    }

    pub fn set_bootfsm_go(&mut self) -> Result<()> {
        let Some(mut socket) = self.openocd.take() else {
            bail!("openocd socket is not open");
        };

        socket.write_all("riscv.cpu riscv dmi_write 0x61 1\n".as_bytes())?;

        self.openocd = Some(socket);
        Ok(())
    }

    fn caliptra_axi_bus(&mut self) -> FpgaRealtimeBus<'_> {
        FpgaRealtimeBus {
            caliptra_mmio: self.base.mmio.caliptra_mmio().unwrap(),
            i3c_mmio: self.base.mmio.i3c_mmio().unwrap(),
            mci_mmio: self.base.mmio.mci().unwrap().ptr,
            otp_mmio: self.base.mmio.otp_mmio().unwrap(),
            lc_mmio: self.base.mmio.lc_mmio().unwrap(),
            phantom: Default::default(),
        }
    }

    fn forward_i3c_to_controller(
        running: Arc<AtomicBool>,
        i3c_rx: mpsc::Receiver<I3cBusCommand>,
        controller: XI3CWrapper,
        read_requests: Arc<Mutex<VecDeque<u16>>>,
    ) {
        while running.load(Ordering::Relaxed) {
            // Block for a short time so that this thread does not spin on a core that the
            // main loop needs.
            let rx = match i3c_rx.recv_timeout(Duration::from_millis(1)) {
                Ok(rx) => rx,
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                // No client is left to send commands.
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            {
                match rx.cmd.cmd {
                    I3cTcriCommand::Regular(ref cmd) => {
                        if cmd.rnw() == 1 {
                            // Client requested a private read. Queue it for
                            // handle_i3c() to process (it has access to the
                            // response channel).
                            let len = if cmd.data_length() == 0 {
                                DEFAULT_PRIVATE_READ_LEN
                            } else {
                                cmd.data_length()
                            };
                            println!("[hw-model-fpga] forward: queuing client read len={}", len);
                            read_requests.lock().unwrap().push_back(len);
                        } else if !rx.cmd.data.is_empty() {
                            // wait for space in the write FIFOs
                            while running.load(Ordering::Relaxed)
                                && (controller.cmd_fifo_level() == 0
                                    || controller.write_fifo_level() < 16)
                            {
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            match controller.write(&rx.cmd.data) {
                                Ok(_) => {}
                                Err(e) => {
                                    println!("[hw-model-fpga] Error writing I3C data: {:?}", e)
                                }
                            }
                            // add a delay after writing to not overwhelm the firmware buffers
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    // these aren't used
                    _ => todo!(),
                }
            }
        }
    }

    fn handle_i3c(&mut self) {
        let Some(tx) = self.i3c_tx.as_ref() else {
            return;
        };

        // check if we need to read any I3C packets from Caliptra

        // queue any IBIs
        if self.base.i3c_controller().unwrap().ibi_ready() {
            match self.base.i3c_controller().unwrap().ibi_recv(None) {
                Ok(ibi) => {
                    // process each IBI in the buffer (each is 4 bytes:
                    // [MDB, data0, data1, data2])
                    for ibi in ibi.chunks(4) {
                        if ibi.len() < 4 {
                            println!("Ignoring short I3C IBI: {:02x?}", ibi);
                            continue;
                        }
                        let mdb = ibi[0];
                        // Only MCTP IBIs (MDB=0xAE) carry a pending-read
                        // length in bytes 1-2.  Other MDBs (e.g. ROM services
                        // 0x1F) use those bytes for payload data, not length.
                        let len = if mdb == MCTP_MDB {
                            u16::from_be_bytes([ibi[1], ibi[2]])
                        } else {
                            0
                        };
                        println!(
                            "[hw-model-fpga] IBI received: mdb=0x{:02x}, len={}",
                            mdb, len
                        );
                        self.pending_ibi.push_back((mdb, len));
                    }
                }
                Err(e) => {
                    println!("Error receiving I3C IBI: {:?}", e);
                }
            }
        }

        // we have to do these in strict order, IBI then private read, repeat, to avoid
        // interpreting an IBI as a private read or vice versa

        // check if we should do attempt a private read (IBI-triggered)
        if let Some(private_read_len) = self.i3c_next_private_read_len.take() {
            match self.base.i3c_controller().unwrap().read(private_read_len) {
                Ok(data) => {
                    let data = data[0..private_read_len as usize].to_vec();
                    // forward the private read
                    let mut resp = ResponseDescriptor::default();
                    resp.set_data_length(data.len() as u16);
                    tx.send(I3cBusResponse {
                        addr: self.i3c_address().unwrap_or_default().into(),
                        ibi: None,
                        resp: I3cTcriResponseXfer { resp, data },
                    })
                    .expect("Failed to forward I3C private read response to channel");
                    self.i3c_client_read_retries = 0;
                }
                Err(e) => {
                    // For IBI-triggered reads (MCTP), retry a bounded number
                    // of times since the IBI guarantees data should be ready.
                    self.i3c_client_read_retries += 1;
                    if self.i3c_client_read_retries < CLIENT_READ_MAX_RETRIES {
                        self.i3c_next_private_read_len = Some(private_read_len);
                    } else {
                        println!(
                            "Error receiving I3C private read after {} retries: {:?}, giving up",
                            self.i3c_client_read_retries, e
                        );
                        self.i3c_client_read_retries = 0;
                    }
                }
            }
        } else if !self.pending_ibi.is_empty() {
            // forward an IBI if we have no private read to attempt
            let (mdb, len) = self.pending_ibi.pop_front().unwrap();
            tx.send(I3cBusResponse {
                addr: self.i3c_address().unwrap_or_default().into(),
                ibi: Some(mdb),
                resp: I3cTcriResponseXfer {
                    resp: ResponseDescriptor::default(),
                    data: vec![],
                },
            })
            .expect("Failed to forward I3C IBI response to channel");
            // For MCTP IBIs (len > 0), schedule an IBI-triggered read
            // with the correct length. The model performs this read itself
            // (one per step), so data arrives gradually as the firmware
            // produces it. The client will also send a 256-byte read in
            // response to this IBI; we track how many to discard.
            if len > 0 {
                println!(
                    "[hw-model-fpga] MCTP IBI: scheduling IBI-triggered read len={}",
                    len
                );
                self.i3c_next_private_read_len = Some(len);
                self.i3c_ibi_reads_pending += 1;
            }
        }

        // Always check for client-requested reads, regardless of IBI state.
        // These are explicit reads from the test (not IBI-triggered) and must
        // not be starved by a steady stream of IBIs.
        if self.i3c_next_private_read_len.is_none() {
            if let Some(client_len) = self.i3c_read_requests.lock().unwrap().pop_front() {
                // If this read was triggered by the client's response to an
                // MCTP IBI, the model already performed the read via the
                // IBI-triggered path. Discard the stale client request.
                if self.i3c_ibi_reads_pending > 0 {
                    self.i3c_ibi_reads_pending -= 1;
                    println!(
                        "[hw-model-fpga] Discarding stale client read (len={}), {} remaining",
                        client_len, self.i3c_ibi_reads_pending
                    );
                } else {
                    println!("[hw-model-fpga] Client read: len={}", client_len);
                    match self.base.i3c_controller().unwrap().read(client_len) {
                        Ok(data) => {
                            let actual_len = data.len().min(client_len as usize);
                            let data = data[0..actual_len].to_vec();
                            let mut resp = ResponseDescriptor::default();
                            resp.set_data_length(data.len() as u16);
                            tx.send(I3cBusResponse {
                                addr: self.i3c_address().unwrap_or_default().into(),
                                ibi: None,
                                resp: I3cTcriResponseXfer { resp, data },
                            })
                            .expect("Failed to forward I3C client read response to channel");
                            self.i3c_client_read_retries = 0;
                        }
                        Err(e) => {
                            // Data not ready yet — re-queue with retry limit
                            self.i3c_client_read_retries += 1;
                            if self.i3c_client_read_retries < CLIENT_READ_MAX_RETRIES {
                                self.i3c_read_requests
                                    .lock()
                                    .unwrap()
                                    .push_front(client_len);
                            } else {
                                println!(
                                    "Error: I3C client-requested read failed after {} retries: {:?}",
                                    self.i3c_client_read_retries, e
                                );
                                self.i3c_client_read_retries = 0;
                            }
                        }
                    }
                }
            }
        }
    }
}

impl McuHwModel for ModelFpgaRealtime {
    fn step(&mut self) {
        self.base.step();
        // The custom boot path bypasses Core's boot-time end-of-stash helper.
        // FPGA MCU tests publish no early SoC measurements. Wait for live Core
        // registers without delaying ROM-only tests.
        #[cfg(hw_rev = "latest")]
        if self
            .mci_boot_milestones()
            .contains(McuBootMilestones::CPTRA_FUSES_WRITTEN)
            && self.base.mmio.caliptra_mmio().is_some()
        {
            if !self.itrng_mode_checked {
                self.base
                    .check_itrng1_mode()
                    .unwrap_or_else(|error| panic!("{error}"));
                self.itrng_mode_checked = true;
            }
            if self
                .base
                .soc_ifc()
                .cptra_flow_status()
                .read()
                .ready_for_mb_processing()
                && !self.base.soc_ifc().stash_bank_status().read().end_stash()
            {
                self.base.assert_end_of_stash();
                let status = self.base.soc_ifc().stash_bank_status().read();
                assert!(
                    status.end_stash(),
                    "FPGA END_STASH notification did not latch: {:#010x}",
                    u32::from(status)
                );
                println!("[fpga-boot] END_STASH latched");
            }
        }
        self.handle_i3c();
        self.sync_spdm_responder_readiness();
        // Notify tests about the current time, but reduce effective speed. The tick count
        // never goes backwards: it keeps counting across wraps of the hardware cycle counter
        // and across subsystem resets.
        self.cycles
            .update(self.base.wrapper.regs().cycle_count.get());
        update_ticks(self.cycles.total / 100);
    }

    fn new_unbooted(params: InitParams) -> Result<Self>
    where
        Self: Sized,
    {
        println!("ModelFpgaRealtime::new_unbooted");

        // Install per-instance emulator state on this thread BEFORE any
        // worker thread is spawned below (start_i3c_socket etc. spawn via
        // spawn_with_emulator_state and inherit from this thread). The
        // state is held by the returned model so it outlives the workers.
        let state = EmulatorState::new_arc();
        caliptra_mcu_testing_common::init_emulator_state(state.clone());

        let security_state_unprovisioned = SecurityState::default();
        let security_state_manufacturing =
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Manufacturing);
        let security_state_prod =
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Production);
        let security_state_raw =
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Unprovisioned);

        let security_state = match params
            .lifecycle_controller_state
            .unwrap_or(LifecycleControllerState::Raw)
        {
            LifecycleControllerState::Raw => security_state_raw,
            LifecycleControllerState::Prod | LifecycleControllerState::ProdEnd => {
                security_state_prod
            }
            LifecycleControllerState::Dev => security_state_manufacturing,
            LifecycleControllerState::TestUnlocked0
            | LifecycleControllerState::TestUnlocked1
            | LifecycleControllerState::TestUnlocked2
            | LifecycleControllerState::TestUnlocked3
            | LifecycleControllerState::TestUnlocked4
            | LifecycleControllerState::TestUnlocked5
            | LifecycleControllerState::TestUnlocked6
            | LifecycleControllerState::TestUnlocked7
            | _ => security_state_unprovisioned,
        };

        let cptra_init = CaliptraInitParams {
            hw_version: CaliptraHwVersion::V2_1,
            fuses: params.fuses,
            rom: params.caliptra_rom,
            dccm: params.caliptra_dccm,
            rom_callback: None,
            iccm: params.caliptra_iccm,
            log_writer: params.log_writer,
            security_state,
            dbg_manuf_service: params.dbg_manuf_service,
            subsystem_mode: true,
            uds_fuse_row_granularity_64: !params.uds_granularity_32,
            otp_dai_idle_bit_offset: params.otp_dai_idle_bit_offset,
            otp_direct_access_cmd_reg_offset: params.otp_direct_access_cmd_reg_offset,
            otp_status_reg_offset: 0x10,
            prod_dbg_unlock_keypairs: params.prod_dbg_unlock_keypairs,
            debug_intent: params.debug_intent,
            bootfsm_break: params.bootfsm_break,
            cptra_obf_key: params.cptra_obf_key,
            csr_hmac_key: params.csr_hmac_key,
            itrng_nibbles: params.itrng_nibbles,
            // The standard MCU FPGA fixtures do not request ES1.
            #[cfg(hw_rev = "latest")]
            itrng1_nibbles: None,
            etrng_responses: params.etrng_responses,
            trng_mode: Some(caliptra_hw_model::TrngMode::Internal),
            random_sram_puf: params.random_sram_puf,
            trace_path: params.trace_path,
            stack_info: params.stack_info,
            soc_user: MailboxRequester::SocUser(DEFAULT_AXI_PAUSER),
            test_sram: None,
            ocp_lock_en: params.ocp_lock_en,
            stable_owner_key_en: false,
            ss_init_params: SubsystemInitParams {
                mcu_rom: Some(params.mcu_rom),
                enable_mcu_uart_log: params.enable_mcu_uart_log,
                rma_or_scrap_ppd: params.rma_or_scrap_ppd,
                num_prod_dbg_unlock_pk_hashes: params.num_prod_dbg_unlock_pk_hashes,
                prod_dbg_unlock_pk_hashes_offset: params.prod_dbg_unlock_pk_hashes_offset,
                primary_flash_initial_contents: params.primary_flash_initial_contents.as_deref(),
                lc_state: params
                    .lifecycle_controller_state
                    .map(|s| caliptra_hw_model::LifecycleControllerState::from(u8::from(s))),
                use_strap_secrets: params.use_strap_secrets,
                target_provisioning_stage: params.target_provisioning_stage,
                // The reset is released below, after the input wires and the OTP memory are
                // final.
                #[cfg(hw_rev = "latest")]
                hold_in_reset: true,
                ..Default::default()
            },
        };
        println!("Starting base model");
        let mut base = ModelFpgaSubsystem::new_unbooted(cptra_init)
            .map_err(|e| anyhow::anyhow!("Failed to initialized base model: {e}"))?;
        let mut otp_backdoor = OtpBackdoor::new(&base)?;
        for (reg, value) in base
            .wrapper
            .regs()
            .mci_generic_input_wires
            .iter()
            .zip(params.initial_mcu_generic_input_wires)
        {
            reg.set(value);
        }

        // Overlay test-provided OTP fuse contents (e.g. DOT/recovery fuses) on
        // top of the standard fuses the base model already provisioned. The
        // OTP controller latches the OTP image when the subsystem powers up
        // (buffered secret partitions latch at power-up); mutating the OTP
        // backing while the controller is live corrupts its background
        // integrity/consistency checks. The subsystem is in reset while the
        // requested fuses are ORed in, so the OTP controller latches them
        // cleanly. OTP is one-time programmable (bits only go 0->1), and
        // the DOT/vendor-secret partitions are zero in the base image, so the
        // standard fuses are preserved. Backdoor accesses must stay word-wide
        // and volatile: byte or vector accesses can fault with SIGBUS.
        if let Some(otp_memory) = params.otp_memory {
            // For hw 2.1 the base model has no `hold_in_reset` and has powered the subsystem
            // up, so it is reset again around the write.
            #[cfg(not(hw_rev = "latest"))]
            {
                base.set_subsystem_reset(true);
                std::thread::sleep(Duration::from_micros(1));
            }
            let mut otp_data = otp_backdoor.read();
            if otp_memory.len() > otp_data.len() {
                bail!(
                    "otp_memory ({} bytes) is larger than the OTP backing memory ({} bytes)",
                    otp_memory.len(),
                    otp_data.len()
                );
            }
            // Zero the overlay region first, then copy test data on top.
            // The FPGA OTP backing RAM is NOT zero-initialized (it may
            // contain a counting pattern or other residual data).  A plain
            // OR would merge test bits with that residual data, producing
            // wrong fuse values.
            for dst in otp_data[..otp_memory.len()].iter_mut() {
                *dst = 0;
            }
            for (dst, src) in otp_data.iter_mut().zip(otp_memory.iter()) {
                *dst |= *src;
            }
            apply_vendor_key_overrides(
                &mut otp_data,
                params.vendor_pk_hash,
                params.vendor_pqc_type,
            );
            otp_backdoor.write(&otp_data);
            #[cfg(not(hw_rev = "latest"))]
            base.set_subsystem_reset(false);
        }
        // The subsystem is still in reset, so the OTP controller has not read the seed that
        // the base model wrote.
        #[cfg(hw_rev = "latest")]
        if params.blank_uds_seed {
            use caliptra_mcu_registers_generated::fuses::{
                SECRET_MANUF_PARTITION_BYTE_OFFSET, SECRET_MANUF_PARTITION_BYTE_SIZE,
            };
            let mut otp_data = otp_backdoor.read();
            otp_data[SECRET_MANUF_PARTITION_BYTE_OFFSET
                ..SECRET_MANUF_PARTITION_BYTE_OFFSET + SECRET_MANUF_PARTITION_BYTE_SIZE]
                .fill(0);
            otp_backdoor.write(&otp_data);
        }
        #[cfg(hw_rev = "latest")]
        {
            use caliptra_mcu_config_fpga::FPGA_MEMORY_MAP;
            const BLOB_AREA_SIZE: usize = 4096;
            let blob = params.rom_patch_blob.unwrap_or_default();
            anyhow::ensure!(
                blob.len() <= BLOB_AREA_SIZE && blob.len().is_multiple_of(4),
                "ROM patch blob must fit the reserved area and contain whole words"
            );
            let offset = (FPGA_MEMORY_MAP.staging_sram_offset + FPGA_MEMORY_MAP.staging_sram_size
                - 0xb008_0000) as usize;
            let device = &base.devs[0];
            let size = device
                .map_size(4)
                .map_err(|e| anyhow::anyhow!("staging mapping size: {e:?}"))?;
            anyhow::ensure!(
                offset + BLOB_AREA_SIZE <= size,
                "UIO mapping does not cover the reserved ROM patch blob"
            );
            let mapping = device
                .map_mapping(4)
                .map_err(|e| anyhow::anyhow!("mapping staging SRAM: {e:?}"))?;
            for i in 0..BLOB_AREA_SIZE / 4 {
                let word = blob
                    .get(i * 4..i * 4 + 4)
                    .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
                    .unwrap_or(0);
                // SAFETY: the mapped source region was bounds checked. Only
                // word-wide writes are used, while the subsystem is in reset.
                unsafe {
                    mapping
                        .cast::<u32>()
                        .add(offset / 4 + i)
                        .write_volatile(word)
                };
            }
            // SAFETY: mapping and length are from this UIO mapping.
            anyhow::ensure!(
                unsafe { libc::munmap(mapping.cast(), size) } == 0,
                "unmapping staging SRAM: {}",
                std::io::Error::last_os_error()
            );
        }
        #[cfg(not(hw_rev = "latest"))]
        anyhow::ensure!(
            params.rom_patch_blob.is_none(),
            "ROM patch blobs require latest hardware"
        );

        // The first boot starts here. Resetting the subsystem again once the MCU ROM runs
        // can cut one of its bus transactions short, and its next bus access then hangs.
        #[cfg(hw_rev = "latest")]
        {
            println!("Taking subsystem out of reset");
            base.set_subsystem_reset(false);
            // Core stays in reset if a patch fails before rom_entry. Its
            // registers are checked from step() only after ROM writes its fuses.
        }

        // In Manufacturing lifecycle, enable IDevID CSR generation by writing
        // the GENERATE_IDEVID_CSR flag to cptra_dbg_manuf_service_reg.
        if matches!(
            params.lifecycle_controller_state,
            Some(LifecycleControllerState::Dev)
        ) {
            let val: u32 = params.dbg_manuf_service.into();
            let start = std::time::Instant::now();
            let mut timeout = true;
            while start.elapsed() < std::time::Duration::from_secs(5) {
                let hw_flow = u32::from(base.mmio.mci().unwrap().regs().hw_flow_status().read());
                if hw_flow & 0xf >= MCU_BOOT_FSM_READY_FOR_FUSES {
                    let ready = base.soc_ifc().cptra_flow_status().read().ready_for_fuses();
                    if ready {
                        timeout = false;
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if timeout {
                let hw_flow = u32::from(base.mmio.mci().unwrap().regs().hw_flow_status().read());
                panic!(
                    "Timeout waiting for ready_for_fuses status bit! Final HW_FLOW={:08X}",
                    hw_flow
                );
            }
            base.soc_ifc()
                .cptra_dbg_manuf_service_reg()
                .write(|_| val | 1);
        }

        let (i3c_rx, i3c_tx) = if let Some(i3c_port) = params.i3c_port {
            println!(
                "Starting I3C socket on port {} and connected to hardware",
                i3c_port
            );
            let (rx, tx) =
                caliptra_mcu_testing_common::i3c_socket_server::start_i3c_socket(i3c_port);

            (Some(rx), Some(tx))
        } else {
            (None, None)
        };

        let i3c_read_requests = Arc::new(Mutex::new(VecDeque::new()));

        let i3c_handle = if let Some(i3c_rx) = i3c_rx {
            // start a thread to forward I3C packets from the mpsc receiver to the I3C controller in the FPGA model
            let running = base.realtime_thread_exit_flag.clone();
            let controller = base.i3c_controller().unwrap();
            let read_requests_clone = i3c_read_requests.clone();
            let i3c_handle = std::thread::spawn(move || {
                Self::forward_i3c_to_controller(running, i3c_rx, controller, read_requests_clone);
            });
            Some(i3c_handle)
        } else {
            None
        };

        let usb_periph = caliptra_mcu_emulator_periph::UsbDevPeriph::new();
        let usb_host_controller = usb_periph.host_controller();

        let mut m = Self {
            base,
            otp_backdoor,

            openocd: None,
            // TODO: start the I3C socket and hook up to the FPGA model
            i3c_port: params.i3c_port,
            i3c_handle,
            i3c_tx,
            i3c_next_private_read_len: None,
            pending_ibi: VecDeque::new(),
            i3c_read_requests,
            i3c_client_read_retries: 0,
            i3c_ibi_reads_pending: 0,
            flash_boot: params.flash_boot,
            check_booted_to_runtime: params.check_booted_to_runtime,
            cycles: CycleCounter::default(),
            caliptra_firmware: Some(params.caliptra_firmware.to_vec()).filter(|f| !f.is_empty()),
            soc_manifest: Some(params.soc_manifest.to_vec()).filter(|f| !f.is_empty()),
            mcu_firmware: Some(params.mcu_firmware.to_vec()).filter(|f| !f.is_empty()),
            primary_flash_initial_contents: params.primary_flash_initial_contents.map(Vec::from),
            usb_host_controller,
            state,
            next_spdm_readiness_poll_cycle: 0,
            #[cfg(hw_rev = "latest")]
            itrng_mode_checked: false,
        };

        // Set the FIPS zeroization PPD signal in the FPGA wrapper control
        // register before the SoC boots, so MCI latches the request.
        if params.fips_zeroization {
            m.set_fips_zeroization_ppd(true);
        }

        if let Some(dot_flash_data) = params.dot_flash_initial_contents.as_deref() {
            m.write_dot_flash(dot_flash_data)?;
        }

        // OTP fuse contents were already provisioned above (before boot) using
        // the word-wide volatile backdoor path. Do NOT write again here:
        // byte-by-byte writes to FPGA block RAM fault with SIGBUS, corrupting
        // the data (only the last byte of each 32-bit word survives).

        Ok(m)
    }

    fn boot(&mut self) -> Result<()>
    where
        Self: Sized,
    {
        // Signal boot and select flash or recovery without clearing the input straps.
        let wires = &self.base.wrapper.regs().mci_generic_input_wires;
        let gpio1 = (wires[1].get() | 0xc000_0000) & !(1 << 29);
        let gpio1 = gpio1 | (u32::from(self.flash_boot) << 29);
        println!(
            "Setting: MCI generic input wires: {:08x?}",
            [wires[0].get(), gpio1]
        );
        wires[1].set(gpio1);

        let skip_recovery = self.caliptra_firmware.is_none() && !self.flash_boot;

        if skip_recovery {
            println!("Skipping recovery");
            self.base.recovery_started = false;
            return Ok(());
        } else if !self.flash_boot {
            println!("Loading firmware for I3C streaming boot");

            // set up for streaming boot
            self.base
                .upload_firmware_rri(
                    self.caliptra_firmware.as_deref().unwrap(),
                    self.soc_manifest.as_deref(),
                    self.mcu_firmware.as_deref(),
                )
                .unwrap();
        }

        // wait until firmware is booted
        const BOOT_CYCLES: u64 = 800_000_000;
        if self.check_booted_to_runtime {
            self.step_until(|hw| {
                hw.cycle_count() >= BOOT_CYCLES
                    || hw
                        .mci_boot_milestones()
                        .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
            });
            println!(
                "Boot completed at cycle count {}, flow status {}",
                self.cycle_count(),
                u32::from(self.mci_flow_status())
            );
            assert!(self
                .mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE));
            // turn off recovery
            self.base.recovery_started = false;
            println!("Resetting I3C controller");
            {
                let i3c_ctrl = self.base.i3c_controller().unwrap();
                let ctrl = i3c_ctrl.controller.lock().unwrap();
                ctrl.ready.set(false);
            }
            self.base.i3c_controller().unwrap().configure();
            // Test threads start to use the I3C bus when they see this flag, so set it only
            // after the controller has been set up again.
            caliptra_mcu_testing_common::set_runtime_started(true);
        } else {
            // ROM-only mode: wait for recovery to deliver firmware, but don't
            // assert FIRMWARE_BOOT_FLOW_COMPLETE since the ROM may stay in a
            // service loop instead of booting the runtime.
            // A ROM that enters its I3C services loop reports that in the boot checkpoint, and
            // a ROM that jumps to firmware sets the boot flow milestone. Either ends the wait
            // early.
            const ROM_ONLY_WAIT_CYCLES: u64 = 800_000_000;
            let services_ready = [
                u16::from(McuRomBootStatus::I3cServicesReady),
                u16::from(McuRomBootStatus::I3cServicesComplete),
            ];
            let start_cycle = self.cycle_count();
            self.step_until(|hw| {
                hw.mci_fw_fatal_error().is_some()
                    || hw.cycle_count().wrapping_sub(start_cycle) >= ROM_ONLY_WAIT_CYCLES
                    || services_ready.contains(&hw.mci_boot_checkpoint())
                    || hw
                        .mci_boot_milestones()
                        .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
            });
            if self.mci_fw_fatal_error().is_some() {
                self.base.recovery_started = false;
                return Ok(());
            }
            println!(
                "ROM-only boot wait completed at cycle count {}, flow status {}",
                self.cycle_count(),
                u32::from(self.mci_flow_status())
            );
            self.base.recovery_started = false;
            // Reconfigure the I3C controller (RSTDAA+ENTDAA) so the bus
            // transitions from recovery state to normal TTI operation.
            // The RSTDAA strips the target's dynamic address, then ENTDAA
            // re-assigns it. This ensures the controller and target are in
            // sync for private write transactions.
            println!("Resetting I3C controller for TTI mode");
            {
                let i3c_ctrl = self.base.i3c_controller().unwrap();
                let ctrl = i3c_ctrl.controller.lock().unwrap();
                ctrl.ready.set(false);
            }
            self.base.i3c_controller().unwrap().configure();
        }

        Ok(())
    }

    fn type_name(&self) -> &'static str {
        "ModelFpgaRealtime"
    }

    fn output(&mut self) -> &mut Output {
        self.base.output()
    }

    fn ready_for_fw(&self) -> bool {
        true
    }

    fn tracing_hint(&mut self, _enable: bool) {
        // Do nothing; we don't support tracing yet
    }

    fn set_axi_user(&mut self, pauser: u32) {
        self.base.wrapper.regs().arm_user.set(pauser);
        self.base.wrapper.regs().lsu_user.set(pauser);
        self.base.wrapper.regs().ifu_user.set(pauser);
        self.base.wrapper.regs().dma_axi_user.set(pauser);
        self.base.wrapper.regs().soc_config_user.set(pauser);
        self.base.wrapper.regs().sram_config_user.set(pauser);
    }

    fn set_mcu_mbox_axi_user(&mut self, pauser: u32) {
        self.base.wrapper.regs().arm_user.set(pauser);
    }

    fn set_caliptra_boot_go(&mut self, go: bool) {
        self.base
            .mmio
            .mci()
            .unwrap()
            .regs()
            .cptra_boot_go()
            .write(|w| w.go(go));
    }

    fn set_itrng_divider(&mut self, divider: u32) {
        self.base.wrapper.regs().itrng_divisor.set(divider - 1);
    }

    fn set_generic_input_wires(&mut self, value: &[u32; 2]) {
        for (i, wire) in value.iter().copied().enumerate() {
            self.base.wrapper.regs().generic_input_wires[i].set(wire);
        }
    }

    fn set_mcu_generic_input_wires(&mut self, value: &[u32; 2]) {
        for (i, wire) in value.iter().copied().enumerate() {
            self.base.wrapper.regs().mci_generic_input_wires[i].set(wire);
        }
    }

    fn events_from_caliptra(&mut self) -> Vec<Event> {
        todo!()
    }

    fn events_to_caliptra(&mut self) -> mpsc::Sender<Event> {
        todo!()
    }

    /// Returns the core clock cycles since the subsystem last left reset.
    fn cycle_count(&mut self) -> u64 {
        self.cycles
            .update(self.base.wrapper.regs().cycle_count.get());
        self.cycles.since_reset
    }

    fn save_otp_memory(&self, path: &Path) -> Result<()> {
        let s = crate::vmem::write_otp_vmem_data(&self.otp_backdoor.read())?;
        Ok(std::fs::write(path, s.as_bytes())?)
    }

    fn read_otp_memory(&self) -> Vec<u8> {
        self.otp_backdoor.read()
    }

    fn mcu_manager(&mut self) -> impl McuManager {
        self
    }

    fn caliptra_soc_manager(&mut self) -> impl SocManager {
        self
    }

    fn start_i3c_controller(&mut self) {
        while !self.base.i3c_target_configured() {
            self.step();
        }
        {
            let i3c_ctrl = self.base.i3c_controller().unwrap();
            let ctrl = i3c_ctrl.controller.lock().unwrap();
            ctrl.ready.set(false);
        }
        self.base.i3c_controller().unwrap().configure();
        self.base
            .i3c_controller()
            .unwrap()
            .controller
            .lock()
            .unwrap()
            .interrupt_enable_set(0x80 | 0x8000);
    }

    fn i3c_address(&self) -> Option<u8> {
        Some(self.base.i3c_controller().unwrap().get_primary_addr())
    }

    fn i3c_port(&self) -> Option<u16> {
        self.i3c_port
    }

    fn mci_flow_status(&mut self) -> u32 {
        self.base.mci_flow_status()
    }

    fn network_manager(&mut self) -> impl NetworkManager {
        struct FpgaNetworkManager;
        impl NetworkManager for FpgaNetworkManager {
            fn mbox(&mut self) -> &mut dyn NetworkMboxPeripheral {
                unimplemented!("Network mailbox not available on FPGA")
            }
        }
        FpgaNetworkManager
    }

    fn warm_reset(&mut self) {
        self.base.warm_reset()
    }

    fn read_dot_flash(&self) -> Vec<u8> {
        // DOT flash is backed by the secondary flash controller.
        self.base.secondary_flash.clone()
    }

    fn write_dot_flash(&mut self, data: &[u8]) -> Result<()> {
        // DOT flash is backed by the secondary flash controller.
        let flash = &mut self.base.secondary_flash;
        if data.len() > flash.len() {
            flash.resize(data.len(), 0xFF);
        }
        flash[..data.len()].copy_from_slice(data);
        Ok(())
    }
}

pub struct FpgaRealtimeBus<'a> {
    caliptra_mmio: *mut u32,
    i3c_mmio: *mut u32,
    mci_mmio: *mut u32,
    otp_mmio: *mut u32,
    lc_mmio: *mut u32,
    phantom: PhantomData<&'a mut ()>,
}

impl FpgaRealtimeBus<'_> {
    fn ptr_for_addr(&mut self, addr: RvAddr) -> Option<*mut u32> {
        let addr = addr as usize;
        unsafe {
            match addr {
                0x2000_4000..0x2000_5000 => Some(self.i3c_mmio.add((addr - 0x2000_4000) / 4)),
                0x2100_0000..0x21e0_0000 => Some(self.mci_mmio.add((addr - 0x2100_0000) / 4)),
                0x3002_0000..0x3004_0000 => Some(self.caliptra_mmio.add((addr - 0x3000_0000) / 4)),
                0x7000_0000..0x7000_0140 => Some(self.otp_mmio.add((addr - 0x7000_0000) / 4)),
                0x7000_0400..0x7000_048c => Some(self.lc_mmio.add((addr - 0x7000_0400) / 4)),
                _ => {
                    println!("Invalid FPGA address 0x{addr:x}");
                    None
                }
            }
        }
    }
}

impl Bus for FpgaRealtimeBus<'_> {
    fn read(&mut self, _size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        if let Some(ptr) = self.ptr_for_addr(addr) {
            Ok(unsafe { ptr.read_volatile() })
        } else {
            println!("Error LoadAccessFault");
            Err(BusError::LoadAccessFault)
        }
    }

    fn write(&mut self, _size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        if let Some(ptr) = self.ptr_for_addr(addr) {
            // TODO: support 16-bit and 8-bit writes
            unsafe { ptr.write_volatile(val) };
            Ok(())
        } else {
            Err(BusError::StoreAccessFault)
        }
    }
}

impl McuManager for &mut ModelFpgaRealtime {
    type TMmio<'a>
        = BusMmio<FpgaRealtimeBus<'a>>
    where
        Self: 'a;

    fn mmio_mut(&mut self) -> Self::TMmio<'_> {
        BusMmio::new(self.caliptra_axi_bus())
    }

    const I3C_ADDR: u32 = 0x2000_4000;
    const MCI_ADDR: u32 = 0x2100_0000;
    const TRACE_BUFFER_ADDR: u32 = 0x2101_0000;
    const MBOX_0_ADDR: u32 = 0x2140_0000;
    const MBOX_1_ADDR: u32 = 0x2180_0000;
    const MCU_SRAM_ADDR: u32 = 0x21c0_0000;
    const OTP_CTRL_ADDR: u32 = 0x7000_0000;
    const LC_CTRL_ADDR: u32 = 0x7000_0400;
}

impl SocManager for &mut ModelFpgaRealtime {
    const SOC_IFC_ADDR: u32 = 0x3003_0000;
    #[cfg(hw_rev = "2.1")]
    const SOC_IFC_TRNG_ADDR: u32 = 0x3003_0000;
    const SOC_MBOX_ADDR: u32 = 0x3002_0000;

    const MAX_WAIT_CYCLES: u32 = 20_000_000;

    type TMmio<'a>
        = BusMmio<FpgaRealtimeBus<'a>>
    where
        Self: 'a;

    fn mmio_mut(&mut self) -> Self::TMmio<'_> {
        BusMmio::new(self.caliptra_axi_bus())
    }

    fn delay(&mut self) {
        self.step();
    }
}

impl Drop for ModelFpgaRealtime {
    fn drop(&mut self) {
        // Ask the threads that use this model's registers to stop.
        self.state.stop();

        self.close_openocd();

        // ensure that we put the I3C target into a state where we will reset it properly
        self.base
            .mmio
            .i3c_core()
            .unwrap()
            .stdby_ctrl_mode()
            .stby_cr_device_addr()
            .write(|_| StbyCrDeviceAddrWriteVal::from(0));

        self.base
            .realtime_thread_exit_flag
            .store(false, Ordering::Relaxed);
        if let Some(handle) = self.i3c_handle.take() {
            handle.join().expect("Failed to join I3C thread");
        }

        // Dropping the base model puts the subsystem in reset and resets the AXI bus. A
        // register access by another thread during either reset can hang the board, so
        // wait for the threads that hold pointers to the registers.
        let still_running = self
            .state
            .wait_for_spawned_threads(HELPER_THREAD_EXIT_TIMEOUT);
        for location in still_running {
            println!("Thread spawned at {location} is still running at model teardown");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cycle_counter_counts_across_wrap() {
        let mut counter = CycleCounter::default();
        counter.update(0xffff_ff00);
        assert_eq!(counter.since_reset, 0xffff_ff00);
        counter.update(0x0000_0100);
        assert_eq!(counter.since_reset, 0x1_0000_0100);
        assert_eq!(counter.total, 0x1_0000_0100);
        counter.update(0x0000_0200);
        assert_eq!(counter.since_reset, 0x1_0000_0200);
    }

    #[test]
    fn test_cycle_counter_restarts_after_reset() {
        let mut counter = CycleCounter::default();
        counter.update(500_000_000);
        // The subsystem was reset and has run for 1000 cycles since.
        counter.update(1_000);
        assert_eq!(counter.since_reset, 1_000);
        assert_eq!(counter.total, 500_001_000);
        counter.update(3_000);
        assert_eq!(counter.since_reset, 3_000);
        assert_eq!(counter.total, 500_003_000);
    }

    #[test]
    fn test_cycle_counter_reset_near_top_of_range() {
        let mut counter = CycleCounter::default();
        counter.update(0xf800_0000);
        // A step back that does not end in the bottom sixteenth is a reset.
        counter.update(0x2000_0000);
        assert_eq!(counter.since_reset, 0x2000_0000);
        assert_eq!(counter.total, 0xf800_0000 + 0x2000_0000);
    }
    use crate::new;

    #[test]
    fn otp_backdoor_round_trip_and_bounds() {
        let map_size = OtpBackdoor::SIZE + 4096;
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        let ptr = mapping.cast::<u32>();
        let sentinel = 0xDEAD_BEEFu32;
        unsafe {
            ptr.add(OtpBackdoor::SIZE / 4).write_volatile(sentinel);
        }

        let mut backdoor = OtpBackdoor { ptr, map_size };
        let expected: Vec<u8> = (0..OtpBackdoor::SIZE)
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        backdoor.write(&expected);
        assert_eq!(backdoor.read(), expected);
        assert_eq!(
            unsafe { ptr.add(OtpBackdoor::SIZE / 4).read_volatile() },
            sentinel
        );
        drop(backdoor);
    }

    #[ignore] // temporarily while we debug the FPGA tests
    #[cfg(feature = "fpga_realtime")]
    #[test]
    fn test_mctp() {
        use caliptra_mcu_builder::flash_image::build_flash_image_bytes;

        use crate::DefaultHwModel;

        let binaries = caliptra_mcu_builder::FirmwareBinaries::from_env().unwrap();

        // Build flash image from firmware binaries
        let flash_image = build_flash_image_bytes(
            Some(&binaries.caliptra_fw),
            Some(&binaries.soc_manifest),
            Some(&binaries.mcu_runtime),
            None,
        );

        let mut hw = new(InitParams {
            caliptra_rom: &binaries.caliptra_rom,
            mcu_rom: &binaries.mcu_rom,
            vendor_pk_hash: binaries.vendor_pk_hash(),
            active_mode: true,
            primary_flash_initial_contents: Some(flash_image),
            ..Default::default()
        })
        .unwrap();

        hw.step_until(|m| m.cycle_count() > 300_000_000);

        let send_i3c = |model: &mut DefaultHwModel| {
            println!("Sending I3C MCTP GET_VERSION command");

            let dest_eid = 1;
            let source_eid = 2;
            let mut mctp_packet = vec![
                0x01u8,     // MCTP v1
                dest_eid,   // destination endpoint
                source_eid, // source endpoint
                0xc8,       // start of message, end of message seq num 0, tag 1
            ];

            let mctp_message_header = [
                0x0u8, // message type: 0 (MCTP control), integrity check 0
                0x80,  // request = 1, instance id = 0,
                0x4,   // command: GET_VERSION
                0,     // completion code
            ];
            let mctp_message_body = [
                0xffu8, // MCTP base specification version
            ];
            mctp_packet.extend_from_slice(&mctp_message_header);
            mctp_packet.extend_from_slice(&mctp_message_body);

            model.send_i3c_write(&mctp_packet);
        };

        let recv_i3c = |model: &mut DefaultHwModel, len: u16| -> Vec<u8> {
            println!(
                "Host: checking for I3C MCTP response start, asking for {}",
                len
            );
            let resp = model.recv_i3c(len);

            println!("Host: received I3C MCTP response: {:x?}", resp);
            resp
        };

        send_i3c(&mut hw);
        for _ in 0..10000 {
            hw.step();
        }
        let resp = recv_i3c(&mut hw, 9);
        for _ in 0..10000 {
            hw.step();
        }
        send_i3c(&mut hw);
        for _ in 0..10000 {
            hw.step();
        }
        let resp = recv_i3c(&mut hw, resp[8] as u16 * 4 + 9);
        for _ in 0..10000 {
            hw.step();
        }
        // simple sanity check
        assert_eq!(resp[10], 0xff);
    }
}
