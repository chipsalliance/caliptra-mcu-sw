// Licensed under the Apache-2.0 license

use crate::bus_logger::BusLogger;
use crate::bus_logger::LogFile;
use crate::otp_provision::lc_generate_memory;
use crate::otp_provision::otp_generate_lifecycle_tokens_mem;
use crate::trace_path_or_env;
use crate::InitParams;
use crate::McuHwModel;
use crate::McuManager;
use crate::NetworkManager;
use crate::DEFAULT_LIFECYCLE_RAW_TOKENS;
use anyhow::bail;
use anyhow::Result;
use caliptra_api::SocManager;
use caliptra_emu_bus::Bus;
use caliptra_emu_bus::BusError;
use caliptra_emu_bus::BusMmio;
use caliptra_emu_bus::Ram;
use caliptra_emu_bus::{Clock, Event};
use caliptra_emu_cpu::{Cpu, CpuArgs, CpuOrgArgs, InstrTracer, Pic};
use caliptra_emu_periph::CaliptraRootBus as CaliptraMainRootBus;
use caliptra_emu_periph::MailboxRequester;
use caliptra_emu_periph::SocToCaliptraBus;
use caliptra_emu_periph::TbServicesCb;
use caliptra_emu_types::RvAddr;
use caliptra_emu_types::RvData;
use caliptra_emu_types::RvSize;
use caliptra_hw_model::Output;
use caliptra_image_types::IMAGE_MANIFEST_BYTE_SIZE;
use caliptra_mcu_config_emulator::{DEFAULT_MCU_MBOX_AXI_PAUSER, EMULATOR_MEMORY_MAP};
use caliptra_mcu_emulator_bmc::Bmc;
use caliptra_mcu_emulator_caliptra::start_caliptra;
use caliptra_mcu_emulator_caliptra::BytesOrPath;
use caliptra_mcu_emulator_caliptra::StartCaliptraArgs;
use caliptra_mcu_emulator_periph::DummyFlashCtrl;
use caliptra_mcu_emulator_periph::LcCtrl;
use caliptra_mcu_emulator_periph::McuRootBusOffsets;
use caliptra_mcu_emulator_periph::NetworkMailboxInternal;
use caliptra_mcu_emulator_periph::NetworkRootBus;
use caliptra_mcu_emulator_periph::{
    I3c, I3cController, Mci, McuRootBus, McuRootBusArgs, Otp, OtpArgs,
};
use caliptra_mcu_emulator_registers_generated::axicdma::AxicdmaPeripheral;
use caliptra_mcu_emulator_registers_generated::primary_flash::PrimaryFlashPeripheral;
use caliptra_mcu_emulator_registers_generated::root_bus::AutoRootBus;
use caliptra_mcu_registers_generated::fuses;
use caliptra_mcu_romtime::LifecycleControllerState;
use caliptra_mcu_romtime::McuBootMilestones;
use caliptra_mcu_testing_common::i3c_socket_server::start_i3c_socket;
use caliptra_mcu_testing_common::{EmulatorState, SpdmResponderTransport};
use semver::Version;
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

const DEFAULT_AXI_PAUSER: u32 = 0x1;
const BOOT_CYCLES: u64 = 100_000_000;

/// Emulated model with private flash storage for each instance.
/// Flash contents survive model resets, but not creation of a new instance.
pub struct ModelEmulated {
    cpu: Cpu<BusLogger<AutoRootBus>>,
    caliptra_cpu: Cpu<CaliptraMainRootBus>,
    network_cpu: Option<Cpu<NetworkRootBus>>,
    network_uart_output: Option<Rc<RefCell<Vec<u8>>>>,
    soc_to_caliptra_bus: SocToCaliptraBus,
    output: Output,
    caliptra_trace_fn: Option<Box<InstrTracer<'static>>>,
    ready_for_fw: Rc<Cell<bool>>,
    cpu_enabled: Rc<Cell<bool>>,
    mcu_exit_status: Rc<Cell<Option<i32>>>,
    trace_path: Option<PathBuf>,
    mcu_uart_output: Rc<RefCell<Vec<u8>>>,

    // Keep this even when not including the coverage feature to keep the
    // interface consistent
    _rom_image_tag: u64,
    iccm_image_tag: Option<u64>,

    events_to_caliptra: mpsc::Sender<Event>,
    events_from_caliptra: mpsc::Receiver<Event>,
    collected_events_from_caliptra: Vec<Event>,
    bmc: Option<Bmc>,
    i3c_port: Option<u16>,
    i3c_controller: I3cController,
    i3c_address: Option<u8>,
    i3c_controller_join_handle: Option<JoinHandle<()>>,
    dot_flash: Rc<RefCell<Ram>>,
    otp_partitions: Rc<RefCell<Vec<u8>>>,
    otp_dai_log: Option<Rc<RefCell<Vec<String>>>>,
    mci_regs: Rc<RefCell<caliptra_emu_periph::mci::MciRegs>>,
    mci_hw_error_fatal: Rc<Cell<u32>>,
    mcu_mailbox0: caliptra_mcu_emulator_periph::McuMailbox0Internal,
    mcu_mailbox1: caliptra_mcu_emulator_periph::McuMailbox0Internal,
    mcu_mbox_axi_user: u32,
    check_booted_to_runtime: bool,
    // Synchronises cross-thread timer scheduling (I3C controller thread)
    // with the CPU step that advances the clock.
    step_lock: Arc<Mutex<()>>,
    pub usb_host_controller: caliptra_mcu_emulator_periph::UsbHostController,
    #[cfg(hw_rev = "latest")]
    pub lpcip_usb_host_controller: caliptra_mcu_emulator_periph::LpcipUsbHostController,
    #[cfg(hw_rev = "latest")]
    pub lpcip_usb_hub_host_controller: caliptra_mcu_emulator_periph::LpcipUsbHubHostController,
    /// Per-instance emulator coordination state. Kept alive for as long as
    /// this model exists so that worker threads that hold an Arc clone
    /// (via spawn_with_emulator_state) observe writes from step()/boot().
    state: Arc<EmulatorState>,
    #[cfg(not(target_arch = "wasm32"))]
    flash_storage: tempfile::TempDir,
}

impl ModelEmulated {
    /// Snapshot the MCU instruction address and ABI registers for host-side
    /// replacement tracing without changing the replacement's memory effects.
    pub fn mcu_execution_state(&self) -> (u32, [u32; 3]) {
        use caliptra_emu_cpu::xreg_file::XReg;
        (
            self.cpu.read_pc(),
            [XReg::X10, XReg::X11, XReg::X1].map(|reg| {
                self.cpu
                    .read_xreg(reg)
                    .expect("reading a valid MCU register")
            }),
        )
    }
}

fn hash_slice(slice: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    std::hash::Hash::hash_slice(slice, &mut hasher);
    hasher.finish()
}

fn emulator_hw_revision(params: &InitParams<'_>) -> Version {
    params.hw_revision.clone().unwrap_or_else(|| {
        if params.flash_boot || params.network_boot {
            Version::new(2, 1, 0)
        } else {
            Version::new(2, 0, 0)
        }
    })
}

impl McuHwModel for ModelEmulated {
    fn new_unbooted(params: InitParams) -> Result<Self>
    where
        Self: Sized,
    {
        let hw_version = emulator_hw_revision(&params);
        // Install per-instance emulator state on this thread BEFORE any
        // worker thread is spawned below (start_i3c_socket, I3c::new, etc.
        // spawn via spawn_with_emulator_state and inherit state from this
        // thread). The state is then held by the returned ModelEmulated so
        // it lives at least as long as the workers that captured an Arc clone.
        let state = EmulatorState::new_arc();
        caliptra_mcu_testing_common::init_emulator_state(state.clone());

        let clock = Rc::new(Clock::new());
        let pic = Rc::new(Pic::new());

        let ready_for_fw = Rc::new(Cell::new(false));

        let cpu_enabled = Rc::new(Cell::new(false));

        let output = Output::new(params.log_writer);

        let image_tag = hash_slice(params.mcu_rom);

        let offsets = McuRootBusOffsets {
            rom_offset: EMULATOR_MEMORY_MAP.rom_offset,
            ram_offset: EMULATOR_MEMORY_MAP.sram_offset,
            ram_size: EMULATOR_MEMORY_MAP.sram_size,
            ..Default::default()
        };

        let mcu_uart_output = Rc::new(RefCell::new(Vec::new()));

        let mut straps = caliptra_mcu_config::McuStraps::default();
        if params.active_i3c1 {
            straps.active_i3c = 1;
        }

        let bus_args = McuRootBusArgs {
            rom: params.mcu_rom.into(),
            pic: pic.clone(),
            clock: clock.clone(),
            offsets,
            uart_output: Some(mcu_uart_output.clone()),
            straps,
            ..Default::default()
        };
        let mut mcu_root_bus = McuRootBus::new(bus_args).unwrap();
        let mcu_exit_status = Rc::new(Cell::new(None));
        if params.capture_mcu_exit {
            mcu_root_bus.ctrl.capture_exit(mcu_exit_status.clone());
        }

        let mut i3c_controller = if let Some(i3c_port) = params.i3c_port {
            let (rx, tx) = start_i3c_socket(i3c_port);
            I3cController::new(rx, tx)
        } else {
            I3cController::default()
        };

        let i3c_irq = pic.register_irq(McuRootBus::I3C_IRQ);

        let dma_ram = mcu_root_bus.ram.clone();
        let rom_sram = mcu_root_bus.rom_sram.clone();
        let dot_flash = mcu_root_bus.dot_flash.clone();

        let step_lock = Arc::new(Mutex::new(()));

        let i3c = I3c::new(
            &clock.clone(),
            &mut i3c_controller,
            i3c_irq,
            hw_version.clone(),
            step_lock.clone(),
        );

        let i3c_dynamic_address = i3c.get_dynamic_address().unwrap();

        let otp_size = fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE;
        let mut otp_mem = if let Some(initial_otp) = params.otp_memory {
            // Start with provided OTP memory contents, extended to full size if needed
            let mut mem = initial_otp.to_vec();
            mem.resize(otp_size, 0);
            mem
        } else {
            vec![0u8; otp_size]
        };
        if let Some((offset, data)) = params.otp_overlay {
            crate::overlay_otp(&mut otp_mem, offset, data)?;
        }
        if let Some(state) = params.lifecycle_controller_state {
            println!("Setting lifecycle controller state to {}", state);
            let mem = lc_generate_memory(state, 1)?;
            otp_mem[fuses::LIFE_CYCLE_BYTE_OFFSET..fuses::LIFE_CYCLE_BYTE_OFFSET + mem.len()]
                .copy_from_slice(&mem);

            let tokens = params
                .lifecycle_tokens
                .as_ref()
                .unwrap_or(&DEFAULT_LIFECYCLE_RAW_TOKENS);

            let mem = otp_generate_lifecycle_tokens_mem(tokens)?;
            otp_mem[fuses::SECRET_LC_TRANSITION_PARTITION_BYTE_OFFSET
                ..fuses::SECRET_LC_TRANSITION_PARTITION_BYTE_OFFSET
                    + fuses::SECRET_LC_TRANSITION_PARTITION_BYTE_SIZE]
                .copy_from_slice(&mem);
        }

        // Derive LC state from the provisioned OTP fuses (source of truth).
        let lc_bytes = &otp_mem[fuses::LIFE_CYCLE_BYTE_OFFSET
            ..fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE];
        let (lc_state_index, lc_transition_cnt) = if lc_bytes.iter().any(|&b| b != 0) {
            let mem: [u8; caliptra_mcu_otp_lifecycle::LIFECYCLE_MEM_SIZE] = lc_bytes
                .try_into()
                .expect("lifecycle partition size mismatch");
            let (state_idx, count) = caliptra_mcu_otp_lifecycle::lc_decode_memory(&mem)?;
            (state_idx as u32, count as u32)
        } else {
            (0, 0)
        };

        let lc = LcCtrl::with_state(lc_state_index, lc_transition_cnt);

        let fips_zeroization_cmd = Rc::new(Cell::new(false));

        let owner_pk_hash = if params.fuses.owner_pk_hash.iter().any(|&w| w != 0) {
            let mut bytes = [0u8; 48];
            for (i, word) in params.fuses.owner_pk_hash.iter().enumerate() {
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
            }
            Some(bytes)
        } else {
            None
        };

        let mut otp = Otp::new(
            &clock.clone(),
            OtpArgs {
                fips_zeroization_cmd: fips_zeroization_cmd.clone(),
                raw_memory: Some(otp_mem),
                owner_pk_hash,
                vendor_pk_hash: params.vendor_pk_hash,
                vendor_pqc_type: params.vendor_pqc_type,
                vendor_test_partition: params.vendor_test_partition.clone(),
                ..Default::default()
            },
        )?;

        // Get the partitions reference before passing OTP to the bus
        let otp_partitions = otp.partitions_ref();
        let otp_dai_log = params.log_otp_dai.then(|| otp.enable_dai_log());

        // Share OTP partition data with the LC controller for transitions.
        let mut lc = lc;
        lc.set_otp_partitions(otp_partitions.clone());

        #[cfg(not(target_arch = "wasm32"))]
        let flash_storage = tempfile::tempdir()?;
        let create_flash_controller =
            |default_path: &str, error_irq: u8, event_irq: u8, initial_content: Option<&[u8]>| {
                // wasm32 has no filesystem; DummyFlashCtrl keeps the contents
                // in memory when no file is given.
                #[cfg(target_arch = "wasm32")]
                let flash_file = {
                    let _ = default_path;
                    None
                };
                #[cfg(not(target_arch = "wasm32"))]
                let flash_file = Some(flash_storage.path().join(default_path));

                DummyFlashCtrl::new(
                    &clock.clone(),
                    flash_file,
                    pic.register_irq(error_irq),
                    pic.register_irq(event_irq),
                    initial_content,
                )
                .unwrap()
            };

        let mut primary_flash_controller = create_flash_controller(
            "primary_flash",
            McuRootBus::PRIMARY_FLASH_CTRL_ERROR_IRQ,
            McuRootBus::PRIMARY_FLASH_CTRL_EVENT_IRQ,
            params.primary_flash_initial_contents.as_deref(),
        );
        primary_flash_controller.set_dma_ram(dma_ram.clone());
        primary_flash_controller.set_dma_rom_sram(rom_sram.clone());
        primary_flash_controller.set_dma_ram(dma_ram.clone());

        let mut secondary_flash_controller = create_flash_controller(
            "secondary_flash",
            McuRootBus::SECONDARY_FLASH_CTRL_ERROR_IRQ,
            McuRootBus::SECONDARY_FLASH_CTRL_EVENT_IRQ,
            None,
        );
        secondary_flash_controller.set_dma_ram(dma_ram.clone());
        secondary_flash_controller.set_dma_rom_sram(rom_sram.clone());
        secondary_flash_controller.set_dma_ram(dma_ram.clone());

        let mut dma_ctrl = caliptra_mcu_emulator_periph::AxiCDMA::new(
            &clock.clone(),
            pic.register_irq(McuRootBus::DMA_ERROR_IRQ),
            pic.register_irq(McuRootBus::DMA_EVENT_IRQ),
            Some(mcu_root_bus.external_test_sram.clone()),
            Some(mcu_root_bus.mcu_mailbox0.clone()),
            Some(mcu_root_bus.mcu_mailbox1.clone()),
        )
        .unwrap();

        caliptra_mcu_emulator_periph::AxiCDMA::set_dma_ram(&mut dma_ctrl, dma_ram.clone());

        // Map LC state to Caliptra device lifecycle per the Caliptra SS HW spec
        // (caliptra-ss docs/CaliptraSSHardwareSpecification.md, LCC state table).
        let device_lifecycle: Option<String> = match params.lifecycle_controller_state {
            Some(LifecycleControllerState::Dev) => Some("manufacturing".into()),
            Some(
                LifecycleControllerState::Raw
                | LifecycleControllerState::TestUnlocked0
                | LifecycleControllerState::TestUnlocked1
                | LifecycleControllerState::TestUnlocked2
                | LifecycleControllerState::TestUnlocked3
                | LifecycleControllerState::TestUnlocked4
                | LifecycleControllerState::TestUnlocked5
                | LifecycleControllerState::TestUnlocked6
                | LifecycleControllerState::TestUnlocked7,
            ) => Some("unprovisioned".into()),
            // TestLocked*, Prod, ProdEnd, Rma, Scrap all map to production
            _ => Some("production".into()),
        };

        let req_idevid_csr: Option<bool> = match params.lifecycle_controller_state {
            Some(LifecycleControllerState::Dev) => Some(true),
            _ => None,
        };

        #[cfg(hw_rev = "latest")]
        let usb_recovery = params.usb_recovery;
        #[cfg(not(hw_rev = "latest"))]
        let usb_recovery = false;
        if usb_recovery && (params.flash_boot || params.network_boot) {
            bail!("USB recovery cannot share the I3C flash/network recovery event channels");
        }
        let use_mcu_recovery_interface = params.flash_boot || params.network_boot || usb_recovery;

        // wasm32 cannot set environment variables, so set the offset in the
        // Caliptra emulator directly there.
        #[cfg(target_arch = "wasm32")]
        caliptra_emu_periph::dma::axi_root_bus::set_ss_mci_offset(0x0000_0000_a800_0000);
        #[cfg(not(target_arch = "wasm32"))]
        if std::env::var("CPTRA_EMULATOR_SS_MCI_OFFSET").is_err() {
            std::env::set_var("CPTRA_EMULATOR_SS_MCI_OFFSET", "0x00000000a8000000");
        }

        let caliptra_tb_services_cb = params.caliptra_uart_to_output.then(|| {
            let output_sink = output.sink().clone();
            let timer = clock.timer();
            TbServicesCb::new(move |ch| {
                output_sink.set_now(timer.now());
                output_sink.push_uart_char(ch);
            })
        });

        let (mut caliptra_cpu, soc_to_caliptra, soc_to_caliptra_bus, ext_mci) =
            start_caliptra(StartCaliptraArgs {
                rom: BytesOrPath::Bytes(params.caliptra_rom.to_vec()),
                device_lifecycle,
                req_idevid_csr,
                use_mcu_recovery_interface,
                extra_soc_bus: Some(params.caliptra_soc_axi_user.unwrap_or(DEFAULT_AXI_PAUSER)),
                ocp_lock_en: params.ocp_lock_en,
                debug_intent: params.debug_intent,
                prod_dbg_unlock_keypairs: params.prod_dbg_unlock_keypairs.clone(),
                cptra_obf_key: params.cptra_obf_key,
                tb_services_cb: caliptra_tb_services_cb,
            })
            .expect("Failed to start Caliptra CPU");
        let soc_to_caliptra_bus = soc_to_caliptra_bus.unwrap();

        let mcu_mailbox0 = mcu_root_bus.mcu_mailbox0.clone();
        let mcu_mailbox1 = mcu_root_bus.mcu_mailbox1.clone();

        let mci_irq = pic.register_irq(McuRootBus::MCI_IRQ);
        // Start with go-bit unset so ROM-based tests can configure
        // wires before the ROM proceeds (matching FPGA behavior).
        let mut mci_generic_input_wires = params.initial_mcu_generic_input_wires;
        if params.flash_boot {
            mci_generic_input_wires[1] |= 1 << 29;
        }
        if params.force_fuse_owner_pk_hash {
            mci_generic_input_wires[1] |= 1 << 28;
        }
        let mci_regs = ext_mci.regs.clone();
        // Give MCI a view of Caliptra's SoC interface registers so the hitless
        // update reset can coordinate through ss_generic_fw_exec_ctrl, matching
        // the standalone emulator. Without this the MCU reboots immediately on
        // an ACTIVATE_FIRMWARE reset, before Caliptra has completed the command.
        let soc_ifc = unsafe {
            caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
                0x3003_0000 as *mut u32,
                BusMmio::new(
                    caliptra_cpu
                        .bus
                        .soc_to_caliptra_bus(MailboxRequester::Caliptra),
                ),
            )
        };
        let mut mci = Mci::new(
            &clock.clone(),
            ext_mci,
            Rc::new(RefCell::new(mci_irq)),
            Some(mcu_mailbox0.clone()),
            Some(mcu_mailbox1.clone()),
            Some(soc_ifc),
            mci_generic_input_wires,
            params.fips_zeroization,
            Rc::new(Cell::new(true)),
        );
        mci.set_fips_zeroization_cmd(fips_zeroization_cmd);
        let mci_hw_error_fatal = mci.hw_error_fatal_handle();

        let usb_periph = caliptra_mcu_emulator_periph::UsbDevPeriph::new();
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
        let network_mbox = NetworkMailboxInternal::new(&clock.clone());

        let delegates: Vec<Box<dyn caliptra_emu_bus::Bus>> =
            vec![Box::new(mcu_root_bus), Box::new(soc_to_caliptra)];

        let auto_root_bus = AutoRootBus::new(
            delegates,
            None,
            Some(Box::new(usb_periph)),
            #[cfg(hw_rev = "latest")]
            Some(Box::new(usb_combo)),
            #[cfg(hw_rev = "latest")]
            Some(Box::new(usb_dev1)),
            Some(Box::new(i3c)),
            Some(Box::new(caliptra_mcu_emulator_periph::StubI3c1::new())),
            Some(Box::new(primary_flash_controller)),
            Some(Box::new(secondary_flash_controller)),
            Some(Box::new(network_mbox.clone())),
            Some(Box::new(mci)),
            None,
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

        let mut cpu = Cpu::new(
            BusLogger::new(auto_root_bus),
            clock,
            pic,
            CpuArgs {
                org: CpuOrgArgs {
                    rom: EMULATOR_MEMORY_MAP.rom_offset,
                    rom_size: EMULATOR_MEMORY_MAP.rom_size,
                    iccm: EMULATOR_MEMORY_MAP.sram_offset,
                    iccm_size: EMULATOR_MEMORY_MAP.sram_size,
                    dccm: EMULATOR_MEMORY_MAP.dccm_offset,
                    dccm_size: EMULATOR_MEMORY_MAP.dccm_size,
                    reset_vector: EMULATOR_MEMORY_MAP.rom_offset,
                },
            },
            Rc::new(Cell::new(0)),
        );

        if let Some(stack_info) = params.stack_info {
            cpu.with_stack_info(stack_info);
        }

        let (caliptra_event_sender, caliptra_event_receiver) = caliptra_cpu.register_events();
        let (mcu_event_sender, mcu_event_receiver) = cpu.register_events();

        // Use MCU recovery interface (I3C) when flash-based boot or network
        // boot is enabled; otherwise use BMC recovery interface.
        let use_mcu_recovery = params.flash_boot || params.network_boot;
        let bmc = if usb_recovery {
            #[cfg(hw_rev = "latest")]
            cpu.bus
                .bus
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
            None
        } else if use_mcu_recovery {
            // Connect event channels to I3C peripheral for MCU recovery interface
            cpu.bus
                .bus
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
            None
        } else {
            // Use BMC recovery interface emulator
            let mut bmc = Bmc::new(
                caliptra_event_sender,
                caliptra_event_receiver,
                mcu_event_sender,
                mcu_event_receiver,
            );
            // Push recovery images to BMC for streaming boot
            if !params.caliptra_firmware.is_empty() {
                bmc.push_recovery_image(params.caliptra_firmware.to_vec());
            }
            if !params.soc_manifest.is_empty() {
                bmc.push_recovery_image(params.soc_manifest.to_vec());
            }
            if !params.mcu_firmware.is_empty() {
                bmc.push_recovery_image(params.mcu_firmware.to_vec());
            }
            Some(bmc)
        };

        let (events_to_caliptra, events_from_caliptra) = mpsc::channel();

        // Initialize network CPU if network_rom is provided
        let (network_cpu, network_uart_output) = if !params.network_rom.is_empty() {
            let network_clock = Rc::new(Clock::new());
            let network_pic = Rc::new(Pic::new());
            let network_uart_output = Rc::new(RefCell::new(Vec::new()));

            let network_args = caliptra_mcu_emulator_periph::NetworkRootBusArgs {
                rom: params.network_rom.to_vec(),
                pic: network_pic.clone(),
                clock: network_clock.clone(),
                uart_output: Some(network_uart_output.clone()),
                tap_device: params.network_tap_device.clone(),
                network_mbox: Some(network_mbox),
                ..Default::default()
            };

            let network_root_bus =
                NetworkRootBus::new(network_args).expect("Failed to create NetworkRootBus");

            let mut network_cpu = Cpu::new(
                network_root_bus,
                network_clock,
                network_pic,
                caliptra_mcu_emulator_consts::NETWORK_CPU_ARGS,
                Rc::new(Cell::new(0)),
            );
            network_cpu.write_pc(caliptra_mcu_emulator_consts::NETWORK_ROM_ORG);

            (Some(network_cpu), Some(network_uart_output))
        } else {
            (None, None)
        };

        let mut m = ModelEmulated {
            caliptra_cpu,
            network_cpu,
            network_uart_output,
            soc_to_caliptra_bus,
            output,
            cpu,
            caliptra_trace_fn: None,
            ready_for_fw,
            cpu_enabled,
            mcu_exit_status,
            trace_path: trace_path_or_env(params.trace_path),
            mcu_uart_output,
            _rom_image_tag: image_tag,
            iccm_image_tag: None,
            events_to_caliptra,
            events_from_caliptra,
            collected_events_from_caliptra: vec![],
            bmc,
            i3c_port: params.i3c_port,
            i3c_controller,
            i3c_address: Some(i3c_dynamic_address.into()),
            i3c_controller_join_handle: None,
            dot_flash,
            otp_partitions,
            otp_dai_log,
            mci_regs,
            mci_hw_error_fatal,
            mcu_mailbox0,
            mcu_mailbox1,
            mcu_mbox_axi_user: DEFAULT_MCU_MBOX_AXI_PAUSER,
            check_booted_to_runtime: params.check_booted_to_runtime,
            step_lock,
            usb_host_controller,
            #[cfg(hw_rev = "latest")]
            lpcip_usb_host_controller,
            #[cfg(hw_rev = "latest")]
            lpcip_usb_hub_host_controller,
            state,
            #[cfg(not(target_arch = "wasm32"))]
            flash_storage,
        };
        // Turn tracing on if the trace path was set
        m.tracing_hint(true);
        if let Some(dot_flash_data) = params.dot_flash_initial_contents.as_deref() {
            m.write_dot_flash(dot_flash_data)?;
        }

        Ok(m)
    }

    fn boot(&mut self) -> Result<()>
    where
        Self: Sized,
    {
        self.cpu_enabled.set(true);

        if self.check_booted_to_runtime {
            self.step_until(|hw| {
                hw.cycle_count() >= BOOT_CYCLES
                    || hw
                        .mci_boot_milestones()
                        .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
            });
            use std::io::Write;
            let mut w = std::io::Sink::default();
            if !self.output().peek().is_empty() {
                w.write_all(self.output().take(usize::MAX).as_bytes())
                    .unwrap();
            }
            assert!(self
                .mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE));
            caliptra_mcu_testing_common::set_runtime_started(true);
        }

        Ok(())
    }

    fn type_name(&self) -> &'static str {
        "ModelEmulated"
    }

    fn ready_for_fw(&self) -> bool {
        self.ready_for_fw.get()
    }

    fn mcu_exit_status(&self) -> Option<i32> {
        self.mcu_exit_status.get()
    }

    fn step(&mut self) {
        if self.cpu_enabled.get() {
            {
                // Hold the step lock while advancing the clock so that
                // cross-thread callers (e.g. I3C PollScheduler::incoming)
                // cannot observe a mid-step clock value.
                let _guard = self.step_lock.lock().unwrap();
                if self.mcu_exit_status.get().is_none() {
                    self.cpu.step(self.caliptra_trace_fn.as_deref_mut());
                }
                self.caliptra_cpu
                    .step(self.caliptra_trace_fn.as_deref_mut());
                #[cfg(hw_rev = "latest")]
                caliptra_mcu_emulator_caliptra::complete_stash_measurements(&mut self.caliptra_cpu);
            }
            if let Some(bmc) = &mut self.bmc {
                bmc.step();
            }
            // Step network CPU if present
            if let Some(ref mut network_cpu) = self.network_cpu {
                network_cpu.step(None);
            }
        }
        // Forward MCU UART output to the Output sink so that exit-status
        // bytes (0xFF = pass, 0x01 = fail) and text are captured.
        {
            let mut buf = self.mcu_uart_output.borrow_mut();
            if !buf.is_empty() {
                for &b in buf.iter() {
                    self.output.sink().push_uart_char(b);
                }
                buf.clear();
            }
        }
        let events = self.events_from_caliptra.try_iter().collect::<Vec<_>>();
        self.collected_events_from_caliptra.extend(events);
        if self
            .cycle_count()
            .is_multiple_of(caliptra_mcu_testing_common::TICK_NOTIFY_TICKS)
        {
            caliptra_mcu_testing_common::update_ticks(self.cycle_count());
            let milestones =
                McuBootMilestones::from((self.mci_regs.borrow().flow_status >> 16) as u16);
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
    }

    fn output(&mut self) -> &mut Output {
        // In case the caller wants to log something, make sure the log has the
        // correct time.env::
        self.output.sink().set_now(self.cpu.clock.now());
        &mut self.output
    }

    fn cover_fw_image(&mut self, fw_image: &[u8]) {
        let iccm_image = &fw_image[IMAGE_MANIFEST_BYTE_SIZE..];
        self.iccm_image_tag = Some(hash_slice(iccm_image));
    }

    fn tracing_hint(&mut self, enable: bool) {
        if enable == self.caliptra_trace_fn.is_some() {
            // No change
            return;
        }
        self.caliptra_trace_fn = None;
        self.cpu.bus.log = None;
        let Some(trace_path) = &self.trace_path else {
            return;
        };

        let mut log = match LogFile::open(trace_path) {
            Ok(file) => file,
            Err(e) => {
                eprintln!("Unable to open file {trace_path:?}: {e}");
                return;
            }
        };
        self.cpu.bus.log = Some(log.clone());
        self.caliptra_trace_fn = Some(Box::new(move |pc, _instr| {
            writeln!(log, "pc=0x{pc:x}").unwrap();
        }))
    }

    fn set_axi_user(&mut self, axi_user: u32) {
        self.soc_to_caliptra_bus.mailbox.soc_user = MailboxRequester::SocUser(axi_user);
        self.mcu_mbox_axi_user = axi_user;
    }

    fn set_mcu_mbox_axi_user(&mut self, axi_user: u32) {
        self.mcu_mbox_axi_user = axi_user;
    }

    fn events_from_caliptra(&mut self) -> Vec<Event> {
        self.collected_events_from_caliptra.drain(..).collect()
    }

    fn events_to_caliptra(&mut self) -> mpsc::Sender<Event> {
        self.events_to_caliptra.clone()
    }

    fn cycle_count(&mut self) -> u64 {
        self.cpu.clock.now()
    }

    fn save_otp_memory(&self, _path: &Path) -> Result<()> {
        unimplemented!()
    }

    fn read_otp_memory(&self) -> Vec<u8> {
        self.otp_partitions.borrow().clone()
    }

    fn key_vault_snapshot(&self) -> Option<caliptra_emu_periph::KeyVaultSnapshot> {
        Some(self.caliptra_cpu.bus.key_vault.snapshot())
    }

    fn take_otp_dai_log(&mut self) -> Vec<String> {
        self.otp_dai_log
            .as_ref()
            .map(|log| std::mem::take(&mut *log.borrow_mut()))
            .unwrap_or_default()
    }

    fn inject_caliptra_hw_fatal_error(&mut self, mask: u32) -> Result<()> {
        #[cfg(hw_rev = "latest")]
        self.caliptra_cpu.bus.soc_reg.inject_hw_fatal_error(mask);

        #[cfg(hw_rev = "2.1")]
        {
            // The pinned 2.1 emulator still models this CSR as software-writable.
            let mut soc = self.caliptra_soc_manager();
            let soc_ifc = soc.soc_ifc();
            let reg = soc_ifc.cptra_hw_error_fatal();
            let current = u32::from(reg.read());
            reg.write(|_| (current | mask).into());
        }
        Ok(())
    }

    fn inject_mci_hw_fatal_error(&mut self, mask: u32) -> Result<()> {
        self.mci_hw_error_fatal
            .set(self.mci_hw_error_fatal.get() | mask);
        Ok(())
    }

    fn read_dot_flash(&self) -> Vec<u8> {
        self.dot_flash.borrow().data().to_vec()
    }

    fn write_dot_flash(&mut self, data: &[u8]) -> Result<()> {
        let mut flash = self.dot_flash.borrow_mut();
        let flash = flash.data_mut();
        if data.len() > flash.len() {
            bail!("Data length exceeds DOT flash size");
        }
        let len = data.len().min(flash.len());
        flash[..len].copy_from_slice(&data[..len]);
        Ok(())
    }

    fn mcu_manager(&mut self) -> impl McuManager {
        self
    }

    fn caliptra_soc_manager(&mut self) -> impl caliptra_api::SocManager {
        self
    }

    fn start_i3c_controller(&mut self) {
        if self.i3c_controller_join_handle.is_none() {
            self.i3c_controller_join_handle = Some(self.i3c_controller.start());
        }
    }

    fn i3c_port(&self) -> Option<u16> {
        self.i3c_port
    }

    fn i3c_address(&self) -> Option<u8> {
        self.i3c_address
    }

    fn has_network_cpu(&self) -> bool {
        self.network_cpu.is_some()
    }

    fn network_uart_output(&self) -> Option<String> {
        self.network_uart_output
            .as_ref()
            .map(|output| String::from_utf8_lossy(&output.borrow()).to_string())
    }

    fn network_manager(&mut self) -> impl NetworkManager {
        self
    }

    fn warm_reset(&mut self) {
        // Core's emulator reset does not clear these reset-domain registers.
        // Clear them before MCI resets so firmware cannot reuse stale readiness.
        for index in 0..4 {
            self.caliptra_soc_manager()
                .soc_ifc()
                .ss_generic_fw_exec_ctrl()
                .at(index)
                .write(|_| 0);
        }
        self.ready_for_fw.set(false);
        self.mcu_exit_status.set(None);
        self.state
            .runtime_started
            .store(false, std::sync::atomic::Ordering::Release);
        self.state.set_pldm_ready(false);
        self.state
            .set_spdm_responder_ready(SpdmResponderTransport::Mctp, false);
        self.state
            .set_spdm_responder_ready(SpdmResponderTransport::Doe, false);
        self.caliptra_cpu.warm_reset();
        self.cpu.warm_reset();
        self.step();
    }

    fn set_mcu_generic_input_wires(&mut self, value: &[u32; 2]) {
        let mut regs = self.mci_regs.borrow_mut();
        regs.generic_input_wires = *value;
    }
}

impl ModelEmulated {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn read_primary_flash(&self) -> std::io::Result<Vec<u8>> {
        std::fs::read(self.flash_storage.path().join("primary_flash"))
    }

    /// Emulator-only handle for deterministic I3C target fault scenarios.
    pub fn i3c_target(&self) -> caliptra_mcu_emulator_periph::I3cTarget {
        self.i3c_controller
            .target(self.i3c_address.unwrap().into())
            .unwrap()
    }

    fn caliptra_axi_bus(&mut self) -> EmulatedAxiBus<'_> {
        EmulatedAxiBus { model: self }
    }
}

#[cfg(all(feature = "test-hooks", hw_rev = "latest"))]
impl ModelEmulated {
    /// MCU-side bus access for emulator integration tests.
    pub fn mcu_bus_for_test(&mut self) -> &mut impl Bus {
        &mut self.cpu.bus
    }

    /// Exercise the actual Caliptra DMA and AXI event path in integration tests.
    pub fn caliptra_dma_for_test(&mut self) -> &mut caliptra_emu_periph::dma::Dma {
        &mut self.caliptra_cpu.bus.dma
    }

    pub fn has_bmc_for_test(&self) -> bool {
        self.bmc.is_some()
    }
}

pub struct EmulatedAxiBus<'a> {
    model: &'a mut ModelEmulated,
}

impl EmulatedAxiBus<'_> {
    fn with_soc_mbox_requester<R>(&mut self, addr: RvAddr, f: impl FnOnce(&mut Self) -> R) -> R {
        let soc_requester = caliptra_mcu_emulator_periph::MciMailboxRequester::SocAgent(
            self.model.mcu_mbox_axi_user,
        );
        match addr {
            0x2140_0000..=0x217f_ffff => {
                self.model
                    .mcu_mailbox0
                    .regs
                    .lock()
                    .unwrap()
                    .set_requester(soc_requester);
                let res = f(self);
                self.model
                    .mcu_mailbox0
                    .regs
                    .lock()
                    .unwrap()
                    .set_requester(caliptra_mcu_emulator_periph::MciMailboxRequester::Mcu);
                res
            }
            0x2180_0000..=0x21bf_ffff => {
                self.model
                    .mcu_mailbox1
                    .regs
                    .lock()
                    .unwrap()
                    .set_requester(soc_requester);
                let res = f(self);
                self.model
                    .mcu_mailbox1
                    .regs
                    .lock()
                    .unwrap()
                    .set_requester(caliptra_mcu_emulator_periph::MciMailboxRequester::Mcu);
                res
            }
            _ => f(self),
        }
    }
}

impl Bus for EmulatedAxiBus<'_> {
    fn read(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        let result = self.with_soc_mbox_requester(addr, |this| {
            let bus: &mut dyn Bus = match addr {
                0x3002_0000..=0x3003_ffff => &mut this.model.soc_to_caliptra_bus,
                _ => &mut this.model.cpu.bus,
            };
            bus.read(size, addr)
        });
        self.model.cpu.bus.log_read("SoC", size, addr, result);
        result
    }
    fn write(&mut self, size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        let result = self.with_soc_mbox_requester(addr, |this| {
            let bus: &mut dyn Bus = match addr {
                0x3002_0000..=0x3003_ffff => &mut this.model.soc_to_caliptra_bus,
                _ => &mut this.model.cpu.bus,
            };
            bus.write(size, addr, val)
        });
        self.model.cpu.bus.log_write("SoC", size, addr, val, result);
        result
    }
}

impl McuManager for &mut ModelEmulated {
    type TMmio<'a>
        = BusMmio<EmulatedAxiBus<'a>>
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

impl SocManager for &mut ModelEmulated {
    type TMmio<'a>
        = BusMmio<EmulatedAxiBus<'a>>
    where
        Self: 'a;

    fn delay(&mut self) {
        self.step();
    }

    fn mmio_mut(&mut self) -> Self::TMmio<'_> {
        BusMmio::new(self.caliptra_axi_bus())
    }

    const SOC_IFC_ADDR: u32 = 0x3003_0000;
    #[cfg(hw_rev = "2.1")]
    const SOC_IFC_TRNG_ADDR: u32 = 0x3003_0000;
    const SOC_MBOX_ADDR: u32 = 0x3002_0000;

    const MAX_WAIT_CYCLES: u32 = 20_000_000;
}

impl NetworkManager for &mut ModelEmulated {
    fn mbox(
        &mut self,
    ) -> &mut dyn caliptra_mcu_emulator_registers_generated::network_mbox::NetworkMboxPeripheral
    {
        self.cpu
            .bus
            .bus
            .network_mbox_periph
            .as_mut()
            .expect("network mailbox is not initialized; check has_network_cpu() first")
            .periph
            .as_mut()
    }
}

impl Drop for ModelEmulated {
    fn drop(&mut self) {
        #[cfg(feature = "coverage")]
        {
            let cov_path =
                std::env::var(caliptra_mcu_coverage::MCU_COVERAGE_PATH).unwrap_or_default();
            if !cov_path.is_empty() {
                let bitmaps = self.cpu.code_coverage.code_coverage_bitmap();
                let _ = caliptra_mcu_coverage::dump_coverage_to_file(
                    &cov_path,
                    self._rom_image_tag,
                    bitmaps.rom,
                );
                if let Some(iccm_tag) = self.iccm_image_tag {
                    let _ = caliptra_mcu_coverage::dump_coverage_to_file(
                        &cov_path,
                        iccm_tag,
                        bitmaps.iccm,
                    );
                }
            }
        }
        caliptra_mcu_testing_common::stop_emulator();
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{InitParams, McuHwModel, ModelEmulated};
    use caliptra_mcu_builder::{CaliptraBuildArgs, CaliptraBuilder};

    #[cfg(hw_rev = "latest")]
    fn lpcip_descriptor_rom(device1: bool) -> Vec<u8> {
        // Minimal RV32 firmware: configure CSR/SRAM, poll SETUP, publish the
        // first eight device-descriptor bytes and arm EP0 IN before W1C SETUP.
        // Keeping this ROM in the test avoids building unrelated firmware.
        let mut instructions: [u32; 24] = [
            0x2000_00b7, // lui x1, 0x20000 (USB_COMBO)
            0x3000_0137, // lui x2, 0x30000 (USB_DEV0_MEM)
            0x0020_a423, // sw x2, 8(x1) (EPLISTSTART)
            0x0020_a623, // sw x2, 12(x1) (DATABUFSTART)
            0x0040_0193, // li x3, 4 (SETUP buffer at SRAM + 0x100)
            0x0031_2223, // sw x3, 4(x2)
            0x0001_01b7, // lui x3, 0x10
            0x0801_8193, // addi x3, x3, 0x80 (DCON | DEV_EN)
            0x0030_a023, // sw x3, 0(x1)
            0x0000_a183, // wait: lw x3, 0(x1)
            0x1001_f193, // andi x3, x3, 0x100 (SETUP)
            0xfe01_8ce3, // beq x3, zero, wait
            0x0200_01b7, // lui x3, 0x02000
            0x1121_8193, // addi x3, x3, 0x112
            0x2031_2023, // sw x3, 512(x2) ([18, 1, 0, 2])
            0x4000_01b7, // lui x3, 0x40000
            0x2031_2223, // sw x3, 516(x2) ([0, 0, 0, 64])
            0x8000_41b7, // lui x3, 0x80004
            0x0081_8193, // addi x3, x3, 8 (ACTIVE | NBYTES=8 | offset=8)
            0x0031_2423, // sw x3, 8(x2) (EP0 IN descriptor)
            0x0001_01b7, // lui x3, 0x10
            0x1801_8193, // addi x3, x3, 0x180 (DCON | DEV_EN | SETUP)
            0x0030_a023, // sw x3, 0(x1)
            0x0000_006f, // j .
        ];
        let mut program = Vec::new();
        if device1 {
            instructions[0] = 0x2000_20b7; // Device 1 CSR at 0x2000_2000
            instructions[1] = 0x3001_0137; // Device 1 SRAM at 0x3001_0000
            instructions[4] = 0x4040_0193; // SETUP offset includes SRAM page bit
            instructions[18] = 0x4081_8193; // Likewise for the IN buffer offset
            program.extend([
                0x2000_1237, // lui x4, 0x20001 (hub registers)
                0x0001_01b7, // lui x3, 0x10
                0x0011_8193, // addi x3, x3, 1 (HUB_ENABLE | DCON)
                0x0232_2823, // sw x3, 48(x4) (HUB_CONTROL)
            ]);
        }
        program.extend(instructions);
        program.into_iter().flat_map(u32::to_le_bytes).collect()
    }

    #[cfg(hw_rev = "latest")]
    #[test]
    fn test_lpcip_standard_request_requires_firmware_service() {
        use caliptra_mcu_emulator_periph::{LpcipUsbError, LpcipUsbSpeed};

        let rom = lpcip_descriptor_rom(false);
        let mut model = ModelEmulated::new_unbooted(InitParams {
            mcu_rom: &rom,
            ..Default::default()
        })
        .unwrap();
        let host = model.lpcip_usb_host_controller.clone();
        host.set_vbus(true);
        assert_eq!(host.host_in(0, 0), Err(LpcipUsbError::Disconnected));
        model.cpu_enabled.set(true);
        for _ in 0..100 {
            model.step();
            if host.connected() {
                break;
            }
        }
        assert!(host.connected(), "firmware did not enable Device 0");
        host.bus_reset(LpcipUsbSpeed::Full).unwrap();
        host.host_setup(0, &[0x80, 6, 0, 1, 0, 0, 8, 0]).unwrap();
        for _ in 0..10 {
            assert_eq!(host.host_in(0, 0), Err(LpcipUsbError::Nak));
        }
        for _ in 0..100 {
            model.step();
        }
        assert_eq!(host.host_in(0, 0).unwrap(), [18, 1, 0, 2, 0, 0, 0, 64]);
        assert_eq!(host.host_in(0, 0), Err(LpcipUsbError::Nak));
    }

    #[cfg(hw_rev = "latest")]
    #[test]
    fn test_lpcip_hub_routes_device1_requests_to_firmware() {
        use caliptra_mcu_emulator_periph::{LpcipUsbError, LpcipUsbSpeed};

        let rom = lpcip_descriptor_rom(true);
        let mut model = ModelEmulated::new_unbooted(InitParams {
            mcu_rom: &rom,
            ..Default::default()
        })
        .unwrap();
        let hub = model.lpcip_usb_hub_host_controller.clone();
        hub.set_vbus(true);
        model.cpu_enabled.set(true);
        for _ in 0..100 {
            model.step();
        }
        assert!(hub.connected(), "firmware did not enable the hub");
        assert!(!model.lpcip_usb_host_controller.device_enabled());
        hub.bus_reset(LpcipUsbSpeed::Full).unwrap();
        hub.host_setup(0, &[0x80, 6, 0, 1, 0, 0, 18, 0]).unwrap();
        let descriptor = hub.host_in(0, 0).unwrap();
        assert_eq!(descriptor.len(), 18);
        assert_eq!(descriptor[4], 9);
        hub.host_out(0, 0, &[]).unwrap();
        hub.host_setup(0, &[0, 5, 10, 0, 0, 0, 0, 0]).unwrap();
        assert!(hub.host_in(0, 0).unwrap().is_empty());
        hub.host_setup(10, &[0, 9, 1, 0, 0, 0, 0, 0]).unwrap();
        assert!(hub.host_in(10, 0).unwrap().is_empty());
        assert_eq!(hub.host_in(10, 1).unwrap(), [4]);
        hub.host_setup(10, &[0x23, 3, 4, 0, 2, 0, 0, 0]).unwrap();
        assert!(hub.host_in(10, 0).unwrap().is_empty());
        hub.port_setup(2, 0, &[0x80, 6, 0, 1, 0, 0, 8, 0]).unwrap();
        for _ in 0..10 {
            assert_eq!(hub.port_in(2, 0, 0), Err(LpcipUsbError::Nak));
        }
        for _ in 0..100 {
            model.step();
        }
        assert_eq!(hub.port_in(2, 0, 0).unwrap(), [18, 1, 0, 2, 0, 0, 0, 64]);
        assert_eq!(hub.port_in(2, 0, 0), Err(LpcipUsbError::Nak));
        assert_eq!(hub.port_in(1, 0, 0), Err(LpcipUsbError::Disconnected));
    }

    #[test]
    fn test_subsystem_warm_reset_preserves_memory_and_clears_readiness() {
        let rom = [0x6f, 0, 0, 0]; // jal zero, 0
        let mut model = ModelEmulated::new_unbooted(InitParams {
            mcu_rom: &rom,
            caliptra_rom: &rom,
            hw_revision: Some(Version::new(2, 1, 0)),
            check_booted_to_runtime: false,
            ..Default::default()
        })
        .unwrap();
        let otp = model.read_otp_memory();
        model.mci_regs.borrow_mut().flow_status = u32::MAX;
        model.mci_regs.borrow_mut().reset_reason = 3;
        for index in 0..4 {
            model
                .caliptra_soc_manager()
                .soc_ifc()
                .ss_generic_fw_exec_ctrl()
                .at(index)
                .write(|_| u32::MAX);
        }
        model
            .cpu
            .bus
            .write(RvSize::Word, EMULATOR_MEMORY_MAP.sram_offset, 0x1234_5678)
            .unwrap();
        model.state.set_pldm_ready(true);
        model
            .state
            .set_spdm_responder_ready(SpdmResponderTransport::Mctp, true);
        model.cpu_enabled.set(true);

        model.warm_reset();

        assert_eq!(model.mci_regs.borrow().reset_reason, 4);
        assert_eq!(model.mci_regs.borrow().flow_status, 0);
        for index in 0..4 {
            assert_eq!(
                model
                    .caliptra_soc_manager()
                    .soc_ifc()
                    .ss_generic_fw_exec_ctrl()
                    .at(index)
                    .read(),
                0
            );
        }
        assert!(model
            .caliptra_soc_manager()
            .soc_ifc()
            .cptra_reset_reason()
            .read()
            .warm_reset());
        assert!(!model.state.is_pldm_ready());
        assert!(!model
            .state
            .is_spdm_responder_ready(SpdmResponderTransport::Mctp));
        assert_eq!(model.read_otp_memory(), otp);
        assert_eq!(
            model
                .cpu
                .bus
                .read(RvSize::Word, EMULATOR_MEMORY_MAP.sram_offset)
                .unwrap(),
            0x1234_5678
        );
    }

    #[test]
    fn test_emulator_hw_revision_override_preserves_defaults() {
        for (flash_boot, network_boot, expected) in [
            (false, false, Version::new(2, 0, 0)),
            (true, false, Version::new(2, 1, 0)),
            (false, true, Version::new(2, 1, 0)),
        ] {
            let mut params = InitParams {
                flash_boot,
                network_boot,
                ..Default::default()
            };
            assert_eq!(emulator_hw_revision(&params), expected);
            params.hw_revision = Some(Version::new(2, 1, 0));
            assert_eq!(emulator_hw_revision(&params), Version::new(2, 1, 0));
        }
    }

    #[test]
    fn test_new_unbooted() {
        let (mcu_rom, mcu_runtime, caliptra_rom, caliptra_fw, vendor_pk_hash, soc_manifest) =
            if let Ok(binaries) = caliptra_mcu_builder::FirmwareBinaries::from_env() {
                (
                    binaries.mcu_rom.clone(),
                    binaries.mcu_runtime.clone(),
                    binaries.caliptra_rom.clone(),
                    binaries.caliptra_fw.clone(),
                    binaries.vendor_pk_hash().unwrap(),
                    binaries.soc_manifest.clone(),
                )
            } else {
                let mcu_rom = caliptra_mcu_builder::rom_build(&CaliptraBuildArgs::default())
                    .expect("Could not build MCU ROM");
                let mcu_runtime =
                    caliptra_mcu_builder::runtime_build_with_apps(&CaliptraBuildArgs::default())
                        .expect("Could not build MCU runtime");
                let mut caliptra_builder = CaliptraBuilder::new(&CaliptraBuildArgs {
                    mcu_firmware: Some(mcu_runtime.clone()),
                    ..Default::default()
                });
                let caliptra_rom = caliptra_builder
                    .get_caliptra_rom()
                    .expect("Could not build Caliptra ROM");
                let caliptra_fw = caliptra_builder
                    .get_caliptra_fw()
                    .expect("Could not build Caliptra FW bundle");
                let vendor_pk_hash = caliptra_builder
                    .get_vendor_pk_hash()
                    .expect("Could not get vendor PK hash");
                let vendor_pk_hash = hex::decode(vendor_pk_hash).unwrap().try_into().unwrap();
                let soc_manifest = caliptra_builder.get_soc_manifest(None).unwrap();

                let mcu_rom = std::fs::read(mcu_rom).unwrap();
                let mcu_runtime = std::fs::read(mcu_runtime).unwrap();
                let soc_manifest = std::fs::read(soc_manifest).unwrap();
                let caliptra_rom = std::fs::read(caliptra_rom).unwrap();
                let caliptra_fw = std::fs::read(caliptra_fw).unwrap();
                (
                    mcu_rom,
                    mcu_runtime,
                    caliptra_rom,
                    caliptra_fw,
                    vendor_pk_hash,
                    soc_manifest,
                )
            };

        let mut model = ModelEmulated::new_unbooted(InitParams {
            mcu_rom: &mcu_rom,
            mcu_firmware: &mcu_runtime,
            soc_manifest: &soc_manifest,
            caliptra_rom: &caliptra_rom,
            caliptra_firmware: &caliptra_fw,
            vendor_pk_hash: Some(vendor_pk_hash),
            ..Default::default()
        })
        .unwrap();
        model.cpu_enabled.set(true);
        let start_cycle = model.cycle_count();
        model.step_until(|model| {
            model
                .mci_boot_milestones()
                .contains(McuBootMilestones::CPTRA_FUSES_WRITTEN)
                || model.cycle_count() - start_cycle >= 200_000
        });
        use std::io::Write;
        let mut w = std::io::Sink::default();
        if !model.output().peek().is_empty() {
            w.write_all(model.output().take(usize::MAX).as_bytes())
                .unwrap();
        }
        assert!(model
            .mci_boot_milestones()
            .contains(McuBootMilestones::CPTRA_FUSES_WRITTEN));
    }
}
