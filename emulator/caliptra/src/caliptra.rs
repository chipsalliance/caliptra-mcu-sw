/*++

Licensed under the Apache-2.0 license.

File Name:

    main.rs

Abstract:

    File contains main entrypoint for Caliptra Emulator.

--*/

use caliptra_api_types::{DeviceLifecycle, SecurityState};
use caliptra_emu_bus::{BusMmio, Clock};
use caliptra_emu_cpu::{Cpu, CpuArgs, Pic};
use caliptra_emu_periph::soc_reg::DebugManufService;
use caliptra_emu_periph::{
    CaliptraRootBus, CaliptraRootBusArgs, DownloadIdevidCsrCb, MailboxInternal, MailboxRequester,
    Mci, ReadyForFwCb, SocToCaliptraBus, TbServicesCb, UploadUpdateFwCb,
};
use caliptra_hw_model_types::DEFAULT_UDS_SEED;
use std::cell::Cell;
use std::io::{self, ErrorKind, Write};
use std::path::PathBuf;
use std::process::exit;
use std::rc::Rc;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};
use tock_registers::register_bitfields;
use tock_registers::registers::InMemoryRegister;

/// Mailbox user for accessing Caliptra mailbox.
const MAILBOX_USER: MailboxRequester = MailboxRequester::SocUser(1);

#[derive(Debug)]
pub enum BytesOrPath {
    Bytes(Vec<u8>),
    Path(PathBuf),
}

impl Default for BytesOrPath {
    fn default() -> Self {
        BytesOrPath::Bytes(Vec::new())
    }
}

impl BytesOrPath {
    fn exists(&self) -> bool {
        match self {
            BytesOrPath::Bytes(_) => true,
            BytesOrPath::Path(p) => p.exists(),
        }
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        match self {
            BytesOrPath::Bytes(b) => Ok(b.clone()),
            BytesOrPath::Path(p) => std::fs::read(p),
        }
    }
}

#[derive(Default)]
pub struct StartCaliptraArgs<'a> {
    pub rom: BytesOrPath,
    pub req_idevid_csr: Option<bool>,
    pub device_lifecycle: Option<String>,
    pub use_mcu_recovery_interface: bool,
    pub extra_soc_bus: Option<u32>,
    pub ocp_lock_en: bool,
    pub debug_intent: bool,
    pub prod_dbg_unlock_keypairs: Vec<(&'a [u8; 96], &'a [u8; 2592])>,
    pub cptra_obf_key: [u32; 8],
    pub tb_services_cb: Option<TbServicesCb>,
}

register_bitfields! [
    u32,
    IDevIdCertAttrFlags [
        KEY_ID_ALGO OFFSET(0) NUMBITS(2) [
            SHA1 = 0b00,
            SHA256 = 0b01,
            SHA384 = 0b10,
            FUSE = 0b11,
        ],
        RESERVED OFFSET(2) NUMBITS(30) [],
    ],
];

/// Creates and returns an initialized a Caliptra emulator CPU.
pub fn start_caliptra(
    args: StartCaliptraArgs<'_>,
) -> io::Result<(
    Cpu<CaliptraRootBus>,
    SocToCaliptraBus,
    Option<SocToCaliptraBus>,
    Mci,
)> {
    let tmp = PathBuf::from("/tmp");
    let args_log_dir = &tmp;
    let args_idevid_key_id_algo = "sha1";
    let args_ueid = u128::MAX;
    let unprovisioned = String::from("unprovisioned");
    let args_device_lifecycle = args.device_lifecycle.as_ref().unwrap_or(&unprovisioned);
    let args_use_mcu_recovery_interface = args.use_mcu_recovery_interface;
    if !args.rom.exists() {
        Err(io::Error::new(
            ErrorKind::NotFound,
            format!("ROM File {:?} does not exist", &args.rom),
        ))?;
    }

    let req_idevid_csr = args.req_idevid_csr.unwrap_or(false);
    let rom_buffer = args.rom.read()?;

    if rom_buffer.len() > CaliptraRootBus::ROM_SIZE {
        Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "ROM File Size must not exceed {} bytes",
                CaliptraRootBus::ROM_SIZE
            ),
        ))?;
    }

    let log_dir = Rc::new(args_log_dir.to_path_buf());

    let clock = Rc::new(Clock::new());
    let pic = Rc::new(Pic::new());

    let mut security_state = SecurityState::default();
    let requested_lifecycle = match args_device_lifecycle.to_ascii_lowercase().as_str() {
        "manufacturing" => DeviceLifecycle::Manufacturing,
        "production" => DeviceLifecycle::Production,
        "unprovisioned" | "" => DeviceLifecycle::Unprovisioned,
        other => Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("Unknown device lifecycle {:?}", other),
        ))?,
    };

    // If debug intent is not set or unlock level 0 is not set, then the security state
    // should be latched as production.
    // In the emulator, we don't easily have access to the register state before Caliptra starts.
    // However, we can simulate the latching logic by defaulting to Production unless
    // specifically overridden by a mechanism that represents "unlocked".

    // For now, we follow the RTL logic: it is unlocked if (debug_intent AND SS_SOC_DBG_UNLOCK_LEVEL[0])
    // OR ss_dbg_manuf_enable.
    // Since we don't have registers yet, we'll assume it's locked unless debug_intent is set
    // AND some other condition we can pass in.
    // But the user said "if the debug_intent and SS_SOC_DBG_UNLOCK_LEVEL are not set ... report the correct security state"
    // This implies that if they ARE set, it should NOT be Production.

    // Since we are at reset deassertion, SS_SOC_DBG_UNLOCK_LEVEL is 0.
    // So it should ALWAYS be locked at reset deassertion.
    let is_unlocked = false;

    if !is_unlocked {
        security_state.set_device_lifecycle(DeviceLifecycle::Production);
    } else {
        security_state.set_device_lifecycle(requested_lifecycle);
    }
    // in active mode, we don't upload the firmware here, as MCU ROM will trigger it
    let ready_for_fw_cb = ReadyForFwCb::new(|_| {});
    // in active mode, we don't update firmware here, as MCU will trigger it
    let upload_update_fw = UploadUpdateFwCb::new(|_| {});

    let bus_args = CaliptraRootBusArgs {
        clock: clock.clone(),
        pic: pic.clone(),
        rom: rom_buffer,
        log_dir: args_log_dir.clone(),
        tb_services_cb: args.tb_services_cb.unwrap_or_else(|| {
            TbServicesCb::new(move |val| match val {
                0x01 => exit(0xFF),
                0xFF => exit(0x00),
                _ => print!("{}", val as char),
            })
        }),
        ready_for_fw_cb,
        security_state,
        upload_update_fw,
        download_idevid_csr_cb: DownloadIdevidCsrCb::new(
            move |mailbox: &mut MailboxInternal,
                  cptra_dbg_manuf_service_reg: &mut InMemoryRegister<
                u32,
                DebugManufService::Register,
            >| {
                download_idev_id_csr(mailbox, log_dir.clone(), cptra_dbg_manuf_service_reg);
            },
        ),
        subsystem_mode: true,
        use_mcu_recovery_interface: args_use_mcu_recovery_interface,
        ocp_lock_en: args.ocp_lock_en,
        debug_intent: args.debug_intent,
        prod_dbg_unlock_keypairs: args.prod_dbg_unlock_keypairs.clone(),
        cptra_obf_key: args.cptra_obf_key,
        ..Default::default()
    };

    let mut root_bus = CaliptraRootBus::new(bus_args);
    // Set UDS seed directly — matches the caliptra-sw standalone emulator
    // behavior where fuse_uds_seed = DEFAULT_UDS_SEED (via SocRegistersImpl::UDS default).
    root_bus.soc_reg.set_uds_seed(&DEFAULT_UDS_SEED);
    let soc_ifc = unsafe {
        caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
            0x3003_0000 as *mut u32,
            BusMmio::new(root_bus.soc_to_caliptra_bus(MAILBOX_USER)),
        )
    };
    let ext_mci = root_bus.mci_external_regs();

    {
        ext_mci.regs.borrow_mut().security_state = security_state.into();
    }

    // Populate DBG_MANUF_SERVICE_REG
    soc_ifc
        .cptra_dbg_manuf_service_reg()
        .write(|_| if req_idevid_csr { 1 } else { 0 });

    // Populate fuse_idevid_cert_attr
    {
        // Determine the Algorithm used for IDEVID Certificate Subject Key Identifier
        let algo = match args_idevid_key_id_algo.to_ascii_lowercase().as_str() {
            "" | "sha1" => IDevIdCertAttrFlags::KEY_ID_ALGO::SHA1,
            "sha256" => IDevIdCertAttrFlags::KEY_ID_ALGO::SHA256,
            "sha384" => IDevIdCertAttrFlags::KEY_ID_ALGO::SHA384,
            "fuse" => IDevIdCertAttrFlags::KEY_ID_ALGO::FUSE,
            _ => panic!("Unknown idev_key_id_algo {:?}", args_idevid_key_id_algo),
        };

        let flags: InMemoryRegister<u32, IDevIdCertAttrFlags::Register> = InMemoryRegister::new(0);
        flags.write(algo);
        let mut cert = [0u32; 24];
        // DWORD 00 - Flags
        cert[0] = flags.get();
        // DWORD 01 - 05 - IDEVID Subject Key Identifier (all zeroes)
        cert[6] = 1; // UEID Type
                     // DWORD 07 - 10 - UEID / Manufacturer Serial Number
        cert[7] = args_ueid as u32;
        cert[8] = (args_ueid >> 32) as u32;
        cert[9] = (args_ueid >> 64) as u32;
        cert[10] = (args_ueid >> 96) as u32;

        soc_ifc.fuse_idevid_cert_attr().write(&cert);
    }

    let ext_soc_ifc = root_bus.soc_to_caliptra_bus(MAILBOX_USER);
    let extra_soc_ifc = args
        .extra_soc_bus
        .map(|user| root_bus.soc_to_caliptra_bus(MailboxRequester::SocUser(user)));

    Ok((
        Cpu::new(
            root_bus,
            clock.clone(),
            pic.clone(),
            CpuArgs::default(),
            Rc::new(Cell::new(0)),
        ),
        ext_soc_ifc,
        extra_soc_ifc,
        ext_mci,
    ))
}

/// Complete the empty early-SoC-measurement handoff after Core leaves reset.
#[cfg(hw_rev = "latest")]
pub fn complete_stash_measurements(cpu: &mut Cpu<CaliptraRootBus>) {
    let soc_ifc = unsafe {
        caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
            0x3003_0000 as *mut u32,
            BusMmio::new(cpu.bus.soc_to_caliptra_bus(MAILBOX_USER)),
        )
    };
    if !soc_ifc.cptra_flow_status().read().ready_for_mb_processing()
        || soc_ifc.stash_bank_status().read().end_stash()
    {
        return;
    }
    soc_ifc.stash_end_stash().write(|w| w.end_stash(true));
    let status = soc_ifc.stash_bank_status().read();
    assert!(
        status.end_stash(),
        "Emulator END_STASH notification did not latch: {:#010x}",
        u32::from(status)
    );
}

fn download_idev_id_csr(
    mailbox: &mut MailboxInternal,
    path: Rc<PathBuf>,
    cptra_dbg_manuf_service_reg: &mut InMemoryRegister<u32, DebugManufService::Register>,
) {
    let mut path = path.to_path_buf();
    path.push("caliptra_ldevid_cert.der");

    let mut file = std::fs::File::create(path).unwrap();

    let soc_mbox = mailbox.as_external(MAILBOX_USER).regs();

    let byte_count = soc_mbox.dlen().read() as usize;
    let remainder = byte_count % core::mem::size_of::<u32>();
    let n = byte_count - remainder;

    for _ in (0..n).step_by(core::mem::size_of::<u32>()) {
        let buf = soc_mbox.dataout().read();
        file.write_all(&buf.to_le_bytes()).unwrap();
    }

    if remainder > 0 {
        let part = soc_mbox.dataout().read();
        for idx in 0..remainder {
            let byte = ((part >> (idx << 3)) & 0xFF) as u8;
            file.write_all(&[byte]).unwrap();
        }
    }

    // Complete the mailbox command.
    soc_mbox.status().write(|w| w.status(|w| w.cmd_complete()));

    // Clear the Idevid CSR requested bit.
    cptra_dbg_manuf_service_reg.modify(DebugManufService::REQ_IDEVID_CSR::CLEAR);
}

#[cfg(all(test, hw_rev = "latest"))]
mod tests {
    use super::*;

    #[test]
    fn empty_stash_completes_only_after_core_readiness() {
        let (mut cpu, soc_bus, _, _) = start_caliptra(StartCaliptraArgs::default()).unwrap();
        let soc_ifc = unsafe {
            caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
                0x3003_0000 as *mut u32,
                BusMmio::new(soc_bus),
            )
        };
        let core_ifc = unsafe {
            caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
                0x3003_0000 as *mut u32,
                BusMmio::new(cpu.bus.soc_to_caliptra_bus(MailboxRequester::Caliptra)),
            )
        };

        complete_stash_measurements(&mut cpu);
        assert!(!soc_ifc.stash_bank_status().read().end_stash());

        core_ifc
            .cptra_flow_status()
            .write(|w| w.ready_for_mb_processing(true));
        complete_stash_measurements(&mut cpu);
        assert!(soc_ifc.stash_bank_status().read().end_stash());
        assert_eq!(soc_ifc.stash_bank_status().read().slot_locked(), 0);
    }
}
