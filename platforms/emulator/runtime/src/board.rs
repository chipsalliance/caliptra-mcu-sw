// Licensed under the Apache-2.0 license

use crate::interrupts::EmulatorPeripherals;
#[cfg(feature = "test-logging-driver")]
use crate::tests::logging_driver_test::{
    ControlledLog, CONTROL_DRIVER, EXIT_CONTROL_DRIVER, EXIT_LOG_DRIVER, LOG_DRIVER,
};
use crate::MCU_MEMORY_MAP;
#[cfg(any(
    feature = "spdm",
    feature = "streaming-boot",
    feature = "firmware-update",
    feature = "mctp-vdm-service",
    feature = "test-mctp-capsule-loopback"
))]
#[cfg(not(feature = "mctp-usb"))]
use crate::MCU_STRAPS;
use arrayvec::ArrayVec;
#[cfg(feature = "doe")]
use caliptra_mcu_capsules_runtime::doe::driver::DoeDriver;
#[cfg(any(
    feature = "flash-boot",
    feature = "firmware-update",
    feature = "dot-mci-mailbox",
    feature = "dot-spdm-vdm"
))]
use caliptra_mcu_capsules_runtime::flash_partition::FlashPartition;
#[cfg(any(
    feature = "spdm",
    feature = "streaming-boot",
    feature = "firmware-update",
    feature = "mctp-vdm-service"
))]
use caliptra_mcu_capsules_runtime::mctp::base_protocol::MessageType;
#[cfg(feature = "mcu-mbox-service")]
use caliptra_mcu_capsules_runtime::mcu_mbox::McuMboxDriver;
#[cfg(feature = "doe")]
use caliptra_mcu_components::doe_component_static;
#[cfg(feature = "userspace-log")]
use caliptra_mcu_components::instantiate_logging_flash;
#[cfg(feature = "userspace-ram-log")]
use caliptra_mcu_components::instantiate_logging_ram;
#[cfg(any(
    feature = "spdm",
    feature = "streaming-boot",
    feature = "firmware-update",
    feature = "mctp-vdm-service"
))]
use caliptra_mcu_components::mctp_driver_component_static;
#[cfg(any(
    feature = "spdm",
    feature = "streaming-boot",
    feature = "firmware-update",
    feature = "mctp-vdm-service",
    feature = "test-mctp-capsule-loopback"
))]
#[cfg(not(feature = "mctp-usb"))]
use caliptra_mcu_components::mctp_mux_component_static;
#[cfg(feature = "mcu-mbox-service")]
use caliptra_mcu_components::mcu_mbox_component_static;
#[cfg(any(feature = "dot-mci-mailbox", feature = "dot-spdm-vdm"))]
use caliptra_mcu_components::memory_flash_partition_component_static;
use caliptra_mcu_components::{
    dpe_handle_store_component_static, external_otp_component_static, mailbox_component_static,
    mbox_sram_component_static, persistent_sram_store_component_static,
    soft_pcr_store_component_static,
};
#[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
use caliptra_mcu_components::{flash_partition_component_static, instantiate_flash_partitions};
#[cfg(all(feature = "crash-log", feature = "userspace-log"))]
use caliptra_mcu_config_emulator::flash::CRASH_LOG_PARTITION;
use caliptra_mcu_config_emulator::flash::EMULATED_EXT_OTP_PARTITION;
#[cfg(feature = "userspace-log")]
use caliptra_mcu_config_emulator::flash::LOGGING_PARTITION;
#[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
use caliptra_mcu_config_emulator::flash::{
    CERT_STORE_PARTITION, IMAGE_A_PARTITION, IMAGE_B_PARTITION, PARTITION_TABLE, STAGING_PARTITION,
};
#[cfg(feature = "userspace-log")]
use caliptra_mcu_config_emulator::logging_flash_list;
#[cfg(feature = "userspace-ram-log")]
use caliptra_mcu_config_emulator::logging_ram_list;
#[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
use caliptra_mcu_config_emulator::{flash_partition_list_primary, flash_partition_list_secondary};
#[cfg(feature = "doe")]
use caliptra_mcu_doe_mbox_driver::EmulatedDoeTransport;
use caliptra_mcu_platforms_common::handoff::HandOff;
use caliptra_mcu_platforms_common::pmp_config::{PlatformPMPConfig, PlatformRegion};
use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_romtime::CaliptraSoC;
use caliptra_mcu_romtime::McuBootMilestones;
use caliptra_mcu_romtime::StaticRef;
use caliptra_mcu_tock_veer::chip::{VeeRDefaultPeripherals, TIMERS};
use caliptra_mcu_tock_veer::pic::Pic;
use caliptra_mcu_tock_veer::pmp::VeeRProtectionMMLEPMP;
use caliptra_mcu_tock_veer::timers::InternalTimers;
use capsules_core::virtualizers::virtual_alarm::{MuxAlarm, VirtualMuxAlarm};
#[cfg(any(
    feature = "userspace-log",
    feature = "flash-boot",
    feature = "firmware-update"
))]
use capsules_core::virtualizers::virtual_flash;
use core::ptr::{addr_of, addr_of_mut};
use kernel::capabilities;
use kernel::component::Component;
use kernel::errorcode;
use kernel::hil;
use kernel::hil::time::Alarm;
use kernel::platform::scheduler_timer::VirtualSchedulerTimer;
use kernel::platform::SyscallFilter;
use kernel::platform::{KernelResources, SyscallDriverLookup};
use kernel::process;
use kernel::scheduler::cooperative::CooperativeSched;
use kernel::syscall;
use kernel::utilities::registers::interfaces::ReadWriteable;
use kernel::{create_capability, static_init};
use rv32i::csr;

// These symbols are defined in the linker script.
extern "C" {
    /// Beginning of the ROM region containing app images.
    static _sapps: u8;
    /// End of the ROM region containing app images.
    static _eapps: u8;
    /// Beginning of the RAM region for app memory.
    static mut _sappmem: u8;
    /// End of the RAM region for app memory.
    static _eappmem: u8;
    /// The start of the kernel text (Included only for kernel PMP)
    static _stext: u8;
    /// The end of the kernel text (Included only for kernel PMP)
    static _etext: u8;
    /// The start of the kernel / app / storage flash (Included only for kernel PMP)
    static _srom: u8;
    /// The end of the kernel / app / storage flash (Included only for kernel PMP)
    static _eprog: u8;
    /// The start of the kernel / app RAM (Included only for kernel PMP)
    static _ssram: u8;
    /// The end of the kernel / app RAM (Included only for kernel PMP)
    static _esram: u8;
    /// The start of the persistent storage region at the end of SRAM
    static _sstorage: u8;
    /// The end of the persistent storage region at the end of SRAM
    static _estorage: u8;

    pub(crate) static _pic_vector_table: u8;
}

pub const NUM_PROCS: usize = 4;

// Actual memory for holding the active process structures. Need an empty list
// at least.
pub static mut PROCESSES: [Option<&'static dyn kernel::process::Process>; NUM_PROCS] =
    [None; NUM_PROCS];

pub type VeeRChip = caliptra_mcu_tock_veer::chip::VeeR<'static, VeeRDefaultPeripherals<'static>>;

// Reference to the chip and peripherals for panic dumps and tests.
pub static mut CHIP: Option<&'static VeeRChip> = None;
pub static mut EMULATOR_PERIPHERALS: Option<&'static EmulatorPeripherals> = None;
// Static reference to process printer for panic dumps.
pub static mut PROCESS_PRINTER: Option<
    &'static capsules_system::process_printer::ProcessPrinterText,
> = None;

// used in tests
#[allow(unused)]
static mut BOARD: Option<&'static kernel::Kernel> = None;
#[allow(unused)]
static mut PLATFORM: Option<&'static VeeR> = None;
#[allow(unused)]
static mut MAIN_CAP: Option<&dyn kernel::capabilities::MainLoopCapability> = None;

// How should the kernel respond when a process faults.
const FAULT_RESPONSE: capsules_system::process_policies::PanicFaultPolicy =
    capsules_system::process_policies::PanicFaultPolicy {};

/// Dummy buffer that causes the linker to reserve enough space for the stack.
/// This sets the kernel stack size; the manifest's `[kernel] stack` does not.
#[no_mangle]
#[link_section = ".stack_buffer"]
pub static mut STACK_MEMORY: [u8; 0x1000] = [0; 0x1000];

#[no_mangle]
pub static mut PIC: Pic = Pic::new(MCU_MEMORY_MAP.pic_offset);

/// A structure representing this platform that holds references to all
/// capsules for this platform.
struct VeeR {
    #[cfg(feature = "test-logging-driver")]
    test_logs:
        [&'static caliptra_mcu_capsules_runtime::logging::driver::LoggingFlashDriver<'static>; 2],
    #[cfg(feature = "test-logging-driver")]
    test_log_controls: [&'static ControlledLog; 2],
    alarm: &'static capsules_core::alarm::AlarmDriver<
        'static,
        VirtualMuxAlarm<'static, InternalTimers<'static>>,
    >,
    console: Option<&'static capsules_core::console::Console<'static>>,
    lldb: Option<
        &'static capsules_core::low_level_debug::LowLevelDebug<
            'static,
            capsules_core::virtualizers::virtual_uart::UartDevice<'static>,
        >,
    >,
    scheduler: &'static CooperativeSched<'static>,
    scheduler_timer:
        &'static VirtualSchedulerTimer<VirtualMuxAlarm<'static, InternalTimers<'static>>>,
    #[cfg(feature = "spdm")]
    mctp_spdm: &'static caliptra_mcu_capsules_runtime::mctp::driver::MCTPDriver<'static>,
    // mctp_secure_spdm: &'static caliptra_mcu_capsules_runtime::mctp::driver::MCTPDriver<'static>,
    #[cfg(any(feature = "streaming-boot", feature = "firmware-update"))]
    mctp_pldm: &'static caliptra_mcu_capsules_runtime::mctp::driver::MCTPDriver<'static>,
    #[cfg(feature = "mctp-vdm-service")]
    mctp_caliptra: &'static caliptra_mcu_capsules_runtime::mctp::driver::MCTPDriver<'static>,
    #[cfg(feature = "doe")]
    doe_spdm: &'static caliptra_mcu_capsules_runtime::doe::driver::DoeDriver<
        'static,
        EmulatedDoeTransport<'static, InternalTimers<'static>>,
    >,
    #[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
    flash_partitions: [Option<&'static FlashPartition<'static>>;
        caliptra_mcu_config_emulator::flash::FLASH_PARTITIONS_COUNT],
    mailbox: &'static caliptra_mcu_capsules_runtime::mailbox::Mailbox<
        'static,
        VirtualMuxAlarm<'static, InternalTimers<'static>>,
    >,
    caliptra: &'static caliptra_mcu_capsules_runtime::caliptra::Caliptra,
    dma: &'static caliptra_mcu_capsules_emulator::dma::Dma<'static>,
    #[cfg(feature = "userspace-log")]
    logging_flash: [Option<
        &'static caliptra_mcu_capsules_runtime::logging::driver::LoggingFlashDriver<'static>,
    >; caliptra_mcu_config_emulator::flash::LOGGING_FLASH_INSTANCE_COUNT],
    #[cfg(feature = "userspace-ram-log")]
    logging_ram: [Option<
        &'static caliptra_mcu_capsules_runtime::logging::driver::LoggingRamDriver<'static>,
    >; caliptra_mcu_config_emulator::ram::LOGGING_RAM_INSTANCE_COUNT],
    mci: &'static caliptra_mcu_capsules_runtime::mci::Mci,
    #[cfg(feature = "mcu-mbox-service")]
    mcu_mbox0: &'static caliptra_mcu_capsules_runtime::mcu_mbox::McuMboxDriver<
        'static,
        caliptra_mcu_mbox_driver::McuMailbox<'static, InternalTimers<'static>>,
    >,
    mcu_mbox1_staging_sram: &'static caliptra_mcu_capsules_runtime::mbox_sram::MboxSram<
        'static,
        VirtualMuxAlarm<'static, InternalTimers<'static>>,
    >,
    otp: &'static caliptra_mcu_capsules_runtime::otp::Otp,
    external_otp: &'static caliptra_mcu_capsules_runtime::external_otp::ExternalOtpCapsule<'static>,
    dpe_handle_store: &'static caliptra_mcu_capsules_runtime::dpe_handle_store::DpeHandleStore,
    pcr_store: &'static caliptra_mcu_capsules_runtime::soft_pcr_store::SoftPcrStore,
    spdm_state_store:
        &'static caliptra_mcu_capsules_runtime::persistent_sram_store::PersistentSramStore,
    #[cfg(any(feature = "dot-mci-mailbox", feature = "dot-spdm-vdm"))]
    dot_blob_store: &'static FlashPartition<'static>,
    system: &'static caliptra_mcu_capsules_runtime::system::System<'static, EmulatorExiter>,
}

/// Mapping of integer syscalls to objects that implement syscalls.
impl SyscallDriverLookup for VeeR {
    fn with_driver<F, R>(&self, driver_num: usize, f: F) -> R
    where
        F: FnOnce(Option<&dyn kernel::syscall::SyscallDriver>) -> R,
    {
        match driver_num {
            #[cfg(feature = "test-logging-driver")]
            LOG_DRIVER => f(Some(self.test_logs[0])),
            #[cfg(feature = "test-logging-driver")]
            EXIT_LOG_DRIVER => f(Some(self.test_logs[1])),
            #[cfg(feature = "test-logging-driver")]
            CONTROL_DRIVER => f(Some(self.test_log_controls[0])),
            #[cfg(feature = "test-logging-driver")]
            EXIT_CONTROL_DRIVER => f(Some(self.test_log_controls[1])),
            capsules_core::alarm::DRIVER_NUM => f(Some(self.alarm)),
            capsules_core::console::DRIVER_NUM => f(self
                .console
                .map(|c| c as &dyn kernel::syscall::SyscallDriver)),
            capsules_core::low_level_debug::DRIVER_NUM => {
                f(self.lldb.map(|l| l as &dyn kernel::syscall::SyscallDriver))
            }
            #[cfg(feature = "spdm")]
            caliptra_mcu_capsules_runtime::mctp::driver::MCTP_SPDM_DRIVER_NUM => {
                f(Some(self.mctp_spdm))
            }
            // caliptra_mcu_capsules_runtime::mctp::driver::MCTP_SECURE_SPDM_DRIVER_NUM => {
            //     f(Some(self.mctp_secure_spdm))
            // }
            #[cfg(any(feature = "streaming-boot", feature = "firmware-update"))]
            caliptra_mcu_capsules_runtime::mctp::driver::MCTP_PLDM_DRIVER_NUM => {
                f(Some(self.mctp_pldm))
            }
            #[cfg(feature = "mctp-vdm-service")]
            caliptra_mcu_capsules_runtime::mctp::driver::MCTP_CALIPTRA_DRIVER_NUM => {
                f(Some(self.mctp_caliptra))
            }
            #[cfg(feature = "doe")]
            caliptra_mcu_capsules_runtime::doe::driver::DOE_SPDM_DRIVER_NUM => {
                f(Some(self.doe_spdm))
            }
            caliptra_mcu_capsules_runtime::mailbox::DRIVER_NUM => f(Some(self.mailbox)),
            caliptra_mcu_capsules_runtime::caliptra::DRIVER_NUM => f(Some(self.caliptra)),
            caliptra_mcu_capsules_emulator::dma::DMA_CTRL_DRIVER_NUM => f(Some(self.dma)),
            caliptra_mcu_capsules_runtime::mci::DRIVER_NUM => f(Some(self.mci)),
            #[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
            caliptra_mcu_config_emulator::flash::DRIVER_NUM_START
                ..=caliptra_mcu_config_emulator::flash::DRIVER_NUM_END => {
                for index in 0..caliptra_mcu_config_emulator::flash::FLASH_PARTITIONS_COUNT {
                    if let Some(partition) = self.flash_partitions[index] {
                        if partition.get_driver_num() == driver_num {
                            return f(Some(partition));
                        }
                    }
                }
                return f(None);
            }
            #[cfg(feature = "userspace-log")]
            n if caliptra_mcu_config_emulator::flash::LOGGING_FLASH_DRIVER_NUMS
                .iter()
                .any(|d| *d as usize == n) =>
            {
                for instance in &self.logging_flash {
                    if let Some(drv) = instance {
                        if drv.get_driver_num() == driver_num {
                            return f(Some(*drv));
                        }
                    }
                }
                f(None)
            }
            #[cfg(feature = "mcu-mbox-service")]
            caliptra_mcu_capsules_runtime::mcu_mbox::MCU_MBOX0_DRIVER_NUM => {
                f(Some(self.mcu_mbox0))
            }
            #[cfg(feature = "userspace-ram-log")]
            n if caliptra_mcu_config_emulator::ram::LOGGING_RAM_DRIVER_NUMS
                .iter()
                .any(|d| *d as usize == n) =>
            {
                for drv in self.logging_ram.iter().flatten() {
                    if drv.get_driver_num() == driver_num {
                        return f(Some(*drv));
                    }
                }
                f(None)
            }
            caliptra_mcu_capsules_runtime::mbox_sram::DRIVER_NUM_MCU_MBOX1_SRAM => {
                f(Some(self.mcu_mbox1_staging_sram))
            }
            caliptra_mcu_capsules_runtime::otp::DRIVER_NUM => f(Some(self.otp)),
            caliptra_mcu_capsules_runtime::external_otp::EXTERNAL_OTP_DRIVER_NUM => {
                f(Some(self.external_otp))
            }
            caliptra_mcu_capsules_runtime::dpe_handle_store::DRIVER_NUM => {
                f(Some(self.dpe_handle_store))
            }
            caliptra_mcu_capsules_runtime::soft_pcr_store::DRIVER_NUM => f(Some(self.pcr_store)),
            caliptra_mcu_capsules_runtime::persistent_sram_store::DRIVER_NUM => {
                f(Some(self.spdm_state_store))
            }
            #[cfg(any(feature = "dot-mci-mailbox", feature = "dot-spdm-vdm"))]
            n if n == caliptra_mcu_config::DOT_BLOB_STORE_DRIVER_NUM as usize => {
                f(Some(self.dot_blob_store))
            }
            caliptra_mcu_capsules_runtime::system::DRIVER_NUM => f(Some(self.system)),

            _ => f(None),
        }
    }
}

struct Filter {}

impl SyscallFilter for Filter {
    fn filter_syscall(
        &self,
        _process: &dyn process::Process,
        _syscall: &syscall::Syscall,
    ) -> Result<(), errorcode::ErrorCode> {
        // Uncomment this to enable syscall logging
        //caliptra_mcu_romtime::println!("Syscall: {:?}", syscall);
        Ok(())
    }
}

impl KernelResources<VeeRChip> for VeeR {
    type SyscallDriverLookup = Self;
    type SyscallFilter = Filter;
    type ProcessFault = ();
    type Scheduler = CooperativeSched<'static>;
    type SchedulerTimer = VirtualSchedulerTimer<VirtualMuxAlarm<'static, InternalTimers<'static>>>;
    type WatchDog = ();
    type ContextSwitchCallback = ();

    fn syscall_driver_lookup(&self) -> &Self::SyscallDriverLookup {
        self
    }
    fn syscall_filter(&self) -> &Self::SyscallFilter {
        &Filter {}
    }
    fn process_fault(&self) -> &Self::ProcessFault {
        &()
    }
    fn scheduler(&self) -> &Self::Scheduler {
        self.scheduler
    }
    fn scheduler_timer(&self) -> &Self::SchedulerTimer {
        self.scheduler_timer
    }
    fn watchdog(&self) -> &Self::WatchDog {
        &()
    }
    fn context_switch_callback(&self) -> &Self::ContextSwitchCallback {
        &()
    }
}

// TODO: remove this dependence on the emulator when the emulator-specific
// pieces are moved to platform/emulator/runtime
pub(crate) struct EmulatorWriter {}
pub(crate) static mut EMULATOR_WRITER: EmulatorWriter = EmulatorWriter {};

impl core::fmt::Write for EmulatorWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        print_to_console(s);
        Ok(())
    }
}

pub(crate) fn print_to_console(buf: &str) {
    for b in buf.bytes() {
        // Print to this address for emulator output
        unsafe {
            core::ptr::write_volatile(0x1000_1041 as *mut u8, b);
        }
    }
}

pub(crate) struct EmulatorExiter {}
pub(crate) static mut EMULATOR_EXITER: EmulatorExiter = EmulatorExiter {};
impl caliptra_mcu_romtime::Exit for EmulatorExiter {
    fn exit(&mut self, code: u32) {
        crate::io::exit_emulator(code);
    }
}

/// Main function called after RAM initialized.
///
/// # Safety
/// Accesses memory, memory-mapped registers and CSRs.
pub unsafe fn main() {
    let main_loop_cap = create_capability!(capabilities::MainLoopCapability);
    let (board_kernel, veer, chip) = start();
    board_kernel.kernel_loop(veer, chip, None::<&kernel::ipc::IPC<0>>, &main_loop_cap);
}

/// Board setup, kept out of `main` so its stack frame is freed before the kernel loop.
/// `STACK_MEMORY` relies on this: inlining setup into `main` needs a larger stack.
#[inline(never)]
unsafe fn start() -> (&'static kernel::Kernel, &'static VeeR, &'static VeeRChip) {
    if cfg!(feature = "test-do-nothing") {
        loop {}
    }

    // only machine mode
    rv32i::configure_trap_handler();

    // TODO: remove this when the emulator-specific pieces are moved to
    // platform/emulator/runtime
    #[allow(static_mut_refs)]
    caliptra_mcu_romtime::set_printer(&mut EMULATOR_WRITER);
    #[allow(static_mut_refs)]
    caliptra_mcu_romtime::set_exiter(&mut EMULATOR_EXITER);

    // Read handoff table BEFORE PMP setup.
    let handoff = HandOff::new();
    if let Some(ref ho) = handoff {
        caliptra_mcu_romtime::println!("[mcu-runtime] HandOff marker: 0x{:08x}", ho.rom.fht_marker);
        if ho.stable_owner_key().is_some() {
            caliptra_mcu_romtime::println!(
                "[mcu-runtime] Stable owner key CMK available from handoff"
            );
        }
        #[cfg(feature = "ocp-lock")]
        caliptra_mcu_romtime::println!(
            "[mcu-runtime] HEK state from handoff: active_state={:?}, active_slot={}, total_slots={}",
            ho.rom.ocp_lock.hek_state.active_state,
            ho.rom.ocp_lock.hek_state.active_slot,
            ho.rom.ocp_lock.hek_state.total_slots
        );
    } else {
        caliptra_mcu_romtime::println!("[mcu-runtime] Handoff is None");
    }

    // Set up memory protection immediately after setting the trap handler, to
    // ensure that much of the board initialization routine runs with ePMP
    // protection.

    // Define platform-specific memory regions
    let mut platform_regions = ArrayVec::<PlatformRegion, 12>::new();

    // Kernel text region (read + execute)
    platform_regions.push(PlatformRegion {
        start_addr: addr_of!(_stext),
        size: addr_of!(_etext) as usize - addr_of!(_stext) as usize,
        is_mmio: false,
        user_accessible: false,
        read: true,
        write: false,
        execute: true,
    });

    // Read-only region (ROM)
    platform_regions.push(PlatformRegion {
        start_addr: addr_of!(_srom),
        size: addr_of!(_eprog) as usize - addr_of!(_srom) as usize,
        is_mmio: false,
        user_accessible: false,
        read: true,
        write: false,
        execute: false,
    });

    // Data region (SRAM): kernel and app RAM, not including the persistent
    // storage area at the end of SRAM (covered separately below).
    platform_regions.push(PlatformRegion {
        start_addr: addr_of!(_ssram),
        size: addr_of!(_esram) as usize - addr_of!(_ssram) as usize,
        is_mmio: false,
        user_accessible: false,
        read: true,
        write: true,
        execute: false,
    });

    // Persistent storage region at the end of SRAM (_sstorage.._estorage).
    // This is a kernel-only RW region, separate from the app RAM above so
    // the PMP explicitly covers this range even when storage_size > 0x80.
    if addr_of!(_sstorage) as usize != addr_of!(_estorage) as usize {
        platform_regions.push(PlatformRegion {
            start_addr: addr_of!(_sstorage),
            size: addr_of!(_estorage) as usize - addr_of!(_sstorage) as usize,
            is_mmio: false,
            user_accessible: false,
            read: true,
            write: true,
            execute: false,
        });
    }

    // Add DCCM region if not being used for stack
    // Check if DCCM is available and not used for stack
    if !(MCU_MEMORY_MAP.dccm_offset..MCU_MEMORY_MAP.dccm_offset + MCU_MEMORY_MAP.dccm_size)
        .contains(&(addr_of!(STACK_MEMORY) as u32))
    {
        platform_regions.push(PlatformRegion {
            start_addr: MCU_MEMORY_MAP.dccm_offset as *const u8,
            size: MCU_MEMORY_MAP.dccm_size as usize,
            is_mmio: false,
            user_accessible: false,
            read: true,
            write: true,
            execute: false,
        });
    }

    // User-accessible MMIO (emulator control and UART)
    platform_regions.push(PlatformRegion {
        start_addr: 0x1000_0000 as *const u8,
        size: 0x1000_0000,
        is_mmio: true,
        user_accessible: true,
        read: true,
        write: true,
        execute: false,
    });

    // TODO: Why is this not in the McuMemoryMap? What is this?
    platform_regions.push(PlatformRegion {
        start_addr: 0x2000_8000 as *const u8,
        size: 0x1000,
        is_mmio: true,
        user_accessible: false,
        read: true,
        write: true,
        execute: false,
    });

    // Dummy DOE mailbox peripheral region
    #[cfg(any(feature = "doe", feature = "test-doe-transport-loopback"))]
    platform_regions.push(PlatformRegion {
        start_addr: 0x2f00_0000 as *const u8,
        size: 0x10_1000,
        is_mmio: true,
        user_accessible: false,
        read: true,
        write: true,
        execute: false,
    });

    // LPCIP USB 2.2 Device 0 CSRs and packet SRAM
    #[cfg(any(feature = "mctp-usb", feature = "test-mctp-usb-loopback"))]
    {
        platform_regions.push(PlatformRegion {
            start_addr: caliptra_mcu_registers_generated::usb_combo::USB_COMBO_ADDR as *const u8,
            size: 0x2000,
            is_mmio: true,
            user_accessible: false,
            read: true,
            write: true,
            execute: false,
        });
        platform_regions.push(PlatformRegion {
            start_addr: caliptra_mcu_registers_generated::usb_dev0_mem::USB_DEV0_MEM_ADDR
                as *const u8,
            size: 0x1_0000,
            is_mmio: true,
            user_accessible: false,
            read: true,
            write: true,
            execute: false,
        });
    }

    // AXICDMA
    platform_regions.push(PlatformRegion {
        start_addr: caliptra_mcu_registers_generated::axicdma::AXICDMA_ADDR as *const u8,
        size: 0x1000,
        is_mmio: true,
        user_accessible: false,
        read: true,
        write: true,
        execute: false,
    });

    // The emulator root bus owns this dedicated region across MCU resets, and
    // shipped ROM accesses the same bytes directly through SimpleFlash. Keep it
    // kernel-only; Runtime userspace reaches it through a bounded flash syscall.
    #[cfg(any(feature = "dot-mci-mailbox", feature = "dot-spdm-vdm"))]
    platform_regions.push(PlatformRegion {
        start_addr: 0x8100_0000 as *const u8,
        size: caliptra_mcu_config::DOT_BLOB_STORE_SIZE,
        is_mmio: true,
        user_accessible: false,
        read: true,
        write: true,
        execute: false,
    });

    // Create PMP configuration
    let config = PlatformPMPConfig {
        regions: &platform_regions,
        memory_map: &MCU_MEMORY_MAP,
    };

    // Generate PMP region list using the shared infrastructure
    let pmp_regions = caliptra_mcu_platforms_common::pmp_config::create_pmp_regions(config)
        .expect("Failed to create PMP regions");

    caliptra_mcu_romtime::println!("PMP Regions:");
    caliptra_mcu_romtime::println!("{}", pmp_regions);
    #[cfg(feature = "test-pmp-rom-patching")]
    let (pmp_test_scenario, actual_kernel_entries) = (
        crate::tests::pmp_rom_patching_test::pre_pmp_init(),
        pmp_regions.total_entries(),
    );
    let epmp = VeeRProtectionMMLEPMP::new(pmp_regions).unwrap();
    #[cfg(feature = "test-pmp-rom-patching")]
    crate::tests::pmp_rom_patching_test::verify_post_pmp_init(
        pmp_test_scenario,
        actual_kernel_entries,
    );
    caliptra_mcu_romtime::println!("Finished setting up PMP");

    // initialize capabilities
    let process_mgmt_cap = create_capability!(capabilities::ProcessManagementCapability);
    let memory_allocation_cap = create_capability!(capabilities::MemoryAllocationCapability);

    let board_kernel = static_init!(kernel::Kernel, kernel::Kernel::new(&*addr_of!(PROCESSES)));

    // Configure kernel debug gpios as early as possible
    kernel::debug::assign_gpios(None, None, None);

    let timers = &*addr_of!(TIMERS);

    // Create a shared virtualization mux layer on top of a single hardware
    // alarm.
    let mux_alarm = static_init!(MuxAlarm<'static, InternalTimers>, MuxAlarm::new(timers));
    hil::time::Alarm::set_alarm_client(timers, mux_alarm);

    // Alarm
    let virtual_alarm_user = static_init!(
        VirtualMuxAlarm<'static, InternalTimers>,
        VirtualMuxAlarm::new(mux_alarm)
    );
    virtual_alarm_user.setup();

    let systick_virtual_alarm = static_init!(
        VirtualMuxAlarm<'static, InternalTimers>,
        VirtualMuxAlarm::new(mux_alarm)
    );
    systick_virtual_alarm.setup();

    let alarm = static_init!(
        capsules_core::alarm::AlarmDriver<'static, VirtualMuxAlarm<'static, InternalTimers>>,
        capsules_core::alarm::AlarmDriver::new(
            virtual_alarm_user,
            board_kernel.create_grant(capsules_core::alarm::DRIVER_NUM, &memory_allocation_cap)
        )
    );
    hil::time::Alarm::set_alarm_client(virtual_alarm_user, alarm);

    let mbox_dma_driver = static_init!(
        caliptra_mcu_dma_driver::axicdma::AxiCDMA<'static, InternalTimers<'static>>,
        caliptra_mcu_dma_driver::axicdma::AxiCDMA::new(
            caliptra_mcu_dma_driver::axicdma::DMA_CTRL_BASE,
            false,
            None,
        )
    );
    let mbox_staging_addr = if cfg!(feature = "hw-2-1") {
        Some(MCU_MEMORY_MAP.staging_sram_offset as u64)
    } else {
        None
    };
    let mailbox = caliptra_mcu_components::mailbox::MailboxComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::mailbox::DRIVER_NUM,
        mux_alarm,
        mbox_dma_driver,
        #[cfg(feature = "test-caliptra-mailbox")]
        Some(100_000),
        #[cfg(not(feature = "test-caliptra-mailbox"))]
        Some(5_000_000),
    )
    .finalize(mailbox_component_static!(
        InternalTimers<'static>,
        Some(MCU_MEMORY_MAP.soc_offset),
        Some(MCU_MEMORY_MAP.soc_offset),
        Some(MCU_MEMORY_MAP.mbox_offset),
        mbox_staging_addr
    ));
    mailbox.alarm.set_alarm_client(mailbox);

    let caliptra_soc = static_init!(
        caliptra_mcu_romtime::CaliptraSoC,
        caliptra_mcu_romtime::CaliptraSoC::new(
            Some(MCU_MEMORY_MAP.soc_offset),
            Some(MCU_MEMORY_MAP.soc_offset),
            Some(MCU_MEMORY_MAP.mbox_offset)
        )
    );

    let caliptra = static_init!(
        caliptra_mcu_capsules_runtime::caliptra::Caliptra,
        caliptra_mcu_capsules_runtime::caliptra::Caliptra::new(
            board_kernel.create_grant(
                caliptra_mcu_capsules_runtime::caliptra::DRIVER_NUM,
                &memory_allocation_cap
            ),
            caliptra_soc,
        )
    );

    let mci_regs = unsafe {
        caliptra_mcu_romtime::StaticRef::new(MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci)
    };
    let emulator_peripherals =
        static_init!(EmulatorPeripherals, EmulatorPeripherals::new(mux_alarm));
    emulator_peripherals.init();
    EMULATOR_PERIPHERALS = Some(emulator_peripherals);

    let peripherals = static_init!(
        VeeRDefaultPeripherals,
        VeeRDefaultPeripherals::new(emulator_peripherals, mux_alarm, &MCU_MEMORY_MAP, mci_regs)
    );

    #[cfg(any(
        feature = "spdm",
        feature = "streaming-boot",
        feature = "firmware-update",
        feature = "mctp-vdm-service",
        feature = "test-mctp-capsule-loopback",
        feature = "test-mctp-usb-loopback"
    ))]
    // Read directly from OTP so endpoint identity does not depend on the ROM ABI.
    let mctp_endpoint_uuid = match peripherals.otp.read_idevid_manufacturer_serial_number() {
        Ok(uuid) => uuid,
        Err(err) => {
            caliptra_mcu_romtime::println!(
                "[mcu-runtime] UUID missing or invalid in OTP ({err:?}), using zero UUID"
            );
            [0; 16]
        }
    };

    let mci = caliptra_mcu_components::mci::MciComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::mci::DRIVER_NUM,
        &peripherals.mci,
        &peripherals.lifecycle,
        &peripherals.otp,
    )
    .finalize(kernel::static_buf!(caliptra_mcu_capsules_runtime::mci::Mci));

    let mcu_mbox1_staging_sram = caliptra_mcu_components::mbox_sram::MboxSramComponent::new(
        peripherals.mci.registers.clone(),
        board_kernel,
        caliptra_mcu_capsules_runtime::mbox_sram::DRIVER_NUM_MCU_MBOX1_SRAM,
        core::slice::from_raw_parts_mut(
            (MCU_MEMORY_MAP.mci_offset + caliptra_mcu_mbox_driver::MCU_MBOX1_SRAM_OFFSET)
                as *mut u32,
            1024 * 1024, // Allocate 1MB
        ),
        mux_alarm,
    )
    .finalize(mbox_sram_component_static!(InternalTimers<'static>));

    #[cfg(feature = "ocp-lock")]
    let ocp_lock_ctx = handoff.as_ref().map(|ho| {
        let state = caliptra_mcu_capsules_runtime::otp::OcpLockState {
            total_slots: ho.rom.ocp_lock.hek_state.total_slots,
            active_slot: ho.rom.ocp_lock.hek_state.active_slot,
        };
        caliptra_mcu_capsules_runtime::otp::OcpLockContext::new(
            state,
            &caliptra_mcu_platforms_common::ocp_lock_platform::RUNTIME_OCP_LOCK_PLATFORM,
        )
    });

    let otp = caliptra_mcu_components::otp::OtpComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::otp::DRIVER_NUM,
        #[cfg(feature = "ocp-lock")]
        ocp_lock_ctx,
        &peripherals.otp,
    )
    .finalize(kernel::static_buf!(caliptra_mcu_capsules_runtime::otp::Otp));

    let chip = static_init!(
        VeeRChip,
        caliptra_mcu_tock_veer::chip::VeeR::new(peripherals, epmp)
    );
    chip.init(addr_of!(_pic_vector_table) as u32);
    CHIP = Some(chip);

    // Create a shared UART channel for the console and for kernel debug.
    // The DebugWriter must always be initialized because the kernel's `debug!()`
    // macro and panic/fault handlers unconditionally call `get_debug_writer()`.
    let uart_mux = components::console::UartMuxComponent::new(&emulator_peripherals.uart, 115200)
        .finalize(components::uart_mux_component_static!());

    // Create the debugger object that handles calls to `debug!()`.
    // Must always be present — the kernel's panic handler and fault diagnostics
    // require it.  The `no_debug_panics` feature only gates process-info
    // printing, not the writer itself.
    components::debug_writer::DebugWriterComponent::new(uart_mux)
        .finalize(components::debug_writer_component_static!());

    // LowLevelDebug capsule (alert-code printer used by user-app panic
    // handlers).  Stripped in `release` builds.
    #[cfg(not(feature = "release"))]
    let lldb = Some(
        components::lldb::LowLevelDebugComponent::new(
            board_kernel,
            capsules_core::low_level_debug::DRIVER_NUM,
            uart_mux,
        )
        .finalize(components::low_level_debug_component_static!()),
    );
    #[cfg(feature = "release")]
    let lldb = None;

    // Setup the console.  Userspace `Console::<>::writer()` writes to this
    // syscall driver.  Stripped in `release` builds; user-app `writeln!()` calls use `let _ = ...`
    // so the syscall returning `NoDevice` does not panic.
    #[cfg(not(feature = "release"))]
    let console = Some(
        components::console::ConsoleComponent::new(
            board_kernel,
            capsules_core::console::DRIVER_NUM,
            uart_mux,
        )
        .finalize(components::console_component_static!()),
    );
    #[cfg(feature = "release")]
    let console = None;

    // Create a process printer for panic.
    // Disabled by default as this takes almost 20 KB of code space.  Use the
    // attribute form (not `if cfg!(...)`) so the body — which references
    // `uart_mux` — is excluded from compilation when the feature is off.
    #[cfg(not(feature = "release"))]
    {
        let process_printer = components::process_printer::ProcessPrinterTextComponent::new()
            .finalize(components::process_printer_text_component_static!());
        PROCESS_PRINTER = Some(process_printer);

        let process_console = components::process_console::ProcessConsoleComponent::new(
            board_kernel,
            uart_mux,
            mux_alarm,
            process_printer,
            None,
        )
        .finalize(components::process_console_component_static!(
            InternalTimers
        ));
        let _ = process_console.start();
    }

    #[cfg(any(
        feature = "spdm",
        feature = "streaming-boot",
        feature = "firmware-update",
        feature = "mctp-vdm-service",
        feature = "test-mctp-capsule-loopback"
    ))]
    let mux_mctp = {
        #[cfg(feature = "mctp-usb")]
        {
            caliptra_mcu_romtime::println!("[mcu-runtime] Active transport for MCTP: USB");
            caliptra_mcu_components::mux_mctp::MCTPUsbMuxComponent::new(
                &emulator_peripherals.usb,
                mux_alarm,
            )
            .with_uuid(mctp_endpoint_uuid)
            .finalize(caliptra_mcu_components::mctp_usb_mux_component_static!(
                InternalTimers
            ))
        }
        #[cfg(not(feature = "mctp-usb"))]
        {
            if MCU_STRAPS.active_i3c > 1 {
                caliptra_mcu_romtime::println!(
                    "[mcu-runtime] WARNING: invalid active_i3c value {}, falling back to 0",
                    MCU_STRAPS.active_i3c
                );
            }
            let active_i3c_core = if MCU_STRAPS.active_i3c == 1 {
                &peripherals.i3c1
            } else {
                &peripherals.i3c
            };
            caliptra_mcu_romtime::println!(
                "[mcu-runtime] Active I3C core for MCTP: {}",
                MCU_STRAPS.active_i3c
            );
            caliptra_mcu_components::mux_mctp::MCTPMuxComponent::new(active_i3c_core, mux_alarm)
                .with_uuid(mctp_endpoint_uuid)
                .finalize(mctp_mux_component_static!(InternalTimers, MCTPI3CBinding))
        }
    };

    #[cfg(all(
        feature = "mctp-usb",
        any(
            feature = "spdm",
            feature = "streaming-boot",
            feature = "firmware-update",
            feature = "mctp-vdm-service"
        )
    ))]
    type ActiveMctpBinding =
        caliptra_mcu_capsules_runtime::mctp::usb_binding::MCTPUsbBinding<'static>;
    #[cfg(all(
        not(feature = "mctp-usb"),
        any(
            feature = "spdm",
            feature = "streaming-boot",
            feature = "firmware-update",
            feature = "mctp-vdm-service"
        )
    ))]
    type ActiveMctpBinding =
        caliptra_mcu_capsules_runtime::mctp::transport_binding::MCTPI3CBinding<'static>;

    #[cfg(feature = "spdm")]
    let mctp_spdm = caliptra_mcu_components::mctp_driver::MCTPDriverComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::mctp::driver::MCTP_SPDM_DRIVER_NUM,
        mux_mctp,
        MessageType::Spdm,
    )
    .finalize(mctp_driver_component_static!(
        InternalTimers,
        ActiveMctpBinding
    ));

    // let mctp_secure_spdm = caliptra_mcu_components::mctp_driver::MCTPDriverComponent::new(
    //     board_kernel,
    //     caliptra_mcu_capsules_runtime::mctp::driver::MCTP_SECURE_SPDM_DRIVER_NUM,
    //     mux_mctp,
    //     MessageType::SecureSpdm,
    // )
    // .finalize(mctp_driver_component_static!(InternalTimers, ActiveMctpBinding));

    #[cfg(any(feature = "streaming-boot", feature = "firmware-update"))]
    let mctp_pldm = caliptra_mcu_components::mctp_driver::MCTPDriverComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::mctp::driver::MCTP_PLDM_DRIVER_NUM,
        mux_mctp,
        MessageType::Pldm,
    )
    .finalize(mctp_driver_component_static!(
        InternalTimers,
        ActiveMctpBinding
    ));

    // Enable MCTP Caliptra VDM driver
    #[cfg(feature = "mctp-vdm-service")]
    let mctp_caliptra = caliptra_mcu_components::mctp_driver::MCTPDriverComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::mctp::driver::MCTP_CALIPTRA_DRIVER_NUM,
        mux_mctp,
        MessageType::Caliptra,
    )
    .finalize(mctp_driver_component_static!(
        InternalTimers,
        ActiveMctpBinding
    ));
    #[cfg(feature = "mctp-vdm-service")]
    caliptra_mcu_romtime::println!("[mcu-runtime] MCTP Caliptra driver component initialized");

    // Set up a SPDM over DOE capsule.
    #[cfg(feature = "doe")]
    let doe_spdm = caliptra_mcu_components::doe::DoeComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::doe::driver::DOE_SPDM_DRIVER_NUM,
        &emulator_peripherals.doe_transport,
    )
    .finalize(doe_component_static!(
        caliptra_mcu_doe_mbox_driver::EmulatedDoeTransport<'static, InternalTimers<'static>>
    ));

    #[cfg(feature = "test-mctp-usb-loopback")]
    let mux_mctp_usb = caliptra_mcu_components::mux_mctp::MCTPUsbMuxComponent::new(
        &emulator_peripherals.usb,
        mux_alarm,
    )
    .with_uuid(mctp_endpoint_uuid)
    .finalize(caliptra_mcu_components::mctp_usb_mux_component_static!(
        InternalTimers
    ));

    peripherals.init();

    // Create a mux for the physical flash controller
    let mux_primary_flash =
        components::flash::FlashMuxComponent::new(&emulator_peripherals.primary_flash_ctrl)
            .finalize(components::flash_mux_component_static!(
                caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl
            ));

    #[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
    let mut flash_partitions: [Option<&'static FlashPartition<'static>>;
        caliptra_mcu_config_emulator::flash::FLASH_PARTITIONS_COUNT] =
        [None; caliptra_mcu_config_emulator::flash::FLASH_PARTITIONS_COUNT];

    #[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
    instantiate_flash_partitions!(
        flash_partition_list_primary,
        flash_partitions,
        board_kernel,
        mux_primary_flash,
        caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl,
        caliptra_mcu_flash_ctrl_emulator::ERASE_SECTOR_SIZE
    );

    // Create a mux for the recovery flash controller
    #[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
    let mux_secondary_flash =
        components::flash::FlashMuxComponent::new(&emulator_peripherals.secondary_flash_ctrl)
            .finalize(components::flash_mux_component_static!(
                caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl
            ));

    #[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
    instantiate_flash_partitions!(
        flash_partition_list_secondary,
        flash_partitions,
        board_kernel,
        mux_secondary_flash,
        caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl,
        caliptra_mcu_flash_ctrl_emulator::ERASE_SECTOR_SIZE
    );

    #[cfg(any(feature = "dot-mci-mailbox", feature = "dot-spdm-vdm"))]
    // SAFETY: the emulator root bus maps this exact 4 KiB range as dedicated
    // DOT storage, and MemoryFlash takes its sole mutable kernel reference.
    let dot_blob_memory = core::slice::from_raw_parts_mut(
        0x8100_0000 as *mut u8,
        caliptra_mcu_config::DOT_BLOB_STORE_SIZE,
    );
    #[cfg(any(feature = "dot-mci-mailbox", feature = "dot-spdm-vdm"))]
    let dot_blob_store =
        caliptra_mcu_components::memory_flash_partition::MemoryFlashPartitionComponent::new(
            board_kernel,
            caliptra_mcu_config::DOT_BLOB_STORE_DRIVER_NUM as usize,
            dot_blob_memory,
        )
        .finalize(memory_flash_partition_component_static!());

    #[cfg(feature = "test-logging-driver")]
    let (test_logs, test_log_controls) = {
        use caliptra_mcu_capsules_runtime::logging::driver::{LoggingFlashDriver, BUF_LEN};
        use kernel::hil::log::{LogRead, LogWrite};

        let log = static_init!(ControlledLog, ControlledLog::new(board_kernel));
        let exit_log = static_init!(ControlledLog, ControlledLog::new(board_kernel));
        let driver = static_init!(
            LoggingFlashDriver<'static>,
            LoggingFlashDriver::new(
                log,
                LOG_DRIVER,
                board_kernel.create_grant(LOG_DRIVER, &memory_allocation_cap),
                static_init!([u8; BUF_LEN], [0; BUF_LEN]),
            )
        );
        let exit_driver = static_init!(
            LoggingFlashDriver<'static>,
            LoggingFlashDriver::new(
                exit_log,
                EXIT_LOG_DRIVER,
                board_kernel.create_grant(EXIT_LOG_DRIVER, &memory_allocation_cap),
                static_init!([u8; BUF_LEN], [0; BUF_LEN]),
            )
        );
        log.set_read_client(driver);
        log.set_append_client(driver);
        exit_log.set_read_client(exit_driver);
        exit_log.set_append_client(exit_driver);
        ([&*driver, &*exit_driver], [&*log, &*exit_log])
    };

    #[cfg(feature = "userspace-log")]
    let mut logging_flash: [Option<
        &'static caliptra_mcu_capsules_runtime::logging::driver::LoggingFlashDriver<'static>,
    >;
        caliptra_mcu_config_emulator::flash::LOGGING_FLASH_INSTANCE_COUNT] =
        [None; caliptra_mcu_config_emulator::flash::LOGGING_FLASH_INSTANCE_COUNT];

    #[cfg(feature = "userspace-log")]
    instantiate_logging_flash!(
        logging_flash_list,
        logging_flash,
        board_kernel,
        mux_primary_flash,
        caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl,
        caliptra_mcu_flash_ctrl_emulator::PAGE_SIZE,
        true
    );

    const CALIPTRA_SRAM_AXI_BASE: u32 = 0xA8C0_0000;
    // Exclude the persistent storage reservation (_sstorage.._estorage) at the end
    // of SRAM so DMA cannot read or write kernel-only storage.
    // When built outside the firmware-bundler (e.g. cargo check), _sstorage ==
    // _estorage == 0, so fall back to the full declared SRAM size.
    let dma_sram_size = if addr_of!(_sstorage) as usize != addr_of!(_estorage) as usize {
        (addr_of!(_sstorage) as u32)
            .saturating_sub(MCU_MEMORY_MAP.sram_offset)
            .min(MCU_MEMORY_MAP.sram_size)
    } else {
        MCU_MEMORY_MAP.sram_size
    };

    #[cfg(feature = "userspace-ram-log")]
    let mut logging_ram: [Option<
        &'static caliptra_mcu_capsules_runtime::logging::driver::LoggingRamDriver<'static>,
    >; caliptra_mcu_config_emulator::ram::LOGGING_RAM_INSTANCE_COUNT] =
        [None; caliptra_mcu_config_emulator::ram::LOGGING_RAM_INSTANCE_COUNT];

    #[cfg(feature = "userspace-ram-log")]
    instantiate_logging_ram!(
        logging_ram_list,
        logging_ram,
        board_kernel,
        !cfg!(feature = "test-log-ram-linear")
    );

    let dma = caliptra_mcu_components::dma::DmaComponent::new(
        &emulator_peripherals.dma,
        board_kernel,
        caliptra_mcu_capsules_emulator::dma::DMA_CTRL_DRIVER_NUM,
        MCU_MEMORY_MAP.sram_offset,
        dma_sram_size,
        CALIPTRA_SRAM_AXI_BASE,
    )
    .finalize(kernel::static_buf!(
        caliptra_mcu_capsules_emulator::dma::Dma<'static>
    ));

    // ExternalOTP: Async flash-backed implementation using the primary flash mux.
    // OTP data is stored in the EMULATED_EXT_OTP_PARTITION region of primary flash,
    // accessed through a dedicated FlashUser to avoid register conflicts.
    use caliptra_mcu_external_otp_driver::hil::ExternalOtpPartitionInfo;
    use caliptra_mcu_external_otp_emulator::ext_flash_otp::ExtFlashBackedExternalOtp;

    const EXTERNAL_OTP_PARTITIONS: &[ExternalOtpPartitionInfo] = &[
        ExternalOtpPartitionInfo {
            id: 0x01,
            size: 547,
        }, // IDevID ECC Cert
        ExternalOtpPartitionInfo {
            id: 0x02,
            size: 7741,
        }, // IDevID MLDSA certificate
    ];

    // Create a dedicated FlashUser from the primary flash mux for OTP access.
    let otp_fl_user = components::flash::FlashUserComponent::new(mux_primary_flash).finalize(
        components::flash_user_component_static!(
            caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl
        ),
    );

    // Bridge page-level flash to byte-addressed FlashStorage.
    let otp_page_buffer = static_init!(
        caliptra_mcu_flash_ctrl_emulator::EmulatedFlashPage,
        caliptra_mcu_flash_ctrl_emulator::EmulatedFlashPage::default()
    );
    let otp_fs_to_pages = static_init!(
        caliptra_mcu_flash_driver::flash_storage_to_pages::FlashStorageToPages<
            'static,
            capsules_core::virtualizers::virtual_flash::FlashUser<
                'static,
                caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl<'static>,
            >,
        >,
        caliptra_mcu_flash_driver::flash_storage_to_pages::FlashStorageToPages::new(
            otp_fl_user,
            otp_page_buffer,
            caliptra_mcu_flash_ctrl_emulator::ERASE_SECTOR_SIZE,
        )
    );
    kernel::hil::flash::HasClient::set_client(otp_fl_user, otp_fs_to_pages);

    let otp_buffer = static_init!([u8; 4], [0u8; 4]);

    let external_otp_driver = static_init!(
        ExtFlashBackedExternalOtp<'static>,
        ExtFlashBackedExternalOtp::new(
            EXTERNAL_OTP_PARTITIONS,
            otp_fs_to_pages,
            EMULATED_EXT_OTP_PARTITION.offset,
            otp_buffer,
        )
    );
    caliptra_mcu_flash_driver::hil::FlashStorage::set_client(otp_fs_to_pages, external_otp_driver);

    let external_otp = caliptra_mcu_components::external_otp::ExternalOtpComponent::new(
        external_otp_driver,
        board_kernel,
        caliptra_mcu_capsules_runtime::external_otp::EXTERNAL_OTP_DRIVER_NUM,
    )
    .finalize(external_otp_component_static!());

    // DPE Handle Store + Software PCR Store + SPDM Retained SRAM Store: backed by
    // the persistent storage SRAM reservation (_sstorage.._estorage). The region
    // is split as:
    //   [_sstorage .. _sstorage + DPE_STORE_SIZE)                    → DPE Handle Store
    //   [_sstorage + DPE_STORE_SIZE .. + PCR_STORE_SIZE)             → Software PCR Store
    //   [_sstorage + DPE_STORE_SIZE + PCR_STORE_SIZE .. _estorage)   → SPDM State Store
    // When built outside the firmware-bundler (e.g. cargo check), _sstorage ==
    // _estorage == 0 so all slices are empty, which is safe.
    // Storage layout constants: board owns the split, capsules derive capacity
    // from the slice length they receive.
    const DPE_STORE_SIZE: usize = 0x400; // 1 KiB → DPE Handle Store
    #[cfg(not(feature = "test-spdm-session-retention"))]
    const PCR_STORE_SIZE: usize = 0xA00; // 2.5 KiB → Software PCR Store
    #[cfg(not(feature = "test-spdm-session-retention"))]
    const SPDM_STORE_SIZE: usize = 0x200; // 512 B → SPDM Persistent SRAM Store (1 session)
    #[cfg(feature = "test-spdm-session-retention")]
    const PCR_STORE_SIZE: usize = 0x800; // 2 KiB → Software PCR Store
    #[cfg(feature = "test-spdm-session-retention")]
    const SPDM_STORE_SIZE: usize = 0x400; // 1 KiB → SPDM Persistent SRAM Store (2 sessions)
    let (dpe_handle_store, pcr_store, spdm_state_store) = {
        let start = addr_of!(_sstorage) as *mut u8;
        let end = addr_of!(_estorage) as usize;
        let total_len = end.saturating_sub(start as usize);
        let dpe_len = DPE_STORE_SIZE.min(total_len);
        let pcr_len = PCR_STORE_SIZE.min(total_len.saturating_sub(dpe_len));
        let spdm_len = SPDM_STORE_SIZE.min(total_len.saturating_sub(dpe_len + pcr_len));
        let full: &'static mut [u8] = core::slice::from_raw_parts_mut(start, total_len);
        let (dpe_sram, rest) = full.split_at_mut(dpe_len);
        let (pcr_sram, rest) = rest.split_at_mut(pcr_len);
        let spdm_sram = &mut rest[..spdm_len];
        let dpe = caliptra_mcu_components::dpe_handle_store::DpeHandleStoreComponent::new(
            board_kernel,
            caliptra_mcu_capsules_runtime::dpe_handle_store::DRIVER_NUM,
            dpe_sram,
        )
        .finalize(dpe_handle_store_component_static!());
        let pcr = caliptra_mcu_components::soft_pcr_store::SoftPcrStoreComponent::new(
            board_kernel,
            caliptra_mcu_capsules_runtime::soft_pcr_store::DRIVER_NUM,
            pcr_sram,
        )
        .finalize(soft_pcr_store_component_static!());
        let spdm =
            caliptra_mcu_components::persistent_sram_store::PersistentSramStoreComponent::new(
                board_kernel,
                caliptra_mcu_capsules_runtime::persistent_sram_store::DRIVER_NUM,
                spdm_sram,
            )
            .finalize(persistent_sram_store_component_static!());
        (dpe, pcr, spdm)
    };

    // MCU mailbox0 capsule
    #[cfg(feature = "mcu-mbox-service")]
    let mcu_mbox0 = caliptra_mcu_components::mcu_mbox::McuMboxComponent::new(
        board_kernel,
        caliptra_mcu_capsules_runtime::mcu_mbox::MCU_MBOX0_DRIVER_NUM,
        &peripherals.mcu_mbox0,
        caliptra_mcu_config_emulator::EMULATOR_MCU_MBOX0_PL0_AXI_USERS,
    )
    .finalize(mcu_mbox_component_static!(
        caliptra_mcu_mbox_driver::McuMailbox<'static, InternalTimers<'static>>
    ));

    #[allow(static_mut_refs)]
    let system = caliptra_mcu_components::system::SystemComponent::new(&mut EMULATOR_EXITER)
        .finalize(kernel::static_buf!(
            caliptra_mcu_capsules_runtime::system::System<'static, EmulatorExiter>
        ));

    // Need to enable all interrupts for Tock Kernel
    chip.enable_pic_interrupts();
    chip.enable_timer_interrupts();

    // enable interrupts globally
    csr::CSR
        .mie
        .modify(csr::mie::mie::mext::SET + csr::mie::mie::msoft::SET + csr::mie::mie::BIT29::SET);
    csr::CSR.mstatus.modify(csr::mstatus::mstatus::mie::SET);

    #[cfg(any(
        feature = "spdm",
        feature = "streaming-boot",
        feature = "firmware-update",
        feature = "mctp-vdm-service",
        feature = "test-mctp-capsule-loopback"
    ))]
    {
        caliptra_mcu_romtime::println!("[mcu-runtime] MUX MCTP enable");
        mux_mctp.enable();
    }

    #[cfg(feature = "test-mctp-usb-loopback")]
    {
        caliptra_mcu_romtime::println!("[mcu-runtime] MUX MCTP USB enable");
        mux_mctp_usb.enable();
    }

    caliptra_mcu_romtime::println!("[mcu-runtime] MCU initialization complete.");
    caliptra_mcu_romtime::println!("[mcu-runtime] Entering main loop.");

    let scheduler =
        components::sched::cooperative::CooperativeComponent::new(&*addr_of!(PROCESSES))
            .finalize(components::cooperative_component_static!(NUM_PROCS));

    let scheduler_timer = static_init!(
        VirtualSchedulerTimer<VirtualMuxAlarm<'static, InternalTimers<'static>>>,
        VirtualSchedulerTimer::new(systick_virtual_alarm)
    );

    let veer = static_init!(
        VeeR,
        VeeR {
            alarm,
            console,
            lldb,
            scheduler,
            scheduler_timer,
            #[cfg(feature = "spdm")]
            mctp_spdm,
            // mctp_secure_spdm,
            #[cfg(any(feature = "streaming-boot", feature = "firmware-update"))]
            mctp_pldm,
            #[cfg(feature = "mctp-vdm-service")]
            mctp_caliptra,
            #[cfg(feature = "doe")]
            doe_spdm,
            #[cfg(any(feature = "flash-boot", feature = "firmware-update"))]
            flash_partitions,
            mailbox,
            caliptra,
            dma,
            #[cfg(feature = "test-logging-driver")]
            test_logs,
            #[cfg(feature = "test-logging-driver")]
            test_log_controls,
            #[cfg(feature = "userspace-log")]
            logging_flash,
            #[cfg(feature = "userspace-ram-log")]
            logging_ram,
            mci,
            #[cfg(feature = "mcu-mbox-service")]
            mcu_mbox0,
            mcu_mbox1_staging_sram,
            otp,
            external_otp,
            dpe_handle_store,
            pcr_store,
            spdm_state_store,
            #[cfg(any(feature = "dot-mci-mailbox", feature = "dot-spdm-vdm"))]
            dot_blob_store,
            system,
        }
    );

    #[cfg(not(any(
        feature = "test-mctp-capsule-loopback",
        feature = "test-mctp-usb-loopback"
    )))]
    kernel::process::load_processes(
        board_kernel,
        chip,
        core::slice::from_raw_parts(
            addr_of!(_sapps),
            addr_of!(_eapps) as usize - addr_of!(_sapps) as usize,
        ),
        core::slice::from_raw_parts_mut(
            addr_of_mut!(_sappmem),
            addr_of!(_eappmem) as usize - addr_of!(_sappmem) as usize,
        ),
        &mut *addr_of_mut!(PROCESSES),
        &FAULT_RESPONSE,
        &process_mgmt_cap,
    )
    .unwrap_or_else(|err| {
        caliptra_mcu_romtime::println!("[mcu-runtime] Error loading processes!");
        caliptra_mcu_romtime::println!("{:?}", err);
    });

    #[cfg(feature = "test-logging-driver")]
    {
        let mut loaded = 0;
        board_kernel.process_each_capability(&process_mgmt_cap, |process| {
            loaded += 1;
            caliptra_mcu_romtime::println!(
                "[logging-driver] loaded {} state {:?}",
                process.get_process_name(),
                process.get_state()
            );
        });
        if loaded != 2 {
            caliptra_mcu_romtime::println!(
                "logging-driver: FAIL: expected 2 loaded processes, found {}",
                loaded
            );
            crate::io::exit_emulator(1);
        }
    }

    // Used by flash driver integration tests.
    {
        PLATFORM = Some(veer);
        MAIN_CAP = Some(&create_capability!(capabilities::MainLoopCapability));
        BOARD = Some(board_kernel);
    }

    // Disable WDT and enable MCI interrupts before tests and the kernel loop.
    let mci: StaticRef<mci::regs::Mci> =
        unsafe { StaticRef::new(MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci) };
    let mci_wdt = caliptra_mcu_romtime::Mci::new(mci);
    mci_wdt.disable_wdt();

    mci.intr_block_rf_global_intr_en_r
        .modify(mci::bits::GlobalIntrEnT::NotifEn::SET + mci::bits::GlobalIntrEnT::ErrorEn::SET);
    mci.intr_block_rf_notif0_intr_en_r.modify(
        mci::bits::Notif0IntrEnT::NotifCptraMcuResetReqEn::SET
            + mci::bits::Notif0IntrEnT::NotifMbox0CmdAvailEn::SET,
    );

    run_kernel_tests(
        mux_alarm,
        emulator_peripherals,
        #[cfg(feature = "test-mctp-capsule-loopback")]
        mux_mctp,
        #[cfg(feature = "test-mctp-usb-loopback")]
        mux_mctp_usb,
    );

    // Re-disable WDT before entering the main kernel loop (tests may have
    // re-armed it).
    let mci: StaticRef<mci::regs::Mci> =
        unsafe { StaticRef::new(MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci) };
    let mci_wdt = caliptra_mcu_romtime::Mci::new(mci);
    mci_wdt.disable_wdt();

    mci_wdt.set_flow_milestone(McuBootMilestones::FIRMWARE_OS_INITIALIZED.into());
    (board_kernel, veer, chip)
}

#[allow(unused)]
pub fn run_kernel_op(loops: usize) {
    unsafe {
        for _i in 0..loops {
            BOARD.unwrap().kernel_loop_operation(
                PLATFORM.unwrap(),
                CHIP.unwrap(),
                None::<&kernel::ipc::IPC<0>>,
                true,
                MAIN_CAP.unwrap(),
            );
        }
    }
}

/// Run kernel-level tests selected by Cargo feature flags.
///
/// # Prerequisites
/// - MCI interrupts must be enabled (global + Mbox0CmdAvailable) before
///   calling this function. Mailbox tests such as `test-mcu-mbox-driver`
///   rely on interrupt-driven command delivery.
/// - The watchdog timer should be disabled so tests are not killed by it.
///
/// Exits the emulator if a test returns an exit code.
///
/// Each test arm is gated with `#[cfg(feature = "...")]` (attribute form, not
/// `if cfg!(...)`) so test bodies — including their `crate::tests::*` module
/// references and `storage_volume!()` allocations — are excluded from
/// compilation entirely when their feature is off.  This keeps the test code
/// out of production builds.
#[allow(unused_variables, unused_mut, unused_assignments)]
fn run_kernel_tests(
    mux_alarm: &'static MuxAlarm<'static, InternalTimers<'static>>,
    emulator_peripherals: &'static EmulatorPeripherals<'static>,
    #[cfg(feature = "test-mctp-capsule-loopback")]
    mux_mctp: &'static caliptra_mcu_capsules_runtime::mctp::mux::MuxMCTPDriver<
        'static,
        VirtualMuxAlarm<'static, InternalTimers<'static>>,
        caliptra_mcu_capsules_runtime::mctp::transport_binding::MCTPI3CBinding<'static>,
    >,
    #[cfg(feature = "test-mctp-usb-loopback")]
    mux_mctp_usb: &'static caliptra_mcu_capsules_runtime::mctp::mux::MuxMCTPDriver<
        'static,
        VirtualMuxAlarm<'static, InternalTimers<'static>>,
        caliptra_mcu_capsules_runtime::mctp::usb_binding::MCTPUsbBinding<'static>,
    >,
) {
    let mut exit: Option<u32> = None;

    #[cfg(feature = "test-handoff")]
    {
        caliptra_mcu_romtime::println!("Executing test-handoff");
        // Safety: Test code, no other users of Handoff table so it's safe to take a mutable reference.
        if let Some(ho) = unsafe { HandOff::new_mut() } {
            use caliptra_mcu_romtime::ocp_lock::HekSeedState;

            let ho_addr = ho.addr() as u32;
            let expected_addr = MCU_MEMORY_MAP.handoff_offset;
            if ho.rom.ocp_lock.hek_state.active_slot == 2
                && ho.rom.ocp_lock.hek_state.active_state == HekSeedState::Programmed
                && ho.rom.ocp_lock.hek_state.total_slots == 8
                && ho.firmware_boot_type()
                    == Some(caliptra_mcu_romtime::handoff::FirmwareBootType::Streaming)
                && ho.mcu_rom_capabilities().is_some_and(|capabilities| {
                    capabilities.contains(
                        caliptra_mcu_romtime::handoff::McuRomCapabilities::STREAMING_BOOT_I3C,
                    )
                })
                && ho_addr == expected_addr
                && ho.rom.fht_major_ver == caliptra_mcu_romtime::handoff::FHT_MAJOR_VERSION
                && ho.rom.fht_minor_ver == caliptra_mcu_romtime::handoff::FHT_MINOR_VERSION
            {
                caliptra_mcu_romtime::println!(
                    "[mcu-runtime] HandOff verification successful at 0x{:08x}",
                    ho_addr
                );
                exit = Some(0);
            } else {
                caliptra_mcu_romtime::println!(
                    "[mcu-runtime] HandOff verification FAILED: state={:?}, boot_type={:?}, rom_capabilities={:?}, addr=0x{:08x}, expected=0x{:08x}, ver={}.{}",
                    ho.rom.ocp_lock.hek_state,
                    ho.firmware_boot_type(),
                    ho.mcu_rom_capabilities(),
                    ho_addr,
                    expected_addr,
                    ho.rom.fht_major_ver,
                    ho.rom.fht_minor_ver,
                );
                exit = Some(1);
            }
        } else {
            caliptra_mcu_romtime::println!(
                "[mcu-runtime] HandOff verification FAILED: Handoff is None"
            );
            exit = Some(1);
        }
    }

    #[cfg(feature = "test-exit-immediately")]
    {
        caliptra_mcu_romtime::println!("Executing test-exit-immediately");
        exit = Some(0);
    }
    #[cfg(feature = "test-network-boot")]
    {
        caliptra_mcu_romtime::println!("Runtime booted from network");
        exit = Some(0);
    }
    #[cfg(feature = "test-i3c-simple")]
    {
        caliptra_mcu_romtime::println!("Executing test-i3c-simple");
        exit = crate::tests::i3c_target_test::run_test_i3c_simple();
    }
    #[cfg(feature = "test-i3c-constant-writes")]
    {
        caliptra_mcu_romtime::println!("Executing test-i3c-constant-writes");
        exit = crate::tests::i3c_target_test::run_test_i3c_constant_writes();
    }
    #[cfg(feature = "test-i3c-echo")]
    {
        exit = crate::tests::i3c_target_test::run_test_i3c_echo();
    }
    #[cfg(feature = "test-flash-ctrl-init")]
    {
        caliptra_mcu_romtime::println!("Executing test-flash-ctrl-init");
        exit = crate::tests::flash_ctrl_test::test_flash_ctrl_init();
    }
    #[cfg(feature = "test-flash-ctrl-read-write-page")]
    {
        caliptra_mcu_romtime::println!("Executing test-flash-ctrl-read-write-page");
        exit = crate::tests::flash_ctrl_test::test_flash_ctrl_read_write_page();
    }
    #[cfg(feature = "test-flash-ctrl-erase-page")]
    {
        caliptra_mcu_romtime::println!("Executing test-flash-ctrl-erase-page");
        exit = crate::tests::flash_ctrl_test::test_flash_ctrl_erase_page();
    }
    #[cfg(feature = "test-flash-storage-read-write")]
    {
        caliptra_mcu_romtime::println!("Executing test-flash-storage-read-write");
        exit = crate::tests::flash_storage_test::test_flash_storage_read_write();
    }
    #[cfg(feature = "test-flash-storage-erase")]
    {
        caliptra_mcu_romtime::println!("Executing test-flash-storage-erase");
        exit = crate::tests::flash_storage_test::test_flash_storage_erase();
    }
    #[cfg(feature = "test-mcu-rom-flash-access")]
    {
        caliptra_mcu_romtime::println!("Executing test-mcu-rom-flash-access");
        exit = Some(0);
    }
    #[cfg(feature = "test-doe-transport-loopback")]
    {
        caliptra_mcu_romtime::println!("Executing test-doe-transport-loopback");
        exit = crate::tests::doe_transport_test::test_doe_transport_loopback();
    }
    #[cfg(feature = "test-log-flash-circular")]
    {
        caliptra_mcu_romtime::println!("Executing test-log-flash-circular");
        unsafe {
            exit = crate::tests::circular_log_test::run(
                mux_alarm,
                &emulator_peripherals.primary_flash_ctrl,
            );
        }
    }
    #[cfg(feature = "test-log-flash-linear")]
    {
        caliptra_mcu_romtime::println!("Executing test-log-flash-linear");
        unsafe {
            exit = crate::tests::linear_log_test::run(
                mux_alarm,
                &emulator_peripherals.primary_flash_ctrl,
            );
        }
    }
    #[cfg(feature = "test-mcu-mbox-driver")]
    {
        caliptra_mcu_romtime::println!("Executing test-mcu-mbox-driver");
        exit = crate::tests::mcu_mbox_test::test_mcu_mbox();
    }
    #[cfg(feature = "test-mcu-mbox-soc-requester-loopback")]
    {
        caliptra_mcu_romtime::println!("Executing test-mcu-mbox-soc-requester-loopback");
        crate::tests::mcu_mbox_driver_loopback_test::test_mcu_mbox_soc_requester_loopback();
    }

    #[cfg(feature = "test-mctp-capsule-loopback")]
    {
        caliptra_mcu_romtime::println!("Executing test-mctp-capsule-loopback");
        crate::tests::mctp_test::test_mctp_capsule_loopback(mux_mctp);
    }

    #[cfg(feature = "test-mctp-usb-loopback")]
    {
        caliptra_mcu_romtime::println!("Executing test-mctp-usb-loopback");
        caliptra_mcu_platforms_common::tests::mctp_usb_test::test_mctp_usb_loopback(mux_mctp_usb);
    }

    if let Some(exit) = exit {
        caliptra_mcu_romtime::println!("[mcu-runtime] Exiting with code {}", exit);
        crate::io::exit_emulator(exit);
    }
}
