// Licensed under the Apache-2.0 license

//! Test-only MCU1 kernel: no Core, OTP, mailbox service or userspace ownership.

use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_romtime::StaticRef;
use caliptra_mcu_tock_veer::{
    chip::{VeeR, TIMERS},
    pic::Pic,
    pmp::VeeRProtectionMMLEPMP,
    timers::InternalTimers,
};
use capsules_core::virtualizers::virtual_alarm::MuxAlarm;
use core::ptr::addr_of;
use kernel::{
    hil::time::Alarm,
    platform::{chip::InterruptService, KernelResources, SyscallDriverLookup},
    scheduler::cooperative::CooperativeSched,
    static_init,
    utilities::cells::OptionalCell,
};
use tock_registers::interfaces::ReadWriteable;

type Chip = VeeR<'static, Peripherals>;
static mut PROCESSES: [Option<&'static dyn kernel::process::Process>; 0] = [];

#[no_mangle]
pub static mut PIC: Pic = Pic::new(crate::MCU_MEMORY_MAP.pic_offset);
#[link_section = ".stack_buffer"]
#[used]
static mut STACK: [u8; 8192] = [0; 8192];

struct Peripherals {
    usb: OptionalCell<&'static crate::tests::usb_stress_test::StressService>,
}

impl InterruptService for Peripherals {
    unsafe fn service_interrupt(&self, interrupt: u32) -> bool {
        if interrupt == 3 {
            self.usb.map_or(false, |usb| {
                usb.handle_interrupt();
                true
            })
        } else {
            false
        }
    }
}

struct Resources {
    scheduler: CooperativeSched<'static>,
}

impl SyscallDriverLookup for Resources {
    fn with_driver<F, R>(&self, _: usize, f: F) -> R
    where
        F: FnOnce(Option<&dyn kernel::syscall::SyscallDriver>) -> R,
    {
        f(None)
    }
}

impl KernelResources<Chip> for Resources {
    type SyscallDriverLookup = Self;
    type SyscallFilter = ();
    type ProcessFault = ();
    type Scheduler = CooperativeSched<'static>;
    type SchedulerTimer = ();
    type WatchDog = ();
    type ContextSwitchCallback = ();

    fn syscall_driver_lookup(&self) -> &Self {
        self
    }
    fn syscall_filter(&self) -> &() {
        &()
    }
    fn process_fault(&self) -> &() {
        &()
    }
    fn scheduler(&self) -> &Self::Scheduler {
        &self.scheduler
    }
    fn scheduler_timer(&self) -> &() {
        &()
    }
    fn watchdog(&self) -> &() {
        &()
    }
    fn context_switch_callback(&self) -> &() {
        &()
    }
}

/// # Safety
/// Called once on MCU1 with interrupts disabled and initialized RAM.
pub unsafe fn main() {
    use caliptra_mcu_platforms_common::pmp_config::{create_pmp_regions, PlatformPMPConfig};
    use rv32i::csr::{mie::mie, mstatus::mstatus, CSR};

    use core::fmt::Write;
    let _ = writeln!(crate::io::Writer {}, "[mcu1-runtime] Starting kernel");
    rv32i::configure_trap_handler();
    let regions = [
        region(0xa9c0_0000, 0x20000, false, false, true),
        region(0xa9c2_0000, 0x60000, false, true, false),
        region(0xa420_0000, 0x2000, true, false, false),
        region(0xa800_0000, 0x1000, true, false, false),
        region(0xa440_0000, 0x1000, true, true, false),
        region(0xa450_0000, 0x40000, true, true, false),
        region(0xa401_0000, 0x2000, true, true, false),
        region(0x5000_0000, 0x4000, false, true, false),
    ];
    let pmp = create_pmp_regions(PlatformPMPConfig {
        regions: &regions,
        memory_map: &crate::MCU_MEMORY_MAP,
    })
    .expect("MCU1 PMP layout");
    let epmp = VeeRProtectionMMLEPMP::new(pmp).expect("MCU1 PMP setup");
    let _ = writeln!(crate::io::Writer {}, "[mcu1-runtime] PMP ready");
    let mci = StaticRef::new(crate::MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci);
    caliptra_mcu_romtime::Mci::new(mci).disable_wdt();
    let timers = &*addr_of!(TIMERS);
    timers.init_mtimer(mci);
    let mux = static_init!(MuxAlarm<'static, InternalTimers>, MuxAlarm::new(timers));
    timers.set_alarm_client(mux);
    let peripherals = static_init!(
        Peripherals,
        Peripherals {
            usb: OptionalCell::empty()
        }
    );
    let chip = static_init!(Chip, VeeR::new(peripherals, epmp));
    extern "C" {
        static _pic_vector_table: u32;
    }
    chip.init(addr_of!(_pic_vector_table) as u32);
    let _ = writeln!(crate::io::Writer {}, "[mcu1-runtime] PIC ready");
    let resources = static_init!(
        Resources,
        Resources {
            scheduler: CooperativeSched::new()
        }
    );
    let kernel = static_init!(kernel::Kernel, kernel::Kernel::new(&*addr_of!(PROCESSES)));
    let cap = kernel::create_capability!(kernel::capabilities::MainLoopCapability);
    crate::tests::usb_stress_test::start(mux, &peripherals.usb);
    chip.enable_pic_interrupts();
    chip.enable_timer_interrupts();
    CSR.mie.modify(mie::mext::SET + mie::mtimer::SET);
    CSR.mstatus.modify(mstatus::mie::SET);
    kernel.kernel_loop(resources, chip, None::<&kernel::ipc::IPC<0>>, &cap);
}

fn region(
    address: usize,
    size: usize,
    mmio: bool,
    write: bool,
    execute: bool,
) -> caliptra_mcu_platforms_common::pmp_config::PlatformRegion {
    caliptra_mcu_platforms_common::pmp_config::PlatformRegion {
        start_addr: address as *const u8,
        size,
        is_mmio: mmio,
        user_accessible: false,
        read: true,
        write,
        execute,
    }
}
