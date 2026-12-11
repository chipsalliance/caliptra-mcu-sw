// Licensed under the Apache-2.0 license

#[cfg(not(hw_rev = "latest"))]
compile_error!("USB kernel stress tests require latest hardware");

use caliptra_mcu_registers_generated::{mci, usb_combo};
use caliptra_mcu_romtime::StaticRef;
use caliptra_mcu_tock_veer::timers::InternalTimers;
use caliptra_mcu_usb_common::{UsbParams, UsbPoll, UsbStressBuffers, UsbStressDriver};
use capsules_core::virtualizers::virtual_alarm::{MuxAlarm, VirtualMuxAlarm};
use core::cell::{Cell, RefCell};
use kernel::deferred_call::{DeferredCall, DeferredCallClient};
use kernel::hil::time::{Alarm, AlarmClient, ConvertTicks, Time};
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;

type TestAlarm = VirtualMuxAlarm<'static, InternalTimers<'static>>;
#[cfg(not(feature = "test-usb-stress-dev0-htg940"))]
const START: u32 = 0x4353_5401;
const READY: u32 = 0x4353_5452;
const FAILED: u32 = 0x4353_5446;

pub(crate) struct StressService {
    driver: RefCell<UsbStressDriver>,
    alarm: &'static TestAlarm,
    mci: StaticRef<mci::regs::Mci>,
    started: Cell<bool>,
    failed: Cell<bool>,
    registers: StaticRef<usb_combo::regs::UsbCombo>,
    deferred_call: DeferredCall,
    reconnecting: Cell<bool>,
    #[cfg(feature = "test-usb-stress-mcu1-htg940")]
    startup_deadline: u64,
}

impl StressService {
    pub(crate) fn handle_interrupt(&self) {
        self.registers.dev0_csr_inten.set(0);
        self.deferred_call.set();
    }

    fn fail(&self, error: caliptra_mcu_usb_common::UsbError) {
        self.registers.dev0_csr_inten.set(0);
        caliptra_mcu_romtime::println!("[usb-stress-kernel] Device 0 failed: {:?}", error);
        self.mci.mci_reg_generic_output_wires[1].set(FAILED);
        self.failed.set(true);
    }

    fn start_requested(&self) -> bool {
        #[cfg(feature = "test-usb-stress-mcu1-htg940")]
        {
            let shared = unsafe { &*(0xa420_0000 as *const usb_combo::regs::UsbCombo) };
            let primary = unsafe { &*(0xa800_0000 as *const mci::regs::Mci) };
            primary.mci_reg_generic_output_wires[1].get() == READY
                && shared.hub_control.get() & 0x10001 == 0x10001
                && shared
                    .recovery_caliptra_ctrl
                    .is_set(usb_combo::bits::CaliptraCtrl::OcpPathDisable)
        }
        #[cfg(all(
            feature = "test-usb-stress-dev0-htg940",
            not(feature = "test-usb-stress-mcu1-htg940")
        ))]
        {
            true
        }
        #[cfg(not(feature = "test-usb-stress-dev0-htg940"))]
        {
            self.mci.mci_reg_generic_input_wires[0].get() == START
        }
    }

    fn schedule(&self) {
        self.alarm
            .set_alarm(self.alarm.now(), self.alarm.ticks_from_us(100));
    }

    fn service(&self) {
        let result = self.driver.borrow_mut().service_interrupt();
        match result {
            Ok(event) => {
                if event == UsbPoll::Disconnected {
                    self.reconnecting.set(true);
                    self.mci.mci_reg_generic_output_wires[1].set(0);
                } else if event == UsbPoll::BusReset && self.reconnecting.replace(false) {
                    self.mci.mci_reg_generic_output_wires[1].set(READY);
                }
                self.registers
                    .dev0_csr_inten
                    .set(self.driver.borrow().interrupt_mask());
                // A new SETUP can replace an OUT completion during service.
                // Its status flag must not depend on a second interrupt edge.
                if self.registers.dev0_csr_devcmdstat.get()
                    & (usb_combo::bits::DevcmdstatT::Setup::SET.value
                        | usb_combo::bits::DevcmdstatT::DresC::SET.value)
                    != 0
                {
                    self.handle_interrupt();
                }
            }
            Err(error) => self.fail(error),
        }
    }
}

impl AlarmClient for StressService {
    fn alarm(&self) {
        if self.failed.get() {
            return;
        }
        if self.started.get() {
            return;
        }
        let result = if self.start_requested() {
            self.driver.borrow_mut().initialize()
        } else {
            #[cfg(feature = "test-usb-stress-mcu1-htg940")]
            if caliptra_mcu_romtime::mcycle() >= self.startup_deadline {
                self.fail(caliptra_mcu_usb_common::UsbError::VbusTimeout);
                return;
            }
            self.schedule();
            return;
        };
        match result {
            Ok(()) => {
                if !self.started.replace(true) {
                    caliptra_mcu_romtime::println!("[usb-stress-kernel] Device 0 CST1 ready");
                    self.mci.mci_reg_generic_output_wires[1].set(READY);
                }
                self.registers.dev0_csr_introute.set(0);
                self.registers
                    .dev0_csr_inten
                    .set(self.driver.borrow().interrupt_mask());
            }
            Err(error) => {
                self.fail(error);
            }
        }
    }
}

impl DeferredCallClient for StressService {
    fn register(&'static self) {
        self.deferred_call.register(self);
    }

    fn handle_deferred_call(&self) {
        if self.failed.get() || !self.started.get() {
            return;
        }
        self.service();
    }
}

/// # Safety
/// Call once during kernel boot, before alarm dispatch begins.
pub(crate) unsafe fn start(
    mux: &'static MuxAlarm<'static, InternalTimers<'static>>,
    service_slot: &'static kernel::utilities::cells::OptionalCell<&'static StressService>,
) {
    static mut BUFFERS: UsbStressBuffers = UsbStressBuffers::new();
    let alarm = kernel::static_init!(TestAlarm, TestAlarm::new(mux));
    alarm.setup();
    let params = UsbParams {
        shared_phy_owner: !cfg!(feature = "test-usb-stress-mcu1-htg940"),
        registers: unsafe {
            StaticRef::new(if cfg!(feature = "test-usb-stress-mcu1-htg940") {
                0xa440_0000usize
            } else {
                0xa420_0000usize
            } as *const _)
        },
        packet_memory: unsafe {
            StaticRef::new(if cfg!(feature = "test-usb-stress-mcu1-htg940") {
                0xa450_0000usize
            } else {
                0xa430_0000usize
            } as *const _)
        },
        vendor_id: 0x0424,
        product_id: if cfg!(feature = "test-usb-stress-mcu1-htg940") {
            0x0008
        } else {
            0x0007
        },
        device_revision: 0x0102,
        self_powered: true,
        max_power_2ma: 0,
        remote_wakeup: false,
        force_full_speed: false,
        enable_hub: !cfg!(feature = "test-usb-stress-mcu1-htg940"),
        enable_logs: true,
        poll_limit: 1_000_000,
    };
    let registers = params.registers;
    // start() is called once; the buffers are zero-initialized in BSS, not on this stack.
    let buffers = unsafe { &mut *core::ptr::addr_of_mut!(BUFFERS) };
    let service = kernel::static_init!(
        StressService,
        StressService {
            driver: RefCell::new(UsbStressDriver::new(params, buffers)),
            alarm,
            mci: unsafe { StaticRef::new(crate::MCU_MEMORY_MAP.mci_offset as *const _) },
            started: Cell::new(false),
            failed: Cell::new(false),
            registers,
            deferred_call: DeferredCall::new(),
            reconnecting: Cell::new(false),
            #[cfg(feature = "test-usb-stress-mcu1-htg940")]
            startup_deadline: caliptra_mcu_romtime::mcycle().saturating_add(3_600_000_000),
        }
    );
    service.mci.mci_reg_generic_output_wires[1].set(0);
    DeferredCallClient::register(service);
    service_slot.set(service);
    alarm.set_alarm_client(service);
    service.schedule();
}
