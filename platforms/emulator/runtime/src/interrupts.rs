// Licensed under the Apache-2.0 license

use crate::io::SemihostUart;
use caliptra_mcu_tock_veer::timers::InternalTimers;
use capsules_core::virtualizers::virtual_alarm::MuxAlarm;
use kernel::platform::chip::InterruptService;

pub const UART_IRQ: u8 = 0x10;
pub const MAIN_FLASH_CTRL_ERROR_IRQ: u8 = 0x13;
pub const MAIN_FLASH_CTRL_EVENT_IRQ: u8 = 0x14;
pub const RECOVERY_FLASH_CTRL_EVENT_IRQ: u8 = 0x15;
pub const RECOVERY_FLASH_CTRL_ERROR_IRQ: u8 = 0x16;
pub const DMA_EVENT_IRQ: u8 = 0x17;
pub const DMA_ERROR_IRQ: u8 = 0x18;
#[cfg(any(feature = "doe", feature = "test-doe-transport-loopback"))]
pub const DOE_MBOX_EVENT_IRQ: u8 = 0x19;
#[cfg(any(feature = "mctp-usb", feature = "test-mctp-usb-loopback"))]
pub const USB_IRQ: u8 = 0x1A;

pub struct EmulatorPeripherals<'a> {
    pub uart: SemihostUart<'a>,
    pub primary_flash_ctrl: caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl<'a>,
    pub secondary_flash_ctrl: caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl<'a>,
    pub dma: caliptra_mcu_dma_driver::axicdma::AxiCDMA<'a, InternalTimers<'a>>,
    #[cfg(any(feature = "doe", feature = "test-doe-transport-loopback"))]
    pub doe_transport: caliptra_mcu_doe_mbox_driver::EmulatedDoeTransport<'a, InternalTimers<'a>>,
    #[cfg(any(feature = "mctp-usb", feature = "test-mctp-usb-loopback"))]
    pub usb: caliptra_mcu_usb_driver::lpcip::LpcipUsbBulkDriver<'a>,
}

impl<'a> EmulatorPeripherals<'a> {
    pub fn new(alarm: &'a MuxAlarm<'a, InternalTimers<'a>>) -> Self {
        Self {
            uart: SemihostUart::new(),
            primary_flash_ctrl: caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl::new(
                caliptra_mcu_flash_ctrl_emulator::PRIMARY_FLASH_CTRL_BASE,
            ),
            secondary_flash_ctrl: caliptra_mcu_flash_ctrl_emulator::EmulatedFlashCtrl::new(
                caliptra_mcu_flash_ctrl_emulator::SECONDARY_FLASH_CTRL_BASE,
            ),
            dma: caliptra_mcu_dma_driver::axicdma::AxiCDMA::new(
                caliptra_mcu_dma_driver::axicdma::DMA_CTRL_BASE,
                false,
                Some(alarm),
            ),
            #[cfg(any(feature = "doe", feature = "test-doe-transport-loopback"))]
            doe_transport: caliptra_mcu_doe_mbox_driver::EmulatedDoeTransport::new(
                caliptra_mcu_doe_mbox_driver::DOE_MBOX_BASE,
                alarm,
            ),
            #[cfg(any(feature = "mctp-usb", feature = "test-mctp-usb-loopback"))]
            usb: caliptra_mcu_usb_driver::lpcip::LpcipUsbBulkDriver::new(
                caliptra_mcu_usb_driver::lpcip::UsbParams {
                    shared_phy_owner: true,
                    // Match emulator ROM's test-only VID/PID so runtime does not
                    // re-enumerate with a different identity.
                    registers: unsafe {
                        caliptra_mcu_romtime::StaticRef::new(
                            caliptra_mcu_registers_generated::usb_combo::USB_COMBO_ADDR as *const _,
                        )
                    },
                    packet_memory: unsafe {
                        caliptra_mcu_romtime::StaticRef::new(
                            caliptra_mcu_registers_generated::usb_dev0_mem::USB_DEV0_MEM_ADDR
                                as *const _,
                        )
                    },
                    vendor_id: 0xffff,
                    product_id: 0xffff,
                    device_revision: 0x0100,
                    self_powered: true,
                    max_power_2ma: 0,
                    remote_wakeup: false,
                    force_full_speed: false,
                    enable_hub: false,
                    enable_logs: false,
                    poll_limit: 10_000,
                },
            ),
        }
    }

    pub fn init(&'static self) {
        kernel::deferred_call::DeferredCallClient::register(&self.uart);
        self.uart.init();
        self.primary_flash_ctrl.init();
        self.secondary_flash_ctrl.init();
        self.dma.init();
        #[cfg(any(feature = "doe", feature = "test-doe-transport-loopback"))]
        self.doe_transport.init();
    }
}

impl<'a> InterruptService for EmulatorPeripherals<'a> {
    unsafe fn service_interrupt(&self, interrupt: u32) -> bool {
        if interrupt == UART_IRQ as u32 {
            self.uart.handle_interrupt();
            return true;
        } else if interrupt == MAIN_FLASH_CTRL_ERROR_IRQ as u32
            || interrupt == MAIN_FLASH_CTRL_EVENT_IRQ as u32
        {
            self.primary_flash_ctrl.handle_interrupt();
            return true;
        } else if interrupt == RECOVERY_FLASH_CTRL_ERROR_IRQ as u32
            || interrupt == RECOVERY_FLASH_CTRL_EVENT_IRQ as u32
        {
            self.secondary_flash_ctrl.handle_interrupt();
            return true;
        } else if interrupt == DMA_ERROR_IRQ as u32 || interrupt == DMA_EVENT_IRQ as u32 {
            self.dma.handle_interrupt();
            return true;
        }
        #[cfg(any(feature = "doe", feature = "test-doe-transport-loopback"))]
        if interrupt == DOE_MBOX_EVENT_IRQ as u32 {
            self.doe_transport.handle_interrupt();
            return true;
        }
        #[cfg(any(feature = "mctp-usb", feature = "test-mctp-usb-loopback"))]
        if interrupt == USB_IRQ as u32 {
            self.usb.handle_interrupt();
            return true;
        }
        false
    }
}
