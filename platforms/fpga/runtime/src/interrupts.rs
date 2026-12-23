// Licensed under the Apache-2.0 license

use crate::io::SemihostUart;
use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_tock_veer::timers::InternalTimers;
use capsules_core::virtualizers::virtual_alarm::MuxAlarm;
use kernel::platform::chip::InterruptService;

pub struct FpgaPeripherals<'a> {
    #[cfg(feature = "test-usb-stress-dev0")]
    pub usb_stress: kernel::utilities::cells::OptionalCell<
        &'static crate::tests::usb_stress_test::StressService,
    >,
    pub uart: SemihostUart<'a>,
    //    pub dma: caliptra_mcu_dma_driver::axicdma::AxiCDMA<'a, InternalTimers<'a>>,
    pub dma: caliptra_mcu_dma_driver::nodma::NoDMA<'a, InternalTimers<'a>>,
    pub flash_ctrl: caliptra_mcu_flash_ctrl_fpga::EmulatedFlashCtrl<'a>,
    #[cfg(feature = "test-mctp-usb-loopback")]
    pub usb: caliptra_mcu_usb_driver::lpcip::LpcipUsbBulkDriver<'a>,
}

impl<'a> FpgaPeripherals<'a> {
    pub fn new(
        alarm: &'a MuxAlarm<'a, InternalTimers<'a>>,
        mci_regs: caliptra_mcu_romtime::StaticRef<mci::regs::Mci>,
    ) -> Self {
        Self {
            #[cfg(feature = "test-usb-stress-dev0")]
            usb_stress: kernel::utilities::cells::OptionalCell::empty(),
            uart: SemihostUart::new(alarm),
            //            dma: caliptra_mcu_dma_driver::axicdma::AxiCDMA::new(caliptra_mcu_dma_driver::axicdma::DMA_CTRL_BASE, false, alarm),
            dma: caliptra_mcu_dma_driver::nodma::NoDMA::new(alarm),
            flash_ctrl: caliptra_mcu_flash_ctrl_fpga::EmulatedFlashCtrl::new(mci_regs),
            #[cfg(feature = "test-mctp-usb-loopback")]
            usb: caliptra_mcu_usb_driver::lpcip::LpcipUsbBulkDriver::new(
                crate::usb::device0_params(0x0100),
            ),
        }
    }

    pub fn init(&'static self) {
        kernel::deferred_call::DeferredCallClient::register(&self.uart);
        self.dma.init();
        self.uart.init();
        self.flash_ctrl.init();
        kernel::deferred_call::DeferredCallClient::register(&self.flash_ctrl);
    }
}

impl<'a> InterruptService for FpgaPeripherals<'a> {
    unsafe fn service_interrupt(&self, _interrupt: u32) -> bool {
        #[cfg(feature = "test-usb-stress-dev0")]
        if _interrupt == crate::usb::DEVICE0_IRQ {
            return self.usb_stress.map_or(false, |service| {
                service.handle_interrupt();
                true
            });
        }
        #[cfg(feature = "test-mctp-usb-loopback")]
        if _interrupt == crate::usb::DEVICE0_IRQ {
            self.usb.handle_interrupt();
            return true;
        }
        false
    }
}
