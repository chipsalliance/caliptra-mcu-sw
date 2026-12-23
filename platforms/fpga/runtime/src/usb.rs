// Licensed under the Apache-2.0 license

//! USB Device 0 resources of the Caliptra 2.2 FPGA subsystem.

#[cfg(not(hw_rev = "latest"))]
compile_error!("USB Device 0 requires latest hardware");

use caliptra_mcu_romtime::StaticRef;
use caliptra_mcu_usb_common::UsbParams;

pub(crate) const DEVICE0_IRQ: u32 = 3;
const USB_COMBO_ADDR: u32 = 0xa420_0000;
const USB_DEV0_MEM_ADDR: u32 = 0xa430_0000;

/// Address and size of the CSR and packet SRAM apertures.
pub(crate) const MMIO_REGIONS: [(u32, usize); 2] =
    [(USB_COMBO_ADDR, 0x2000), (USB_DEV0_MEM_ADDR, 0x40000)];

/// Device 0 behind the hardware hub, with the identity the ROM enumerates with.
pub(crate) const fn device0_params(device_revision: u16) -> UsbParams {
    UsbParams {
        shared_phy_owner: true,
        // SAFETY: both apertures are always mapped and `MMIO_REGIONS` opens them in the PMP.
        registers: unsafe { StaticRef::new(USB_COMBO_ADDR as *const _) },
        packet_memory: unsafe { StaticRef::new(USB_DEV0_MEM_ADDR as *const _) },
        vendor_id: 0x0424,
        product_id: 0x0007,
        device_revision,
        self_powered: true,
        max_power_2ma: 0,
        remote_wakeup: false,
        force_full_speed: false,
        enable_hub: true,
        enable_logs: true,
        poll_limit: 1_000_000,
    }
}
