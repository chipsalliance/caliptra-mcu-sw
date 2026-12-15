// Licensed under the Apache-2.0 license

#[cfg(hw_rev = "2.1")]
#[path = "rev_2_1/lib.rs"]
mod selected;
#[cfg(hw_rev = "latest")]
#[path = "latest/lib.rs"]
mod selected;

pub use selected::*;
pub const HARDWARE_REVISION: &str = env!("CALIPTRA_MCU_HW_REV");

#[cfg(all(test, hw_rev = "latest"))]
mod usb_baseline_tests;

#[test]
fn selected_revision_matches_requested_revision() {
    assert_eq!(
        HARDWARE_REVISION,
        option_env!("CALIPTRA_HW_REV").unwrap_or("2.1")
    );
}

#[test]
#[cfg(hw_rev = "latest")]
fn vendor_pk_lock_bus_writes_latch_bits() {
    use caliptra_emu_bus::Bus;
    use caliptra_emu_types::RvSize;
    use caliptra_mcu_registers_generated::otp_ctrl::regs::OtpCtrl;

    let mut bus = otp::OtpBus {
        periph: Box::new(otp::OtpGenerated::new()),
    };
    let offset = std::mem::offset_of!(OtpCtrl, vendor_pk_hash_volatile_lock) as u32;
    bus.write(RvSize::Word, offset, 1).unwrap();
    assert_eq!(bus.read(RvSize::Word, offset), Ok(1));
    bus.write(RvSize::Word, offset, 0).unwrap();
    assert_eq!(bus.read(RvSize::Word, offset), Ok(1));
    bus.write(RvSize::Word, offset, 2).unwrap();
    assert_eq!(bus.read(RvSize::Word, offset), Ok(3));
}
