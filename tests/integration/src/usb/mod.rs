// Licensed under the Apache-2.0 license

mod mctp_loopback;
#[cfg(feature = "fpga_realtime")]
mod test_fpga_usb_arch_b;
#[cfg(feature = "fpga_realtime")]
mod test_fpga_usb_mctp;
#[cfg(feature = "fpga_realtime")]
mod test_fpga_usb_stress;
#[cfg(not(feature = "fpga_realtime"))]
mod usb_driver_tests;
#[cfg(not(feature = "fpga_realtime"))]
mod usb_mctp_tests;
#[cfg(not(feature = "fpga_realtime"))]
mod usb_phy_tests;
#[cfg(not(feature = "fpga_realtime"))]
mod usb_recovery_tests;
#[cfg(not(feature = "fpga_realtime"))]
mod usb_rom_recovery_tests;
#[cfg(all(target_os = "linux", not(feature = "fpga_realtime")))]
mod usbip_tests;

#[cfg(not(feature = "fpga_realtime"))]
fn test_rom(feature: &str) -> anyhow::Result<Vec<u8>> {
    use anyhow::ensure;
    use caliptra_mcu_builder::{rom_build, CaliptraBuildArgs, FirmwareBinaries};

    let rom = if std::env::var_os("CPTRA_FIRMWARE_BUNDLE").is_some() {
        let binaries = FirmwareBinaries::from_env()?;
        ensure!(
            binaries.has_test_feature_rom(feature),
            "firmware bundle is missing required USB ROM feature {feature}"
        );
        binaries.test_feature_rom(feature)
    } else {
        let _lock = crate::test::build_lock();
        std::fs::read(rom_build(&CaliptraBuildArgs {
            features: Some(feature),
            ..Default::default()
        })?)?
    };
    ensure!(!rom.is_empty(), "USB ROM feature {feature} is empty");
    Ok(rom)
}

#[cfg(not(feature = "fpga_realtime"))]
pub(super) fn ep_in(
    model: &mut caliptra_mcu_hw_model::ModelEmulated,
    addr: u8,
    ep: u8,
    limit: usize,
) -> Result<Vec<u8>, caliptra_mcu_emulator_periph::LpcipUsbError> {
    use caliptra_mcu_emulator_periph::LpcipUsbError;
    use caliptra_mcu_hw_model::McuHwModel;

    for _ in 0..limit {
        match model.lpcip_usb_host_controller.host_in(addr, ep) {
            Err(LpcipUsbError::Nak) => model.step(),
            result => return result,
        }
    }
    panic!("EP{ep} IN timed out: {}", model.output().peek());
}

#[cfg(not(feature = "fpga_realtime"))]
pub(super) fn ep_out(
    model: &mut caliptra_mcu_hw_model::ModelEmulated,
    addr: u8,
    ep: u8,
    data: &[u8],
    limit: usize,
) -> Result<(), caliptra_mcu_emulator_periph::LpcipUsbError> {
    use caliptra_mcu_emulator_periph::LpcipUsbError;
    use caliptra_mcu_hw_model::McuHwModel;

    for _ in 0..limit {
        match model.lpcip_usb_host_controller.host_out(addr, ep, data) {
            Err(LpcipUsbError::Nak) => model.step(),
            result => return result,
        }
    }
    panic!("EP{ep} OUT timed out: {}", model.output().peek());
}

/// Run a control transfer and return its IN data (empty for no-data requests).
#[cfg(not(feature = "fpga_realtime"))]
pub(super) fn control_transfer(
    model: &mut caliptra_mcu_hw_model::ModelEmulated,
    addr: u8,
    setup: [u8; 8],
    limit: usize,
    mut settle: impl FnMut(&mut caliptra_mcu_hw_model::ModelEmulated),
) -> Vec<u8> {
    model
        .lpcip_usb_host_controller
        .host_setup(addr, &setup)
        .unwrap();
    let data = ep_in(model, addr, 0, limit).unwrap();
    if setup[0] & 0x80 != 0 {
        ep_out(model, addr, 0, &[], limit).unwrap();
    }
    settle(model);
    data
}
