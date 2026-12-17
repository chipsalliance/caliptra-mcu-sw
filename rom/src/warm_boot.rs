/*++

Licensed under the Apache-2.0 license.

File Name:

    warm_boot.rs

Abstract:

    Warm Boot Flow - Handles warm boot when MCU powers on

--*/

#![allow(clippy::empty_loop)]

use crate::{
    configure_mcu_mbox_axi_users, fatal_error, verify_mcu_mbox_axi_users, AxiUsers, BootFlow,
    RomEnv, RomParameters, MCU_MEMORY_MAP,
};
use caliptra_api_types::{DeviceLifecycle, SecurityState};
use caliptra_cfi_lib::{cfi_assert, cfi_assert_bool, cfi_launder};
use caliptra_mcu_error::McuError;
use caliptra_mcu_romtime::{McuBootMilestones, McuRomBootStatus};
use core::ops::Deref;

pub struct WarmBoot {}

#[cfg(hw_capability = "mci-boot-fsm-error")]
#[cold]
fn report_mci_boot_fsm_error(env: &mut RomEnv, params: &mut RomParameters) -> ! {
    use caliptra_mcu_ocp::protocol::device_status::RecoveryReasonCode;

    caliptra_mcu_romtime::println!("[mcu-rom] MCI boot FSM error");
    env.mci.disable_wdt();

    let reason = RecoveryReasonCode::GenericHardwareError;
    match params.recovery_interface {
        crate::RecoveryInterface::I3c => {
            // Populate OCP status CSRs before connecting the I3C PHY to the bus.
            let straps = env.straps.deref();
            let i3c = if straps.active_i3c == 1 {
                &env.i3c1
            } else {
                &env.i3c
            };
            i3c.report_boot_failure(reason);
            crate::i3c::configure_active(&mut env.i3c, &mut env.i3c1, straps, params, true);
        }
        crate::RecoveryInterface::Usb =>
        {
            #[cfg(all(hw_rev = "latest", feature = "usb-recovery"))]
            if let Some(usb) = params.usb.take() {
                crate::recovery::usb::report_boot_failure(usb, reason);
            }
        }
    }
    loop {}
}

impl BootFlow for WarmBoot {
    fn run(env: &mut RomEnv, #[allow(unused_mut)] mut params: RomParameters) -> ! {
        crate::call_hook(params.hooks, |h| h.pre_warm_boot());
        env.mci
            .reset_flow_milestones(McuBootMilestones::ROM_STARTED.into());
        env.mci
            .set_flow_checkpoint(McuRomBootStatus::WarmResetFlowStarted.into());
        caliptra_mcu_romtime::println!("[mcu-rom] Starting warm boot flow");

        #[cfg(hw_capability = "mci-boot-fsm-error")]
        if env.mci.hw_error_fatal_fsm_error() {
            report_mci_boot_fsm_error(env, &mut params);
        }

        // Create local references to minimize code changes
        let mci = &env.mci;
        let soc = &env.soc;
        let straps = env.straps.deref();

        caliptra_mcu_romtime::println!("[mcu-rom] Initializing I3C");
        crate::i3c::configure_active(&mut env.i3c, &mut env.i3c1, straps, &params, false)
            .disable_recovery();
        mci.set_flow_checkpoint(McuRomBootStatus::I3cInitialized.into());

        #[cfg(all(hw_rev = "latest", feature = "usb-recovery"))]
        if let Err(err) = crate::recovery::usb::validate(&params, mci) {
            caliptra_mcu_romtime::println!(
                "[mcu-rom] Invalid USB recovery configuration: {}",
                caliptra_mcu_romtime::HexWord(err.into())
            );
            crate::fatal_error(err);
        }

        #[cfg(hw_capability = "recovery-interface-select")]
        if let Err(err) = params
            .recovery_interface
            .configure(&mci.registers.mci_reg_hw_capabilities)
        {
            caliptra_mcu_romtime::println!(
                "[mcu-rom] Recovery interface selection failed: {}",
                caliptra_mcu_romtime::HexWord(err.into())
            );
            crate::fatal_error(err);
        }
        #[cfg(all(hw_rev = "latest", feature = "usb-recovery"))]
        if let Some(usb) = params.usb.as_ref() {
            crate::recovery::usb::finish(usb.registers, false);
        }

        #[cfg(hw_capability = "recovery-interface-select")]
        caliptra_mcu_romtime::println!(
            "[mcu-rom] Caliptra recovery interface: {:?}",
            params.recovery_interface
        );
        caliptra_mcu_romtime::println!("[mcu-rom] Setting Caliptra boot go");
        crate::call_hook(params.hooks, |h| h.pre_caliptra_boot());
        mci.caliptra_boot_go();
        mci.set_flow_checkpoint(McuRomBootStatus::CaliptraBootGoAsserted.into());
        mci.set_flow_milestone(McuBootMilestones::CPTRA_BOOT_GO_ASSERTED.into());

        caliptra_mcu_romtime::println!(
            "[mcu-rom] Waiting for Caliptra to be ready for fuses: {}",
            soc.ready_for_fuses()
        );
        while !soc.ready_for_fuses() {}
        mci.set_flow_checkpoint(McuRomBootStatus::CaliptraReadyForFuses.into());

        // Configure watchdog timers
        soc.set_cptra_wdt_cfg(0, straps.cptra_wdt_cfg0);
        soc.set_cptra_wdt_cfg(1, straps.cptra_wdt_cfg1);

        mci.set_nmi_vector(unsafe { MCU_MEMORY_MAP.rom_offset });

        let state = SecurityState::from(mci.security_state());
        let lifecycle = state.device_lifecycle();
        match (state.debug_locked(), lifecycle) {
            (false, _) => mci.configure_wdt(
                straps.mcu_wdt_cfg0_debug.into(),
                straps.mcu_wdt_cfg1_debug.into(),
            ),
            (true, DeviceLifecycle::Manufacturing) => {
                mci.configure_wdt(
                    straps.mcu_wdt_cfg0_manufacturing.into(),
                    straps.mcu_wdt_cfg1_manufacturing.into(),
                );
            }
            (true, _) => {
                mci.configure_wdt(straps.mcu_wdt_cfg0.into(), straps.mcu_wdt_cfg1.into());
            }
        }
        mci.set_flow_checkpoint(McuRomBootStatus::WatchdogConfigured.into());

        soc.set_axi_users(AxiUsers::from(&params), mci);
        mci.set_flow_checkpoint(McuRomBootStatus::AxiUsersConfigured.into());

        // Configure MCU mailbox AXI users before locking
        caliptra_mcu_romtime::println!("[mcu-rom] Configuring MCU mailbox AXI users");
        let mcu_mbox_config = configure_mcu_mbox_axi_users(
            mci,
            &params.mci_mbox0_axi_users,
            &params.mci_mbox1_axi_users,
        );
        mci.set_flow_checkpoint(McuRomBootStatus::McuMboxAxiUsersConfigured.into());

        let size_value = params.mcu_fw_sram_exec_region_size.unwrap_or(
            (unsafe { MCU_MEMORY_MAP.sram_size } / 4096)
                - crate::MCU_SRAM_DEFAULT_PROTECTED_REGION_BLOCKS
                - 1,
        );
        mci.set_fw_sram_exec_region_size(size_value);

        if let Some(mask) = params.fips_zeroization_mask {
            caliptra_mcu_romtime::println!("[mcu-rom] Setting FIPS zeroization mask");
            mci.set_fips_zeroization_mask(mask);
            mci.set_flow_checkpoint(McuRomBootStatus::FipsZeroizationMaskSet.into());
        }

        // Set SS_CONFIG_DONE_STICKY to lock MCI configuration registers
        caliptra_mcu_romtime::println!(
            "[mcu-rom] Setting SS_CONFIG_DONE_STICKY to lock configuration"
        );
        mci.set_ss_config_done_sticky();
        mci.set_flow_checkpoint(McuRomBootStatus::SsConfigDoneStickySet.into());

        // Set SS_CONFIG_DONE to lock MCI configuration registers until warm reset
        caliptra_mcu_romtime::println!("[mcu-rom] Setting SS_CONFIG_DONE");
        mci.set_ss_config_done();
        mci.set_flow_checkpoint(McuRomBootStatus::SsConfigDoneSet.into());

        // Verify that SS_CONFIG_DONE_STICKY and SS_CONFIG_DONE are actually set
        if cfi_launder(!mci.is_ss_config_done_sticky()) {
            caliptra_mcu_romtime::println!("[mcu-rom] SS_CONFIG_DONE verification failed");
            fatal_error(McuError::ROM_SOC_SS_CONFIG_DONE_VERIFY_FAILED);
        }
        if cfi_launder(!mci.is_ss_config_done()) {
            caliptra_mcu_romtime::println!("[mcu-rom] SS_CONFIG_DONE verification failed");
            fatal_error(McuError::ROM_SOC_SS_CONFIG_DONE_VERIFY_FAILED);
        }
        cfi_assert!(mci.is_ss_config_done_sticky());
        cfi_assert!(mci.is_ss_config_done());

        // Verify MCU mailbox AXI users haven't been tampered with after locking
        caliptra_mcu_romtime::println!("[mcu-rom] Verifying MCU mailbox AXI users");
        let result = verify_mcu_mbox_axi_users(mci, &mcu_mbox_config);
        if cfi_launder(result.is_ok()) {
            cfi_assert!(result.is_ok());
        } else if let Err(err) = result {
            caliptra_mcu_romtime::println!("[mcu-rom] MCU mailbox AXI user verification failed");
            fatal_error(err);
        }
        mci.set_flow_checkpoint(McuRomBootStatus::McuMboxAxiUsersVerified.into());

        // According to https://github.com/chipsalliance/caliptra-rtl/blob/main/docs/CaliptraIntegrationSpecification.md#fuses
        // we still need to write the fuse write done bit even though fuses can't be changed on a
        // warm reset.

        caliptra_mcu_romtime::println!("[mcu-rom] Setting Caliptra fuse write done");
        crate::call_hook(params.hooks, |h| h.pre_populate_fuses_to_caliptra());
        soc.fuse_write_done();
        while soc.ready_for_fuses() {}
        mci.set_flow_checkpoint(McuRomBootStatus::FuseWriteComplete.into());
        mci.set_flow_milestone(McuBootMilestones::CPTRA_FUSES_WRITTEN.into());
        crate::call_hook(params.hooks, |h| h.post_populate_fuses_to_caliptra());

        caliptra_mcu_romtime::println!("[mcu-rom] Waiting for Caliptra Core boot FSM to be DONE");
        soc.wait_for_bootfsm_done(10_000_000);
        crate::call_hook(params.hooks, |h| h.post_caliptra_boot());

        caliptra_mcu_romtime::println!("[mcu-rom] Waiting for MCU firmware to be ready");
        soc.wait_for_firmware_ready(mci);
        caliptra_mcu_romtime::println!("[mcu-rom] Firmware is ready");

        // Check that the firmware was actually loaded before jumping to it
        let firmware_ptr = unsafe {
            (MCU_MEMORY_MAP.sram_offset + params.mcu_image_header_size as u32) as *const u32
        };
        // Safety: this address is valid
        if unsafe { core::ptr::read_volatile(firmware_ptr) } == 0 {
            fatal_error(McuError::ROM_WARM_BOOT_INVALID_FIRMWARE);
        }

        // Reset so FirmwareBootReset can jump to firmware
        caliptra_mcu_romtime::println!("[mcu-rom] Resetting to boot firmware");
        mci.set_flow_checkpoint(McuRomBootStatus::WarmResetFlowComplete.into());
        mci.set_flow_milestone(McuBootMilestones::WARM_RESET_FLOW_COMPLETE.into());
        crate::call_hook(params.hooks, |h| h.post_warm_boot());
        mci.trigger_warm_reset();
        fatal_error(McuError::ROM_WARM_BOOT_RESET_ERROR);
    }
}
