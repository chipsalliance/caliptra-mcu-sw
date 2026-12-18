// Licensed under the Apache-2.0 license

use super::rom_patch_harness::artifact;
use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
use caliptra_mcu_hw_model::McuHwModel;
use caliptra_mcu_registers_generated::fuses::{
    OTP_CPTRA_SS_VENDOR_SPECIFIC_NON_SECRET_FUSE_11 as FIRST,
    OTP_CPTRA_SS_VENDOR_SPECIFIC_NON_SECRET_FUSE_15 as LAST,
};
use caliptra_mcu_romtime::{LifecycleControllerState, McuBootMilestones};

#[test]
fn rom_patch_otp_demo() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let blob = artifact("demo-test-rom-patch-otp/patch.bin");
    let end = LAST.byte_offset + LAST.byte_size;
    assert!(blob.len() <= end - FIRST.byte_offset);
    let mut otp = vec![0u8; end];
    otp[FIRST.byte_offset..FIRST.byte_offset + blob.len()].copy_from_slice(&blob);
    let mut hw = start_runtime_hw_model(TestParams {
        custom_mcu_rom: Some(artifact("baseline-test-rom-patch-otp/rom.bin")),
        otp_memory: Some(otp),
        lifecycle_controller_state: Some(LifecycleControllerState::TestUnlocked0),
        flash_boot: cfg!(feature = "fpga_realtime"),
        rom_only: true,
        ..Default::default()
    });
    let done = |hw: &mut caliptra_mcu_hw_model::DefaultHwModel, out: &str| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
            && out.matches("[mcu-rom] Hello from patched ROM").count() >= 2
    };
    #[cfg(feature = "fpga_realtime")]
    let output = super::test_rom_patch_fpga::wait(&mut hw, None, done);
    #[cfg(not(feature = "fpga_realtime"))]
    let output = {
        let mut output = String::new();
        let limit = hw.cycle_count() + super::test_rom_patch::MAX_CYCLES;
        super::test_rom_patch::run(&mut hw, &mut output, limit, done);
        output
    };
    assert_eq!(hw.mci_fw_fatal_error(), None, "{output}");
    assert!(done(&mut hw, &output), "{output}");
    assert!(!output.contains("[mcu-rom] Hello from ROM"), "{output}");
    #[cfg(feature = "fpga_realtime")]
    assert!(super::test_rom_patch_fpga::active(&mut hw));
    #[cfg(not(feature = "fpga_realtime"))]
    assert_ne!(
        super::test_rom_patch::read_word(&mut hw, super::test_rom_patch::HW_FLOW_STATUS)
            & super::test_rom_patch::ROM_PATCH_ACTIVE,
        0
    );
}
