// Licensed under the Apache-2.0 license

use super::rom_patch_harness::artifact;
use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
use caliptra_mcu_error::McuError;
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel};
use caliptra_mcu_registers_generated::fuses::{
    OTP_CPTRA_SS_VENDOR_SPECIFIC_NON_SECRET_FUSE_11 as FIRST,
    OTP_CPTRA_SS_VENDOR_SPECIFIC_NON_SECRET_FUSE_15 as LAST,
};
use caliptra_mcu_rom_patch::{EndHeader, StartHeader};
use caliptra_mcu_romtime::{LifecycleControllerState, McuBootMilestones};
use zerocopy::IntoBytes;

const ORIGINAL: &str = "[mcu-rom] Hello from ROM";
const PATCHED: &str = "[mcu-rom] Hello from patched ROM";

fn otp_slot_range(blob: &[u8]) -> (usize, Vec<u8>) {
    let slot_bytes = LAST.byte_offset + LAST.byte_size - FIRST.byte_offset;
    assert!(blob.len() <= slot_bytes);
    let mut range = vec![0u8; slot_bytes];
    range[..blob.len()].copy_from_slice(blob);
    (FIRST.byte_offset, range)
}

fn start_otp(blob: &[u8], lifecycle: LifecycleControllerState) -> DefaultHwModel {
    start_runtime_hw_model(TestParams {
        custom_mcu_rom: Some(artifact("baseline-test-rom-patch-otp/rom.bin")),
        otp_overlay: Some(otp_slot_range(blob)),
        lifecycle_controller_state: Some(lifecycle),
        flash_boot: cfg!(feature = "fpga_realtime"),
        rom_only: true,
        ..Default::default()
    })
}

fn patch_active(hw: &mut DefaultHwModel) -> bool {
    #[cfg(feature = "fpga_realtime")]
    {
        super::test_rom_patch_fpga::active(hw)
    }
    #[cfg(not(feature = "fpga_realtime"))]
    {
        super::test_rom_patch::read_word(hw, super::test_rom_patch::HW_FLOW_STATUS)
            & super::test_rom_patch::ROM_PATCH_ACTIVE
            != 0
    }
}

fn run_until(
    hw: &mut DefaultHwModel,
    expected: Option<McuError>,
    done: impl FnMut(&mut DefaultHwModel, &str) -> bool,
) -> String {
    #[cfg(feature = "fpga_realtime")]
    {
        super::test_rom_patch_fpga::wait(hw, expected, done)
    }
    #[cfg(not(feature = "fpga_realtime"))]
    {
        let _ = expected;
        let mut output = String::new();
        let limit = hw.cycle_count() + super::test_rom_patch::MAX_CYCLES;
        super::test_rom_patch::run(hw, &mut output, limit, done);
        output
    }
}

#[test]
fn rom_patch_otp_demo() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let blob = artifact("demo-test-rom-patch-otp/patch.bin");
    let mut hw = start_otp(&blob, LifecycleControllerState::TestUnlocked0);
    let done = |hw: &mut DefaultHwModel, out: &str| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
            && out.matches(PATCHED).count() >= 2
    };
    let output = run_until(&mut hw, None, done);
    assert_eq!(hw.mci_fw_fatal_error(), None, "{output}");
    assert!(done(&mut hw, &output), "{output}");
    assert!(!output.contains(ORIGINAL), "{output}");
    assert!(patch_active(&mut hw));
}

#[test]
fn rom_patch_otp_blank() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut hw = start_otp(&[], LifecycleControllerState::TestUnlocked0);
    let done = |hw: &mut DefaultHwModel, out: &str| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
            && out.matches(ORIGINAL).count() >= 2
    };
    let output = run_until(&mut hw, None, done);
    assert_eq!(hw.mci_fw_fatal_error(), None, "{output}");
    assert!(done(&mut hw, &output), "{output}");
    assert!(!output.contains(PATCHED), "{output}");
    assert!(!patch_active(&mut hw));
}

#[test]
fn rom_patch_otp_malformed() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
    blob.extend_from_slice(EndHeader::new().as_bytes());
    let mut hw = start_otp(&blob, LifecycleControllerState::TestUnlocked0);
    let output = run_until(
        &mut hw,
        Some(McuError::ROM_PATCH_TOO_MANY_REDIRECTS),
        |hw, _| hw.mci_fw_fatal_error().is_some(),
    );
    assert_eq!(
        hw.mci_fw_fatal_error(),
        Some(u32::from(McuError::ROM_PATCH_TOO_MANY_REDIRECTS)),
        "{output}"
    );
    assert!(!output.contains("[mcu-rom]"), "{output}");
    assert!(!patch_active(&mut hw));
}

#[test]
fn rom_patch_otp_prod_ignores_blob() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
    blob.extend_from_slice(EndHeader::new().as_bytes());
    let mut hw = start_otp(&blob, LifecycleControllerState::Prod);
    let done = |hw: &mut DefaultHwModel, out: &str| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
            && out.matches(ORIGINAL).count() >= 2
    };
    let output = run_until(&mut hw, None, done);
    assert_eq!(hw.mci_fw_fatal_error(), None, "{output}");
    assert!(done(&mut hw, &output), "{output}");
    assert!(!output.contains(PATCHED), "{output}");
    assert!(!patch_active(&mut hw));
}
