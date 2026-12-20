// Licensed under the Apache-2.0 license

//! FPGA counterparts of the emulator patch tests, using the same shared
//! artifact preparation and firmware-bundle reader. Execution runners supply
//! an FPGA `CPTRA_FIRMWARE_BUNDLE`; only local runs without it may build inputs.
//! Fault-injection and builder-refusal tests stay on the build host/emulator.

use super::rom_patch_harness::artifact;
use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
use caliptra_mcu_error::McuError;
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel, McuManager};
use caliptra_mcu_rom_patch::{EndHeader, StartHeader};
use caliptra_mcu_romtime::{LifecycleControllerState, McuBootMilestones};
use caliptra_ureg::Mmio;
use std::time::{Duration, Instant};
use zerocopy::IntoBytes;

const ORIGINAL: &str = "[mcu-rom] Hello from ROM";
const PATCHED: &str = "[mcu-rom] Hello from patched ROM";
const ACTIVE: u32 = 1 << 4;

fn start(feature: &str, patched: bool, lifecycle: LifecycleControllerState) -> DefaultHwModel {
    let rom = artifact(&format!("baseline-{feature}/rom.bin"));
    let blob = patched.then(|| artifact(&format!("demo-{feature}/patch.bin")));
    start_with_blob(rom, blob, lifecycle)
}

fn start_with_blob(
    rom: Vec<u8>,
    blob: Option<Vec<u8>>,
    lifecycle: LifecycleControllerState,
) -> DefaultHwModel {
    start_runtime_hw_model(TestParams {
        custom_mcu_rom: Some(rom),
        rom_patch_blob: blob,
        lifecycle_controller_state: Some(lifecycle),
        flash_boot: true,
        rom_only: true,
        ..Default::default()
    })
}

pub(super) fn active(hw: &mut DefaultHwModel) -> bool {
    // The host model's bus uses canonical MCI addresses, not FPGA CPU addresses.
    unsafe {
        hw.mcu_manager()
            .mmio_mut()
            .read_volatile(0x2100_0034 as *const u32)
            & ACTIVE
            != 0
    }
}

pub(super) fn wait(
    hw: &mut DefaultHwModel,
    expected: Option<McuError>,
    mut done: impl FnMut(&mut DefaultHwModel, &str) -> bool,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut output = String::new();
    loop {
        output.push_str(&hw.output().take(usize::MAX));
        if let Some(error) = hw.mci_fw_fatal_error() {
            if Some(error) != expected.map(u32::from) {
                for _ in 0..100 {
                    hw.step();
                    output.push_str(&hw.output().take(usize::MAX));
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert_eq!(
                Some(error),
                expected.map(u32::from),
                "unexpected fatal error, extended info: {:#x?}\n{output}",
                std::array::from_fn::<_, 4, _>(|index| hw.mci_fw_extended_error_info(index))
            );
        }
        if done(hw, &output) {
            println!("{output}");
            return output;
        }
        assert!(
            Instant::now() < deadline,
            "FPGA patch test timed out:\n{output}"
        );
        hw.step();
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn booted(hw: &mut DefaultHwModel) -> bool {
    hw.mci_boot_milestones()
        .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
}

#[test]
fn rom_patch_fpga_demo() {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut hw = start("", true, LifecycleControllerState::TestUnlocked0);
    let output = wait(&mut hw, None, |hw, out| {
        booted(hw) && out.matches(PATCHED).count() >= 2
    });
    assert!(!output.contains(ORIGINAL), "{output}");
    assert!(output.contains("Cold boot detected"), "{output}");
    assert!(output.contains("Firmware boot reset detected"), "{output}");
    assert!(active(&mut hw));
}

#[test]
fn rom_patch_fpga_unpatched() {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut hw = start("", false, LifecycleControllerState::TestUnlocked0);
    let output = wait(&mut hw, None, |hw, out| {
        booted(hw) && out.matches(ORIGINAL).count() >= 2
    });
    assert!(!output.contains(PATCHED), "{output}");
    assert!(!active(&mut hw));
}

fn exception(patched: bool) {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut hw = start(
        "test-rom-exception",
        patched,
        LifecycleControllerState::TestUnlocked0,
    );
    let output = wait(&mut hw, Some(McuError::GENERIC_EXCEPTION), |hw, out| {
        hw.mci_fw_fatal_error().is_some() && out.contains("EXCEPTION")
    });
    assert_eq!(output.contains(PATCHED), patched, "{output}");
    assert_eq!(output.contains(ORIGINAL), !patched, "{output}");
    assert_eq!(active(&mut hw), patched);
}

#[test]
fn rom_patch_fpga_exception_with_patch() {
    exception(true);
}

#[test]
fn rom_patch_fpga_exception_without_patch() {
    exception(false);
}

#[test]
fn rom_patch_fpga_malformed_blob() {
    let _lock = TEST_LOCK.lock().unwrap();
    let rom = artifact("baseline-/rom.bin");
    let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
    blob.extend_from_slice(EndHeader::new().as_bytes());
    let mut hw = start_with_blob(rom, Some(blob), LifecycleControllerState::TestUnlocked0);
    let output = wait(
        &mut hw,
        Some(McuError::ROM_PATCH_TOO_MANY_REDIRECTS),
        |hw, _| hw.mci_fw_fatal_error().is_some(),
    );
    assert!(!output.contains("[mcu-rom]"), "{output}");
    assert!(!active(&mut hw));
}

#[test]
fn rom_patch_fpga_prod_ignores_blob() {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut hw = start("", true, LifecycleControllerState::Prod);
    let output = wait(&mut hw, None, |hw, out| {
        booted(hw) && out.matches(ORIGINAL).count() >= 2
    });
    assert!(!output.contains(PATCHED), "{output}");
    assert!(!active(&mut hw));
}

#[test]
fn rom_patch_fpga_hitless_update_pass() {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut hw = start(
        "test-fw-manifest-dot-hitless",
        true,
        LifecycleControllerState::TestUnlocked0,
    );
    let output = wait(&mut hw, None, |hw, out| {
        booted(hw) && out.contains("Starting fw hitless update flow")
    });
    assert_eq!(output.matches(PATCHED).count(), 2, "{output}");
    assert!(!output.contains(ORIGINAL), "{output}");
    assert!(active(&mut hw));
}

#[test]
fn rom_patch_fpga_clears_stale_blob() {
    let _lock = TEST_LOCK.lock().unwrap();
    {
        let mut hw = start("", true, LifecycleControllerState::TestUnlocked0);
        wait(&mut hw, None, |hw, out| {
            booted(hw) && out.matches(PATCHED).count() >= 2
        });
        assert!(active(&mut hw));
    }
    let mut hw = start("", false, LifecycleControllerState::TestUnlocked0);
    let output = wait(&mut hw, None, |hw, out| {
        booted(hw) && out.matches(ORIGINAL).count() >= 2
    });
    assert!(!output.contains(PATCHED), "{output}");
    assert!(!active(&mut hw));
}

#[test]
fn rom_patch_fpga_test_locked_allows_patch() {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut hw = start("", true, LifecycleControllerState::TestLocked0);
    let output = wait(&mut hw, None, |hw, out| {
        booted(hw) && out.matches(PATCHED).count() >= 2
    });
    assert!(!output.contains(ORIGINAL), "{output}");
    assert!(active(&mut hw));
}

#[test]
fn rom_patch_fpga_eight_redirects() {
    let _lock = TEST_LOCK.lock().unwrap();
    let patch: caliptra_mcu_builder::RomPatch =
        serde_json::from_slice(&artifact("redirects/patch.json"))
            .expect("reading eight-redirect patch");
    assert_eq!(patch.redirects.len(), 8);
    let mut hw = start_with_blob(
        artifact("baseline-/rom.bin"),
        Some(patch.blob),
        LifecycleControllerState::TestUnlocked0,
    );
    let expected_markers = [
        ("configure_wdt", 1),
        ("lifecycle_init", 1),
        ("verify_mcu_mbox_axi_users", 1),
        ("fw_boot_run", 1),
        ("pk_hash_volatile_lock", 1),
    ];
    // The boot milestone can arrive before the last UART message.
    let output = wait(&mut hw, None, |hw, out| {
        booted(hw)
            && expected_markers
                .iter()
                .all(|(name, _)| out.contains(&format!("[mcu-rom-patch] {name} ")))
    });
    for (name, count) in expected_markers {
        let marker = format!("[mcu-rom-patch] {name} ");
        assert_eq!(output.matches(&marker).count(), count, "{name}:\n{output}");
    }
    // Read-only replacements do not emit UART markers. Successful boot exercises
    // their mailbox, owner-hash and reset-reason decisions; all eight entries
    // must still be present in the hardware redirect table.
    for (index, redirect) in patch.redirects.iter().enumerate() {
        let addr = 0x2120_0008u32 + index as u32 * 8;
        let mut mcu = hw.mcu_manager();
        // SAFETY: the model maps these canonical MCI addresses to the loaded
        // eight-entry patch table, which the allowed lifecycle permits reading.
        unsafe {
            assert_eq!(
                mcu.mmio_mut().read_volatile(addr as *const u32),
                redirect.target_addr
            );
            assert_eq!(
                mcu.mmio_mut().read_volatile((addr + 4) as *const u32),
                redirect.replacement_addr
            );
        }
    }
    assert!(active(&mut hw));
}
