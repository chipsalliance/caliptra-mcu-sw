// Licensed under the Apache-2.0 license

//! Emulator integration tests for the ROM-patching PMP locked-entry handoff.

#[cfg(all(test, not(feature = "fpga_realtime")))]
mod test {
    use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
    use caliptra_mcu_hw_model::McuHwModel;

    const SCENARIO_LOCKED_NA4_IN_RESERVED: u32 = 1;
    #[cfg(hw_capability = "rom-patching")]
    const SCENARIO_LOCKED_TOR_AT_BOUNDARY: u32 = 2;
    #[cfg(hw_capability = "rom-patching")]
    const SCENARIO_LOCKED_OUTSIDE_RESERVED: u32 = 3;
    #[cfg(hw_capability = "rom-patching")]
    const SCENARIO_LOCKED_NA4_AT_LAST: u32 = 4;

    const MAX_TEST_CYCLES: u64 = 50_000_000;

    fn run_pmp_scenario(scenario: u32) -> (Option<i32>, String) {
        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some("test-pmp-rom-patching"),
            initial_mcu_generic_input_wires: [scenario, 0],
            capture_mcu_exit: true,
            ..Default::default()
        });

        let start = hw.cycle_count();
        hw.step_until(|m| {
            m.mcu_exit_status().is_some() || m.cycle_count() - start >= MAX_TEST_CYCLES
        });

        let status = hw.mcu_exit_status();
        let output = hw.output().peek().to_string();
        (status, output)
    }

    #[cfg(hw_capability = "rom-patching")]
    fn assert_succeeds(scenario: u32) {
        let _lock = TEST_LOCK.lock().unwrap();
        let (status, output) = run_pmp_scenario(scenario);
        assert_eq!(
            status,
            Some(0),
            "expected success exit status (0) for scenario {scenario}; output:\n{output}"
        );
        assert!(
            output.contains("[pmp-rom-patching-test] PASS"),
            "missing post-PMP verification PASS marker for scenario {scenario}; output:\n{output}"
        );
    }

    fn assert_panics_with(scenario: u32, expected_panic: &str) {
        let _lock = TEST_LOCK.lock().unwrap();
        let (status, output) = run_pmp_scenario(scenario);
        assert_eq!(
            status,
            Some(1),
            "expected failure exit status (1) for scenario {scenario}; output:\n{output}"
        );
        assert!(
            output.contains(expected_panic),
            "expected panic containing {expected_panic:?} for scenario {scenario}; output:\n{output}"
        );
    }

    #[cfg(hw_capability = "rom-patching")]
    #[test]
    fn test_pmp_rom_patching_preserves_locked_na4_in_reserved() {
        assert_succeeds(SCENARIO_LOCKED_NA4_IN_RESERVED);
    }

    #[cfg(hw_capability = "rom-patching")]
    #[test]
    fn test_pmp_rom_patching_preserves_locked_na4_at_last_entry() {
        assert_succeeds(SCENARIO_LOCKED_NA4_AT_LAST);
    }

    #[cfg(hw_capability = "rom-patching")]
    #[test]
    fn test_pmp_rom_patching_rejects_locked_tor_at_boundary() {
        assert_panics_with(
            SCENARIO_LOCKED_TOR_AT_BOUNDARY,
            "MCU ROM locked a ROM patching PMP entry as TOR",
        );
    }

    #[cfg(hw_capability = "rom-patching")]
    #[test]
    fn test_pmp_rom_patching_rejects_locked_entry_outside_reserved() {
        assert_panics_with(SCENARIO_LOCKED_OUTSIDE_RESERVED, "PMP region was locked");
    }

    #[cfg(not(hw_capability = "rom-patching"))]
    #[test]
    fn test_pmp_v2_1_rejects_locked_na4_at_entry_56() {
        assert_panics_with(SCENARIO_LOCKED_NA4_IN_RESERVED, "PMP region was locked");
    }
}
