// Licensed under the Apache-2.0 license

//! Integration tests for MCU ROM's header-driven Caliptra-owned SVN
//! burns (`CPTRA_CORE_RUNTIME_SVN` and `CPTRA_CORE_SOC_MANIFEST_SVN`),
//! driven by the MCU runtime SVN header and guarded by `FW_INFO`.

#[cfg(test)]
mod test {
    use crate::test::{start_runtime_hw_model, TestParams, TEST_LOCK};
    use caliptra_mcu_error::McuError;
    use caliptra_mcu_hw_model::McuHwModel;
    use caliptra_mcu_registers_generated::fuses::{
        FuseEntryInfo, MCU_COMPONENT_SVN_MANIFEST_MIN_SVN, OTP_CPTRA_CORE_RUNTIME_SVN,
        OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN, OTP_CPTRA_CORE_SOC_MANIFEST_SVN,
    };
    use caliptra_mcu_romtime::{
        McuBootMilestones, McuComponentSvnEntry, McuComponentSvnManifest,
        MCU_COMPONENT_SVN_MANIFEST_MAGIC, MCU_COMPONENT_SVN_MANIFEST_VERSION,
    };
    use zerocopy::IntoBytes;

    /// Build an SVN header carrying only the Caliptra-owned min-SVN
    /// floors.
    fn header_bytes(caliptra_runtime_min_svn: u8, soc_manifest_min_svn: u8) -> Vec<u8> {
        header_bytes_with_self_svn(0, caliptra_runtime_min_svn, soc_manifest_min_svn)
    }

    /// Like [`header_bytes`], but also requests a header self floor
    /// (`MCU_COMPONENT_SVN_MANIFEST_MIN_SVN`) of `self_svn`.
    fn header_bytes_with_self_svn(
        self_svn: u8,
        caliptra_runtime_min_svn: u8,
        soc_manifest_min_svn: u8,
    ) -> Vec<u8> {
        let m = McuComponentSvnManifest {
            magic: MCU_COMPONENT_SVN_MANIFEST_MAGIC,
            format_version: MCU_COMPONENT_SVN_MANIFEST_VERSION,
            current_svn: self_svn,
            min_svn: self_svn,
            caliptra_runtime_min_svn,
            soc_manifest_min_svn,
            reserved: [0; 6],
            entries: [McuComponentSvnEntry::default(); 126],
        };
        m.as_bytes().to_vec()
    }

    /// OTP image that provisions `CPTRA_CORE_SOC_MANIFEST_MAX_SVN`.
    fn otp_with_soc_manifest_max_svn(max_svn: u32) -> Vec<u8> {
        let entry = OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN;
        let mut otp = vec![0u8; entry.byte_offset + entry.byte_size];
        otp[entry.byte_offset..entry.byte_offset + 4].copy_from_slice(&max_svn.to_le_bytes());
        otp
    }

    /// Boot with an SVN header requesting `soc_manifest_min_svn`, a SoC
    /// manifest at `running_svn` and `CPTRA_CORE_SOC_MANIFEST_MAX_SVN`
    /// set to `max_svn`, and expect ROM to reject the floor without
    /// burning any fuse.
    fn assert_soc_manifest_floor_rejected(
        soc_manifest_min_svn: u8,
        running_svn: u32,
        max_svn: u32,
    ) {
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Also request a header self floor, which is validated first and
        // would be burned if the SoC manifest check did not fail the boot.
        let header = header_bytes_with_self_svn(3, 0, soc_manifest_min_svn);

        let mut hw = start_runtime_hw_model(TestParams {
            rom_feature: Some("test-svn-manifest"),
            firmware_prefix: Some(header),
            soc_manifest_svn: Some(running_svn),
            otp_memory: Some(otp_with_soc_manifest_max_svn(max_svn)),
            rom_only: true,
            ..Default::default()
        });

        hw.step_until(|m| m.mci_fw_fatal_error().is_some() || m.cycle_count() > 100_000_000);

        assert_eq!(
            hw.mci_fw_fatal_error(),
            Some(u32::from(McuError::ROM_SOC_MANIFEST_SVN_BURN_ERROR)),
            "expected ROM_SOC_MANIFEST_SVN_BURN_ERROR, got {:?}",
            hw.mci_fw_fatal_error()
        );

        let otp = hw.read_otp_memory();
        assert_eq!(
            linear_or_svn_from_otp(&otp, OTP_CPTRA_CORE_SOC_MANIFEST_SVN),
            0,
            "CPTRA_CORE_SOC_MANIFEST_SVN burned despite the rejected floor"
        );
        assert_eq!(
            otp[MCU_COMPONENT_SVN_MANIFEST_MIN_SVN.byte_offset], 0,
            "MCU_COMPONENT_SVN_MANIFEST_MIN_SVN burned before fatal"
        );

        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Decode a 128-bit linear-OR SVN fuse (trailing-1 count) from `otp`.
    fn linear_or_svn_from_otp(otp: &[u8], entry: &FuseEntryInfo) -> u32 {
        const SIZE: usize = 16;
        let off = entry.byte_offset;
        let mut bytes = [0u8; SIZE];
        bytes.copy_from_slice(&otp[off..off + SIZE]);
        128 - u128::from_le_bytes(bytes).leading_zeros()
    }

    /// A header requesting a `soc_manifest_min_svn` floor burns
    /// `CPTRA_CORE_SOC_MANIFEST_SVN` when the floor is within both the
    /// running SoC manifest SVN (`FW_INFO.soc_manifest_current_svn`) and
    /// `CPTRA_CORE_SOC_MANIFEST_MAX_SVN`.
    #[test]
    fn test_header_burns_soc_manifest_svn() {
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let header = header_bytes(0, 5);

        let mut hw = start_runtime_hw_model(TestParams {
            rom_feature: Some("test-svn-manifest"),
            firmware_prefix: Some(header),
            soc_manifest_svn: Some(5),
            otp_memory: Some(otp_with_soc_manifest_max_svn(6)),
            ..Default::default()
        });

        hw.step_until(|m| {
            m.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
                || m.mci_fw_fatal_error().is_some()
                || m.cycle_count() > 100_000_000
        });

        assert_eq!(hw.mci_fw_fatal_error(), None, "unexpected fatal error");
        assert!(hw
            .mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE));

        let otp = hw.read_otp_memory();
        assert_eq!(
            linear_or_svn_from_otp(&otp, OTP_CPTRA_CORE_SOC_MANIFEST_SVN),
            5,
            "CPTRA_CORE_SOC_MANIFEST_SVN not advanced to the requested floor"
        );

        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// A `soc_manifest_min_svn` above the running SoC manifest SVN would
    /// make Core reject that manifest on the next cold boot, so MCU ROM
    /// rejects the boot before burning anything. The floor is within
    /// `CPTRA_CORE_SOC_MANIFEST_MAX_SVN`.
    #[test]
    fn test_header_soc_manifest_floor_above_running_svn_rejected() {
        assert_soc_manifest_floor_rejected(5, 4, 6);
    }

    // A `soc_manifest_min_svn` above `CPTRA_CORE_SOC_MANIFEST_MAX_SVN` but
    // within the running SVN is covered by the `check_floors` unit tests in
    // `rom/src/caliptra_svn.rs`. The emulator always boots Core in
    // Production, where Core already refuses a SoC manifest above the
    // maximum, so such a manifest never reaches MCU ROM here.

    /// A header requesting a `caliptra_runtime_min_svn` floor burns
    /// `CPTRA_CORE_RUNTIME_SVN` after MCU ROM checks the floor against
    /// `FW_INFO.fw_svn`. Building Caliptra FW at SVN 7 makes the check
    /// pass (`fw_svn 7 >= floor 7`).
    #[test]
    fn test_header_burns_caliptra_runtime_svn() {
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let header = header_bytes(7, 0);

        let mut hw = start_runtime_hw_model(TestParams {
            rom_feature: Some("test-svn-manifest"),
            firmware_prefix: Some(header),
            caliptra_svn: Some(7),
            ..Default::default()
        });

        hw.step_until(|m| {
            m.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
                || m.mci_fw_fatal_error().is_some()
                || m.cycle_count() > 100_000_000
        });

        assert_eq!(hw.mci_fw_fatal_error(), None, "unexpected fatal error");
        assert!(hw
            .mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE));

        let otp = hw.read_otp_memory();
        assert!(
            linear_or_svn_from_otp(&otp, OTP_CPTRA_CORE_RUNTIME_SVN) >= 7,
            "CPTRA_CORE_RUNTIME_SVN not advanced: {}",
            linear_or_svn_from_otp(&otp, OTP_CPTRA_CORE_RUNTIME_SVN)
        );

        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// When the header's `caliptra_runtime_min_svn` exceeds the running
    /// `FW_INFO.fw_svn`, MCU ROM rejects the boot rather than burning a
    /// floor the running firmware can't satisfy.
    #[test]
    fn test_header_caliptra_runtime_cross_check_rejected() {
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        // Caliptra FW is SVN 0 (default), but the header requests floor 1.
        let header = header_bytes(1, 0);

        let mut hw = start_runtime_hw_model(TestParams {
            rom_feature: Some("test-svn-manifest"),
            firmware_prefix: Some(header),
            rom_only: true,
            ..Default::default()
        });

        hw.step_until(|m| m.mci_fw_fatal_error().is_some() || m.cycle_count() > 100_000_000);

        assert_eq!(
            hw.mci_fw_fatal_error(),
            Some(u32::from(McuError::ROM_CALIPTRA_RUNTIME_SVN_BURN_ERROR)),
            "expected ROM_CALIPTRA_RUNTIME_SVN_BURN_ERROR, got {:?}",
            hw.mci_fw_fatal_error()
        );

        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
