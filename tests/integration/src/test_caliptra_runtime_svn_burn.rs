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
        FuseEntryInfo, OTP_CPTRA_CORE_RUNTIME_SVN, OTP_CPTRA_CORE_SOC_MANIFEST_SVN,
    };
    use caliptra_mcu_romtime::{
        McuBootMilestones, McuComponentSvnEntry, McuComponentSvnManifest,
        MCU_COMPONENT_SVN_MANIFEST_MAGIC, MCU_COMPONENT_SVN_MANIFEST_VERSION,
    };
    use zerocopy::IntoBytes;

    /// Build an SVN header carrying only the Caliptra-owned min-SVN
    /// floors.
    fn header_bytes(caliptra_runtime_min_svn: u8, soc_manifest_min_svn: u8) -> Vec<u8> {
        let m = McuComponentSvnManifest {
            magic: MCU_COMPONENT_SVN_MANIFEST_MAGIC,
            format_version: MCU_COMPONENT_SVN_MANIFEST_VERSION,
            current_svn: 0,
            min_svn: 0,
            caliptra_runtime_min_svn,
            soc_manifest_min_svn,
            reserved: [0; 6],
            entries: [McuComponentSvnEntry::default(); 126],
        };
        m.as_bytes().to_vec()
    }

    /// Decode a 128-bit linear-OR SVN fuse (trailing-1 count) from `otp`.
    fn linear_or_svn_from_otp(otp: &[u8], entry: &FuseEntryInfo) -> u32 {
        const SIZE: usize = 16;
        let off = entry.byte_offset;
        let mut bytes = [0u8; SIZE];
        bytes.copy_from_slice(&otp[off..off + SIZE]);
        128 - u128::from_le_bytes(bytes).leading_zeros()
    }

    #[cfg(all(hw_capability = "numeric-svn-floors", not(feature = "fpga_realtime")))]
    #[test]
    fn test_numeric_svn_fuse_handoff() {
        use caliptra_api::SocManager;
        #[cfg(hw_capability = "mcu-rt-svn-fuse")]
        use caliptra_mcu_registers_generated::fuses::OTP_MCU_RUNTIME_SVN;
        use caliptra_mcu_registers_generated::fuses::{
            OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN, OWNER_SOC_MANIFEST_MIN_SVN,
        };

        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let soc_bitmap = (u128::MAX >> 31).to_le_bytes();
        #[cfg(hw_capability = "mcu-rt-svn-fuse")]
        let mcu_bitmap = ((1u128 << 52) | 0b101).to_le_bytes();
        let owner_bitmap = ((1u64 << 63) | 0b1010).to_le_bytes();
        let mut otp =
            vec![0; OWNER_SOC_MANIFEST_MIN_SVN.byte_offset + OWNER_SOC_MANIFEST_MIN_SVN.byte_size];
        let soc_start = OTP_CPTRA_CORE_SOC_MANIFEST_SVN.byte_offset;
        otp[soc_start..soc_start + soc_bitmap.len()].copy_from_slice(&soc_bitmap);
        #[cfg(hw_capability = "mcu-rt-svn-fuse")]
        let mcu_start = {
            let start = OTP_MCU_RUNTIME_SVN.byte_offset;
            otp[start..start + mcu_bitmap.len()].copy_from_slice(&mcu_bitmap);
            start
        };
        let owner_start = OWNER_SOC_MANIFEST_MIN_SVN.byte_offset;
        otp[owner_start..owner_start + owner_bitmap.len()].copy_from_slice(&owner_bitmap);
        let runtime_start = OTP_CPTRA_CORE_RUNTIME_SVN.byte_offset;
        otp[runtime_start..runtime_start + 4].copy_from_slice(&7u32.to_le_bytes());
        let max_start = OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN.byte_offset;

        let mut hw = start_runtime_hw_model(TestParams {
            rom_only: true,
            otp_memory: Some(otp),
            ..Default::default()
        });
        let expected_max_svn = u32::from_le_bytes(
            hw.read_otp_memory()[max_start..max_start + 4]
                .try_into()
                .unwrap(),
        );
        let original_straps = [0xdead_beef, 0x1234_5678, 0, 0x8000_5501];
        {
            let mut soc_manager = hw.caliptra_soc_manager();
            let soc_ifc = soc_manager.soc_ifc();
            for (index, value) in original_straps.into_iter().enumerate() {
                soc_ifc.ss_strap_generic().at(index).write(|_| value);
            }
            #[cfg(hw_capability = "named-soc-ifc-config")]
            {
                soc_ifc
                    .ss_otp_fc_status_cfg()
                    .write(|w| w.status_offset(0x44).dai_idle_bit_num(7));
                soc_ifc
                    .ss_otp_fc_cmd_cfg()
                    .write(|w| w.direct_access_cmd_offset(0x88));
                soc_ifc
                    .ss_fw_feature_cfg()
                    .write(|w| w.vendor_debug_images_dis(true));
            }
        }
        hw.step_until(|hw| {
            hw.caliptra_soc_manager()
                .soc_ifc()
                .cptra_fuse_wr_done()
                .read()
                .done()
                || hw.mci_fw_fatal_error().is_some()
                || hw.cycle_count() > 100_000_000
        });

        assert_eq!(hw.mci_fw_fatal_error(), None);
        {
            let mut soc_manager = hw.caliptra_soc_manager();
            let soc_ifc = soc_manager.soc_ifc();
            assert!(soc_ifc.cptra_fuse_wr_done().read().done());
            let expected_mcu_svn = if cfg!(hw_capability = "mcu-rt-svn-fuse") {
                53
            } else {
                0
            };
            assert_eq!(
                soc_ifc.fuse_soc_manifest_svn().read(),
                [97, expected_mcu_svn, 3, 0]
            );
            assert_eq!(soc_ifc.fuse_runtime_svn().read(), [7, 0, 0, 0]);
            assert_eq!(
                soc_ifc.fuse_soc_manifest_max_svn().read().svn(),
                expected_max_svn
            );
            #[cfg(hw_capability = "named-soc-ifc-config")]
            {
                let status = soc_ifc.ss_otp_fc_status_cfg().read();
                assert_eq!(status.status_offset(), 0x10);
                assert_eq!(status.dai_idle_bit_num(), 30);
                assert_eq!(
                    soc_ifc
                        .ss_otp_fc_cmd_cfg()
                        .read()
                        .direct_access_cmd_offset(),
                    0x80
                );
                assert!(!soc_ifc.ss_fw_feature_cfg().read().stable_owner_key_en());
                assert!(soc_ifc.ss_fw_feature_cfg().read().vendor_debug_images_dis());
                for (index, value) in original_straps.into_iter().enumerate() {
                    assert_eq!(soc_ifc.ss_strap_generic().at(index).read(), value);
                }
            }
        }
        let otp = hw.read_otp_memory();
        assert_eq!(&otp[soc_start..soc_start + soc_bitmap.len()], &soc_bitmap);
        #[cfg(hw_capability = "mcu-rt-svn-fuse")]
        assert_eq!(&otp[mcu_start..mcu_start + mcu_bitmap.len()], &mcu_bitmap);
        assert_eq!(
            &otp[owner_start..owner_start + owner_bitmap.len()],
            &owner_bitmap
        );

        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// A header requesting a `soc_manifest_min_svn` floor burns
    /// `CPTRA_CORE_SOC_MANIFEST_SVN`. This path is guarded only by the
    /// header's self-attestation (FW_INFO has no SoC manifest SVN), so
    /// it does not query Caliptra.
    #[test]
    fn test_header_burns_soc_manifest_svn() {
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let header = header_bytes(0, 5);

        let mut hw = start_runtime_hw_model(TestParams {
            rom_feature: Some("test-svn-manifest"),
            firmware_prefix: Some(header),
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
            linear_or_svn_from_otp(&otp, OTP_CPTRA_CORE_SOC_MANIFEST_SVN) >= 5,
            "CPTRA_CORE_SOC_MANIFEST_SVN not advanced: {}",
            linear_or_svn_from_otp(&otp, OTP_CPTRA_CORE_SOC_MANIFEST_SVN)
        );

        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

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
