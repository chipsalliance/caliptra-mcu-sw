// Licensed under the Apache-2.0 license

#[cfg(test)]
mod test {
    use anyhow::{ensure, Result};

    use caliptra_mcu_error::McuError;
    use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel, McuManager};
    use caliptra_mcu_registers_generated::fuses;
    use caliptra_mcu_romtime::{
        pqc_key_type_entry, vendor_ecc_revocation_entry, vendor_lms_revocation_entry,
        vendor_mldsa_revocation_entry, write_fuse_value, write_single_fuse_value, FuseLayout,
        McuBootMilestones, PqcKeyType,
    };

    use crate::test::{start_runtime_hw_model, TestParams};

    #[derive(Clone, Copy)]
    struct SlotConfig {
        pqc_type: Option<PqcKeyType>,
        ecc_revocation: u32,
        lms_revocation: u32,
        mldsa_revocation: u32,
    }

    impl Default for SlotConfig {
        fn default() -> Self {
            SlotConfig {
                pqc_type: Some(PqcKeyType::MLDSA),
                ecc_revocation: 0,
                lms_revocation: 0,
                mldsa_revocation: 0,
            }
        }
    }

    fn build_otp_memory(valid_mask: u16, slot_configs: &[(usize, SlotConfig)]) -> Vec<u8> {
        let otp_size = fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE;
        let mut otp = vec![0u8; otp_size];

        // 1. Populate VENDOR_PK_HASH_VALID (LinearOr { bits: 16, duplication: 3 })
        let valid_entry = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_VALID;
        let layout = FuseLayout::from_generated(&valid_entry.layout).unwrap();
        let raw_valid: [u32; 2] = write_fuse_value::<1, 2>(layout, &[valid_mask as u32]).unwrap();
        for (i, &word) in raw_valid.iter().enumerate() {
            otp[valid_entry.byte_offset + i * 4..valid_entry.byte_offset + (i + 1) * 4]
                .copy_from_slice(&word.to_le_bytes());
        }

        for &(slot, config) in slot_configs {
            // 2. Populate PQC_KEY_TYPE_N
            if let Some(pqc_type) = config.pqc_type {
                let pqc_entry = pqc_key_type_entry(slot).expect("Invalid PQC entry");
                let pqc_layout = FuseLayout::from_generated(&pqc_entry.layout).unwrap();
                let raw_pqc = write_single_fuse_value(pqc_layout, pqc_type as u32).unwrap();
                otp[pqc_entry.byte_offset..pqc_entry.byte_offset + 4]
                    .copy_from_slice(&raw_pqc.to_le_bytes());
            }

            // 3. Populate Revocations (LinearOr)
            let ecc_entry =
                vendor_ecc_revocation_entry(slot).expect("Invalid ECC Revocation entry");
            let ecc_layout = FuseLayout::from_generated(&ecc_entry.layout).unwrap();
            let raw_ecc = write_single_fuse_value(ecc_layout, config.ecc_revocation).unwrap();
            otp[ecc_entry.byte_offset..ecc_entry.byte_offset + 4]
                .copy_from_slice(&raw_ecc.to_le_bytes());

            let lms_entry =
                vendor_lms_revocation_entry(slot).expect("Invalid LMS Revocation entry");
            let lms_layout = FuseLayout::from_generated(&lms_entry.layout).unwrap();
            let raw_lms = write_single_fuse_value(lms_layout, config.lms_revocation).unwrap();
            otp[lms_entry.byte_offset..lms_entry.byte_offset + 4]
                .copy_from_slice(&raw_lms.to_le_bytes());

            let mldsa_entry =
                vendor_mldsa_revocation_entry(slot).expect("Invalid MLDSA Revocation entry");
            let mldsa_layout = FuseLayout::from_generated(&mldsa_entry.layout).unwrap();
            let raw_mldsa = write_single_fuse_value(mldsa_layout, config.mldsa_revocation).unwrap();
            otp[mldsa_entry.byte_offset..mldsa_entry.byte_offset + 4]
                .copy_from_slice(&raw_mldsa.to_le_bytes());
        }

        otp
    }

    fn setup_hw_model(valid_mask: u16, slot_configs: &[(usize, SlotConfig)]) -> DefaultHwModel {
        let otp_memory = build_otp_memory(valid_mask, slot_configs);

        start_runtime_hw_model(TestParams {
            otp_memory: Some(otp_memory),
            rom_only: true,
            vendor_pqc_type: None,
            ..Default::default()
        })
    }

    fn wait_for_vendor_pk_lock(hw: &mut DefaultHwModel, expect_locked: bool) -> Result<()> {
        let expected_lock = if expect_locked {
            if cfg!(hw_rev = "latest") {
                0x7fff
            } else {
                1
            }
        } else {
            0
        };
        let deadline = hw.cycle_count() + 100_000_000;
        hw.step_until(|hw| {
            let lock = hw
                .mcu_manager()
                .with_otp(|otp| otp.vendor_pk_hash_volatile_lock().read());
            // A zero lock is conclusive only after ROM's lock-or-skip decision.
            lock != 0
                || hw
                    .mci_boot_milestones()
                    .contains(McuBootMilestones::COLD_BOOT_FLOW_COMPLETE)
                || hw.mci_fw_fatal_error().is_some()
                || hw.cycle_count() >= deadline
        });

        let milestones = hw.mci_boot_milestones();
        let fatal_error = hw.mci_fw_fatal_error();
        let lock = hw
            .mcu_manager()
            .with_otp(|otp| otp.vendor_pk_hash_volatile_lock().read());
        ensure!(
            (lock != 0 || milestones.contains(McuBootMilestones::COLD_BOOT_FLOW_COMPLETE))
                && fatal_error.is_none()
                && lock == expected_lock,
            "Vendor PK lock decision failed or timed out: expected lock={expected_lock:#x}, \
             lock={lock:#x}, boot milestones={:#x}, fatal error={fatal_error:?}",
            u16::from(milestones),
        );
        #[cfg(hw_rev = "latest")]
        assert_eq!(
            hw.mcu_manager()
                .with_otp(|otp| otp.manuf_pk_hash_volatile_lock().read()),
            u32::from(expect_locked),
        );
        Ok(())
    }

    #[cfg(hw_rev = "latest")]
    fn otp_dai_access(
        hw: &mut DefaultHwModel,
        addr: usize,
        write: Option<u32>,
    ) -> Result<(u32, u32)> {
        hw.mcu_manager().with_otp(|otp| {
            otp.direct_access_address().write(|_| (addr as u32).into());
            if let Some(value) = write {
                otp.dai_wdata_rf().direct_access_wdata_0().write(|_| value);
            }
            otp.direct_access_cmd().write(|w| {
                if write.is_some() {
                    w.wr(true)
                } else {
                    w.rd(true)
                }
            });
        });
        let deadline = hw.cycle_count() + 10_000;
        hw.step_until(|hw| {
            hw.mcu_manager()
                .with_otp(|otp| otp.status().read().dai_idle())
                || hw.cycle_count() >= deadline
        });
        hw.mcu_manager().with_otp(|otp| {
            let status = otp.status().read();
            let error = otp.err_code_rf().err_code_0().read().err_code();
            ensure!(status.dai_idle(), "OTP DAI timed out at {addr:#x}");
            ensure!(
                status.dai_error() == (error != 0),
                "OTP DAI status/error mismatch at {addr:#x}: error={error}",
            );
            Ok((error, otp.dai_rdata_rf().direct_access_rdata_0().read()))
        })
    }

    #[cfg(hw_rev = "latest")]
    fn check_vendor_pk_write_access(hw: &mut DefaultHwModel, locked: bool) -> Result<()> {
        for entry in [
            fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0,
            fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0,
            fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_1,
            fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_1,
            fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_15,
            fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_15,
        ] {
            let (error, original) = otp_dai_access(hw, entry.byte_offset, None)?;
            assert_eq!(error, 0);
            let value = original | 1;
            let (error, _) = otp_dai_access(hw, entry.byte_offset, Some(value))?;
            assert_eq!(error, if locked { 5 } else { 0 }, "{}", entry.name);
            let (error, actual) = otp_dai_access(hw, entry.byte_offset, None)?;
            assert_eq!(error, 0);
            assert_eq!(
                actual,
                if locked { original } else { value },
                "{}",
                entry.name
            );
        }
        Ok(())
    }

    #[test]
    fn test_select_first_functional() -> Result<()> {
        let mut hw = setup_hw_model(0x0000, &[(0, SlotConfig::default())]);
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 0")?;
        Ok(())
    }

    #[test]
    fn test_skip_revoked_ecc() -> Result<()> {
        let mut hw = setup_hw_model(
            0x0000,
            &[
                (
                    0,
                    SlotConfig {
                        ecc_revocation: 0b1111,
                        ..SlotConfig::default()
                    },
                ),
                (1, SlotConfig::default()),
            ],
        );
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 1")?;
        Ok(())
    }

    #[test]
    fn test_skip_revoked_pqc() -> Result<()> {
        let mut hw = setup_hw_model(
            0x0000,
            &[
                (
                    0,
                    SlotConfig {
                        mldsa_revocation: 0b1111,
                        ..SlotConfig::default()
                    },
                ),
                (1, SlotConfig::default()),
            ],
        );
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 1")?;
        Ok(())
    }

    #[test]
    fn test_lms_threshold() -> Result<()> {
        let mut hw = setup_hw_model(
            0x0000,
            &[(
                0,
                SlotConfig {
                    pqc_type: Some(PqcKeyType::LMS),
                    lms_revocation: 0b1_1111,
                    ..SlotConfig::default()
                },
            )],
        );
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 0")?;
        Ok(())
    }

    #[test]
    fn test_middle_slot_selection() -> Result<()> {
        let mut hw = setup_hw_model(0x00FF, &[(8, SlotConfig::default())]);
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 8")?;
        Ok(())
    }

    #[test]
    fn test_last_slot_selection() -> Result<()> {
        let mut hw = setup_hw_model(0x7FFF, &[(15, SlotConfig::default())]);
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 15")?;
        Ok(())
    }

    #[test]
    fn test_all_invalid_fails() -> Result<()> {
        let mut hw = setup_hw_model(0xFFFF, &[]);
        hw.step_until(|hw| hw.mci_fw_fatal_error().is_some());
        let fatal_error = hw.mci_fw_fatal_error().unwrap();
        assert_eq!(
            fatal_error,
            u32::from(McuError::ROM_PK_HASH_SELECTION_FAILED)
        );
        Ok(())
    }

    #[test]
    fn test_all_revoked_fails() -> Result<()> {
        let mut hw = setup_hw_model(
            0xFFFC,
            &[
                (
                    0,
                    SlotConfig {
                        ecc_revocation: 0b1111,
                        ..SlotConfig::default()
                    },
                ),
                (
                    1,
                    SlotConfig {
                        pqc_type: Some(PqcKeyType::LMS),
                        lms_revocation: 0xFFFF,
                        ..SlotConfig::default()
                    },
                ),
            ],
        );
        hw.step_until(|hw| hw.mci_fw_fatal_error().is_some());
        let fatal_error = hw.mci_fw_fatal_error().unwrap();
        assert_eq!(
            fatal_error,
            u32::from(McuError::ROM_PK_HASH_SELECTION_FAILED)
        );
        Ok(())
    }

    #[test]
    fn test_vendor_pk_lock_applied() -> Result<()> {
        let mut hw = setup_hw_model(
            0x0000,
            &[(
                0,
                SlotConfig {
                    pqc_type: Some(PqcKeyType::LMS),
                    ..SlotConfig::default()
                },
            )],
        );
        wait_for_vendor_pk_lock(&mut hw, true)?;
        #[cfg(hw_rev = "latest")]
        check_vendor_pk_write_access(&mut hw, true)?;
        Ok(())
    }

    #[test]
    fn test_vendor_pk_lock_not_applied() -> Result<()> {
        let mut hw = setup_hw_model(
            0x0000,
            &[(
                0,
                SlotConfig {
                    pqc_type: Some(PqcKeyType::LMS),
                    ..SlotConfig::default()
                },
            )],
        );

        // Set input wire bit to not lock the pk hashes
        hw.set_mcu_generic_input_wires(&[0, 0x1]);

        wait_for_vendor_pk_lock(&mut hw, false)?;
        #[cfg(hw_rev = "latest")]
        check_vendor_pk_write_access(&mut hw, false)?;
        Ok(())
    }

    #[test]
    fn test_key_rotation_strap() -> Result<()> {
        let mut hw = setup_hw_model(
            0x0002,
            &[(0, SlotConfig::default()), (2, SlotConfig::default())],
        );
        // Set input wire bit to jump 1 PK hash slot
        hw.set_mcu_generic_input_wires(&[0, 0x2]);

        // Slot 0 is the first functional slot which we skip
        // Slot 1 is marked invalid
        // Slot 2 should be selected
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 2")?;
        Ok(())
    }
}
