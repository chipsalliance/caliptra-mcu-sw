// Licensed under the Apache-2.0 license

#[cfg(test)]
mod test {
    use anyhow::Result;

    use caliptra_mcu_error::McuError;
    use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel, McuManager};
    use caliptra_mcu_registers_generated::fuses;
    use caliptra_mcu_romtime::{
        pqc_key_type_entry, vendor_ecc_revocation_entry, vendor_lms_revocation_entry,
        vendor_mldsa_revocation_entry, write_fuse_value, write_single_fuse_value, FuseLayout,
        PqcKeyType,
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
        setup_hw_model_with_rom_feature(valid_mask, slot_configs, None)
    }

    fn setup_core_test_hw_model(
        valid_mask: u16,
        slot_configs: &[(usize, SlotConfig)],
    ) -> DefaultHwModel {
        setup_hw_model_with_rom_feature(valid_mask, slot_configs, Some("core_test"))
    }

    fn setup_hw_model_with_rom_feature(
        valid_mask: u16,
        slot_configs: &[(usize, SlotConfig)],
        rom_feature: Option<&str>,
    ) -> DefaultHwModel {
        let otp_memory = build_otp_memory(valid_mask, slot_configs);

        start_runtime_hw_model(TestParams {
            otp_memory: Some(otp_memory),
            rom_only: true,
            vendor_pqc_type: None,
            rom_feature,
            ..Default::default()
        })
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
    #[cfg_attr(
        hw_rev = "latest",
        ignore = "Caliptra 2.2 vendor-lock investigation: https://github.com/chipsalliance/caliptra-mcu-sw/issues/2279"
    )]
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
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 0")?;
        hw.step_until_output_contains(
            "[mcu-fuse-write] Locking vendor PK hash slots from index 0",
        )?;

        // Step a few cycles to ensure the write is executed
        for _ in 0..100 {
            hw.step();
        }

        let lock_val = hw
            .mcu_manager()
            .with_otp(|otp| otp.vendor_pk_hash_volatile_lock().read());
        assert_eq!(lock_val, 1);
        Ok(())
    }

    #[test]
    fn test_vendor_pk_lock_not_applied() -> Result<()> {
        let mut hw = setup_core_test_hw_model(0x0000, &[(0, SlotConfig::default())]);

        // Skip the lock and allow both core-test pause points to proceed.
        hw.set_mcu_generic_input_wires(&[0, 0xc000_0001]);

        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 0")?;

        // Step a few cycles.
        for _ in 0..100 {
            hw.step();
        }

        let lock_val = hw
            .mcu_manager()
            .with_otp(|otp| otp.vendor_pk_hash_volatile_lock().read());
        assert_eq!(lock_val, 0);
        Ok(())
    }

    #[test]
    fn test_key_rotation_strap() -> Result<()> {
        let mut hw = setup_core_test_hw_model(
            0x0002,
            &[(0, SlotConfig::default()), (2, SlotConfig::default())],
        );
        // Rotate one PK hash slot and allow both core-test pause points to proceed.
        hw.set_mcu_generic_input_wires(&[0, 0xc000_0002]);

        // Slot 0 is the first functional slot which we skip
        // Slot 1 is marked invalid
        // Slot 2 should be selected
        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 2")?;
        Ok(())
    }

    #[test]
    fn test_flash_boot_wire_requests_flash_boot() -> Result<()> {
        let mut hw = setup_core_test_hw_model(0x0000, &[(0, SlotConfig::default())]);
        // The external core-test harness selects flash boot after ROM entry.
        // Hold at boot-go, then request recovery and release both pauses.
        hw.step_until_output_contains("[mcu-rom] Setting Caliptra boot go")?;
        hw.set_mcu_generic_input_wires(&[0, 0xe000_0000]);

        hw.step_until_output_contains(
            "[mcu-rom] Configuring Caliptra watchdog timers for recovery boot",
        )?;
        assert!(hw.mci_fw_fatal_error().is_none());
        Ok(())
    }

    #[test]
    fn test_input_wires_ignored_without_core_test() -> Result<()> {
        let mut hw = setup_hw_model(
            0x0000,
            &[(0, SlotConfig::default()), (1, SlotConfig::default())],
        );
        // Assert the policy controls while leaving both continuation bits
        // clear. A core_test ROM would pause after boot-go; a production ROM
        // must continue with streaming boot and select the first key slot.
        hw.set_mcu_generic_input_wires(&[0, 0x3800_0003]);

        hw.step_until_output_contains("[mcu-fuse-write] Selected vendor PK slot 0")?;
        assert!(hw.mci_fw_fatal_error().is_none());
        Ok(())
    }
}
