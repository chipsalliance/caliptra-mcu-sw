// Licensed under the Apache-2.0 license

#[cfg(test)]
mod test {
    use anyhow::{ensure, Result};

    use caliptra_mcu_error::McuError;
    use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel, McuManager};
    use caliptra_mcu_registers_generated::fuses;
    use caliptra_mcu_romtime::{
        pqc_key_type_entry, vendor_ecc_revocation_entry, vendor_lms_revocation_entry,
        vendor_mldsa_revocation_entry, vendor_pk_hash_entry, write_fuse_value,
        write_single_fuse_value, FuseLayout, PqcKeyType,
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

    fn vendor_key_test_params(
        valid_mask: u16,
        slot_configs: &[(usize, SlotConfig)],
    ) -> TestParams<'static> {
        TestParams {
            otp_memory: Some(build_otp_memory(valid_mask, slot_configs)),
            rom_only: true,
            vendor_pqc_type: None,
            ..Default::default()
        }
    }

    fn setup_hw_model(valid_mask: u16, slot_configs: &[(usize, SlotConfig)]) -> DefaultHwModel {
        start_runtime_hw_model(vendor_key_test_params(valid_mask, slot_configs))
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
            let error = otp.err_code_rf().err_code_24().read().err_code();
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

    /// Returns (MANUF_PK_HASH_VOLATILE_LOCK, VENDOR_PK_HASH_VOLATILE_LOCK).
    fn vendor_pk_locks(hw: &mut DefaultHwModel) -> (u32, u32) {
        #[cfg(hw_capability = "vendor-pk-hash-lock-masks")]
        let manuf = hw
            .mcu_manager()
            .with_otp(|otp| otp.manuf_pk_hash_volatile_lock().read());
        #[cfg(not(hw_capability = "vendor-pk-hash-lock-masks"))]
        let manuf = 0;
        let prod = hw
            .mcu_manager()
            .with_otp(|otp| otp.vendor_pk_hash_volatile_lock().read());
        (manuf, prod)
    }

    /// Waits for ROM to select `slot` and lock the vendor PK hashes, then
    /// returns the lock registers.
    fn wait_for_vendor_pk_lock(hw: &mut DefaultHwModel, slot: usize) -> (u32, u32) {
        // ROM locks after Caliptra runtime is ready. Poll the registers: on
        // FPGA, ROM-only boot can step past the log messages before returning.
        let start = hw.cycle_count();
        hw.step_until(|hw| {
            vendor_pk_locks(hw).1 != 0
                || hw.mci_fw_fatal_error().is_some()
                || hw.cycle_count() - start > 800_000_000
        });
        assert_eq!(hw.mci_fw_fatal_error(), None);
        let output = hw.output().peek();
        assert!(output.contains(&format!("[mcu-fuse-write] Selected vendor PK slot {slot}")));
        assert!(output.contains(&format!(
            "[mcu-fuse-write] Locking vendor PK hash slots from index {slot}"
        )));
        let locks = vendor_pk_locks(hw);

        // The 2.2 lock bits are sticky until reset.
        #[cfg(hw_capability = "vendor-pk-hash-lock-masks")]
        {
            hw.mcu_manager().with_otp(|otp| {
                otp.manuf_pk_hash_volatile_lock().write(|_| 0);
                otp.vendor_pk_hash_volatile_lock().write(|_| 0);
            });
            assert_eq!(vendor_pk_locks(hw), locks);
        }
        locks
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
        let locks = wait_for_vendor_pk_lock(&mut hw, 0);
        // Slot 0 and all production slots are locked.
        #[cfg(hw_capability = "vendor-pk-hash-lock-masks")]
        assert_eq!(locks, (1, 0x7fff));
        #[cfg(not(hw_capability = "vendor-pk-hash-lock-masks"))]
        assert_eq!(locks, (0, 1));
        #[cfg(hw_rev = "latest")]
        check_vendor_pk_write_access(&mut hw, true)?;
        Ok(())
    }

    // FPGA boot waits for recovery even on ROM-only tests, so the selected
    // production slot must match the firmware image Caliptra authenticates.
    fn provision_firmware_vendor_key(params: &mut TestParams, slot: usize) {
        let hash: [u8; 48] = match caliptra_mcu_builder::FirmwareBinaries::from_env() {
            Ok(binaries) => binaries.vendor_pk_hash().unwrap(),
            Err(_) => crate::test::build_test_binaries(params)
                .vendor_pk_hash_u8
                .try_into()
                .unwrap(),
        };
        let otp = params.otp_memory.as_mut().unwrap();
        let offset = vendor_pk_hash_entry(slot).unwrap().byte_offset;
        for (dst, src) in otp[offset..offset + hash.len()]
            .chunks_exact_mut(4)
            .zip(hash.chunks_exact(4))
        {
            dst.copy_from_slice(&[src[3], src[2], src[1], src[0]]);
        }
    }

    #[test]
    fn test_vendor_pk_lock_applied_production_slot() -> Result<()> {
        // Mark slot 0 invalid and put the image's vendor key hash in slot 1.
        let mut params = vendor_key_test_params(
            0x0001,
            &[(
                1,
                SlotConfig {
                    pqc_type: Some(PqcKeyType::LMS),
                    ..SlotConfig::default()
                },
            )],
        );
        provision_firmware_vendor_key(&mut params, 1);
        let mut hw = start_runtime_hw_model(params);
        let locks = wait_for_vendor_pk_lock(&mut hw, 1);
        // Slot 1 and all higher slots are locked; slot 0 is not.
        #[cfg(hw_capability = "vendor-pk-hash-lock-masks")]
        assert_eq!(locks, (0, 0x7fff));
        #[cfg(not(hw_capability = "vendor-pk-hash-lock-masks"))]
        assert_eq!(locks, (0, 2));
        Ok(())
    }

    #[test]
    fn test_vendor_pk_lock_not_applied() -> Result<()> {
        let mut params = vendor_key_test_params(
            0x0000,
            &[(
                0,
                SlotConfig {
                    pqc_type: Some(PqcKeyType::LMS),
                    ..SlotConfig::default()
                },
            )],
        );
        // FPGA boot can finish the ROM lock decision before returning the model.
        params.initial_mcu_generic_input_wires = [0, 0x1];
        let mut hw = start_runtime_hw_model(params);

        // Wait for ROM to take the skip-lock path.
        const SKIPPED: &str = "[mcu-fuse-write] PK Hash provisioning mode detected";
        if !hw.output().peek().contains(SKIPPED) {
            hw.output().set_search_term(SKIPPED);
            let start = hw.cycle_count();
            hw.step_until(|hw| {
                hw.output().search_matched()
                    || hw.mci_fw_fatal_error().is_some()
                    || hw.cycle_count() - start > 800_000_000
            });
        }
        assert_eq!(hw.mci_fw_fatal_error(), None);
        assert!(hw.output().peek().contains(SKIPPED));
        assert_eq!(vendor_pk_locks(&mut hw), (0, 0));
        #[cfg(hw_rev = "latest")]
        check_vendor_pk_write_access(&mut hw, false)?;
        Ok(())
    }

    #[test]
    fn test_key_rotation_strap() -> Result<()> {
        let mut params = vendor_key_test_params(
            0x0002,
            &[
                (0, SlotConfig::default()),
                (
                    2,
                    SlotConfig {
                        pqc_type: Some(PqcKeyType::LMS),
                        ..SlotConfig::default()
                    },
                ),
            ],
        );
        provision_firmware_vendor_key(&mut params, 2);
        // Set input wire bit to jump 1 PK hash slot.
        params.initial_mcu_generic_input_wires = [0, 0x2];
        let mut hw = start_runtime_hw_model(params);

        // Skip the first functional slot (0) and the invalid slot (1).
        // ROM must select and lock from slot 2, leaving slots 0 and 1 unlocked.
        let locks = wait_for_vendor_pk_lock(&mut hw, 2);
        #[cfg(hw_capability = "vendor-pk-hash-lock-masks")]
        assert_eq!(locks, (0, 0x7ffe));
        #[cfg(not(hw_capability = "vendor-pk-hash-lock-masks"))]
        assert_eq!(locks, (0, 3));
        Ok(())
    }
}
