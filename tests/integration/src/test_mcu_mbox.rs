// Licensed under the Apache-2.0 license

#[cfg(feature = "fpga_realtime")]
#[cfg(test)]
pub mod test {
    use crate::test::{finish_runtime_hw_model, start_runtime_hw_model, TestParams, TEST_LOCK};
    use aes_gcm::{aead::AeadMutInPlace, Aes256Gcm, Key, KeyInit};
    use caliptra_api::{
        calc_checksum,
        mailbox::{
            CapabilitiesResp, CmHashAlgorithm, CommandId, MailboxReqHeader as CoreReqHeader,
        },
        SocManager,
    };
    use caliptra_mcu_hw_model::mcu_mbox_transport::{
        McuMailboxError, McuMailboxResponse, McuMailboxTransport,
    };
    use caliptra_mcu_hw_model::McuHwModel;
    use caliptra_mcu_mbox_common::messages::{
        ClearLogReq, CmAesDecryptInitReq, CmAesDecryptUpdateReq, CmAesEncryptInitReq,
        CmAesEncryptInitRespHeader, CmAesEncryptUpdateReq, CmAesGcmDecryptFinalReq,
        CmAesGcmDecryptFinalRespHeader, CmAesGcmDecryptInitReq, CmAesGcmDecryptUpdateReq,
        CmAesGcmDecryptUpdateRespHeader, CmAesGcmEncryptFinalReq, CmAesGcmEncryptFinalRespHeader,
        CmAesGcmEncryptInitReq, CmAesGcmEncryptUpdateReq, CmAesGcmEncryptUpdateRespHeader,
        CmAesMode, CmAesRespHeader, CmDeleteReq, CmEcdhFinishReq, CmEcdhGenerateReq,
        CmEcdhGenerateResp, CmEcdsaPublicKeyReq, CmEcdsaSignReq, CmEcdsaVerifyReq, CmHkdfExpandReq,
        CmHkdfExtractReq, CmHmacKdfCounterReq, CmHmacReq, CmImportReq, CmKeyUsage,
        CmMldsaPublicKeyReq, CmMldsaSignReq, CmMldsaVerifyReq, CmRandomGenerateReq,
        CmRandomStirReq, CmShaFinalReq, CmShaFinalResp, CmShaInitReq, CmShaUpdateReq, Cmk,
        CommandId as McuCommandId, DeviceCapsReq, FirmwareVersionReq, FirmwareVersionResp,
        GetLogReq, MailboxReqHeader, MailboxRespHeader, MailboxRespHeaderVarSize,
        McuAesDecryptInitReq, McuAesDecryptUpdateReq, McuAesEncryptInitReq, McuAesEncryptUpdateReq,
        McuAesGcmDecryptFinalReq, McuAesGcmDecryptInitReq, McuAesGcmDecryptUpdateReq,
        McuAesGcmEncryptFinalReq, McuAesGcmEncryptInitReq, McuAesGcmEncryptUpdateReq,
        McuCmDeleteReq, McuCmImportReq, McuCmImportResp, McuCmStatusReq, McuCmStatusResp,
        McuEcdhFinishReq, McuEcdhFinishResp, McuEcdhGenerateReq, McuEcdhGenerateResp,
        McuEcdsaCmkPublicKeyReq, McuEcdsaCmkPublicKeyResp, McuEcdsaCmkSignReq, McuEcdsaCmkSignResp,
        McuEcdsaCmkVerifyReq, McuEcdsaCmkVerifyResp, McuFipsPeriodicEnableReq,
        McuFipsPeriodicStatusReq, McuFipsPeriodicStatusResp, McuFipsSelfTestGetResultsReq,
        McuFipsSelfTestStartReq, McuFipsSelfTestStartResp, McuHkdfExpandReq, McuHkdfExpandResp,
        McuHkdfExtractReq, McuHkdfExtractResp, McuHmacKdfCounterReq, McuHmacKdfCounterResp,
        McuHmacReq, McuMailboxReq, McuMailboxResp, McuMldsaCmkPublicKeyReq,
        McuMldsaCmkPublicKeyResp, McuMldsaCmkSignReq, McuMldsaCmkSignResp, McuMldsaCmkVerifyReq,
        McuMldsaCmkVerifyResp, McuProdDebugUnlockReqReq, McuProdDebugUnlockTokenReq,
        McuRandomGenerateReq, McuRandomStirReq, McuShaFinalReq, McuShaFinalResp, McuShaInitReq,
        McuShaInitResp, McuShaUpdateReq, ProductionAuthDebugUnlockChallenge,
        ProductionAuthDebugUnlockReq, ProductionAuthDebugUnlockToken,
        CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE, CMB_ECDH_EXCHANGE_DATA_MAX_SIZE, MAX_CMB_DATA_SIZE,
    };
    use caliptra_mcu_registers_generated::mci;
    use caliptra_mcu_testing_common::{
        emulator_ticks_elapsed, get_emulator_ticks, sleep_emulator_ticks, wait_for_runtime_start,
    };
    use fips204::ml_dsa_87;
    use fips204::traits::Signer;
    use hkdf::Hkdf;
    use hmac::{Hmac, Mac};
    use p384::ecdsa::signature::hazmat::PrehashSigner;
    use p384::ecdsa::{Signature, SigningKey};
    use rand::prelude::*;
    use rand::rngs::StdRng;
    use rand::{CryptoRng, RngCore};
    use random_port::PortPicker;
    use sha2::{Digest, Sha384, Sha512};
    use std::process::exit;
    use std::sync::atomic::Ordering;
    use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes};

    type HmacSha384 = Hmac<Sha384>;
    type HmacSha512 = Hmac<Sha512>;
    type Hkdf384 = Hkdf<Sha384>;
    type Hkdf512 = Hkdf<Sha512>;

    /// Longest wait for the firmware's mailbox service, in emulator ticks.
    const MAILBOX_READY_TIMEOUT_TICKS: u32 = 5_000_000;
    /// Emulator ticks between two checks for the firmware's mailbox service.
    const MAILBOX_READY_POLL_TICKS: u32 = 1_000;

    /// Waits until the firmware reports that its mailbox service is running, for at most
    /// `MAILBOX_READY_TIMEOUT_TICKS`.
    fn wait_for_mailbox_ready(mci_ptr: u64) {
        use caliptra_mcu_romtime::McuBootMilestones;
        use tock_registers::interfaces::Readable;
        // SAFETY: `mci_ptr` is the address of the model's MCI register mapping. The test joins
        // the thread that calls this before it drops the model.
        let mci = unsafe { caliptra_mcu_romtime::StaticRef::new(mci_ptr as *const mci::regs::Mci) };
        let mut waited_ticks = 0;
        while waited_ticks < MAILBOX_READY_TIMEOUT_TICKS
            && caliptra_mcu_testing_common::is_emulator_running()
        {
            let milestones =
                McuBootMilestones::from((mci.mci_reg_fw_flow_status.get() >> 16) as u16);
            if milestones.contains(McuBootMilestones::FIRMWARE_MAILBOX_READY) {
                return;
            }
            sleep_emulator_ticks(MAILBOX_READY_POLL_TICKS);
            waited_ticks += MAILBOX_READY_POLL_TICKS;
        }
    }

    struct StopEmulatorOnDrop;

    impl Drop for StopEmulatorOnDrop {
        fn drop(&mut self) {
            caliptra_mcu_testing_common::stop_emulator();
        }
    }

    /// Chunk size for splitting large AES-GCM payloads.
    /// Set to 2048 to ensure total request (headers ~140 bytes + data) fits within 4K SRAM.
    const AES_GCM_CHUNK_SIZE: usize = 2048;
    /// Emulator ticks between two checks for a mailbox response.
    const RESPONSE_POLL_TICKS: u32 = 1_000;

    #[derive(Clone, Copy)]
    enum McuMboxTestSuite {
        All,
        AesCommandValidation,
        LogCommands,
    }

    #[test]
    pub fn test_mcu_mbox_cmds() {
        start_mcu_mbox_tests("test-mcu-mbox-cmds", McuMboxTestSuite::All);
    }

    #[test]
    pub fn test_mcu_mbox_cmds_ram_logs() {
        start_mcu_mbox_tests("test-mcu-mbox-cmds-ram", McuMboxTestSuite::LogCommands);
    }

    #[test]
    pub fn test_mcu_mbox_aes_command_validation() {
        start_mcu_mbox_tests("test-mcu-mbox-cmds", McuMboxTestSuite::AesCommandValidation);
    }

    #[test]
    pub fn test_mcu_mbox_usermode() {
        start_mcu_mbox_tests("test-mcu-mbox-usermode", McuMboxTestSuite::All);
    }

    #[test]
    pub fn test_mcu_mbox_fips_self_test() {
        start_mcu_mbox_tests("test-mcu-mbox-fips-self-test", McuMboxTestSuite::All);
    }

    #[test]
    pub fn test_mcu_mbox_fips_periodic() {
        start_mcu_mbox_tests("test-mcu-mbox-fips-periodic", McuMboxTestSuite::All);
    }

    #[test]
    pub fn test_mcu_mbox_prod_debug_unlock() {
        use caliptra_image_fake_keys::{
            VENDOR_ECC_KEY_0_PRIVATE, VENDOR_ECC_KEY_0_PUBLIC, VENDOR_MLDSA_KEY_0_PRIVATE,
            VENDOR_MLDSA_KEY_0_PUBLIC,
        };
        use caliptra_image_types::{ECC384_SCALAR_BYTE_SIZE, ECC384_SCALAR_WORD_SIZE};
        use caliptra_mcu_debug_unlock_signer::{DebugUnlockKeys, LocalDebugUnlockSigner};

        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, Ordering::Relaxed);

        // Prepare ECC public key in hardware format (big-endian u32 words)
        let mut ecc_pub_key_u32 = [0u32; ECC384_SCALAR_WORD_SIZE * 2];
        ecc_pub_key_u32[..12].copy_from_slice(&VENDOR_ECC_KEY_0_PUBLIC.x);
        ecc_pub_key_u32[12..].copy_from_slice(&VENDOR_ECC_KEY_0_PUBLIC.y);
        let ecc_pub_key_bytes: [u8; 96] = ecc_pub_key_u32.as_bytes().try_into().unwrap();

        // Prepare MLDSA public key in hardware format (little-endian u32 words)
        let mldsa_pub_key_raw = VENDOR_MLDSA_KEY_0_PUBLIC.0.as_bytes();
        let mldsa_pub_key_u32: Vec<u32> = mldsa_pub_key_raw
            .chunks(4)
            .map(|chunk| {
                let mut arr = [0u8; 4];
                arr.copy_from_slice(chunk);
                u32::from_le_bytes(arr)
            })
            .collect();
        let mldsa_pub_key_bytes: [u8; 2592] = mldsa_pub_key_u32.as_bytes().try_into().unwrap();

        // Set up keypairs for unlock level 1 (index 0)
        let unlock_level = 1u8;
        let mut prod_dbg_keypairs: Vec<([u8; 96], [u8; 2592])> = vec![([0u8; 96], [0u8; 2592]); 8];
        prod_dbg_keypairs[(unlock_level - 1) as usize] = (ecc_pub_key_bytes, mldsa_pub_key_bytes);

        // Prepare ECC private key bytes (big-endian)
        let mut be_ecc_priv_key_bytes = [0u8; ECC384_SCALAR_BYTE_SIZE];
        for (i, word) in VENDOR_ECC_KEY_0_PRIVATE.iter().enumerate() {
            be_ecc_priv_key_bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }

        // Prepare MLDSA private key bytes
        let mldsa_priv_key_bytes: [u8; caliptra_image_types::MLDSA87_PRIV_KEY_BYTE_SIZE] =
            VENDOR_MLDSA_KEY_0_PRIVATE
                .0
                .as_bytes()
                .try_into()
                .expect("Invalid MLDSA private key size");

        // Build a LocalDebugUnlockSigner from the keys
        let signer = LocalDebugUnlockSigner::new(DebugUnlockKeys {
            ecc_private_key_bytes: be_ecc_priv_key_bytes,
            ecc_public_key: ecc_pub_key_u32,
            mldsa_private_key_bytes: mldsa_priv_key_bytes.to_vec(),
            mldsa_public_key: <[u32; 648]>::try_from(mldsa_pub_key_u32.as_slice()).unwrap(),
        });

        let feature = "test-mcu-mbox-cmds";
        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some(feature),
            i3c_port: Some(PortPicker::new().random(true).pick().unwrap()),
            lifecycle_controller_state: Some(caliptra_mcu_romtime::LifecycleControllerState::Prod),
            debug_intent: true,
            prod_dbg_unlock_keypairs: prod_dbg_keypairs,
            ..Default::default()
        });

        hw.start_i3c_controller();
        let mci_ptr = hw.base.mmio.mci().unwrap().ptr as u64;
        crate::test_fpga_flash_ctrl::test::run_imaginary_flash_controller_service(mci_ptr);
        let caliptra_mmio_ptr = hw.base.mmio.caliptra_mmio().unwrap() as u64;

        let test_thread = caliptra_mcu_testing_common::spawn_with_emulator_state(move || {
            let _stop_emulator = StopEmulatorOnDrop;
            wait_for_runtime_start();
            if !caliptra_mcu_testing_common::is_emulator_running() {
                exit(-1);
            }
            sleep_emulator_ticks(5_000_000);

            // Set PROD_DBG_UNLOCK_REQ bit (bit 1 = 0x2) in SsDbgManufServiceRegReq register.
            // SoC IFC registers are at caliptra_mmio + 0x3_0000, and
            // ss_dbg_manuf_service_reg_req is at offset 0x5c0 within the SoC register block.
            unsafe {
                let soc_base = (caliptra_mmio_ptr as *mut u32).offset(0x3_0000 / 4);
                let dbg_manuf_req = soc_base.offset(0x5c0 / 4);
                std::ptr::write_volatile(dbg_manuf_req, 0x2);
            }

            let mci_base =
                unsafe { caliptra_mcu_romtime::StaticRef::new(mci_ptr as *const mci::regs::Mci) };
            let mbox_transport = McuMailboxTransport::new(mci_base);
            println!("MCU MBOX Prod Debug Unlock Test Thread Starting:");
            let mut test = RequestResponseTest::new(mbox_transport, 0, [0; 16]);

            if test
                .add_prod_debug_unlock_e2e_test(unlock_level, &signer)
                .is_err()
            {
                println!("Failed");
                exit(-1);
            }
            println!("Passed");
        });

        let test = finish_runtime_hw_model(&mut hw);
        test_thread
            .join()
            .expect("MCU mailbox test thread panicked");
        assert_eq!(0, test);

        lock.fetch_add(1, Ordering::Relaxed);
    }

    fn start_mcu_mbox_tests(feature: &str, suite: McuMboxTestSuite) {
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, Ordering::Relaxed);
        let feature = feature.replace("_", "-");

        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some(&feature),
            i3c_port: Some(PortPicker::new().random(true).pick().unwrap()),
            seeded_log_entries: Some(caliptra_mcu_mbox_common::config::TEST_DEBUG_LOG_ENTRIES),
            ..Default::default()
        });

        hw.start_i3c_controller();
        let mci_ptr = hw.base.mmio.mci().unwrap().ptr as u64;
        // Spawn the host-side emulated flash controller service. At boot, the MCU's
        // logging capsule immediately attempts to read its log header from flash by
        // sending a command over mbox0. If this host service is not running to process
        // the read, the MCU will hold the mailbox lock forever, causing the integration
        // test thread to time out waiting for the lock.
        // The flash file outlives a test run, so write the contents this test expects: an
        // erased flash with the seeded log entries.
        let flash_entries = if feature == "test-mcu-mbox-cmds-ram"
            || caliptra_mcu_config::DEFAULT_LOGGING_DRIVER_NUM
                == caliptra_mcu_config::LOGGING_RAM_DRIVER_NUM
        {
            &[][..]
        } else {
            caliptra_mcu_mbox_common::config::TEST_DEBUG_LOG_ENTRIES
        };
        crate::test_fpga_flash_ctrl::test::run_imaginary_flash_controller_service_with_log(
            mci_ptr,
            flash_entries,
        );
        let caliptra_runtime_version = hw
            .caliptra_soc_manager()
            .soc_ifc()
            .cptra_fw_rev_id()
            .at(1)
            .read();
        let core_req = CoreReqHeader {
            chksum: calc_checksum(CommandId::CAPABILITIES.into(), &[]),
        };
        // The MCU runtime uses the Caliptra mailbox while it starts, so the lock can be held.
        let core_resp =
            crate::runtime::core_request(&mut hw, CommandId::CAPABILITIES, core_req.as_bytes())
                .expect("Core CAPABILITIES command failed");
        let core_capabilities = CapabilitiesResp::read_from_bytes(&core_resp)
            .expect("invalid Core CAPABILITIES response")
            .capabilities;

        let test_thread = caliptra_mcu_testing_common::spawn_with_emulator_state(move || {
            let _stop_emulator = StopEmulatorOnDrop;
            wait_for_runtime_start();
            if !caliptra_mcu_testing_common::is_emulator_running() {
                exit(-1);
            }
            wait_for_mailbox_ready(mci_ptr);
            let mci_base =
                unsafe { caliptra_mcu_romtime::StaticRef::new(mci_ptr as *const mci::regs::Mci) };
            let mbox_transport = McuMailboxTransport::new(mci_base);
            println!("MCU MBOX Test Thread Starting:");
            let mut test = RequestResponseTest::new(
                mbox_transport,
                caliptra_runtime_version,
                core_capabilities,
            );

            let result = match suite {
                McuMboxTestSuite::All => test
                    .direct_test_process_and_check(&feature)
                    .and_then(|_| test.test_send_receive(&feature)),
                McuMboxTestSuite::AesCommandValidation => test.add_aes_command_validation_tests(),
                McuMboxTestSuite::LogCommands => test.add_log_cmds_tests(),
            };
            if result.is_err() {
                println!("Failed");
                exit(-1);
            } else {
                println!("Sent {} test messages", test.test_messages.len());
                println!("Passed");
            }
        });

        let test = finish_runtime_hw_model(&mut hw);
        test_thread
            .join()
            .expect("MCU mailbox test thread panicked");
        assert_eq!(0, test);

        // force the compiler to keep the lock
        lock.fetch_add(1, Ordering::Relaxed);
    }

    struct RequestResponseTest {
        test_messages: Vec<ExpectedMessagePair>,
        mbox: McuMailboxTransport,
        caliptra_runtime_version: u32,
        core_capabilities: [u8; 16],
    }

    #[derive(Clone)]
    struct ExpectedMessagePair {
        // Important! Ensure that data are 4-byte aligned
        // Message Sent
        pub cmd: u32,
        pub request: Vec<u8>,
        // Expected Message Response to receive
        pub response: Vec<u8>,
    }

    #[allow(dead_code)]
    #[repr(u32)]
    enum MbxCmdStatus {
        /// The command is still being processed.
        Busy = 0,
        /// Data is available to be read.
        DataReady = 1,
        /// The command completed successfully.
        Complete = 2,
        /// The command failed.
        Failure = 3,
    }

    impl RequestResponseTest {
        pub fn new(
            mbox: McuMailboxTransport,
            caliptra_runtime_version: u32,
            core_capabilities: [u8; 16],
        ) -> Self {
            let test_messages: Vec<ExpectedMessagePair> = Vec::new();
            Self {
                test_messages,
                mbox,
                caliptra_runtime_version,
                core_capabilities,
            }
        }

        fn process_message(
            &mut self,
            cmd: u32,
            request: &[u8],
        ) -> Result<McuMailboxResponse, McuMailboxError> {
            self.process_message_with_options(
                cmd, request, 20_000_000, // 20 seconds in emulator ticks
                false,
            )
        }

        /// Process a mailbox message with configurable timeout and error handling.
        ///
        /// # Arguments
        /// * `cmd` - The command code
        /// * `request` - The request payload
        /// * `timeout_ticks` - Maximum time to wait for a response in emulator ticks
        /// * `continue_on_error` - If true, continue polling on non-busy errors instead of returning immediately
        fn process_message_with_options(
            &mut self,
            cmd: u32,
            request: &[u8],
            timeout_ticks: u64,
            continue_on_error: bool,
        ) -> Result<McuMailboxResponse, McuMailboxError> {
            self.mbox.execute(cmd, request)?;

            let start = get_emulator_ticks();
            loop {
                match self.mbox.get_execute_response() {
                    Ok(resp) => return Ok(resp),
                    Err(McuMailboxError::Busy) => {
                        if emulator_ticks_elapsed(start, timeout_ticks) {
                            println!(
                                "Timeout waiting for response for MCU mailbox cmd: {:#X}",
                                cmd
                            );
                            return Err(McuMailboxError::Timeout);
                        }
                        sleep_emulator_ticks(RESPONSE_POLL_TICKS);
                    }
                    Err(e) => {
                        if continue_on_error {
                            if emulator_ticks_elapsed(start, timeout_ticks) {
                                println!(
                                    "Timeout waiting for response for MCU mailbox cmd: {:#X}",
                                    cmd
                                );
                                return Err(McuMailboxError::Timeout);
                            }
                            sleep_emulator_ticks(RESPONSE_POLL_TICKS);
                        } else {
                            return Err(e);
                        }
                    }
                }
            }
        }

        fn prep_test_messages(&mut self, feature: &str) {
            if feature == "test-mcu-mbox-usermode" {
                println!("Running test-mcu-mbox-usermode test");
                self.add_usermode_loopback_tests();
            } else if feature == "test-mcu-mbox-cmds" {
                println!("Running test-mcu-mbox-cmds test");
                self.add_basic_cmds_tests();
                self.add_sha_simple_tests();
                self.add_sha_partial_update_tests();
                self.add_sha_variable_length_tests();
            }
        }

        fn push(&mut self, cmd: u32, req_payload: Vec<u8>, resp_payload: Vec<u8>) {
            self.test_messages.push(ExpectedMessagePair {
                cmd,
                request: req_payload,
                response: resp_payload,
            });
        }

        #[allow(clippy::result_unit_err)]
        fn test_send_receive(&mut self, feature: &str) -> Result<(), ()> {
            self.prep_test_messages(feature);
            let test_messages = self.test_messages.clone();
            for message_pair in &test_messages {
                println!("Checking cmd: {:#X}", message_pair.cmd);
                let actual_response = self
                    .process_message(message_pair.cmd, &message_pair.request)
                    .map_err(|_| ())?;
                assert_eq!(actual_response.data, message_pair.response);
            }
            Ok(())
        }

        fn assert_success_response(
            response: &McuMailboxResponse,
            expected_len: usize,
            command: &str,
        ) {
            assert_eq!(
                response.status_code,
                MbxCmdStatus::Complete as u32,
                "{command} should complete successfully"
            );
            assert_eq!(
                response.data.len(),
                expected_len,
                "{command} response length mismatch"
            );
            assert!(
                response.data.len() >= core::mem::size_of::<u32>(),
                "{command} response is too short for a checksum"
            );
            assert_eq!(
                u32::from_le_bytes(
                    response.data[..core::mem::size_of::<u32>()]
                        .try_into()
                        .unwrap()
                ),
                calc_checksum(0, &response.data[core::mem::size_of::<u32>()..]),
                "{command} response checksum mismatch"
            );
        }

        fn assert_failure_response(response: &McuMailboxResponse, command: &str) {
            assert_eq!(
                response.status_code,
                MbxCmdStatus::Failure as u32,
                "{command} should fail"
            );
            assert!(
                response.data.is_empty(),
                "{command} failure response should not contain data"
            );
        }

        fn expect_command_failure(
            &mut self,
            mut request: McuMailboxReq,
            command: &str,
        ) -> Result<(), ()> {
            request.populate_chksum().map_err(|_| ())?;
            let response = self
                .process_message(request.cmd_code().0, request.as_bytes().map_err(|_| ())?)
                .map_err(|_| ())?;
            Self::assert_failure_response(&response, command);
            Ok(())
        }

        fn execute_success(
            &mut self,
            mut request: McuMailboxReq,
            expected_len: usize,
            command: &str,
        ) -> Result<McuMailboxResponse, ()> {
            request.populate_chksum().map_err(|_| ())?;
            let response = self
                .process_message(request.cmd_code().0, request.as_bytes().map_err(|_| ())?)
                .map_err(|_| ())?;
            Self::assert_success_response(&response, expected_len, command);
            Ok(response)
        }

        fn import_key_checked(&mut self, key: &[u8], key_usage: CmKeyUsage) -> Result<Cmk, ()> {
            let cmk = self.import_key(key, key_usage)?;
            assert_ne!(cmk, Cmk::default());
            Ok(cmk)
        }

        fn delete_key_checked(&mut self, cmk: &Cmk) -> Result<(), ()> {
            self.delete_key(cmk)
        }

        fn expect_raw_command_failure(
            &mut self,
            command_code: u32,
            request: &[u8],
            command: &str,
        ) -> Result<(), ()> {
            let mut request = request.to_vec();
            let checksum = calc_checksum(command_code, &request[core::mem::size_of::<u32>()..]);
            request[..core::mem::size_of::<u32>()].copy_from_slice(&checksum.to_le_bytes());
            let response = self
                .process_message(command_code, &request)
                .map_err(|_| ())?;
            Self::assert_failure_response(&response, command);
            Ok(())
        }

        fn expect_oversized_command_failure<T: IntoBytes + Immutable>(
            &mut self,
            command_code: u32,
            request: &T,
            command: &str,
        ) -> Result<(), ()> {
            let request = request.as_bytes();
            self.expect_raw_command_failure(
                command_code,
                &request[..request.len() - MAX_CMB_DATA_SIZE],
                command,
            )
        }

        fn direct_test_process_and_check(&mut self, feature: &str) -> Result<(), ()> {
            if feature == "test-mcu-mbox-cmds" {
                self.add_import_delete_tests()?;
                self.add_rng_generate_tests()?;
                self.add_rng_stir_etrng_not_supported_test()?;
                self.add_aes_encrypt_decrypt_tests()?;
                self.add_aes_gcm_encrypt_decrypt_tests()?;
                self.add_ecdh_tests()?;
                self.add_ecdsa_tests()?;
                self.add_mldsa_tests()?;
                self.add_hmac_tests()?;
                self.add_hmac_kdf_counter_tests()?;
                self.add_hkdf_tests()?;
                self.test_sha_commands()?;
                self.test_hmac_command()?;
                self.test_hmac_kdf_counter_command()?;
                self.test_hkdf_extract_command()?;
                self.test_hkdf_expand_command()?;
                self.test_random_stir_command()?;
                self.test_random_generate_command()?;
                self.test_import_command()?;
                self.test_delete_command()?;
                self.test_cm_status_command()?;
                self.add_debug_unlock_tests()?;
                // FPGA: flash I/O on mcu_mbox0 conflicts with host requests; re-enable
                // when arbitrated.
                // self.add_log_cmds_tests()?;
                Ok(())
            } else if feature == "test-mcu-mbox-fips-self-test" {
                self.add_fips_self_test_tests()?;
                Ok(())
            } else if feature == "test-mcu-mbox-fips-periodic" {
                self.add_fips_periodic_tests()?;
                Ok(())
            } else {
                Ok(())
            }
        }

        fn add_usermode_loopback_tests(&mut self) {
            // Construct 256 test messages with payload lengths from 1 to 256
            for len in 1..=256 {
                let payload: Vec<u8> = (0..len).map(|j| (j % 256) as u8).collect();
                let cmd = if len % 2 == 0 { 0x03 } else { 0x04 };
                self.push(cmd, payload.clone(), payload);
            }
            println!(
                "Added {} usermode loopback test messages",
                self.test_messages.len()
            );
        }

        fn add_basic_cmds_tests(&mut self) {
            // Add firmware version test messages
            for idx in 0..=1 {
                let packed_version = match idx {
                    0 => self.caliptra_runtime_version,
                    1 => caliptra_mcu_config::version::get_mcu_runtime_version(),
                    _ => unreachable!(),
                };
                let version_str = format!(
                    "{}.{}.{}",
                    (packed_version >> 24) & 0xff,
                    (packed_version >> 16) & 0xff,
                    packed_version & 0xffff
                );

                let mut fw_version_req = McuMailboxReq::FirmwareVersion(FirmwareVersionReq {
                    hdr: MailboxReqHeader::default(),
                    index: idx,
                });
                let cmd = fw_version_req.cmd_code();
                fw_version_req.populate_chksum().unwrap();

                let mut fw_version_resp = McuMailboxResp::FirmwareVersion(FirmwareVersionResp {
                    hdr: MailboxRespHeaderVarSize {
                        data_len: version_str.len() as u32,
                        ..Default::default()
                    },
                    version: {
                        let mut ver = [0u8; 32];
                        let bytes = version_str.as_bytes();
                        let len = bytes.len().min(ver.len());
                        ver[..len].copy_from_slice(&bytes[..len]);
                        ver
                    },
                });
                fw_version_resp.populate_chksum().unwrap();

                self.push(
                    cmd.0,
                    fw_version_req.as_bytes().unwrap().to_vec(),
                    fw_version_resp.as_bytes().unwrap().to_vec(),
                );
            }

            // Add device cap test message
            let mut device_caps_req = McuMailboxReq::DeviceCaps(DeviceCapsReq::default());
            let cmd = device_caps_req.cmd_code();
            device_caps_req.populate_chksum().unwrap();

            let device_caps_resp =
                crate::runtime::expected_mcu_mailbox_capabilities(self.core_capabilities);

            self.push(
                cmd.0,
                device_caps_req.as_bytes().unwrap().to_vec(),
                device_caps_resp.as_bytes().unwrap().to_vec(),
            );
        }

        fn add_sha_simple_tests(&mut self) {
            // Test both SHA384 and SHA512 with input "a" repeated 129 times
            for (hash_algorithm, hash_size) in [(1, 48), (2, 64)] {
                let input_data = "a".repeat(129);
                let input_data = input_data.as_bytes();

                // Build and send McuShaInitReq
                let mut sha_init_req = McuMailboxReq::ShaInit(McuShaInitReq(CmShaInitReq {
                    hdr: MailboxReqHeader::default(),
                    hash_algorithm,
                    input_size: input_data.len() as u32,
                    input: {
                        let mut input_arr = [0u8; MAX_CMB_DATA_SIZE];
                        input_arr[..input_data.len()].copy_from_slice(input_data);
                        input_arr
                    },
                }));
                sha_init_req.populate_chksum().unwrap();

                let sha_init_resp_bytes = self
                    .process_message(sha_init_req.cmd_code().0, sha_init_req.as_bytes().unwrap())
                    .expect("Failed to process McuShaInitReq")
                    .data;

                let sha_init_resp = McuShaInitResp::ref_from_bytes(&sha_init_resp_bytes)
                    .expect("Failed to parse McuShaInitResp");

                // Build McuShaFinalReq using context from init response
                let mut sha_final_req = McuMailboxReq::ShaFinal(McuShaFinalReq(CmShaFinalReq {
                    context: sha_init_resp.0.context,
                    ..Default::default()
                }));
                sha_final_req.populate_chksum().unwrap();

                // Calculate expected hash
                let expected_hash = if hash_algorithm == 1 {
                    let mut hasher = Sha384::new();
                    hasher.update(input_data);
                    let hash = hasher.finalize();
                    let mut arr = [0u8; 64];
                    arr[..48].copy_from_slice(hash.as_bytes());
                    arr
                } else {
                    let mut hasher = Sha512::new();
                    hasher.update(input_data);
                    let hash = hasher.finalize();
                    let mut arr = [0u8; 64];
                    arr.copy_from_slice(hash.as_bytes());
                    arr
                };

                // Build expected McuShaFinalResp
                let mut expected_final_resp =
                    McuMailboxResp::ShaFinal(McuShaFinalResp(CmShaFinalResp {
                        hdr: MailboxRespHeaderVarSize {
                            data_len: hash_size as u32,
                            ..Default::default()
                        },
                        hash: expected_hash,
                    }));
                expected_final_resp.populate_chksum().unwrap();

                // Push the test message pair for SHA final
                self.push(
                    sha_final_req.cmd_code().0,
                    sha_final_req.as_bytes().unwrap().to_vec(),
                    expected_final_resp.as_bytes().unwrap().to_vec(),
                );
            }
        }

        fn add_sha_partial_update_tests(&mut self) {
            for (sha, hash_size) in [(1, 48), (2, 64)] {
                let input_str = "a".repeat(2048);
                let original_input_data = input_str.as_bytes();
                let mut input_data = input_str.as_bytes().to_vec();
                let mut input_data = input_data.as_mut_slice();
                let split = 32;
                let initial = 1024;
                // SHA Init
                let mut req = CmShaInitReq {
                    hash_algorithm: sha,
                    input_size: initial as u32,
                    ..Default::default()
                };
                req.input[..initial].copy_from_slice(&input_data[..initial]);
                input_data = &mut input_data[initial..];

                let mut sha_init_req = McuMailboxReq::ShaInit(McuShaInitReq(req));
                sha_init_req.populate_chksum().unwrap();

                let sha_init_resp_bytes = self
                    .process_message(sha_init_req.cmd_code().0, sha_init_req.as_bytes().unwrap())
                    .expect("Failed to process McuShaInitReq")
                    .data;
                let mut sha_init_resp = McuShaInitResp::ref_from_bytes(&sha_init_resp_bytes)
                    .expect("Failed to parse McuShaInitResp");

                let mut sha_update_resp_bytes: Vec<u8>;
                // SHA Update (partial)
                while input_data.len() > split {
                    let mut req = CmShaUpdateReq {
                        input_size: split as u32,
                        context: sha_init_resp.0.context,
                        ..Default::default()
                    };
                    req.input[..split].copy_from_slice(&input_data[..split]);

                    let mut sha_update_req = McuMailboxReq::ShaUpdate(McuShaUpdateReq(req));
                    sha_update_req.populate_chksum().unwrap();
                    sha_update_resp_bytes = self
                        .process_message(
                            sha_update_req.cmd_code().0,
                            sha_update_req.as_bytes().unwrap(),
                        )
                        .expect("Failed to process McuShaUpdateReq")
                        .data;

                    sha_init_resp = McuShaInitResp::ref_from_bytes(&sha_update_resp_bytes)
                        .expect("Failed to parse McuShaUpdateResp");
                    input_data = &mut input_data[split..];
                }

                // SHA Final
                let mut req = CmShaFinalReq {
                    input_size: input_data.len() as u32,
                    context: sha_init_resp.0.context,
                    ..Default::default()
                };
                req.input[..input_data.len()].copy_from_slice(input_data);
                let mut sha_final_req = McuMailboxReq::ShaFinal(McuShaFinalReq(req));
                sha_final_req.populate_chksum().unwrap();

                // Calculate expected hash
                let expected_hash = if sha == 1 {
                    let mut hasher = Sha384::new();
                    hasher.update(original_input_data);
                    let hash = hasher.finalize();
                    let mut arr = [0u8; 64];
                    arr[..48].copy_from_slice(hash.as_bytes());
                    arr
                } else {
                    let mut hasher = Sha512::new();
                    hasher.update(original_input_data);
                    let hash = hasher.finalize();
                    let mut arr = [0u8; 64];
                    arr.copy_from_slice(hash.as_bytes());
                    arr
                };

                // Build expected McuShaFinalResp
                let mut expected_final_resp =
                    McuMailboxResp::ShaFinal(McuShaFinalResp(CmShaFinalResp {
                        hdr: MailboxRespHeaderVarSize {
                            data_len: hash_size as u32,
                            ..Default::default()
                        },
                        hash: expected_hash,
                    }));
                expected_final_resp.populate_chksum().unwrap();

                // Push the test message pair for SHA final
                self.push(
                    sha_final_req.cmd_code().0,
                    sha_final_req.as_bytes().unwrap().to_vec(),
                    expected_final_resp.as_bytes().unwrap().to_vec(),
                );
            }
        }

        fn add_sha_variable_length_tests(&mut self) {
            // Cut down on data size to accommodate mcu mbox message buffer(app) limits
            const MCU_MAX_CMB_DATA_SIZE: usize = MAX_CMB_DATA_SIZE / 2;
            // Add SHA384 and SHA512 variable-length tests
            for sha in [1, 2] {
                // 233 is a prime so should exercise different edge cases in sizes but not take too long
                for i in (0..MCU_MAX_CMB_DATA_SIZE).step_by(233) {
                    let input_str = "a".repeat(i);
                    let input_copy = input_str.clone();
                    let original_input_data = input_copy.as_bytes();
                    let mut input_data = input_str.as_bytes().to_vec();
                    let mut input_data = input_data.as_mut_slice();
                    let process = input_data.len().min(MCU_MAX_CMB_DATA_SIZE);
                    // SHA Init
                    let mut req: CmShaInitReq = CmShaInitReq {
                        hash_algorithm: sha,
                        input_size: process as u32,
                        ..Default::default()
                    };
                    req.input[..process].copy_from_slice(&input_data[..process]);
                    input_data = &mut input_data[process..];

                    let mut sha_init_req = McuMailboxReq::ShaInit(McuShaInitReq(req));
                    sha_init_req.populate_chksum().unwrap();

                    let sha_init_resp_bytes = self
                        .process_message(
                            sha_init_req.cmd_code().0,
                            sha_init_req.as_bytes().unwrap(),
                        )
                        .expect("Failed to process McuShaInitReq")
                        .data;
                    let mut sha_init_resp = McuShaInitResp::ref_from_bytes(&sha_init_resp_bytes)
                        .expect("Failed to parse McuShaInitResp");

                    let mut sha_update_resp_bytes: Vec<u8>;
                    // SHA Update (partial)
                    while input_data.len() > MCU_MAX_CMB_DATA_SIZE {
                        let mut req = CmShaUpdateReq {
                            input_size: MCU_MAX_CMB_DATA_SIZE as u32,
                            context: sha_init_resp.0.context,
                            ..Default::default()
                        };
                        req.input
                            .copy_from_slice(&input_data[..MCU_MAX_CMB_DATA_SIZE]);

                        let mut sha_update_req = McuMailboxReq::ShaUpdate(McuShaUpdateReq(req));
                        sha_update_req.populate_chksum().unwrap();

                        sha_update_resp_bytes = self
                            .process_message(
                                sha_update_req.cmd_code().0,
                                sha_update_req.as_bytes().unwrap(),
                            )
                            .expect("Failed to process McuShaUpdateReq")
                            .data;

                        sha_init_resp = McuShaInitResp::ref_from_bytes(&sha_update_resp_bytes)
                            .expect("Failed to parse McuShaUpdateResp");
                        input_data = &mut input_data[MCU_MAX_CMB_DATA_SIZE..];
                    }

                    // SHA Final
                    let mut req = CmShaFinalReq {
                        input_size: input_data.len() as u32,
                        context: sha_init_resp.0.context,
                        ..Default::default()
                    };
                    req.input[..input_data.len()].copy_from_slice(input_data);

                    let mut sha_final_req = McuMailboxReq::ShaFinal(McuShaFinalReq(req));
                    sha_final_req.populate_chksum().unwrap();

                    // Calculate expected hash
                    let (hash_size, expected_hash) = if sha == 1 {
                        let mut hasher = Sha384::new();
                        hasher.update(original_input_data);
                        let hash = hasher.finalize();
                        (48, {
                            let mut arr = [0u8; 64];
                            arr[..48].copy_from_slice(hash.as_bytes());
                            arr
                        })
                    } else {
                        let mut hasher = Sha512::new();
                        hasher.update(original_input_data);
                        let hash = hasher.finalize();
                        (64, {
                            let mut arr = [0u8; 64];
                            arr.copy_from_slice(hash.as_bytes());
                            arr
                        })
                    };
                    // Build expected McuShaFinalResp
                    let mut expected_final_resp =
                        McuMailboxResp::ShaFinal(McuShaFinalResp(CmShaFinalResp {
                            hdr: MailboxRespHeaderVarSize {
                                data_len: hash_size as u32,
                                ..Default::default()
                            },
                            hash: expected_hash,
                        }));
                    expected_final_resp.populate_chksum().unwrap();

                    // Push the test message pair for SHA final
                    self.push(
                        sha_final_req.cmd_code().0,
                        sha_final_req.as_bytes().unwrap().to_vec(),
                        expected_final_resp.as_bytes().unwrap().to_vec(),
                    );
                }
            }
        }

        fn add_import_delete_tests(&mut self) -> Result<(), ()> {
            let cmk = self.import_key(&[0xbb; 32], CmKeyUsage::Aes)?;
            // Check status after import
            self.check_cm_status(1, 256)?;
            // Now delete the key
            self.delete_key(&cmk)?;
            // Check status after delete
            self.check_cm_status(0, 256)?;
            Ok(())
        }

        fn delete_key(&mut self, cmk: &Cmk) -> Result<(), ()> {
            let response = self.execute_success(
                McuMailboxReq::Delete(McuCmDeleteReq(CmDeleteReq {
                    hdr: MailboxReqHeader::default(),
                    cmk: cmk.clone(),
                })),
                core::mem::size_of::<MailboxRespHeader>(),
                "MC_DELETE",
            )?;
            let header = MailboxRespHeader::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(header.fips_status, MailboxRespHeader::FIPS_STATUS_APPROVED);
            Ok(())
        }

        fn check_cm_status(&mut self, expected_used: u32, expected_total: u32) -> Result<(), ()> {
            let response = self.execute_success(
                McuMailboxReq::CmStatus(McuCmStatusReq::default()),
                core::mem::size_of::<McuCmStatusResp>(),
                "MC_CM_STATUS",
            )?;
            let status_resp = McuCmStatusResp::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(
                status_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            assert_eq!(status_resp.0.used_usage_storage, expected_used);
            assert_eq!(status_resp.0.total_usage_storage, expected_total);
            Ok(())
        }

        fn import_key(&mut self, key: &[u8], key_usage: CmKeyUsage) -> Result<Cmk, ()> {
            let mut input = [0u8; 64];
            input[..key.len()].copy_from_slice(key);

            let response = self.execute_success(
                McuMailboxReq::Import(McuCmImportReq(CmImportReq {
                    hdr: MailboxReqHeader::default(),
                    key_usage: key_usage.into(),
                    input_size: key.len() as u32,
                    input,
                })),
                core::mem::size_of::<McuCmImportResp>(),
                "MC_IMPORT",
            )?;
            let import_resp = McuCmImportResp::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(
                import_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            Ok(import_resp.0.cmk)
        }

        fn add_rng_generate_tests(&mut self) -> Result<(), ()> {
            // Test RNG generate for different lengths
            for req_len in [0usize, 1, 47, 48, 256] {
                let mut rng_generate_req =
                    McuMailboxReq::RandomGenerate(McuRandomGenerateReq(CmRandomGenerateReq {
                        hdr: MailboxReqHeader::default(),
                        size: req_len as u32,
                    }));
                rng_generate_req.populate_chksum().unwrap();

                let resp = self
                    .process_message(
                        rng_generate_req.cmd_code().0,
                        rng_generate_req.as_bytes().unwrap(),
                    )
                    .map_err(|_| ())?
                    .data;

                // Get the length from the response header (variable header)
                const VAR_HEADER_SIZE: usize = std::mem::size_of::<MailboxRespHeaderVarSize>();
                let resp_hdr = MailboxRespHeaderVarSize::read_from_bytes(&resp[..VAR_HEADER_SIZE])
                    .map_err(|_| ())?;
                assert_eq!(resp_hdr.data_len as usize, req_len);

                // Check random data generated is non-zero. Short outputs are skipped: a single
                // random byte is zero once in 256 runs.
                if req_len >= 16 {
                    let random_data = &resp[VAR_HEADER_SIZE..VAR_HEADER_SIZE + req_len];
                    assert!(
                        random_data.iter().copied().reduce(|a, b| (a | b)).unwrap() != 0,
                        "Random data should not be all-zeros"
                    );
                }
            }
            Ok(())
        }

        fn add_rng_stir_etrng_not_supported_test(&mut self) -> Result<(), ()> {
            let mut rng_stir_req = McuMailboxReq::RandomStir(McuRandomStirReq(CmRandomStirReq {
                hdr: MailboxReqHeader::default(),
                input_size: 1u32,
                input: [0xff; MAX_CMB_DATA_SIZE],
            }));
            rng_stir_req.populate_chksum().unwrap();

            let resp = self
                .process_message(rng_stir_req.cmd_code().0, rng_stir_req.as_bytes().unwrap())
                .map_err(|_| ())?;

            assert_eq!(resp.status_code, MbxCmdStatus::Complete as u32);

            Ok(())
        }

        /// Test AES encrypt and decrypt operations in CBC and CTR modes.
        /// This performs a round-trip test: encrypt plaintext, then decrypt ciphertext,
        /// and verify the result matches the original plaintext.
        fn add_aes_encrypt_decrypt_tests(&mut self) -> Result<(), ()> {
            println!("Running AES encrypt/decrypt tests");

            // Test both CBC and CTR modes
            for mode in [CmAesMode::Cbc, CmAesMode::Ctr] {
                println!("Testing AES mode: {:?}", mode);

                // Import a 256-bit AES key
                let key = [0xaa; 32];
                let cmk = self.import_key(&key, CmKeyUsage::Aes)?;

                // Test various plaintext lengths (for CBC, must be multiple of 16)
                let test_lengths: Vec<usize> = match mode {
                    CmAesMode::Cbc => vec![16, 32, 64, 128, 256, 2064], // CBC requires block-aligned
                    CmAesMode::Ctr => vec![1, 15, 16, 17, 32, 64, 100, 256, 2049], // CTR can be any length
                    _ => vec![16],
                };

                for len in test_lengths {
                    println!("  Testing plaintext length: {}", len);

                    // Create test plaintext
                    let plaintext: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();

                    // Encrypt the plaintext
                    let (iv, ciphertext) = self.aes_encrypt(&cmk, &plaintext, mode)?;
                    assert_eq!(
                        ciphertext.len(),
                        plaintext.len(),
                        "Ciphertext length should match plaintext length"
                    );

                    // Decrypt the ciphertext
                    let decrypted = self.aes_decrypt(&cmk, &iv, &ciphertext, mode)?;
                    assert_eq!(
                        decrypted.len(),
                        plaintext.len(),
                        "Decrypted length should match plaintext length"
                    );

                    // Verify round-trip
                    assert_eq!(
                        decrypted, plaintext,
                        "Decrypted data should match original plaintext"
                    );

                    println!("    Encrypt/decrypt round-trip successful");
                }

                // Clean up - delete the key
                self.delete_key(&cmk)?;
            }

            println!("AES encrypt/decrypt tests passed");
            Ok(())
        }

        /// Perform AES encryption using Init and optionally Update commands.
        fn aes_encrypt(
            &mut self,
            cmk: &Cmk,
            plaintext: &[u8],
            mode: CmAesMode,
        ) -> Result<([u8; 16], Vec<u8>), ()> {
            let split = MAX_CMB_DATA_SIZE / 2; // Use half the max buffer size for splitting
            let init_len = plaintext.len().min(split);

            // Build AES Encrypt Init request
            let mut init_req = CmAesEncryptInitReq {
                hdr: MailboxReqHeader::default(),
                cmk: cmk.clone(),
                mode: mode as u32,
                plaintext_size: init_len as u32,
                plaintext: [0u8; MAX_CMB_DATA_SIZE],
            };
            init_req.plaintext[..init_len].copy_from_slice(&plaintext[..init_len]);

            // Parse the init response header
            const INIT_HEADER_SIZE: usize = core::mem::size_of::<CmAesEncryptInitRespHeader>();
            let init_resp = self.execute_success(
                McuMailboxReq::AesEncryptInit(McuAesEncryptInitReq(init_req)),
                INIT_HEADER_SIZE + init_len,
                "MC_AES_ENCRYPT_INIT",
            )?;
            let init_resp_hdr =
                CmAesEncryptInitRespHeader::read_from_bytes(&init_resp.data[..INIT_HEADER_SIZE])
                    .map_err(|_| ())?;

            assert_eq!(
                init_resp_hdr.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );
            assert_eq!(
                init_resp_hdr.ciphertext_size as usize, init_len,
                "Init ciphertext size should match input size"
            );

            // Collect the ciphertext from init response
            let mut ciphertext = vec![];
            let ct_len = init_resp_hdr.ciphertext_size as usize;
            ciphertext
                .extend_from_slice(&init_resp.data[INIT_HEADER_SIZE..INIT_HEADER_SIZE + ct_len]);

            let iv = init_resp_hdr.iv;
            let mut context = init_resp_hdr.context;
            let mut remaining = &plaintext[init_len..];

            // Process remaining plaintext with Update commands
            while !remaining.is_empty() {
                let chunk_len = remaining.len().min(split);

                let mut update_req = CmAesEncryptUpdateReq {
                    hdr: MailboxReqHeader::default(),
                    context,
                    plaintext_size: chunk_len as u32,
                    plaintext: [0u8; MAX_CMB_DATA_SIZE],
                };
                update_req.plaintext[..chunk_len].copy_from_slice(&remaining[..chunk_len]);

                // Parse update response header
                const UPDATE_HEADER_SIZE: usize = core::mem::size_of::<CmAesRespHeader>();
                let update_resp = self.execute_success(
                    McuMailboxReq::AesEncryptUpdate(McuAesEncryptUpdateReq(update_req)),
                    UPDATE_HEADER_SIZE + chunk_len,
                    "MC_AES_ENCRYPT_UPDATE",
                )?;
                let update_resp_hdr =
                    CmAesRespHeader::read_from_bytes(&update_resp.data[..UPDATE_HEADER_SIZE])
                        .map_err(|_| ())?;

                assert_eq!(
                    update_resp_hdr.hdr.fips_status,
                    MailboxRespHeader::FIPS_STATUS_APPROVED,
                    "FIPS status should be approved"
                );
                assert_eq!(
                    update_resp_hdr.output_size as usize, chunk_len,
                    "Update output size should match input size"
                );

                // Collect ciphertext from update response
                let out_len = update_resp_hdr.output_size as usize;
                ciphertext.extend_from_slice(
                    &update_resp.data[UPDATE_HEADER_SIZE..UPDATE_HEADER_SIZE + out_len],
                );

                context = update_resp_hdr.context;
                remaining = &remaining[chunk_len..];
            }

            Ok((iv, ciphertext))
        }

        /// Perform AES decryption using Init and optionally Update commands.
        fn aes_decrypt(
            &mut self,
            cmk: &Cmk,
            iv: &[u8; 16],
            ciphertext: &[u8],
            mode: CmAesMode,
        ) -> Result<Vec<u8>, ()> {
            let split = MAX_CMB_DATA_SIZE / 2;
            let init_len = ciphertext.len().min(split);

            // Build AES Decrypt Init request
            let mut init_req = CmAesDecryptInitReq {
                hdr: MailboxReqHeader::default(),
                cmk: cmk.clone(),
                mode: mode as u32,
                iv: *iv,
                ciphertext_size: init_len as u32,
                ciphertext: [0u8; MAX_CMB_DATA_SIZE],
            };
            init_req.ciphertext[..init_len].copy_from_slice(&ciphertext[..init_len]);

            // Parse the init response (decrypt init uses CmAesResp format)
            const RESP_HEADER_SIZE: usize = core::mem::size_of::<CmAesRespHeader>();
            let init_resp = self.execute_success(
                McuMailboxReq::AesDecryptInit(McuAesDecryptInitReq(init_req)),
                RESP_HEADER_SIZE + init_len,
                "MC_AES_DECRYPT_INIT",
            )?;
            let init_resp_hdr =
                CmAesRespHeader::read_from_bytes(&init_resp.data[..RESP_HEADER_SIZE])
                    .map_err(|_| ())?;

            assert_eq!(
                init_resp_hdr.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );
            assert_eq!(
                init_resp_hdr.output_size as usize, init_len,
                "Init output size should match input size"
            );

            // Collect the plaintext from init response
            let mut plaintext = vec![];
            let pt_len = init_resp_hdr.output_size as usize;
            plaintext
                .extend_from_slice(&init_resp.data[RESP_HEADER_SIZE..RESP_HEADER_SIZE + pt_len]);

            let mut context = init_resp_hdr.context;
            let mut remaining = &ciphertext[init_len..];

            // Process remaining ciphertext with Update commands
            while !remaining.is_empty() {
                let chunk_len = remaining.len().min(split);

                let mut update_req = CmAesDecryptUpdateReq {
                    hdr: MailboxReqHeader::default(),
                    context,
                    ciphertext_size: chunk_len as u32,
                    ciphertext: [0u8; MAX_CMB_DATA_SIZE],
                };
                update_req.ciphertext[..chunk_len].copy_from_slice(&remaining[..chunk_len]);

                // Parse update response header
                let update_resp = self.execute_success(
                    McuMailboxReq::AesDecryptUpdate(McuAesDecryptUpdateReq(update_req)),
                    RESP_HEADER_SIZE + chunk_len,
                    "MC_AES_DECRYPT_UPDATE",
                )?;
                let update_resp_hdr =
                    CmAesRespHeader::read_from_bytes(&update_resp.data[..RESP_HEADER_SIZE])
                        .map_err(|_| ())?;

                assert_eq!(
                    update_resp_hdr.hdr.fips_status,
                    MailboxRespHeader::FIPS_STATUS_APPROVED,
                    "FIPS status should be approved"
                );
                assert_eq!(
                    update_resp_hdr.output_size as usize, chunk_len,
                    "Update output size should match input size"
                );

                // Collect plaintext from update response
                let out_len = update_resp_hdr.output_size as usize;
                plaintext.extend_from_slice(
                    &update_resp.data[RESP_HEADER_SIZE..RESP_HEADER_SIZE + out_len],
                );

                context = update_resp_hdr.context;
                remaining = &remaining[chunk_len..];
            }

            Ok(plaintext)
        }

        /// Test AES-GCM encrypt and decrypt operations.
        /// This performs a round-trip test: encrypt plaintext with AAD, then decrypt ciphertext,
        /// verify the tag, and check the result matches the original plaintext.
        fn add_aes_gcm_encrypt_decrypt_tests(&mut self) -> Result<(), ()> {
            println!("Running AES-GCM encrypt/decrypt tests");

            // Import a 256-bit AES key
            let key = [0xbb; 32];
            let cmk = self.import_key(&key, CmKeyUsage::Aes)?;

            // Test cases with various plaintext and AAD lengths
            // Note: MCU mailbox SRAM size is 4K max, so we keep payloads within that limit
            let test_cases: Vec<(usize, usize)> = vec![
                (0, 0),      // Empty plaintext, no AAD
                (16, 0),     // Single block, no AAD
                (1, 16),     // 1 byte plaintext, 16 byte AAD
                (32, 32),    // Two blocks each
                (64, 64),    // Multiple blocks
                (100, 50),   // Non-block-aligned
                (256, 128),  // Larger data
                (512, 256),  // Even larger
                (1024, 512), // Near half capacity
                (2048, 256), // Larger plaintext
                (2049, 256), // Exercise Update commands
            ];

            for (pt_len, aad_len) in test_cases {
                println!(
                    "  Testing plaintext length: {}, AAD length: {}",
                    pt_len, aad_len
                );

                // Create test plaintext and AAD
                let plaintext: Vec<u8> = (0..pt_len).map(|i| (i % 256) as u8).collect();
                let aad: Vec<u8> = (0..aad_len).map(|i| ((i + 128) % 256) as u8).collect();

                // Encrypt the plaintext with AAD
                let (iv, tag, ciphertext) = self.aes_gcm_encrypt(&cmk, &aad, &plaintext)?;

                assert_eq!(
                    ciphertext.len(),
                    plaintext.len(),
                    "Ciphertext length should match plaintext length"
                );

                // Decrypt the ciphertext with AAD and verify tag
                let (tag_verified, decrypted) =
                    self.aes_gcm_decrypt(&cmk, &iv, &aad, &ciphertext, &tag)?;

                assert!(tag_verified, "Tag verification should succeed");
                assert_eq!(
                    decrypted.len(),
                    plaintext.len(),
                    "Decrypted length should match plaintext length"
                );
                assert_eq!(
                    decrypted, plaintext,
                    "Decrypted data should match original plaintext"
                );

                println!("    Encrypt/decrypt round-trip successful");
            }

            // Clean up - delete the key
            self.delete_key(&cmk)?;

            println!("AES-GCM encrypt/decrypt tests passed");
            Ok(())
        }

        fn add_aes_command_validation_tests(&mut self) -> Result<(), ()> {
            println!("Running AES command validation tests");

            let aes_cmk = self.import_key(&[0xaa; 32], CmKeyUsage::Aes)?;
            self.test_aes_command_failures(&aes_cmk)?;
            self.delete_key(&aes_cmk)?;

            let aes_gcm_cmk = self.import_key(&[0xbb; 32], CmKeyUsage::Aes)?;
            let plaintext = [0u8; 16];
            let aad = [];
            let (iv, tag, ciphertext) = self.aes_gcm_encrypt(&aes_gcm_cmk, &aad, &plaintext)?;
            self.test_aes_gcm_command_failures(
                &aes_gcm_cmk,
                &iv,
                &tag,
                &aad,
                &ciphertext,
                &plaintext,
            )?;
            self.delete_key(&aes_gcm_cmk)?;

            println!("AES command validation tests passed");
            Ok(())
        }

        /// Perform AES-GCM encryption using Init, Update (optional), and Final commands.
        /// Returns (IV, tag, ciphertext).
        fn aes_gcm_encrypt(
            &mut self,
            cmk: &Cmk,
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<([u8; 12], [u8; 16], Vec<u8>), ()> {
            let split = AES_GCM_CHUNK_SIZE;

            // Build AES-GCM Encrypt Init request
            let mut init_req = CmAesGcmEncryptInitReq {
                hdr: MailboxReqHeader::default(),
                flags: 0,
                cmk: cmk.clone(),
                aad_size: aad.len() as u32,
                aad: [0u8; MAX_CMB_DATA_SIZE],
            };
            if !aad.is_empty() {
                init_req.aad[..aad.len()].copy_from_slice(aad);
            }

            // Parse init response to get context and IV
            // CmAesGcmEncryptInitResp has: hdr (MailboxRespHeader), context, iv
            let init_resp = self.execute_success(
                McuMailboxReq::AesGcmEncryptInit(McuAesGcmEncryptInitReq(init_req)),
                core::mem::size_of::<MailboxRespHeader>() + CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE + 12,
                "MC_AES_GCM_ENCRYPT_INIT",
            )?;
            let hdr = MailboxRespHeader::read_from_bytes(
                &init_resp.data[..core::mem::size_of::<MailboxRespHeader>()],
            )
            .map_err(|_| ())?;
            assert_eq!(
                hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            let context_start = core::mem::size_of::<MailboxRespHeader>();
            let context_end = context_start + CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE;
            let mut context = [0u8; CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE];
            context.copy_from_slice(&init_resp.data[context_start..context_end]);

            let iv_start = context_end;
            let mut iv = [0u8; 12];
            iv.copy_from_slice(&init_resp.data[iv_start..iv_start + 12]);

            let mut ciphertext = vec![];
            let mut remaining = plaintext;

            // Process plaintext with Update commands if larger than split
            while remaining.len() > split {
                let chunk_len = split;
                let mut update_req = CmAesGcmEncryptUpdateReq {
                    hdr: MailboxReqHeader::default(),
                    context,
                    plaintext_size: chunk_len as u32,
                    plaintext: [0u8; MAX_CMB_DATA_SIZE],
                };
                update_req.plaintext[..chunk_len].copy_from_slice(&remaining[..chunk_len]);

                // Parse update response
                const UPDATE_HEADER_SIZE: usize =
                    core::mem::size_of::<CmAesGcmEncryptUpdateRespHeader>();
                let update_resp = self.execute_success(
                    McuMailboxReq::AesGcmEncryptUpdate(McuAesGcmEncryptUpdateReq(update_req)),
                    UPDATE_HEADER_SIZE + chunk_len,
                    "MC_AES_GCM_ENCRYPT_UPDATE",
                )?;
                let update_hdr = CmAesGcmEncryptUpdateRespHeader::read_from_bytes(
                    &update_resp.data[..UPDATE_HEADER_SIZE],
                )
                .map_err(|_| ())?;

                assert_eq!(
                    update_hdr.hdr.fips_status,
                    MailboxRespHeader::FIPS_STATUS_APPROVED,
                    "FIPS status should be approved"
                );
                assert_eq!(
                    update_hdr.ciphertext_size as usize, chunk_len,
                    "Update ciphertext size should match input size"
                );

                let ct_len = update_hdr.ciphertext_size as usize;
                ciphertext.extend_from_slice(
                    &update_resp.data[UPDATE_HEADER_SIZE..UPDATE_HEADER_SIZE + ct_len],
                );

                context = update_hdr.context;
                remaining = &remaining[chunk_len..];
            }

            // Final request with remaining plaintext
            let mut final_req = CmAesGcmEncryptFinalReq {
                hdr: MailboxReqHeader::default(),
                context,
                plaintext_size: remaining.len() as u32,
                plaintext: [0u8; MAX_CMB_DATA_SIZE],
            };
            if !remaining.is_empty() {
                final_req.plaintext[..remaining.len()].copy_from_slice(remaining);
            }

            // Parse final response
            const FINAL_HEADER_SIZE: usize = core::mem::size_of::<CmAesGcmEncryptFinalRespHeader>();
            let final_resp = self.execute_success(
                McuMailboxReq::AesGcmEncryptFinal(McuAesGcmEncryptFinalReq(final_req)),
                FINAL_HEADER_SIZE + remaining.len(),
                "MC_AES_GCM_ENCRYPT_FINAL",
            )?;
            let final_hdr = CmAesGcmEncryptFinalRespHeader::read_from_bytes(
                &final_resp.data[..FINAL_HEADER_SIZE],
            )
            .map_err(|_| ())?;

            assert_eq!(
                final_hdr.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );
            assert_eq!(
                final_hdr.ciphertext_size as usize,
                remaining.len(),
                "Final ciphertext size should match input size"
            );

            let ct_len = final_hdr.ciphertext_size as usize;
            ciphertext
                .extend_from_slice(&final_resp.data[FINAL_HEADER_SIZE..FINAL_HEADER_SIZE + ct_len]);

            let tag: [u8; 16] = FromBytes::read_from_bytes(final_hdr.tag.as_bytes()).unwrap();
            Ok((iv, tag, ciphertext))
        }

        /// Perform AES-GCM decryption using Init, Update (optional), and Final commands.
        /// Returns (tag_verified, plaintext).
        fn aes_gcm_decrypt(
            &mut self,
            cmk: &Cmk,
            iv: &[u8; 12],
            aad: &[u8],
            ciphertext: &[u8],
            tag: &[u8; 16],
        ) -> Result<(bool, Vec<u8>), ()> {
            let split = AES_GCM_CHUNK_SIZE;

            // Build AES-GCM Decrypt Init request
            let mut init_req = CmAesGcmDecryptInitReq {
                hdr: MailboxReqHeader::default(),
                flags: 0,
                cmk: cmk.clone(),
                iv: FromBytes::read_from_bytes(iv.as_bytes()).unwrap(),
                aad_size: aad.len() as u32,
                aad: [0u8; MAX_CMB_DATA_SIZE],
            };
            if !aad.is_empty() {
                init_req.aad[..aad.len()].copy_from_slice(aad);
            }

            // Parse init response to get context
            // CmAesGcmDecryptInitResp has: hdr (MailboxRespHeader), context
            let init_resp = self.execute_success(
                McuMailboxReq::AesGcmDecryptInit(McuAesGcmDecryptInitReq(init_req)),
                core::mem::size_of::<MailboxRespHeader>() + CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE + 12,
                "MC_AES_GCM_DECRYPT_INIT",
            )?;
            let hdr = MailboxRespHeader::read_from_bytes(
                &init_resp.data[..core::mem::size_of::<MailboxRespHeader>()],
            )
            .map_err(|_| ())?;
            assert_eq!(
                hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            let context_start = core::mem::size_of::<MailboxRespHeader>();
            let context_end = context_start + CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE;
            let mut context = [0u8; CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE];
            context.copy_from_slice(&init_resp.data[context_start..context_end]);

            let mut plaintext = vec![];
            let mut remaining = ciphertext;

            // Process ciphertext with Update commands if larger than split
            while remaining.len() > split {
                let chunk_len = split;
                let mut update_req = CmAesGcmDecryptUpdateReq {
                    hdr: MailboxReqHeader::default(),
                    context,
                    ciphertext_size: chunk_len as u32,
                    ciphertext: [0u8; MAX_CMB_DATA_SIZE],
                };
                update_req.ciphertext[..chunk_len].copy_from_slice(&remaining[..chunk_len]);

                // Parse update response
                const UPDATE_HEADER_SIZE: usize =
                    core::mem::size_of::<CmAesGcmDecryptUpdateRespHeader>();
                let update_resp = self.execute_success(
                    McuMailboxReq::AesGcmDecryptUpdate(McuAesGcmDecryptUpdateReq(update_req)),
                    UPDATE_HEADER_SIZE + chunk_len,
                    "MC_AES_GCM_DECRYPT_UPDATE",
                )?;
                let update_hdr = CmAesGcmDecryptUpdateRespHeader::read_from_bytes(
                    &update_resp.data[..UPDATE_HEADER_SIZE],
                )
                .map_err(|_| ())?;

                assert_eq!(
                    update_hdr.hdr.fips_status,
                    MailboxRespHeader::FIPS_STATUS_APPROVED,
                    "FIPS status should be approved"
                );
                assert_eq!(
                    update_hdr.plaintext_size as usize, chunk_len,
                    "Update plaintext size should match input size"
                );

                let pt_len = update_hdr.plaintext_size as usize;
                plaintext.extend_from_slice(
                    &update_resp.data[UPDATE_HEADER_SIZE..UPDATE_HEADER_SIZE + pt_len],
                );

                context = update_hdr.context;
                remaining = &remaining[chunk_len..];
            }

            // Final request with remaining ciphertext and tag
            let mut final_req = CmAesGcmDecryptFinalReq {
                hdr: MailboxReqHeader::default(),
                context,
                tag_len: 16,
                tag: FromBytes::read_from_bytes(tag.as_bytes()).unwrap(),
                ciphertext_size: remaining.len() as u32,
                ciphertext: [0u8; MAX_CMB_DATA_SIZE],
            };
            if !remaining.is_empty() {
                final_req.ciphertext[..remaining.len()].copy_from_slice(remaining);
            }

            // Parse final response
            const FINAL_HEADER_SIZE: usize = core::mem::size_of::<CmAesGcmDecryptFinalRespHeader>();
            let final_resp = self.execute_success(
                McuMailboxReq::AesGcmDecryptFinal(McuAesGcmDecryptFinalReq(final_req)),
                FINAL_HEADER_SIZE + remaining.len(),
                "MC_AES_GCM_DECRYPT_FINAL",
            )?;
            let final_hdr = CmAesGcmDecryptFinalRespHeader::read_from_bytes(
                &final_resp.data[..FINAL_HEADER_SIZE],
            )
            .map_err(|_| ())?;

            assert_eq!(
                final_hdr.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );
            assert_eq!(
                final_hdr.plaintext_size as usize,
                remaining.len(),
                "Final plaintext size should match input size"
            );

            let pt_len = final_hdr.plaintext_size as usize;
            plaintext
                .extend_from_slice(&final_resp.data[FINAL_HEADER_SIZE..FINAL_HEADER_SIZE + pt_len]);

            let tag_verified = final_hdr.tag_verified == 1;
            Ok((tag_verified, plaintext))
        }

        /// Test ECDH key exchange operations.
        /// 1. Generate an ECDH key pair via the MCU mailbox
        /// 2. Generate a separate key pair using OpenSSL (simulating peer)
        /// 3. Compute shared secret on both sides
        /// 4. Verify by comparing AES-GCM encryption outputs
        fn add_ecdh_tests(&mut self) -> Result<(), ()> {
            println!("Running ECDH tests");

            // Step 1: Generate ECDH key pair via MCU mailbox
            let resp = self.ecdh_generate()?;
            println!("  Generated ECDH key pair via mailbox");

            // Step 2: Calculate our side of the exchange using OpenSSL
            // Based on the flow in https://wiki.openssl.org/index.php/Elliptic_Curve_Diffie_Hellman
            let mut bn_ctx = openssl::bn::BigNumContext::new().unwrap();
            let curve =
                openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap();

            // Parse the mailbox's public key (exchange_data is x||y coordinates)
            let mut a_exchange_data = vec![4]; // Uncompressed point format prefix
            a_exchange_data.extend_from_slice(&resp.exchange_data);
            let a_public_point =
                openssl::ec::EcPoint::from_bytes(&curve, &a_exchange_data, &mut bn_ctx).unwrap();
            let a_key = openssl::ec::EcKey::from_public_key(&curve, &a_public_point).unwrap();

            // Generate our own key pair
            let b_key = openssl::ec::EcKey::generate(&curve).unwrap();
            let b_exchange_data = &b_key
                .public_key()
                .to_bytes(
                    &curve,
                    openssl::ec::PointConversionForm::UNCOMPRESSED,
                    &mut bn_ctx,
                )
                .unwrap()[1..]; // Skip the 0x04 prefix

            // Derive the shared secret using OpenSSL
            let a_pkey = openssl::pkey::PKey::from_ec_key(a_key).unwrap();
            let b_pkey = openssl::pkey::PKey::from_ec_key(b_key).unwrap();
            let mut deriver = openssl::derive::Deriver::new(&b_pkey).unwrap();
            deriver.set_peer(&a_pkey).unwrap();
            let shared_secret = deriver.derive_to_vec().unwrap();
            println!("  Computed shared secret via OpenSSL");

            // Step 3: Calculate the shared secret using the MCU mailbox. The raw
            // ECDH secret can only be used as input to HKDF Extract.
            let mut send_exchange_data = [0u8; CMB_ECDH_EXCHANGE_DATA_MAX_SIZE];
            send_exchange_data[..b_exchange_data.len()].copy_from_slice(b_exchange_data);
            let shared_secret_cmk =
                self.ecdh_finish(&resp, &send_exchange_data, CmKeyUsage::Hmac)?;
            println!("  Derived shared secret via mailbox");

            // Derive an AES key from the ECDH shared secret on both sides.
            let salt = [0x42; 48];
            let info = b"Caliptra MCU ECDH test AES key";
            let salt_cmk = self.import_key(&salt, CmKeyUsage::Hmac)?;
            let prk_cmk =
                self.hkdf_extract(&shared_secret_cmk, &salt_cmk, CmHashAlgorithm::Sha384)?;
            let cmk =
                self.hkdf_expand(&prk_cmk, CmHashAlgorithm::Sha384, CmKeyUsage::Aes, 32, info)?;
            let expected_key =
                rustcrypto_hkdf(CmHashAlgorithm::Sha384, &shared_secret, &salt, info, 32);

            // Verify by comparing AES-GCM encryption using the derived key.
            let plaintext = [0u8; 16];
            let (iv, tag, ciphertext) = self.aes_gcm_encrypt(&cmk, &[], &plaintext)?;
            let (rtag, rciphertext) = rustcrypto_gcm_encrypt(&expected_key, &iv, &[], &plaintext);

            // Matching outputs confirm both sides derived the same AES key.
            assert_eq!(
                ciphertext, rciphertext,
                "Ciphertext should match between mailbox and OpenSSL"
            );
            assert_eq!(
                tag, rtag,
                "AES-GCM tag should match between mailbox and OpenSSL"
            );
            println!("  Verified: ciphertext and tags match!");

            // Clean up CMKs created during ECDH and HKDF.
            self.delete_key(&cmk)?;
            self.delete_key(&prk_cmk)?;
            self.delete_key(&salt_cmk)?;
            self.delete_key(&shared_secret_cmk)?;

            println!("ECDH tests passed");
            Ok(())
        }

        /// Perform ECDH generate to create an ephemeral key pair.
        /// Returns the generate response containing context and exchange_data (public key).
        fn ecdh_generate(&mut self) -> Result<CmEcdhGenerateResp, ()> {
            let mut ecdh_generate_req =
                McuMailboxReq::EcdhGenerate(McuEcdhGenerateReq(CmEcdhGenerateReq {
                    hdr: MailboxReqHeader::default(),
                }));
            ecdh_generate_req.populate_chksum().unwrap();

            let resp = self
                .process_message(
                    ecdh_generate_req.cmd_code().0,
                    ecdh_generate_req.as_bytes().unwrap(),
                )
                .map_err(|_| ())?;

            let ecdh_resp = McuEcdhGenerateResp::read_from_bytes(&resp.data).map_err(|_| ())?;

            assert_eq!(
                ecdh_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok(ecdh_resp.0)
        }

        /// Perform ECDH finish to derive a shared secret key.
        /// Takes the generate response (containing context) and the peer's exchange data.
        /// Returns the derived key (Cmk).
        fn ecdh_finish(
            &mut self,
            generate_resp: &CmEcdhGenerateResp,
            incoming_exchange_data: &[u8; CMB_ECDH_EXCHANGE_DATA_MAX_SIZE],
            key_usage: CmKeyUsage,
        ) -> Result<Cmk, ()> {
            let mut ecdh_finish_req =
                McuMailboxReq::EcdhFinish(McuEcdhFinishReq(CmEcdhFinishReq {
                    hdr: MailboxReqHeader::default(),
                    context: generate_resp.context,
                    key_usage: key_usage.into(),
                    incoming_exchange_data: *incoming_exchange_data,
                }));
            ecdh_finish_req.populate_chksum().unwrap();

            let resp = self
                .process_message(
                    ecdh_finish_req.cmd_code().0,
                    ecdh_finish_req.as_bytes().unwrap(),
                )
                .map_err(|_| ())?;

            let ecdh_finish_resp =
                McuEcdhFinishResp::read_from_bytes(&resp.data).map_err(|_| ())?;

            assert_eq!(
                ecdh_finish_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok(ecdh_finish_resp.0.output.clone())
        }

        /// Test ECDSA operations: public key extraction, sign, and verify.
        /// 1. Import an ECDSA key
        /// 2. Get the public key and verify it matches expected value
        /// 3. Sign random messages via mailbox
        /// 4. Verify signature matches RustCrypto ECDSA signature
        /// 5. Verify via mailbox with correct message (should succeed)
        /// 6. Verify via mailbox with modified message (should fail)
        fn add_ecdsa_tests(&mut self) -> Result<(), ()> {
            println!("Running ECDSA tests");

            // Import a 48-byte seed for ECDSA (P-384)
            let seed_bytes = [0u8; 48];
            let cmk = self.import_key(&seed_bytes, CmKeyUsage::Ecdsa)?;
            println!("  Imported ECDSA key");

            // Seed RNG for random test messages
            let seed_rng_bytes = [1u8; 32];
            let mut seeded_rng = StdRng::from_seed(seed_rng_bytes);

            // Private key corresponding to the imported seed (test vector from caliptra-sw)
            let privkey: [u8; 48] = [
                0xfe, 0xee, 0xf5, 0x54, 0x4a, 0x76, 0x56, 0x49, 0x90, 0x12, 0x8a, 0xd1, 0x89, 0xe8,
                0x73, 0xf2, 0x1f, 0xd, 0xfd, 0x5a, 0xd7, 0xe2, 0xfa, 0x86, 0x11, 0x27, 0xee, 0x6e,
                0x39, 0x4c, 0xa7, 0x84, 0x87, 0x1c, 0x1a, 0xec, 0x3, 0x2c, 0x7a, 0x8b, 0x10, 0xb9,
                0x3e, 0xe, 0xab, 0x89, 0x46, 0xd6,
            ];

            // Get public key
            let pub_key = self.ecdsa_public_key(&cmk)?;
            println!(
                "  Got public key: X[0..4]={:02x?}, Y[0..4]={:02x?}",
                &pub_key.0[..4],
                &pub_key.1[..4]
            );

            // Expected public key values (from deterministic seed of all zeros)
            let expected_pub_key_x: [u8; 48] = [
                0xd7, 0xdd, 0x94, 0xe0, 0xbf, 0xfc, 0x4c, 0xad, 0xe9, 0x90, 0x2b, 0x7f, 0xdb, 0x15,
                0x42, 0x60, 0xd5, 0xec, 0x5d, 0xfd, 0x57, 0x95, 0x0e, 0x83, 0x59, 0x01, 0x5a, 0x30,
                0x2c, 0x8b, 0xf7, 0xbb, 0xa7, 0xe5, 0xf6, 0xdf, 0xfc, 0x16, 0x85, 0x16, 0x2b, 0xdd,
                0x35, 0xf9, 0xf5, 0xc1, 0xb0, 0xff,
            ];
            let expected_pub_key_y: [u8; 48] = [
                0xbb, 0x9c, 0x3a, 0x2f, 0x06, 0x1e, 0x8d, 0x70, 0x14, 0x27, 0x8d, 0xd5, 0x1e, 0x66,
                0xa9, 0x18, 0xa6, 0xb6, 0xf9, 0xf1, 0xc1, 0x93, 0x73, 0x12, 0xd4, 0xe7, 0xa9, 0x21,
                0xb1, 0x8e, 0xf0, 0xf4, 0x1f, 0xdd, 0x40, 0x1d, 0x9e, 0x77, 0x18, 0x50, 0x9f, 0x87,
                0x31, 0xe9, 0xee, 0xc9, 0xc3, 0x1d,
            ];
            assert_eq!(pub_key.0, expected_pub_key_x, "Public key X should match");
            assert_eq!(pub_key.1, expected_pub_key_y, "Public key Y should match");

            // Test sign and verify with random messages (aligned with caliptra-sw approach)
            // Using fewer iterations than caliptra-sw (25) due to MCU test environment constraints
            for i in 0..10 {
                // Generate random message length and data
                let len = seeded_rng.gen_range(1..MAX_CMB_DATA_SIZE / 2);
                let mut data = vec![0u8; len];
                seeded_rng.fill_bytes(&mut data);

                println!(
                    "  Testing ECDSA sign/verify iteration {} with message length: {}",
                    i, len
                );

                // Sign the message via mailbox
                let signature = self.ecdsa_sign(&cmk, &data)?;
                println!(
                    "    Mailbox signed: R[0..4]={:02x?}, S[0..4]={:02x?}",
                    &signature.0[..4],
                    &signature.1[..4]
                );

                // Hash the message with SHA384 and sign with RustCrypto to verify
                let mut hasher = Sha384::new();
                hasher.update(&data);
                let hash = hasher.finalize();
                let hash_arr: [u8; 48] = hash.into();

                let rustcrypto_sig = rustcrypto_ecdsa_sign(&privkey, &hash_arr);
                println!(
                    "    RustCrypto signed: R[0..4]={:02x?}, S[0..4]={:02x?}",
                    &rustcrypto_sig.0[..4],
                    &rustcrypto_sig.1[..4]
                );

                // Verify signatures match between mailbox and RustCrypto
                assert_eq!(
                    signature.0, rustcrypto_sig.0,
                    "Signature R should match RustCrypto"
                );
                assert_eq!(
                    signature.1, rustcrypto_sig.1,
                    "Signature S should match RustCrypto"
                );
                println!("    Signatures match between mailbox and RustCrypto");

                // Verify via mailbox with correct message (should succeed)
                self.ecdsa_verify(&cmk, &data, &signature.0, &signature.1)?;
                println!("    Mailbox verification with correct message succeeded");

                // Verify with modified message (should fail)
                let mut modified_data = data.clone();
                let modify_idx = seeded_rng.gen_range(0..len);
                modified_data[modify_idx] ^= seeded_rng.gen_range(1..=255u8);

                let verify_fail_result =
                    self.ecdsa_verify(&cmk, &modified_data, &signature.0, &signature.1);
                assert!(
                    verify_fail_result.is_err(),
                    "Signature verification should fail with modified message"
                );
                println!("    Mailbox verification with modified message failed as expected");
            }

            // Clean up
            self.delete_key(&cmk)?;
            println!("ECDSA tests passed");
            Ok(())
        }

        /// Get the public key for an ECDSA CMK.
        fn ecdsa_public_key(&mut self, cmk: &Cmk) -> Result<([u8; 48], [u8; 48]), ()> {
            let mut req =
                McuMailboxReq::EcdsaCmkPublicKey(McuEcdsaCmkPublicKeyReq(CmEcdsaPublicKeyReq {
                    hdr: MailboxReqHeader::default(),
                    cmk: cmk.clone(),
                }));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let pub_key_resp =
                McuEcdsaCmkPublicKeyResp::read_from_bytes(&resp.data).map_err(|_| ())?;

            assert_eq!(
                pub_key_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok((pub_key_resp.0.public_key_x, pub_key_resp.0.public_key_y))
        }

        /// Sign a message using an ECDSA CMK.
        fn ecdsa_sign(&mut self, cmk: &Cmk, message: &[u8]) -> Result<([u8; 48], [u8; 48]), ()> {
            let mut sign_req = CmEcdsaSignReq {
                hdr: MailboxReqHeader::default(),
                cmk: cmk.clone(),
                message_size: message.len() as u32,
                ..Default::default()
            };
            sign_req.message[..message.len()].copy_from_slice(message);

            let mut req = McuMailboxReq::EcdsaCmkSign(McuEcdsaCmkSignReq(sign_req));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let sign_resp = McuEcdsaCmkSignResp::read_from_bytes(&resp.data).map_err(|_| ())?;

            assert_eq!(
                sign_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok((sign_resp.0.signature_r, sign_resp.0.signature_s))
        }

        /// Verify a signature using an ECDSA CMK.
        fn ecdsa_verify(
            &mut self,
            cmk: &Cmk,
            message: &[u8],
            signature_r: &[u8; 48],
            signature_s: &[u8; 48],
        ) -> Result<(), ()> {
            let mut verify_req = CmEcdsaVerifyReq {
                hdr: MailboxReqHeader::default(),
                cmk: cmk.clone(),
                signature_r: *signature_r,
                signature_s: *signature_s,
                message_size: message.len() as u32,
                ..Default::default()
            };
            verify_req.message[..message.len()].copy_from_slice(message);

            let mut req = McuMailboxReq::EcdsaCmkVerify(McuEcdsaCmkVerifyReq(verify_req));
            req.populate_chksum().unwrap();

            let result = self.process_message(req.cmd_code().0, req.as_bytes().unwrap());

            match result {
                Ok(resp) => {
                    let verify_resp =
                        McuEcdsaCmkVerifyResp::read_from_bytes(&resp.data).map_err(|_| ())?;
                    assert_eq!(
                        verify_resp.0.fips_status,
                        MailboxRespHeader::FIPS_STATUS_APPROVED,
                        "FIPS status should be approved"
                    );
                    Ok(())
                }
                Err(_) => Err(()), // Verification failed (signature mismatch)
            }
        }

        /// Test MLDSA operations: public key extraction, sign, and verify.
        /// Similar to ECDSA tests but using ML-DSA-87 (FIPS 204).
        /// 1. Import an MLDSA key seed
        /// 2. Get the public key and verify it matches the deterministic expected value
        /// 3. Sign random messages via mailbox and compare against fips204 reference
        /// 4. Verify via mailbox with correct message (should succeed)
        /// 5. Verify via mailbox with modified message (should fail)
        fn add_mldsa_tests(&mut self) -> Result<(), ()> {
            println!("Running MLDSA tests");

            // Import a 32-byte seed for MLDSA
            let seed_bytes: [u8; 32] = [
                0x63, 0x1a, 0xfc, 0x2a, 0x36, 0xa5, 0x7e, 0x1d, 0x09, 0x0d, 0xad, 0xc2, 0x79, 0x1d,
                0x48, 0x6d, 0x72, 0xc6, 0x9a, 0x9a, 0xab, 0xf9, 0x79, 0x90, 0xc5, 0x73, 0x21, 0x48,
                0x46, 0xfe, 0x5b, 0x64,
            ];
            let cmk = self.import_key(&seed_bytes, CmKeyUsage::Mldsa)?;
            println!("  Imported MLDSA key");

            // Generate private key using fips204 for comparison
            let mut rng = SeedOnlyRng::new(seed_bytes);
            let (_, privkey) = ml_dsa_87::try_keygen_with_rng(&mut rng).unwrap();

            // Get public key
            let pub_key = self.mldsa_public_key(&cmk)?;
            println!("  Got public key: first 8 bytes={:02x?}", &pub_key[..8]);

            // Expected public key first bytes (deterministic from the seed above)
            let expected_first_bytes: [u8; 8] = [0x57, 0x34, 0x49, 0xae, 0x17, 0x72, 0x43, 0x0d];
            assert_eq!(
                &pub_key[..8],
                &expected_first_bytes,
                "Public key first bytes should match"
            );

            // Seed RNG for random test messages
            let seed_rng_bytes = [1u8; 32];
            let mut seeded_rng = StdRng::from_seed(seed_rng_bytes);

            // Use fewer iterations than caliptra-sw due to larger signature sizes
            for i in 0..5 {
                // Generate random message length and data (smaller than MAX_CMB_DATA_SIZE)
                let len = seeded_rng.gen_range(1..MAX_CMB_DATA_SIZE / 4);
                let mut data = vec![0u8; len];
                seeded_rng.fill_bytes(&mut data);

                println!(
                    "  Testing MLDSA sign/verify iteration {} with message length: {}",
                    i, len
                );

                // Sign the message via mailbox
                let signature = self.mldsa_sign(&cmk, &data)?;
                println!("    Mailbox signed: first 8 bytes={:02x?}", &signature[..8]);

                // Sign with fips204 to verify
                let sign_seed = [0u8; 32];
                let fips204_sig = privkey.try_sign_with_seed(&sign_seed, &data, &[]).unwrap();

                // Verify signatures match between mailbox and fips204.
                // Mailbox returns the full MLDSA-87 fixed-size buffer; fips204
                // returns the canonical signature; the trailing buffer bytes
                // must be zero-padded.
                assert_eq!(
                    signature.len(),
                    fips204_sig.len() + 1,
                    "MLDSA-87 mailbox signature length"
                );
                assert_eq!(
                    &signature[..fips204_sig.len()],
                    &fips204_sig[..],
                    "Signature should match fips204"
                );
                assert_eq!(
                    signature[fips204_sig.len()],
                    0,
                    "Trailing signature byte should be zero padding"
                );
                println!("    Signatures match between mailbox and fips204");

                // Verify via mailbox with correct message (should succeed)
                let verify_result = self.mldsa_verify(&cmk, &data, &signature)?;
                assert!(
                    verify_result,
                    "Signature verification should succeed with correct message"
                );
                println!("    Mailbox verification with correct message succeeded");

                // Verify with modified message (should fail)
                let mut modified_data = data.clone();
                let modify_idx = seeded_rng.gen_range(0..len);
                modified_data[modify_idx] ^= seeded_rng.gen_range(1..=255u8);

                let verify_fail_result = self.mldsa_verify(&cmk, &modified_data, &signature);
                assert!(
                    verify_fail_result.is_err(),
                    "Signature verification should fail with modified message"
                );
                println!("    Mailbox verification with modified message failed as expected");
            }

            // Clean up
            self.delete_key(&cmk)?;
            println!("MLDSA tests passed");
            Ok(())
        }

        /// Get the public key for an MLDSA CMK. Returns the raw bytes.
        fn mldsa_public_key(&mut self, cmk: &Cmk) -> Result<Vec<u8>, ()> {
            let mut req =
                McuMailboxReq::MldsaCmkPublicKey(McuMldsaCmkPublicKeyReq(CmMldsaPublicKeyReq {
                    hdr: MailboxReqHeader::default(),
                    cmk: cmk.clone(),
                }));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let pub_key_resp =
                McuMldsaCmkPublicKeyResp::read_from_bytes(&resp.data).map_err(|_| ())?;

            assert_eq!(
                pub_key_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok(pub_key_resp.0.public_key.to_vec())
        }

        /// Sign a message using an MLDSA CMK. Returns the raw signature bytes.
        fn mldsa_sign(&mut self, cmk: &Cmk, message: &[u8]) -> Result<Vec<u8>, ()> {
            let mut sign_req = CmMldsaSignReq {
                hdr: MailboxReqHeader::default(),
                cmk: cmk.clone(),
                message_size: message.len() as u32,
                ..Default::default()
            };
            sign_req.message[..message.len()].copy_from_slice(message);

            let mut req = McuMailboxReq::MldsaCmkSign(McuMldsaCmkSignReq(sign_req));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let sign_resp = McuMldsaCmkSignResp::read_from_bytes(&resp.data).map_err(|_| ())?;

            assert_eq!(
                sign_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok(sign_resp.0.signature.to_vec())
        }

        /// Verify a signature using an MLDSA CMK.
        fn mldsa_verify(
            &mut self,
            cmk: &Cmk,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, ()> {
            let mut verify_req = CmMldsaVerifyReq {
                hdr: MailboxReqHeader::default(),
                cmk: cmk.clone(),
                message_size: message.len() as u32,
                ..Default::default()
            };
            assert_eq!(
                signature.len(),
                verify_req.signature.len(),
                "MLDSA signature length mismatch"
            );
            verify_req.signature.copy_from_slice(signature);
            verify_req.message[..message.len()].copy_from_slice(message);

            let mut req = McuMailboxReq::MldsaCmkVerify(McuMldsaCmkVerifyReq(verify_req));
            req.populate_chksum().unwrap();

            let result = self.process_message(req.cmd_code().0, req.as_bytes().unwrap());

            match result {
                Ok(resp) => {
                    let verify_resp =
                        McuMldsaCmkVerifyResp::read_from_bytes(&resp.data).map_err(|_| ())?;
                    assert_eq!(
                        verify_resp.0.fips_status,
                        MailboxRespHeader::FIPS_STATUS_APPROVED,
                        "FIPS status should be approved"
                    );
                    Ok(true)
                }
                Err(_) => Err(()), // Verification failed (signature mismatch)
            }
        }

        /// Test FIPS self-test start and get results commands.
        /// This test exercises the FIPS KAT (Known Answer Test) passthrough functionality.
        /// Follows the polling pattern from caliptra-sw's exec_cmd_self_test_get_results.
        fn add_fips_self_test_tests(&mut self) -> Result<(), ()> {
            println!("Running FIPS self-test tests");

            // Step 1: Start the FIPS self-test
            let mut self_test_start_req = McuMailboxReq::FipsSelfTestStart(
                McuFipsSelfTestStartReq(MailboxReqHeader::default()),
            );
            self_test_start_req.populate_chksum().unwrap();

            let start_resp = self
                .process_message(
                    self_test_start_req.cmd_code().0,
                    self_test_start_req.as_bytes().unwrap(),
                )
                .map_err(|_| ())?;

            let start_resp_parsed =
                McuFipsSelfTestStartResp::read_from_bytes(&start_resp.data).map_err(|_| ())?;
            assert_eq!(
                start_resp_parsed.0.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS self-test start should return approved status"
            );
            println!("  FIPS self-test started successfully");

            // Add a delay before polling for results
            sleep_emulator_ticks(500_000);

            println!("  Polling for FIPS self-test results...");

            // Step 2: Get the self-test results with extended timeout.
            // Caliptra runs the self-test during enter_idle() when the mailbox is unlocked.
            // Use continue_on_error=true to keep polling if the test isn't complete yet.
            let mut get_results_req = McuMailboxReq::FipsSelfTestGetResults(
                McuFipsSelfTestGetResultsReq(MailboxReqHeader::default()),
            );
            get_results_req.populate_chksum().unwrap();

            let _results_resp = self
                .process_message_with_options(
                    get_results_req.cmd_code().0,
                    get_results_req.as_bytes().unwrap(),
                    60_000_000, // 60 seconds in emulator ticks
                    true,
                )
                .map_err(|_| ())?;

            println!("FIPS self-test tests passed");
            Ok(())
        }

        /// Test periodic FIPS self-test enable/disable and status commands.
        fn add_fips_periodic_tests(&mut self) -> Result<(), ()> {
            println!("Running periodic FIPS self-test tests");

            // Step 1: Check initial status (should be disabled, 0 iterations)
            println!("  Checking initial status...");
            let mut status_req = McuMailboxReq::FipsPeriodicStatus(McuFipsPeriodicStatusReq(
                MailboxReqHeader::default(),
            ));
            status_req.populate_chksum().unwrap();

            let status_resp = self
                .process_message(status_req.cmd_code().0, status_req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let status_parsed =
                McuFipsPeriodicStatusResp::read_from_bytes(&status_resp.data).map_err(|_| ())?;
            println!(
                "    Initial: enabled={}, iterations={}, last_result={}",
                status_parsed.enabled, status_parsed.iterations, status_parsed.last_result
            );
            assert_eq!(
                status_parsed.enabled, 0,
                "Periodic FIPS should be disabled initially"
            );
            assert_eq!(
                status_parsed.iterations, 0,
                "Should have 0 iterations initially"
            );

            // Step 2: Enable periodic FIPS self-test
            println!("  Enabling periodic FIPS self-test...");
            let mut enable_req = McuMailboxReq::FipsPeriodicEnable(McuFipsPeriodicEnableReq {
                header: MailboxReqHeader::default(),
                enable: 1,
            });
            enable_req.populate_chksum().unwrap();

            let _enable_resp = self
                .process_message(enable_req.cmd_code().0, enable_req.as_bytes().unwrap())
                .map_err(|_| ())?;
            println!("    Enabled successfully");

            // Step 3: Check status (should be enabled now)
            println!("  Checking status after enable...");
            let mut status_req2 = McuMailboxReq::FipsPeriodicStatus(McuFipsPeriodicStatusReq(
                MailboxReqHeader::default(),
            ));
            status_req2.populate_chksum().unwrap();

            let status_resp2 = self
                .process_message(status_req2.cmd_code().0, status_req2.as_bytes().unwrap())
                .map_err(|_| ())?;

            let status_parsed2 =
                McuFipsPeriodicStatusResp::read_from_bytes(&status_resp2.data).map_err(|_| ())?;
            println!(
                "    After enable: enabled={}, iterations={}, last_result={}",
                status_parsed2.enabled, status_parsed2.iterations, status_parsed2.last_result
            );
            assert_eq!(
                status_parsed2.enabled, 1,
                "Periodic FIPS should be enabled after enable command"
            );

            // Step 4: Disable periodic FIPS self-test
            println!("  Disabling periodic FIPS self-test...");
            let mut disable_req = McuMailboxReq::FipsPeriodicEnable(McuFipsPeriodicEnableReq {
                header: MailboxReqHeader::default(),
                enable: 0,
            });
            disable_req.populate_chksum().unwrap();

            let _disable_resp = self
                .process_message(disable_req.cmd_code().0, disable_req.as_bytes().unwrap())
                .map_err(|_| ())?;
            println!("    Disabled successfully");

            // Step 5: Check status (should be disabled now)
            println!("  Checking status after disable...");
            let mut status_req3 = McuMailboxReq::FipsPeriodicStatus(McuFipsPeriodicStatusReq(
                MailboxReqHeader::default(),
            ));
            status_req3.populate_chksum().unwrap();

            let status_resp3 = self
                .process_message(status_req3.cmd_code().0, status_req3.as_bytes().unwrap())
                .map_err(|_| ())?;

            let status_parsed3 =
                McuFipsPeriodicStatusResp::read_from_bytes(&status_resp3.data).map_err(|_| ())?;
            println!(
                "    After disable: enabled={}, iterations={}, last_result={}",
                status_parsed3.enabled, status_parsed3.iterations, status_parsed3.last_result
            );
            assert_eq!(
                status_parsed3.enabled, 0,
                "Periodic FIPS should be disabled after disable command"
            );

            println!("Periodic FIPS self-test tests passed");
            Ok(())
        }

        /// Test HMAC command.
        fn add_hmac_tests(&mut self) -> Result<(), ()> {
            println!("Running HMAC tests");

            // Seed RNG for random test data
            let seed_bytes = [1u8; 32];
            let mut seeded_rng = StdRng::from_seed(seed_bytes);

            // Test with both SHA384 (48-byte key) and SHA512 (64-byte key)
            for size in [48, 64] {
                let hash_algorithm = if size == 48 {
                    CmHashAlgorithm::Sha384
                } else {
                    CmHashAlgorithm::Sha512
                };
                println!(
                    "  Testing HMAC with {:?} (key size: {})",
                    hash_algorithm, size
                );

                // Import a key for HMAC
                let mut key = vec![0u8; size];
                seeded_rng.fill_bytes(&mut key);
                let cmk = self.import_key(&key, CmKeyUsage::Hmac)?;
                println!("    Imported HMAC key");

                // Test with multiple random messages
                for i in 0..5 {
                    let len = seeded_rng.gen_range(1..MAX_CMB_DATA_SIZE / 2);
                    let mut data = vec![0u8; len];
                    seeded_rng.fill_bytes(&mut data);

                    println!(
                        "    Testing HMAC iteration {} with message length: {}",
                        i, len
                    );

                    // Compute HMAC via mailbox
                    let mac = self.hmac(&cmk, hash_algorithm, &data)?;
                    println!("      Mailbox MAC[0..4]={:02x?}", &mac[..4.min(mac.len())]);

                    // Compute HMAC with RustCrypto and verify
                    let expected_mac = rustcrypto_hmac(hash_algorithm, &key, &data);
                    assert_eq!(mac.len(), expected_mac.len(), "MAC length should match");
                    assert_eq!(
                        mac, expected_mac,
                        "HMAC should match RustCrypto computation"
                    );
                    println!("      HMAC matches RustCrypto");
                }

                // Clean up
                self.delete_key(&cmk)?;
            }

            println!("HMAC tests passed");
            Ok(())
        }

        /// Compute HMAC using the mailbox API.
        fn hmac(
            &mut self,
            cmk: &Cmk,
            hash_algorithm: CmHashAlgorithm,
            data: &[u8],
        ) -> Result<Vec<u8>, ()> {
            let mut hmac_req = CmHmacReq {
                hdr: MailboxReqHeader::default(),
                cmk: cmk.clone(),
                hash_algorithm: hash_algorithm.into(),
                data_size: data.len() as u32,
                ..Default::default()
            };
            hmac_req.data[..data.len()].copy_from_slice(data);

            let mut req = McuMailboxReq::Hmac(McuHmacReq(hmac_req));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            // Parse response header to get MAC size
            let hdr_size = core::mem::size_of::<MailboxRespHeaderVarSize>();
            let hdr = MailboxRespHeaderVarSize::read_from_bytes(&resp.data[..hdr_size])
                .map_err(|_| ())?;
            assert_eq!(
                hdr.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            let mac_len = hdr.data_len as usize;
            let mac = resp.data[hdr_size..hdr_size + mac_len].to_vec();
            Ok(mac)
        }

        /// Test HMAC KDF Counter command.
        fn add_hmac_kdf_counter_tests(&mut self) -> Result<(), ()> {
            println!("Running HMAC KDF Counter tests");

            // Seed RNG for random test data
            let seed_bytes = [1u8; 32];
            let mut seeded_rng = StdRng::from_seed(seed_bytes);

            // Test with both SHA384 (48-byte key) and SHA512 (64-byte key)
            for size in [48, 64] {
                let hash_algorithm = if size == 48 {
                    CmHashAlgorithm::Sha384
                } else {
                    CmHashAlgorithm::Sha512
                };
                println!(
                    "  Testing HMAC KDF Counter with {:?} (key size: {})",
                    hash_algorithm, size
                );

                // Import a key for HMAC
                let mut key = vec![0u8; size];
                seeded_rng.fill_bytes(&mut key);
                let cmk = self.import_key(&key, CmKeyUsage::Hmac)?;
                println!("    Imported HMAC key for KDF");

                // Test with multiple random labels
                for i in 0..5 {
                    let len = seeded_rng.gen_range(1..MAX_CMB_DATA_SIZE / 2);
                    let mut label = vec![0u8; len];
                    seeded_rng.fill_bytes(&mut label);

                    println!(
                        "    Testing HMAC KDF Counter iteration {} with label length: {}",
                        i, len
                    );

                    // Derive key via mailbox
                    let derived_cmk =
                        self.hmac_kdf_counter(&cmk, hash_algorithm, CmKeyUsage::Aes, 32, &label)?;
                    println!("      Got derived CMK");

                    // Compute expected derived key using RustCrypto
                    let expected_key = rustcrypto_hmac_kdf_counter(hash_algorithm, &key, &label);
                    println!(
                        "      Expected key[0..4]={:02x?}",
                        &expected_key[..4.min(expected_key.len())]
                    );

                    // Verify by encrypting with AES-GCM and comparing
                    let plaintext = [0u8; 16];
                    let (iv, tag, ciphertext) =
                        self.aes_gcm_encrypt(&derived_cmk, &[], &plaintext)?;

                    // expected_key is already truncated to 32 bytes by rustcrypto_hmac_kdf_counter
                    let (rtag, rciphertext) =
                        rustcrypto_gcm_encrypt(&expected_key, &iv, &[], &plaintext);

                    assert_eq!(
                        ciphertext, rciphertext,
                        "Ciphertext should match RustCrypto"
                    );
                    assert_eq!(tag, rtag, "Tag should match RustCrypto");
                    println!("      Derived key verified via AES-GCM encryption");

                    // Clean up derived key
                    self.delete_key(&derived_cmk)?;
                }

                // Clean up input key
                self.delete_key(&cmk)?;
            }

            println!("HMAC KDF Counter tests passed");
            Ok(())
        }

        /// Derive a key using HMAC KDF Counter.
        fn hmac_kdf_counter(
            &mut self,
            kin: &Cmk,
            hash_algorithm: CmHashAlgorithm,
            key_usage: CmKeyUsage,
            key_size: u32,
            label: &[u8],
        ) -> Result<Cmk, ()> {
            let mut kdf_req = CmHmacKdfCounterReq {
                hdr: MailboxReqHeader::default(),
                kin: kin.clone(),
                hash_algorithm: hash_algorithm.into(),
                key_usage: key_usage.into(),
                key_size,
                label_size: label.len() as u32,
                ..Default::default()
            };
            kdf_req.label[..label.len()].copy_from_slice(label);

            let mut req = McuMailboxReq::HmacKdfCounter(McuHmacKdfCounterReq(kdf_req));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let kdf_resp = McuHmacKdfCounterResp::read_from_bytes(&resp.data).map_err(|_| ())?;
            assert_eq!(
                kdf_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok(kdf_resp.0.kout)
        }

        /// Test HKDF Extract and Expand commands.
        fn add_hkdf_tests(&mut self) -> Result<(), ()> {
            println!("Running HKDF tests");

            // Seed RNG for random test data
            let seed_bytes = [1u8; 32];
            let mut seeded_rng = StdRng::from_seed(seed_bytes);

            // Test with both SHA384 (48-byte key) and SHA512 (64-byte key)
            for size in [48, 64] {
                let hash_algorithm = if size == 48 {
                    CmHashAlgorithm::Sha384
                } else {
                    CmHashAlgorithm::Sha512
                };
                println!(
                    "  Testing HKDF with {:?} (key size: {})",
                    hash_algorithm, size
                );

                // Import IKM (input keying material)
                let mut ikm = vec![0u8; size];
                seeded_rng.fill_bytes(&mut ikm);
                let ikm_cmk = self.import_key(&ikm, CmKeyUsage::Hmac)?;
                println!("    Imported IKM");

                // Test with multiple iterations
                for i in 0..5 {
                    // Generate random salt
                    let salt_len = seeded_rng.gen_range(0..size);
                    let mut salt = vec![0u8; size]; // Salt CMK must be full size
                    seeded_rng.fill_bytes(&mut salt[..salt_len]);

                    // Import salt as CMK
                    let salt_cmk = self.import_key(&salt, CmKeyUsage::Hmac)?;

                    // HKDF Extract
                    let prk_cmk = self.hkdf_extract(&ikm_cmk, &salt_cmk, hash_algorithm)?;
                    println!(
                        "    Iteration {}: Extracted PRK with salt length {}",
                        i, salt_len
                    );

                    // Generate random info
                    let info_len = seeded_rng.gen_range(0..MAX_CMB_DATA_SIZE / 2);
                    let mut info = vec![0u8; info_len];
                    seeded_rng.fill_bytes(&mut info);

                    // HKDF Expand
                    let okm_cmk =
                        self.hkdf_expand(&prk_cmk, hash_algorithm, CmKeyUsage::Aes, 32, &info)?;
                    println!(
                        "    Iteration {}: Expanded OKM with info length {}",
                        i, info_len
                    );

                    // Compute expected OKM using RustCrypto
                    // Use full salt buffer since CMK is imported with the complete buffer (including zero padding)
                    let expected_okm = rustcrypto_hkdf(hash_algorithm, &ikm, &salt, &info, 32);
                    println!(
                        "      Expected OKM[0..4]={:02x?}",
                        &expected_okm[..4.min(expected_okm.len())]
                    );

                    // Verify by encrypting with AES-GCM and comparing
                    let plaintext = [0u8; 16];
                    let (iv, tag, ciphertext) = self.aes_gcm_encrypt(&okm_cmk, &[], &plaintext)?;

                    // expected_okm is already 32 bytes as specified in rustcrypto_hkdf call
                    let (rtag, rciphertext) =
                        rustcrypto_gcm_encrypt(&expected_okm, &iv, &[], &plaintext);

                    assert_eq!(
                        ciphertext, rciphertext,
                        "Ciphertext should match RustCrypto"
                    );
                    assert_eq!(tag, rtag, "Tag should match RustCrypto");
                    println!("      Derived key verified via AES-GCM encryption");

                    // Clean up
                    self.delete_key(&okm_cmk)?;
                    self.delete_key(&prk_cmk)?;
                    self.delete_key(&salt_cmk)?;
                }

                // Clean up IKM
                self.delete_key(&ikm_cmk)?;
            }

            println!("HKDF tests passed");
            Ok(())
        }

        /// Perform HKDF Extract.
        fn hkdf_extract(
            &mut self,
            ikm: &Cmk,
            salt: &Cmk,
            hash_algorithm: CmHashAlgorithm,
        ) -> Result<Cmk, ()> {
            let extract_req = CmHkdfExtractReq {
                hdr: MailboxReqHeader::default(),
                hash_algorithm: hash_algorithm.into(),
                salt: salt.clone(),
                ikm: ikm.clone(),
            };

            let mut req = McuMailboxReq::HkdfExtract(McuHkdfExtractReq(extract_req));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let extract_resp = McuHkdfExtractResp::read_from_bytes(&resp.data).map_err(|_| ())?;
            assert_eq!(
                extract_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok(extract_resp.0.prk)
        }

        /// Perform HKDF Expand.
        fn hkdf_expand(
            &mut self,
            prk: &Cmk,
            hash_algorithm: CmHashAlgorithm,
            key_usage: CmKeyUsage,
            key_size: u32,
            info: &[u8],
        ) -> Result<Cmk, ()> {
            let mut expand_req = CmHkdfExpandReq {
                hdr: MailboxReqHeader::default(),
                prk: prk.clone(),
                hash_algorithm: hash_algorithm.into(),
                key_usage: key_usage.into(),
                key_size,
                info_size: info.len() as u32,
                ..Default::default()
            };
            expand_req.info[..info.len()].copy_from_slice(info);

            let mut req = McuMailboxReq::HkdfExpand(McuHkdfExpandReq(expand_req));
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(req.cmd_code().0, req.as_bytes().unwrap())
                .map_err(|_| ())?;

            let expand_resp = McuHkdfExpandResp::read_from_bytes(&resp.data).map_err(|_| ())?;
            assert_eq!(
                expand_resp.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "FIPS status should be approved"
            );

            Ok(expand_resp.0.okm)
        }

        fn test_aes_command_failures(&mut self, cmk: &Cmk) -> Result<(), ()> {
            const BLOCK_SIZE: usize = 16;
            for mode in [CmAesMode::Reserved, CmAesMode::Cbc] {
                let size = if mode == CmAesMode::Cbc {
                    BLOCK_SIZE - 1
                } else {
                    BLOCK_SIZE
                };
                self.expect_command_failure(
                    McuMailboxReq::AesEncryptInit(McuAesEncryptInitReq(CmAesEncryptInitReq {
                        cmk: cmk.clone(),
                        mode: mode.into(),
                        plaintext_size: size as u32,
                        ..Default::default()
                    })),
                    "MC_AES_ENCRYPT_INIT with invalid parameters",
                )?;
                self.expect_command_failure(
                    McuMailboxReq::AesDecryptInit(McuAesDecryptInitReq(CmAesDecryptInitReq {
                        cmk: cmk.clone(),
                        mode: mode.into(),
                        ciphertext_size: size as u32,
                        ..Default::default()
                    })),
                    "MC_AES_DECRYPT_INIT with invalid parameters",
                )?;
            }
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_ENCRYPT_INIT.0,
                &CmAesEncryptInitReq {
                    cmk: cmk.clone(),
                    mode: CmAesMode::Ctr.into(),
                    plaintext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_ENCRYPT_INIT above the maximum length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_DECRYPT_INIT.0,
                &CmAesDecryptInitReq {
                    cmk: cmk.clone(),
                    mode: CmAesMode::Ctr.into(),
                    ciphertext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_DECRYPT_INIT above the maximum length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_ENCRYPT_UPDATE.0,
                &CmAesEncryptUpdateReq {
                    plaintext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_ENCRYPT_UPDATE above the maximum length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_DECRYPT_UPDATE.0,
                &CmAesDecryptUpdateReq {
                    ciphertext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_DECRYPT_UPDATE above the maximum length",
            )?;
            self.expect_command_failure(
                McuMailboxReq::AesEncryptUpdate(McuAesEncryptUpdateReq(
                    CmAesEncryptUpdateReq::default(),
                )),
                "MC_AES_ENCRYPT_UPDATE without an initialized context",
            )?;
            self.expect_command_failure(
                McuMailboxReq::AesDecryptUpdate(McuAesDecryptUpdateReq(
                    CmAesDecryptUpdateReq::default(),
                )),
                "MC_AES_DECRYPT_UPDATE without an initialized context",
            )?;

            Ok(())
        }

        fn test_aes_gcm_command_failures(
            &mut self,
            cmk: &Cmk,
            iv: &[u8; 12],
            tag: &[u8; 16],
            aad: &[u8],
            ciphertext: &[u8],
            plaintext: &[u8],
        ) -> Result<(), ()> {
            for request in [
                McuMailboxReq::AesGcmEncryptUpdate(McuAesGcmEncryptUpdateReq(
                    CmAesGcmEncryptUpdateReq::default(),
                )),
                McuMailboxReq::AesGcmEncryptFinal(McuAesGcmEncryptFinalReq(
                    CmAesGcmEncryptFinalReq::default(),
                )),
                McuMailboxReq::AesGcmDecryptUpdate(McuAesGcmDecryptUpdateReq(
                    CmAesGcmDecryptUpdateReq::default(),
                )),
                McuMailboxReq::AesGcmDecryptFinal(McuAesGcmDecryptFinalReq(
                    CmAesGcmDecryptFinalReq {
                        tag_len: 16,
                        ..Default::default()
                    },
                )),
            ] {
                self.expect_command_failure(
                    request,
                    "AES-GCM command without initialized context",
                )?;
            }

            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_GCM_ENCRYPT_INIT.0,
                &CmAesGcmEncryptInitReq {
                    cmk: cmk.clone(),
                    aad_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_GCM_ENCRYPT_INIT above the maximum AAD length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_GCM_DECRYPT_INIT.0,
                &CmAesGcmDecryptInitReq {
                    cmk: cmk.clone(),
                    iv: <[u32; 3]>::read_from_bytes(iv.as_bytes()).unwrap(),
                    aad_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_GCM_DECRYPT_INIT above the maximum AAD length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_GCM_ENCRYPT_UPDATE.0,
                &CmAesGcmEncryptUpdateReq {
                    plaintext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_GCM_ENCRYPT_UPDATE above the maximum length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_GCM_ENCRYPT_FINAL.0,
                &CmAesGcmEncryptFinalReq {
                    plaintext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_GCM_ENCRYPT_FINAL above the maximum length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_GCM_DECRYPT_UPDATE.0,
                &CmAesGcmDecryptUpdateReq {
                    ciphertext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_GCM_DECRYPT_UPDATE above the maximum length",
            )?;
            self.expect_oversized_command_failure(
                McuCommandId::MC_AES_GCM_DECRYPT_FINAL.0,
                &CmAesGcmDecryptFinalReq {
                    tag_len: 16,
                    ciphertext_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    ..Default::default()
                },
                "MC_AES_GCM_DECRYPT_FINAL above the maximum length",
            )?;

            // Verify that the complete 16-byte authentication tag is accepted.
            let context = self.aes_gcm_decrypt_init_checked(cmk, iv, aad)?;
            self.aes_gcm_decrypt_final_checked(
                context,
                tag.len() as u32,
                *tag,
                ciphertext,
                plaintext,
                1,
                "MC_AES_GCM_DECRYPT_FINAL with a valid full-length tag",
            )?;

            // Verify that altered authentication data is reported as unverified.
            let context = self.aes_gcm_decrypt_init_checked(cmk, iv, aad)?;
            let mut bad_tag = *tag;
            bad_tag[0] ^= 1;
            self.aes_gcm_decrypt_final_checked(
                context,
                bad_tag.len() as u32,
                bad_tag,
                ciphertext,
                plaintext,
                0,
                "MC_AES_GCM_DECRYPT_FINAL with a bad tag",
            )?;

            // // Verify that a supported truncated tag authenticates its matching prefix.
            // let context = self.aes_gcm_decrypt_init_checked(cmk, iv, aad)?;
            // let tag_len = tag.len() - 1;
            // let mut truncated_tag = *tag;
            // truncated_tag[tag_len..].fill(0);
            // self.aes_gcm_decrypt_final_checked(
            //     context,
            //     tag_len as u32,
            //     truncated_tag,
            //     ciphertext,
            //     plaintext,
            //     1,
            //     "MC_AES_GCM_DECRYPT_FINAL with a truncated tag",
            // )?;

            // Verify that tag lengths outside the supported 8..=16 range are rejected.
            for tag_len in [7, 17] {
                let context = self.aes_gcm_decrypt_init_checked(cmk, iv, aad)?;
                let mut request = CmAesGcmDecryptFinalReq {
                    context,
                    tag_len,
                    tag: <[u32; 4]>::read_from_bytes(tag.as_bytes()).unwrap(),
                    ciphertext_size: ciphertext.len() as u32,
                    ..Default::default()
                };
                request.ciphertext[..ciphertext.len()].copy_from_slice(ciphertext);
                self.expect_command_failure(
                    McuMailboxReq::AesGcmDecryptFinal(McuAesGcmDecryptFinalReq(request)),
                    "MC_AES_GCM_DECRYPT_FINAL with an invalid tag length",
                )?;
            }

            Ok(())
        }

        fn aes_gcm_decrypt_final_checked(
            &mut self,
            context: [u8; CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE],
            tag_len: u32,
            tag: [u8; 16],
            ciphertext: &[u8],
            expected_plaintext: &[u8],
            expected_tag_verified: u32,
            message: &str,
        ) -> Result<(), ()> {
            let mut request = CmAesGcmDecryptFinalReq {
                context,
                tag_len,
                tag: <[u32; 4]>::read_from_bytes(tag.as_bytes()).unwrap(),
                ciphertext_size: ciphertext.len() as u32,
                ..Default::default()
            };
            request.ciphertext[..ciphertext.len()].copy_from_slice(ciphertext);
            let header_size = core::mem::size_of::<CmAesGcmDecryptFinalRespHeader>();
            let response = self.execute_success(
                McuMailboxReq::AesGcmDecryptFinal(McuAesGcmDecryptFinalReq(request)),
                header_size + expected_plaintext.len(),
                message,
            )?;
            let header =
                CmAesGcmDecryptFinalRespHeader::read_from_bytes(&response.data[..header_size])
                    .map_err(|_| ())?;
            assert_eq!(
                header.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED,
                "{message}: unexpected FIPS status"
            );
            assert_eq!(
                header.tag_verified, expected_tag_verified,
                "{message}: unexpected tag verification result"
            );
            assert_eq!(
                header.plaintext_size as usize,
                expected_plaintext.len(),
                "{message}: unexpected plaintext size"
            );
            assert_eq!(
                &response.data[header_size..],
                expected_plaintext,
                "{message}: unexpected plaintext"
            );
            Ok(())
        }

        fn aes_gcm_decrypt_init_checked(
            &mut self,
            cmk: &Cmk,
            iv: &[u8; 12],
            aad: &[u8],
        ) -> Result<[u8; CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE], ()> {
            let mut request = CmAesGcmDecryptInitReq {
                cmk: cmk.clone(),
                iv: <[u32; 3]>::read_from_bytes(iv.as_bytes()).unwrap(),
                aad_size: aad.len() as u32,
                ..Default::default()
            };
            request.aad[..aad.len()].copy_from_slice(aad);
            let header_size = core::mem::size_of::<MailboxRespHeader>();
            let context_end = header_size + CMB_AES_GCM_ENCRYPTED_CONTEXT_SIZE;
            let response = self.execute_success(
                McuMailboxReq::AesGcmDecryptInit(McuAesGcmDecryptInitReq(request)),
                context_end + iv.len(),
                "MC_AES_GCM_DECRYPT_INIT",
            )?;
            let header = MailboxRespHeader::read_from_bytes(&response.data[..header_size])
                .map_err(|_| ())?;
            assert_eq!(header.fips_status, MailboxRespHeader::FIPS_STATUS_APPROVED);
            assert_eq!(&response.data[context_end..], iv);
            response.data[header_size..context_end]
                .try_into()
                .map_err(|_| ())
        }

        fn test_sha_commands(&mut self) -> Result<(), ()> {
            self.test_sha_init_command()?;
            self.test_sha_update_command()?;
            self.test_sha_final_command()
        }

        fn sha_init_checked(&mut self, input: &[u8]) -> Result<[u8; 200], ()> {
            let mut request = CmShaInitReq {
                hash_algorithm: CmHashAlgorithm::Sha384.into(),
                input_size: input.len() as u32,
                ..Default::default()
            };
            request.input[..input.len()].copy_from_slice(input);
            let response = self.execute_success(
                McuMailboxReq::ShaInit(McuShaInitReq(request)),
                core::mem::size_of::<McuShaInitResp>(),
                "MC_SHA_INIT",
            )?;
            let response = McuShaInitResp::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(
                response.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            Ok(response.0.context)
        }

        fn test_sha_init_command(&mut self) -> Result<(), ()> {
            self.sha_init_checked(b"a")?;
            self.expect_command_failure(
                McuMailboxReq::ShaInit(McuShaInitReq(CmShaInitReq {
                    hash_algorithm: CmHashAlgorithm::Reserved.into(),
                    ..Default::default()
                })),
                "MC_SHA_INIT with a reserved hash algorithm",
            )?;
            let mut request = CmShaInitReq {
                hash_algorithm: CmHashAlgorithm::Sha384.into(),
                ..Default::default()
            };
            request.input_size = request.input.len() as u32 + 1;
            self.expect_oversized_command_failure(
                McuCommandId::MC_SHA_INIT.0,
                &request,
                "MC_SHA_INIT above the maximum input length",
            )
        }

        fn test_sha_update_command(&mut self) -> Result<(), ()> {
            let context = self.sha_init_checked(b"a")?;
            let mut request = CmShaUpdateReq {
                context,
                input_size: 1,
                ..Default::default()
            };
            request.input[0] = b'b';
            let response = self.execute_success(
                McuMailboxReq::ShaUpdate(McuShaUpdateReq(request)),
                core::mem::size_of::<McuShaInitResp>(),
                "MC_SHA_UPDATE",
            )?;
            let response = McuShaInitResp::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(
                response.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            self.expect_command_failure(
                McuMailboxReq::ShaUpdate(McuShaUpdateReq(CmShaUpdateReq::default())),
                "MC_SHA_UPDATE without an initialized context",
            )?;
            let mut request = CmShaUpdateReq {
                context: self.sha_init_checked(b"a")?,
                ..Default::default()
            };
            request.input_size = request.input.len() as u32 + 1;
            self.expect_oversized_command_failure(
                McuCommandId::MC_SHA_UPDATE.0,
                &request,
                "MC_SHA_UPDATE above the maximum input length",
            )
        }

        fn test_sha_final_command(&mut self) -> Result<(), ()> {
            let context = self.sha_init_checked(b"ab")?;
            let mut request = CmShaFinalReq {
                context,
                input_size: 1,
                ..Default::default()
            };
            request.input[0] = b'c';
            let response = self.execute_success(
                McuMailboxReq::ShaFinal(McuShaFinalReq(request)),
                core::mem::size_of::<MailboxRespHeaderVarSize>() + 48,
                "MC_SHA_FINAL",
            )?;
            let (header, hash) =
                MailboxRespHeaderVarSize::ref_from_prefix(&response.data).map_err(|_| ())?;
            assert_eq!(
                header.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            assert_eq!(header.data_len, 48);
            assert_eq!(hash, &Sha384::digest(b"abc")[..]);
            self.expect_command_failure(
                McuMailboxReq::ShaFinal(McuShaFinalReq(CmShaFinalReq::default())),
                "MC_SHA_FINAL without an initialized context",
            )?;
            let mut request = CmShaFinalReq {
                context: self.sha_init_checked(b"ab")?,
                ..Default::default()
            };
            request.input_size = request.input.len() as u32 + 1;
            self.expect_oversized_command_failure(
                McuCommandId::MC_SHA_FINAL.0,
                &request,
                "MC_SHA_FINAL above the maximum input length",
            )
        }

        fn test_random_stir_command(&mut self) -> Result<(), ()> {
            for input_size in [0, MAX_CMB_DATA_SIZE / 2] {
                let response = self.execute_success(
                    McuMailboxReq::RandomStir(McuRandomStirReq(CmRandomStirReq {
                        hdr: MailboxReqHeader::default(),
                        input_size: input_size as u32,
                        input: [0x5a; MAX_CMB_DATA_SIZE],
                    })),
                    core::mem::size_of::<MailboxRespHeader>(),
                    "MC_RANDOM_STIR",
                )?;
                let header = MailboxRespHeader::read_from_bytes(&response.data).map_err(|_| ())?;
                assert_eq!(header.fips_status, MailboxRespHeader::FIPS_STATUS_APPROVED);
            }
            self.expect_oversized_command_failure(
                McuCommandId::MC_RANDOM_STIR.0,
                &CmRandomStirReq {
                    hdr: MailboxReqHeader::default(),
                    input_size: (MAX_CMB_DATA_SIZE + 1) as u32,
                    input: [0x5a; MAX_CMB_DATA_SIZE],
                },
                "MC_RANDOM_STIR above the maximum input length",
            )
        }

        fn test_random_generate_command(&mut self) -> Result<(), ()> {
            for size in [0, 256, (MAX_CMB_DATA_SIZE / 2) as u32] {
                let response = self.execute_success(
                    McuMailboxReq::RandomGenerate(McuRandomGenerateReq(CmRandomGenerateReq {
                        hdr: MailboxReqHeader::default(),
                        size,
                    })),
                    core::mem::size_of::<MailboxRespHeaderVarSize>() + size as usize,
                    "MC_RANDOM_GENERATE",
                )?;
                let (header, random) =
                    MailboxRespHeaderVarSize::ref_from_prefix(&response.data).map_err(|_| ())?;
                assert_eq!(
                    header.hdr.fips_status,
                    MailboxRespHeader::FIPS_STATUS_APPROVED
                );
                assert_eq!(header.data_len, size);
                assert_eq!(random.len(), size as usize);
                if size != 0 {
                    assert!(random.iter().any(|byte| *byte != 0));
                }
            }
            self.expect_command_failure(
                McuMailboxReq::RandomGenerate(McuRandomGenerateReq(CmRandomGenerateReq {
                    hdr: MailboxReqHeader::default(),
                    size: (MAX_CMB_DATA_SIZE + 1) as u32,
                })),
                "MC_RANDOM_GENERATE above the maximum length",
            )
        }

        fn test_import_command(&mut self) -> Result<(), ()> {
            let cmk = self.import_key_checked(&[0x5a; 32], CmKeyUsage::Aes)?;
            self.delete_key_checked(&cmk)?;
            self.expect_command_failure(
                McuMailboxReq::Import(McuCmImportReq(CmImportReq {
                    hdr: MailboxReqHeader::default(),
                    key_usage: CmKeyUsage::Reserved.into(),
                    input_size: 1,
                    ..Default::default()
                })),
                "MC_IMPORT with a reserved key usage",
            )?;
            self.expect_command_failure(
                McuMailboxReq::Import(McuCmImportReq(CmImportReq {
                    hdr: MailboxReqHeader::default(),
                    key_usage: CmKeyUsage::Aes.into(),
                    input_size: 16,
                    ..Default::default()
                })),
                "MC_IMPORT with an invalid AES key length",
            )
        }

        fn test_delete_command(&mut self) -> Result<(), ()> {
            let cmk = self.import_key_checked(&[0x5a; 32], CmKeyUsage::Aes)?;
            self.delete_key_checked(&cmk)?;
            self.expect_command_failure(
                McuMailboxReq::Delete(McuCmDeleteReq(CmDeleteReq {
                    hdr: MailboxReqHeader::default(),
                    cmk: Cmk::default(),
                })),
                "MC_DELETE with an unknown CMK",
            )?;
            self.expect_command_failure(
                McuMailboxReq::Delete(McuCmDeleteReq(CmDeleteReq {
                    hdr: MailboxReqHeader::default(),
                    cmk,
                })),
                "MC_DELETE with a deleted CMK",
            )
        }

        fn test_cm_status_command(&mut self) -> Result<(), ()> {
            let cmk = self.import_key_checked(&[0x5a; 32], CmKeyUsage::Aes)?;
            self.check_cm_status(1, 256)?;
            self.delete_key_checked(&cmk)?;
            self.check_cm_status(0, 256)
        }

        fn test_hmac_command(&mut self) -> Result<(), ()> {
            let key = [0x11; 48];
            let cmk = self.import_key_checked(&key, CmKeyUsage::Hmac)?;
            let response = self.execute_success(
                McuMailboxReq::Hmac(McuHmacReq(CmHmacReq {
                    cmk: cmk.clone(),
                    hash_algorithm: CmHashAlgorithm::Sha384.into(),
                    ..Default::default()
                })),
                core::mem::size_of::<MailboxRespHeaderVarSize>() + 48,
                "MC_HMAC",
            )?;
            let (header, mac) =
                MailboxRespHeaderVarSize::ref_from_prefix(&response.data).map_err(|_| ())?;
            assert_eq!(
                header.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            assert_eq!(header.data_len, 48);
            assert_eq!(mac, rustcrypto_hmac(CmHashAlgorithm::Sha384, &key, &[]));

            for (invalid_cmk, description) in [
                (Cmk::default(), "unknown"),
                (
                    self.import_key_checked(&[0xa5; 32], CmKeyUsage::Aes)?,
                    "incompatible",
                ),
            ] {
                self.expect_command_failure(
                    McuMailboxReq::Hmac(McuHmacReq(CmHmacReq {
                        cmk: invalid_cmk.clone(),
                        hash_algorithm: CmHashAlgorithm::Sha384.into(),
                        ..Default::default()
                    })),
                    &format!("MC_HMAC with an {description} CMK"),
                )?;
                if description == "incompatible" {
                    self.delete_key_checked(&invalid_cmk)?;
                }
            }
            Ok(())
        }

        fn test_hmac_kdf_counter_command(&mut self) -> Result<(), ()> {
            let hmac_key = self.import_key_checked(&[0x11; 48], CmKeyUsage::Hmac)?;
            let response = self.execute_success(
                McuMailboxReq::HmacKdfCounter(McuHmacKdfCounterReq(CmHmacKdfCounterReq {
                    kin: hmac_key.clone(),
                    hash_algorithm: CmHashAlgorithm::Sha384.into(),
                    key_usage: CmKeyUsage::Aes.into(),
                    key_size: 32,
                    ..Default::default()
                })),
                core::mem::size_of::<McuHmacKdfCounterResp>(),
                "MC_HMAC_KDF_COUNTER",
            )?;
            let response =
                McuHmacKdfCounterResp::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(
                response.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            self.delete_key_checked(&response.0.kout)?;

            let aes_key = self.import_key_checked(&[0xa5; 32], CmKeyUsage::Aes)?;
            for (kin, description) in [
                (Cmk::default(), "unknown"),
                (aes_key.clone(), "incompatible"),
            ] {
                self.expect_command_failure(
                    McuMailboxReq::HmacKdfCounter(McuHmacKdfCounterReq(CmHmacKdfCounterReq {
                        kin,
                        hash_algorithm: CmHashAlgorithm::Sha384.into(),
                        key_usage: CmKeyUsage::Aes.into(),
                        key_size: 32,
                        ..Default::default()
                    })),
                    &format!("MC_HMAC_KDF_COUNTER with an {description} CMK"),
                )?;
            }
            self.delete_key_checked(&aes_key)
        }

        fn test_hkdf_extract_command(&mut self) -> Result<(), ()> {
            let ikm = self.import_key_checked(&[0x11; 48], CmKeyUsage::Hmac)?;
            let salt = self.import_key_checked(&[0x22; 48], CmKeyUsage::Hmac)?;
            let response = self.execute_success(
                McuMailboxReq::HkdfExtract(McuHkdfExtractReq(CmHkdfExtractReq {
                    hash_algorithm: CmHashAlgorithm::Sha384.into(),
                    salt: salt.clone(),
                    ikm: ikm.clone(),
                    ..Default::default()
                })),
                core::mem::size_of::<McuHkdfExtractResp>(),
                "MC_HKDF_EXTRACT",
            )?;
            let response = McuHkdfExtractResp::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(
                response.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            self.delete_key_checked(&response.0.prk)?;
            let aes_key = self.import_key_checked(&[0xa5; 32], CmKeyUsage::Aes)?;
            for (salt, ikm, description) in [
                (Cmk::default(), Cmk::default(), "unknown"),
                (aes_key.clone(), aes_key.clone(), "incompatible"),
            ] {
                self.expect_command_failure(
                    McuMailboxReq::HkdfExtract(McuHkdfExtractReq(CmHkdfExtractReq {
                        hash_algorithm: CmHashAlgorithm::Sha384.into(),
                        salt,
                        ikm,
                        ..Default::default()
                    })),
                    &format!("MC_HKDF_EXTRACT with {description} CMKs"),
                )?;
            }
            self.delete_key_checked(&aes_key)
        }

        fn test_hkdf_expand_command(&mut self) -> Result<(), ()> {
            let ikm = self.import_key_checked(&[0x11; 48], CmKeyUsage::Hmac)?;
            let salt = self.import_key_checked(&[0x22; 48], CmKeyUsage::Hmac)?;
            let prk = self.hkdf_extract(&ikm, &salt, CmHashAlgorithm::Sha384)?;
            let response = self.execute_success(
                McuMailboxReq::HkdfExpand(McuHkdfExpandReq(CmHkdfExpandReq {
                    prk: prk.clone(),
                    hash_algorithm: CmHashAlgorithm::Sha384.into(),
                    key_usage: CmKeyUsage::Aes.into(),
                    key_size: 32,
                    ..Default::default()
                })),
                core::mem::size_of::<McuHkdfExpandResp>(),
                "MC_HKDF_EXPAND",
            )?;
            let response = McuHkdfExpandResp::read_from_bytes(&response.data).map_err(|_| ())?;
            assert_eq!(
                response.0.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            self.delete_key_checked(&response.0.okm)?;

            let aes_key = self.import_key_checked(&[0xa5; 32], CmKeyUsage::Aes)?;
            for (prk, description) in [
                (Cmk::default(), "unknown"),
                (aes_key.clone(), "incompatible"),
            ] {
                self.expect_command_failure(
                    McuMailboxReq::HkdfExpand(McuHkdfExpandReq(CmHkdfExpandReq {
                        prk,
                        hash_algorithm: CmHashAlgorithm::Sha384.into(),
                        key_usage: CmKeyUsage::Aes.into(),
                        key_size: 32,
                        ..Default::default()
                    })),
                    &format!("MC_HKDF_EXPAND with an {description} CMK"),
                )?;
            }
            self.delete_key_checked(&aes_key)
        }

        /// Test debug unlock passthrough commands.
        fn add_debug_unlock_tests(&mut self) -> Result<(), ()> {
            println!("Running debug unlock passthrough tests");

            // Test 1: Production debug unlock request
            // This command is supported by the Caliptra runtime but requires
            // Production lifecycle. In the default test configuration, the device
            // is not in production mode, so the command will be rejected.
            println!("  Testing prod debug unlock request passthrough...");
            let mut prod_req = McuMailboxReq::ProdDebugUnlockReq(McuProdDebugUnlockReqReq(
                ProductionAuthDebugUnlockReq {
                    hdr: MailboxReqHeader::default(),
                    length: 2,
                    unlock_level: 1,
                    reserved: [0; 3],
                },
            ));
            prod_req.populate_chksum().unwrap();

            let prod_resp =
                self.process_message(prod_req.cmd_code().0, prod_req.as_bytes().unwrap());
            // Expect failure due to lifecycle mismatch (not Production).
            // A response confirms the passthrough dispatch and Caliptra handling works.
            match prod_resp {
                Ok(resp) => {
                    println!(
                        "    Prod debug unlock request: got response (status={})",
                        resp.status_code
                    );
                    assert_eq!(
                        resp.status_code,
                        MbxCmdStatus::Failure as u32,
                        "Prod debug unlock request should fail (not in Production lifecycle)"
                    );
                }
                Err(e) => {
                    println!("    Prod debug unlock request: got error {:?} (expected due to lifecycle mismatch)", e);
                }
            }
            println!("  Prod debug unlock request passthrough test passed");

            // Test 2: Production debug unlock token
            // This command is supported by the Caliptra runtime but requires
            // a valid challenge-response flow. Sending a zeroed token will be
            // rejected, confirming the passthrough dispatch works.
            println!("  Testing prod debug unlock token passthrough...");
            let mut prod_token_req =
                McuMailboxReq::ProdDebugUnlockToken(McuProdDebugUnlockTokenReq {
                    hdr: MailboxReqHeader::default(),
                    token: ProductionAuthDebugUnlockToken::new_zeroed(),
                });
            if let McuMailboxReq::ProdDebugUnlockToken(req) = &mut prod_token_req {
                req.populate_caliptra_chksum().unwrap();
            }
            prod_token_req.populate_chksum().unwrap();

            let prod_token_resp = self.process_message(
                prod_token_req.cmd_code().0,
                prod_token_req.as_bytes().unwrap(),
            );
            // Expect failure due to invalid token (no prior challenge).
            match prod_token_resp {
                Ok(resp) => {
                    println!(
                        "    Prod debug unlock token: got response (status={})",
                        resp.status_code
                    );
                    assert_eq!(
                        resp.status_code,
                        MbxCmdStatus::Failure as u32,
                        "Prod debug unlock token should fail (invalid token, no challenge)"
                    );
                }
                Err(e) => {
                    println!("    Prod debug unlock token: got error {:?} (expected due to invalid token)", e);
                }
            }
            println!("  Prod debug unlock token passthrough test passed");

            println!("Debug unlock passthrough tests passed");
            Ok(())
        }

        fn add_log_cmds_tests(&mut self) -> Result<(), ()> {
            println!("Running MC_GET_LOG / MC_CLEAR_LOG tests");

            const MORE_DATA_FIELD_LEN: usize = core::mem::size_of::<u32>();
            let hdr_len = core::mem::size_of::<MailboxRespHeaderVarSize>();

            // ---------- 1) Drain debug log (one round-trip suffices) ----------
            let mut req = McuMailboxReq::GetLog(GetLogReq {
                hdr: MailboxReqHeader::default(),
            });
            let cmd = req.cmd_code();
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(cmd.0, req.as_bytes().unwrap())
                .map_err(|e| {
                    println!("    GetLog(Debug) initial drain failed: {:?}", e);
                })?;
            assert_eq!(
                resp.status_code,
                MbxCmdStatus::Complete as u32,
                "GetLog(Debug) should succeed"
            );

            let var_hdr = MailboxRespHeaderVarSize::ref_from_bytes(&resp.data[..hdr_len]).unwrap();
            let payload = &resp.data[hdr_len..hdr_len + var_hdr.data_len as usize];
            let more_data = u32::from_le_bytes(payload[..MORE_DATA_FIELD_LEN].try_into().unwrap());
            let log_bytes = &payload[MORE_DATA_FIELD_LEN..];

            let expected: Vec<u8> = caliptra_mcu_mbox_common::config::TEST_DEBUG_LOG_ENTRIES
                .iter()
                .flat_map(|e| e.iter().copied())
                .collect();
            assert_eq!(
                more_data, 0,
                "MCU mailbox 4 KiB budget should fit the full seeded fixture"
            );
            assert_eq!(
                log_bytes,
                expected.as_slice(),
                "Drained log bytes mismatch seeded fixture"
            );
            println!(
                "  GetLog(Debug) initial drain: {} bytes, more_data=0 (matches fixture)",
                log_bytes.len()
            );

            // ---------- 2) Second drain returns 0 bytes (cursor at end) ----------
            let mut req = McuMailboxReq::GetLog(GetLogReq {
                hdr: MailboxReqHeader::default(),
            });
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(cmd.0, req.as_bytes().unwrap())
                .map_err(|e| {
                    println!("    GetLog(Debug) second drain failed: {:?}", e);
                })?;
            assert_eq!(resp.status_code, MbxCmdStatus::Complete as u32);
            let var_hdr = MailboxRespHeaderVarSize::ref_from_bytes(&resp.data[..hdr_len]).unwrap();
            assert_eq!(
                var_hdr.data_len as usize, MORE_DATA_FIELD_LEN,
                "Second drain should carry only the more_data field (no log bytes)"
            );
            println!("  GetLog(Debug) second drain: 0 bytes, cursor at end");

            // ---------- 3) ClearLog(Debug) succeeds ----------
            let mut req = McuMailboxReq::ClearLog(ClearLogReq {
                hdr: MailboxReqHeader::default(),
            });
            let clear_cmd = req.cmd_code();
            req.populate_chksum().unwrap();

            let resp = self
                .process_message(clear_cmd.0, req.as_bytes().unwrap())
                .map_err(|e| {
                    println!("    ClearLog(Debug) failed: {:?}", e);
                })?;
            assert_eq!(
                resp.status_code,
                MbxCmdStatus::Complete as u32,
                "ClearLog(Debug) should succeed"
            );
            println!("  ClearLog(Debug): success");

            // ---------- 4) Post-clear GetLog(Debug) is empty ----------
            let mut req = McuMailboxReq::GetLog(GetLogReq {
                hdr: MailboxReqHeader::default(),
            });
            req.populate_chksum().unwrap();
            let resp = self
                .process_message(cmd.0, req.as_bytes().unwrap())
                .map_err(|e| {
                    println!("    Post-clear GetLog(Debug) failed: {:?}", e);
                })?;
            assert_eq!(resp.status_code, MbxCmdStatus::Complete as u32);
            let var_hdr = MailboxRespHeaderVarSize::ref_from_bytes(&resp.data[..hdr_len]).unwrap();
            assert_eq!(
                var_hdr.data_len as usize, MORE_DATA_FIELD_LEN,
                "Post-clear GetLog should be empty"
            );
            println!("  Post-clear GetLog(Debug): 0 bytes (expected)");

            println!("MC_GET_LOG / MC_CLEAR_LOG tests passed");
            Ok(())
        }

        /// End-to-end production debug unlock test with full challenge-response flow.
        /// Requires the HW model to be configured with Production lifecycle,
        /// debug_intent=true, and valid prod_dbg_unlock_keypairs.
        fn add_prod_debug_unlock_e2e_test(
            &mut self,
            unlock_level: u8,
            signer: &dyn caliptra_mcu_debug_unlock_signer::DebugUnlockSigner,
        ) -> Result<(), ()> {
            println!("Running production debug unlock end-to-end test");

            // Step 1: Send production debug unlock request to get challenge
            println!(
                "  Sending prod debug unlock request (unlock_level={})...",
                unlock_level
            );
            let mut prod_req = McuMailboxReq::ProdDebugUnlockReq(McuProdDebugUnlockReqReq(
                ProductionAuthDebugUnlockReq {
                    hdr: MailboxReqHeader::default(),
                    length: 2,
                    unlock_level,
                    reserved: [0; 3],
                },
            ));
            prod_req.populate_chksum().unwrap();

            let resp = self
                .process_message_with_options(
                    prod_req.cmd_code().0,
                    prod_req.as_bytes().unwrap(),
                    60_000_000, // 60 seconds — debug unlock may take time
                    false,
                )
                .map_err(|e| {
                    println!("    Failed to send prod debug unlock request: {:?}", e);
                })?;

            assert_eq!(
                resp.status_code,
                MbxCmdStatus::Complete as u32,
                "Prod debug unlock request should succeed in Production lifecycle"
            );

            // Step 2: Parse the challenge response
            let challenge = ProductionAuthDebugUnlockChallenge::read_from_bytes(&resp.data)
                .map_err(|e| {
                    println!("    Failed to parse challenge: {:?}", e);
                })?;
            println!(
                "  Received challenge (UDI len={}, challenge len={})",
                challenge.unique_device_identifier.len(),
                challenge.challenge.len()
            );

            // Step 3: Sign the token using the provided signer
            println!("  Generating signed token...");
            let signer_challenge = caliptra_mcu_debug_unlock_signer::ProdDebugUnlockChallenge {
                unique_device_identifier: challenge.unique_device_identifier,
                challenge: challenge.challenge,
            };
            let signed_token = signer
                .sign_debug_unlock_token(&signer_challenge, unlock_level)
                .map_err(|e| {
                    println!("    Failed to sign token: {:?}", e);
                })?;
            println!("  Token generated and signed");

            // Step 4: Convert ProdDebugUnlockToken to ProductionAuthDebugUnlockToken
            let token = ProductionAuthDebugUnlockToken {
                hdr: Default::default(),
                length: signed_token.length,
                unique_device_identifier: signed_token.unique_device_identifier,
                unlock_level: signed_token.unlock_level,
                reserved: signed_token.reserved,
                challenge: signed_token.challenge,
                ecc_public_key: signed_token.ecc_public_key,
                mldsa_public_key: signed_token.mldsa_public_key,
                ecc_signature: signed_token.ecc_signature,
                mldsa_signature: signed_token.mldsa_signature,
            };

            // Step 5: Send the signed token
            println!("  Sending signed token...");
            let mut token_req = McuMailboxReq::ProdDebugUnlockToken(McuProdDebugUnlockTokenReq {
                hdr: MailboxReqHeader::default(),
                token,
            });
            if let McuMailboxReq::ProdDebugUnlockToken(req) = &mut token_req {
                req.populate_caliptra_chksum().unwrap();
            }
            token_req.populate_chksum().unwrap();

            let token_resp = self
                .process_message_with_options(
                    token_req.cmd_code().0,
                    token_req.as_bytes().unwrap(),
                    60_000_000, // 60 seconds — signature verification may take time
                    false,
                )
                .map_err(|e| {
                    println!("    Failed to send prod debug unlock token: {:?}", e);
                })?;

            assert_eq!(
                token_resp.status_code,
                MbxCmdStatus::Complete as u32,
                "Prod debug unlock token should succeed with valid signature"
            );

            println!("Production debug unlock end-to-end test passed");
            Ok(())
        }
    }

    /// Helper function to perform ECDSA signing using RustCrypto.
    /// Used for verifying signatures match between mailbox and RustCrypto.
    fn rustcrypto_ecdsa_sign(priv_key: &[u8; 48], hash: &[u8; 48]) -> ([u8; 48], [u8; 48]) {
        let signing_key = SigningKey::from_slice(priv_key).unwrap();
        let ecc_sig: Signature = signing_key.sign_prehash(hash).unwrap();
        let ecc_sig = ecc_sig.to_vec();
        let r = ecc_sig[..48].try_into().unwrap();
        let s = ecc_sig[48..].try_into().unwrap();
        (r, s)
    }

    /// Helper function to perform AES-GCM encryption using RustCrypto.
    /// Used for verifying shared secrets derived via ECDH.
    fn rustcrypto_gcm_encrypt(
        key: &[u8],
        iv: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> ([u8; 16], Vec<u8>) {
        let key: &Key<Aes256Gcm> = key.into();
        let mut cipher = Aes256Gcm::new(key);
        let mut buffer = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(iv.into(), aad, &mut buffer)
            .expect("Encryption failed");
        (tag.into(), buffer)
    }

    /// Helper function to compute HMAC using RustCrypto.
    fn rustcrypto_hmac(hash_algorithm: CmHashAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
        match hash_algorithm {
            CmHashAlgorithm::Sha384 => {
                let mut mac = <HmacSha384 as KeyInit>::new_from_slice(key).unwrap();
                mac.update(data);
                let result = mac.finalize();
                let x: [u8; 48] = result.into_bytes().into();
                x.into()
            }
            CmHashAlgorithm::Sha512 => {
                let mut mac = <HmacSha512 as KeyInit>::new_from_slice(key).unwrap();
                mac.update(data);
                let result = mac.finalize();
                let x: [u8; 64] = result.into_bytes().into();
                x.into()
            }
            _ => panic!("Invalid hash algorithm"),
        }
    }

    /// Helper function to compute HMAC KDF Counter using RustCrypto.
    fn rustcrypto_hmac_kdf_counter(
        hash_algorithm: CmHashAlgorithm,
        key: &[u8],
        label: &[u8],
    ) -> Vec<u8> {
        // Counter-mode KDF: HMAC(key, counter || label), then truncate to 32 bytes
        let mut data = vec![];
        data.extend(1u32.to_be_bytes().as_slice());
        data.extend(label);
        let mut okm = rustcrypto_hmac(hash_algorithm, key, &data);
        // Derive a 256-bit key (32 bytes) as used by AES-256-GCM in these tests.
        if okm.len() > 32 {
            okm.truncate(32);
        }
        okm
    }

    /// Helper function to compute HKDF using RustCrypto with a configurable output length.
    fn rustcrypto_hkdf(
        hash_algorithm: CmHashAlgorithm,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        key_size: usize,
    ) -> Vec<u8> {
        match hash_algorithm {
            CmHashAlgorithm::Sha384 => {
                let hk = Hkdf384::new(Some(salt), ikm);
                let mut okm = vec![0u8; key_size];
                hk.expand(info, &mut okm).unwrap();
                okm
            }
            CmHashAlgorithm::Sha512 => {
                let hk = Hkdf512::new(Some(salt), ikm);
                let mut okm = vec![0u8; key_size];
                hk.expand(info, &mut okm).unwrap();
                okm
            }
            _ => panic!("Invalid hash algorithm"),
        }
    }

    /// Deterministic RNG that hands `fips204` exactly the supplied 32-byte
    /// seed in a single `fill_bytes` call. This is the contract
    /// `ml_dsa_87::try_keygen_with_rng` relies on; do not generalize it.
    struct SeedOnlyRng {
        seed: [u8; 32],
        called: bool,
    }

    impl SeedOnlyRng {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                seed,
                called: false,
            }
        }
    }

    impl RngCore for SeedOnlyRng {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }

        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }

        fn fill_bytes(&mut self, out: &mut [u8]) {
            if self.called {
                panic!("Can only call fill_bytes once");
            }
            assert_eq!(out.len(), 32);
            out.copy_from_slice(&self.seed[..32]);
            self.called = true;
        }

        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(out);
            Ok(())
        }
    }

    impl CryptoRng for SeedOnlyRng {}
}
