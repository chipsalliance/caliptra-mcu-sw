//! Licensed under the Apache-2.0 license

//! This module tests MCTP Capsule Loopback functionality

#[cfg(test)]
mod test {
    use crate::test::{finish_runtime_hw_model, start_runtime_hw_model, TestParams, TEST_LOCK};
    use caliptra_mcu_hw_model::{McuHwModel, McuManager};
    use caliptra_mcu_romtime::McuBootMilestones;
    use caliptra_mcu_testing_common::i3c_socket::{
        self, BufferedStream, MctpTestState, MctpTransportTest,
    };
    use caliptra_mcu_testing_common::mctp_util::common::MctpUtil;
    use random_port::PortPicker;

    #[test]
    fn test_mctp_capsule_loopback() {
        let feature = "test-mctp-capsule-loopback";
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let feature = feature.replace("_", "-");
        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some(&feature),
            i3c_port: Some(PortPicker::new().random(true).pick().unwrap()),
            ..Default::default()
        });

        hw.start_i3c_controller();

        let tests = generate_tests();
        i3c_socket::run_tests(
            hw.i3c_port().unwrap(),
            hw.i3c_address().unwrap().into(),
            tests,
            None,
        );

        let test = finish_runtime_hw_model(&mut hw);

        assert_eq!(0, test);

        // force the compiler to keep the lock
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg_attr(not(feature = "fpga_realtime"), ignore)]
    #[test]
    fn test_mctp_capsule_loopback_after_warm_reset() {
        let feature = "test-mctp-capsule-loopback-warm-reset";
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let feature = feature.replace("_", "-");
        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some(&feature),
            i3c_port: Some(PortPicker::new().random(true).pick().unwrap()),
            ..Default::default()
        });

        hw.step_until_output_contains("test-mctp-capsule-loopback-warm-reset")
            .expect("Warm-reset MCTP capsule loopback runtime did not start");

        hw.start_i3c_controller();

        let tests = generate_tests();
        i3c_socket::run_tests(
            hw.i3c_port().unwrap(),
            hw.i3c_address().unwrap().into(),
            tests,
            None,
        );

        let test = finish_runtime_hw_model(&mut hw);

        assert_eq!(0, test);

        // force the compiler to keep the lock
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg_attr(not(feature = "fpga_realtime"), ignore)]
    #[test]
    fn test_mctp_capsule_loopback_after_hitless_update_reset() {
        let feature = "test-mctp-capsule-loopback";
        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some(feature),
            rom_feature: Some("test-force-hitless-update"),
            i3c_port: Some(PortPicker::new().random(true).pick().unwrap()),
            ..Default::default()
        });

        let reset_reason = hw.mcu_manager().with_mci(|mci| mci.reset_reason().read());
        assert!(
            reset_reason.fw_hitless_upd_reset(),
            "MCU did not boot through the hitless update flow"
        );

        hw.start_i3c_controller();

        let tests = generate_tests();
        i3c_socket::run_tests(
            hw.i3c_port().unwrap(),
            hw.i3c_address().unwrap().into(),
            tests,
            None,
        );

        let test = finish_runtime_hw_model(&mut hw);

        assert_eq!(0, test);

        // force the compiler to keep the lock
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Linux mctp-i3c at route MTU 255 sends each MCTP packet as a 256-byte private write
    /// (a 255-byte packet plus PEC, the target's MWL) right after the previous one. When
    /// the emulator receives writes byte by byte into the 64-DWORD TTI RX data queue, a
    /// write that follows a full one overflows the queue unless the driver drains it while
    /// writes arrive (`I3CCore::enable_rx_data_threshold_drain`, which this firmware
    /// feature enables).
    #[cfg(not(feature = "fpga_realtime"))]
    #[test]
    fn test_mctp_capsule_loopback_back_to_back_max_size_writes() {
        use caliptra_mcu_emulator_periph::I3cRxBusModel;

        // 4-byte MCTP header + 251 bytes = a 255-byte packet.
        const PKT_PAYLOAD_SIZE: usize = 251;
        // A bus fast enough that waiting for each RX descriptor cannot empty a full queue
        // before the next write's data arrives, and slow enough for the drain to keep up.
        const TICKS_PER_BYTE: u64 = 60;

        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some("test-mctp-capsule-loopback-rx-drain"),
            i3c_port: Some(PortPicker::new().random(true).pick().unwrap()),
            ..Default::default()
        });
        hw.i3c_target().set_rx_bus_model(Some(I3cRxBusModel {
            ticks_per_byte: TICKS_PER_BYTE,
        }));
        hw.start_i3c_controller();

        let tests: Vec<Box<dyn MctpTransportTest + Send>> = vec![Box::new(
            Test::with_pkt_payload_size("MctpBackToBackMaxSizePktTest", PKT_PAYLOAD_SIZE),
        )];
        i3c_socket::run_tests(
            hw.i3c_port().unwrap(),
            hw.i3c_address().unwrap().into(),
            tests,
            None,
        );

        let test = finish_runtime_hw_model(&mut hw);

        assert_eq!(0, test);

        // force the compiler to keep the lock
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn generate_tests() -> Vec<Box<dyn MctpTransportTest + Send>> {
        vec![Box::new(Test::new("MctpMultiPktTest")) as Box<dyn MctpTransportTest + Send>]
    }

    struct Test {
        test_name: String,
        test_state: MctpTestState,
        loopback_msg: Vec<u8>,
        mctp_util: MctpUtil,
        passed: bool,
    }

    impl Test {
        fn new(test_name: &str) -> Self {
            Test {
                test_name: test_name.to_string(),
                test_state: MctpTestState::Start,
                loopback_msg: Vec::new(),
                mctp_util: MctpUtil::new(),
                passed: false,
            }
        }

        /// Echoes each message back in packets of `pkt_payload_size` bytes.
        #[cfg(not(feature = "fpga_realtime"))]
        fn with_pkt_payload_size(test_name: &str, pkt_payload_size: usize) -> Self {
            let mut test = Self::new(test_name);
            test.mctp_util.set_pkt_payload_size(pkt_payload_size);
            test
        }
    }

    impl MctpTransportTest for Test {
        fn is_passed(&self) -> bool {
            self.passed
        }

        fn run_test(&mut self, stream: &mut BufferedStream, target_addr: u8) {
            stream.set_nonblocking(true).unwrap();

            while caliptra_mcu_testing_common::is_emulator_running() {
                match self.test_state {
                    MctpTestState::Start => {
                        println!("Starting test: {}", self.test_name);
                        self.test_state = MctpTestState::ReceiveReq;
                    }
                    MctpTestState::ReceiveReq => {
                        self.loopback_msg =
                            self.mctp_util
                                .receive_request(stream, target_addr, Some(30));
                        self.test_state = MctpTestState::SendResp;
                    }
                    MctpTestState::SendResp => {
                        self.mctp_util.send_response(
                            self.loopback_msg.as_slice(),
                            stream,
                            target_addr,
                        );

                        self.test_state = MctpTestState::ReceiveReq;
                    }
                    MctpTestState::Finish => {
                        self.passed = true;
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
}
