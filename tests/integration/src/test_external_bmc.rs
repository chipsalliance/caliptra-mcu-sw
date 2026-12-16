// Licensed under the Apache-2.0 license

//! Boots the emulator from images that a Recovery Agent outside the model
//! sends over the I3C socket.

#[cfg(test)]
mod test {
    use crate::test::{runtime_test_binaries, start_runtime_hw_model, TestParams, TEST_LOCK};
    use caliptra_mcu_hw_model::McuHwModel;
    use caliptra_mcu_romtime::McuBootMilestones;
    use caliptra_mcu_testing_common::i3c_socket::BufferedStream;
    use random_port::PortPicker;
    use std::net::TcpStream;
    use std::sync::atomic::Ordering;
    use std::thread;
    use std::time::{Duration, Instant};

    const DEVICE_STATUS: u8 = 0x24;
    const RECOVERY_CTRL: u8 = 0x26;
    const RECOVERY_STATUS: u8 = 0x27;
    const INDIRECT_FIFO_CTRL: u8 = 0x2d;
    const INDIRECT_FIFO_DATA: u8 = 0x2f;

    const DEVICE_STATUS_READY_FOR_IMAGE: u8 = 3;
    const DEVICE_STATUS_PENDING: u8 = 4;
    const RECOVERY_STATUS_AWAITING_IMAGE: u8 = 1;
    const RECOVERY_STATUS_SUCCESS: u8 = 3;
    /// This and higher values are failures.
    const RECOVERY_STATUS_FAILED: u8 = 0xc;
    const ACTIVATE: u8 = 0xf;

    const STATUS_TIMEOUT: Duration = Duration::from_secs(300);
    const BOOT_TIMEOUT: Duration = Duration::from_secs(900);

    struct RecoveryAgent {
        stream: BufferedStream,
        address: u8,
    }

    impl RecoveryAgent {
        fn write(&mut self, command: u8, payload: &[u8]) {
            let len = (payload.len() as u16).to_le_bytes();
            let frame = [&[command], &len[..], payload].concat();
            assert!(self.stream.send_private_write(self.address, frame));
        }

        fn read(&mut self, command: u8) -> Vec<u8> {
            assert!(self.stream.send_private_write(self.address, vec![command]));
            self.stream.send_private_read_request(self.address);
            let deadline = Instant::now() + STATUS_TIMEOUT;
            loop {
                if let Some(answer) = self.stream.receive_private_read(self.address) {
                    return answer[2..].to_vec();
                }
                assert!(Instant::now() < deadline, "no answer to {command:#04x}");
                thread::sleep(Duration::from_millis(1));
            }
        }

        fn wait_for(&mut self, command: u8, what: &str, done: impl Fn(&[u8]) -> bool) {
            let deadline = Instant::now() + STATUS_TIMEOUT;
            loop {
                let status = self.read(command);
                if done(&status) {
                    return;
                }
                let recovery_status = self.read(RECOVERY_STATUS)[0];
                assert!(
                    recovery_status & 0xf < RECOVERY_STATUS_FAILED,
                    "recovery failed with status {recovery_status:#04x} while waiting for {what}"
                );
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for {what}; last status {status:02x?}"
                );
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn recover(&mut self, images: &[Vec<u8>]) {
            for (index, image) in images.iter().enumerate() {
                self.wait_for(DEVICE_STATUS, "recovery mode", |status| {
                    status[0] == DEVICE_STATUS_READY_FOR_IMAGE
                });
                let awaiting = (index as u8) << 4 | RECOVERY_STATUS_AWAITING_IMAGE;
                self.wait_for(RECOVERY_STATUS, "the request for the image", |status| {
                    status[0] == awaiting
                });

                let dwords = image.len().div_ceil(4) as u32;
                let fifo_ctrl = [&[0, 1], &dwords.to_le_bytes()[..]].concat();
                self.write(INDIRECT_FIFO_CTRL, &fifo_ctrl);
                for chunk in image.chunks(256) {
                    self.write(INDIRECT_FIFO_DATA, chunk);
                }
                self.wait_for(DEVICE_STATUS, "recovery pending", |status| {
                    assert_eq!(status[1], 0, "protocol error");
                    status[0] == DEVICE_STATUS_PENDING
                });
                self.write(RECOVERY_CTRL, &[0, 1, ACTIVATE]);
            }
            self.wait_for(RECOVERY_STATUS, "recovery success", |status| {
                status[0] & 0xf == RECOVERY_STATUS_SUCCESS
            });
        }
    }

    #[test]
    fn test_boot_from_external_bmc() {
        let lock = TEST_LOCK.lock().unwrap();

        let binaries = runtime_test_binaries(&TestParams::default());
        let images = [
            binaries.caliptra_fw,
            binaries.soc_manifest,
            binaries.mcu_runtime,
        ];
        let port = PortPicker::new().random(true).pick().unwrap();
        let mut hw = start_runtime_hw_model(TestParams {
            i3c_port: Some(port),
            external_bmc: true,
            rom_only: true,
            ..Default::default()
        });
        hw.start_i3c_controller();

        let address = hw.i3c_recovery_address();
        let mut agent = Some(thread::spawn(move || {
            let stream = BufferedStream::new(TcpStream::connect(("127.0.0.1", port)).unwrap());
            RecoveryAgent { stream, address }.recover(&images);
        }));

        let deadline = Instant::now() + BOOT_TIMEOUT;
        while agent.is_some()
            || !hw
                .mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
        {
            for _ in 0..10_000 {
                hw.step();
            }
            assert_eq!(hw.mci_fw_fatal_error(), None);
            assert!(Instant::now() < deadline, "runtime did not boot");
            if agent.as_ref().is_some_and(|agent| agent.is_finished()) {
                agent.take().unwrap().join().unwrap();
            }
        }

        lock.fetch_add(1, Ordering::Relaxed);
    }
}
