// Licensed under the Apache-2.0 license

use std::net::SocketAddr;
use std::process::{exit, Command};
use std::thread::sleep;

use caliptra_mcu_core_mailbox_server::ServerConfig;
use caliptra_mcu_core_util_host_mailbox_test_config::{
    DeviceCapabilitiesConfig, FirmwareVersionConfig, NetworkConfig,
    ServerConfig as ConfigServerConfig, TestConfig, ValidationConfig,
};
use caliptra_mcu_emulator_mcu_mbox::mcu_mailbox_transport::{McuMailboxError, McuMailboxTransport};
use caliptra_mcu_testing_common::wait_for_runtime_start;
use tempfile::NamedTempFile;

pub fn run_caliptra_util_host_validator() {
    caliptra_mcu_testing_common::spawn_with_emulator_state(|| {
        wait_for_runtime_start();
        if !caliptra_mcu_testing_common::is_emulator_running() {
            exit(-1);
        }
        sleep(std::time::Duration::from_secs(5));
        let server_config = ServerConfig::default();
        let addr: SocketAddr = server_config.bind_addr;

        println!("Running validator using cargo xtask validator");

        // Create temporary config file with test parameters using TestConfig struct
        let test_config = TestConfig {
            network: NetworkConfig {
                default_server_address: format!("{}:{}", addr.ip(), addr.port()),
            },
            validation: ValidationConfig {
                timeout_seconds: 30,
                retry_count: 3,
                verbose_output: false,
            },
            server: ConfigServerConfig {
                bind_address: format!("{}:{}", addr.ip(), addr.port()),
                max_connections: 10,
            },
            device_capabilities: Some(DeviceCapabilitiesConfig {
                capabilities: {
                    let mut capabilities = [0; 64];
                    capabilities[..16]
                        .copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
                    capabilities[23] = 0x40;
                    capabilities
                },
                fips_status: 0x00000000,
            }),
            firmware_version: Some(FirmwareVersionConfig {
                rom_version: "0.0.0.0".to_string(),
                runtime_version: "0.0.0.0".to_string(),
                fips_status: 0x00000000,
                rom_firmware_id: 0,
                runtime_firmware_id: 1,
            }),
            ..Default::default()
        };

        let temp_file = NamedTempFile::new().expect("Failed to create temporary file");

        test_config
            .save_to_file(temp_file.path())
            .expect("Failed to write config to temporary file");

        println!("Created temporary config file at: {:?}", temp_file.path());
        println!("Config contains mailbox command validation parameters");

        // Run the validator using cargo xtask validator command with temporary config
        let output = Command::new("cargo")
            .arg("xtask")
            .arg("validator")
            .arg("--hw-revision")
            .arg(env!("CALIPTRA_MCU_HW_REV"))
            .arg("--server")
            .arg(format!("{}:{}", addr.ip(), addr.port()))
            .arg("--config")
            .arg(temp_file.path())
            .current_dir("caliptra-util-host")
            .output()
            .expect("Failed to execute cargo xtask validator");

        // NamedTempFile will automatically clean up when dropped

        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("Validator output:\n{}", stdout);
            println!("✓ Caliptra util host validator PASSED");
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            println!("Validator failed:");
            println!("STDOUT:\n{}", stdout);
            println!("STDERR:\n{}", stderr);
            println!("✗ Caliptra util host validator FAILED");
            std::process::exit(-1);
        }

        caliptra_mcu_testing_common::stop_emulator();
    });
}

pub fn run_mbox_responder(mbox: McuMailboxTransport) {
    caliptra_mcu_testing_common::spawn_with_emulator_state(move || {
        wait_for_runtime_start();
        if !caliptra_mcu_testing_common::is_emulator_running() {
            exit(-1);
        }

        let server_config = ServerConfig::default();
        println!("Starting mailbox server on {}", server_config.bind_addr);

        let mut server =
            caliptra_mcu_core_mailbox_server::MailboxServer::new(server_config).unwrap();

        // Run server with a simple echo handler
        server
            .run(|raw_bytes| {
                if raw_bytes.len() < 4 {
                    println!("Command too short, echoing back");
                    // Just echo back short commands
                    return Ok(raw_bytes.to_vec());
                }
                let cmd_type =
                    u32::from_le_bytes([raw_bytes[0], raw_bytes[1], raw_bytes[2], raw_bytes[3]]);
                println!(
                    "Received command: {} bytes with id {}",
                    raw_bytes.len(),
                    cmd_type
                );

                mbox.execute(cmd_type, &raw_bytes[4..])
                    .map_err(|_| ())
                    .expect("Failed to execute mailbox command ");
                loop {
                    let response_int = mbox.get_execute_response();
                    match response_int {
                        Ok(resp) => {
                            return Ok(resp.data);
                        }
                        Err(e) => match e {
                            McuMailboxError::Busy => {
                                sleep(std::time::Duration::from_millis(100));
                            }
                            _ => {
                                println!("Unexpected error: {:?}", e);
                                exit(-1);
                            }
                        },
                    }
                }
            })
            .unwrap();
    });
}
