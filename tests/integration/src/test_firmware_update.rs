// Licensed under the Apache-2.0 license

#[cfg(test)]
mod test {
    use crate::test::{
        compile_runtime, get_rom_with_feature, has_prebuilt_binaries, runtime_command, TEST_LOCK,
    };
    use caliptra_image_types::ImageManifest;
    use caliptra_mcu_builder::{CaliptraBuildArgs, CaliptraBuilder, FirmwareBinaries, ImageCfg};
    use caliptra_mcu_config::boot::{PartitionId, PartitionStatus, RollbackEnable};
    use caliptra_mcu_config_emulator::flash::{
        PartitionTable, StandAloneChecksumCalculator, STAGING_PARTITION,
    };
    use caliptra_mcu_flash_image::{
        FlashImageVersion, MCU_RT_IDENTIFIER, SOC_IMAGES_BASE_IDENTIFIER,
    };
    use caliptra_mcu_pldm_fw_pkg::manifest::{
        ComponentImageInformation, Descriptor, DescriptorType, FirmwareDeviceIdRecord,
        PackageHeaderInformation, StringType,
    };
    use caliptra_mcu_pldm_fw_pkg::FirmwareManifest;
    use caliptra_mcu_testing_common::DeviceLifecycle;
    use chrono::{TimeZone, Utc};
    use hex::ToHex;
    use random_port::PortPicker;
    use std::env;
    use std::path::PathBuf;
    use std::process::Command;
    use zerocopy::transmute;

    const MCI_BASE_AXI_ADDRESS: u64 = 0xA800_0000;
    const MCU_MBOX_SRAM1_OFFSET: u64 = 0x80_0000;
    const MCU_SRAM_OFFSET: u64 = 0xc0_0000;

    #[derive(Clone)]
    struct TestOptions {
        feature: &'static str,
        rom: PathBuf,
        runtime: PathBuf,
        i3c_port: u32,
        soc_images: Vec<ImageCfg>,
        soc_images_paths: Vec<PathBuf>,
        primary_flash_image_path: Option<PathBuf>,
        secondary_flash_image_path: Option<PathBuf>,
        update_flash_image_path: Option<PathBuf>,
        update_caliptra_fw: Option<PathBuf>,
        update_soc_manifest: Option<PathBuf>,
        update_soc_images_paths: Vec<PathBuf>,
        update_runtime_firmware: Option<PathBuf>,
        pldm_fw_pkg_path: Option<PathBuf>,
        partition_table: Option<PartitionTable>,
        builder: Option<CaliptraBuilder>,
        flash_offset: usize,
    }

    fn create_soc_images(soc_images: Vec<Vec<u8>>) -> Vec<PathBuf> {
        let soc_images_paths: Vec<PathBuf> = soc_images
            .iter()
            .map(|image| {
                let soc_image_path = tempfile::NamedTempFile::new()
                    .expect("Failed to create temp file")
                    .path()
                    .to_path_buf();
                std::fs::write(soc_image_path.clone(), image).expect("Failed to write temp file");
                soc_image_path
            })
            .collect();
        soc_images_paths
    }
    // Helper function to create a flash image from the provided SOC images
    fn create_flash_image(
        caliptra_fw_path: Option<PathBuf>,
        soc_manifest_path: Option<PathBuf>,
        mcu_runtime_path: Option<PathBuf>,
        partition_table: Option<PartitionTable>,
        flash_offset: usize,
        soc_images_paths: Vec<PathBuf>,
    ) -> (Vec<PathBuf>, PathBuf) {
        let flash_image_path = tempfile::NamedTempFile::new()
            .expect("Failed to create flash image file")
            .path()
            .to_path_buf();

        caliptra_mcu_builder::flash_image::flash_image_create(&CaliptraBuildArgs {
            caliptra_firmware: caliptra_fw_path,
            soc_manifest: soc_manifest_path,
            mcu_firmware: mcu_runtime_path,
            soc_image_paths: Some(
                soc_images_paths
                    .iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect(),
            ),
            offset: flash_offset,
            output_path: Some(flash_image_path.to_string_lossy().to_string()),
            ..Default::default()
        })
        .expect("Failed to create flash image");

        if let Some(partition_table) = partition_table {
            caliptra_mcu_builder::flash_image::write_partition_table(
                &partition_table,
                0,
                flash_image_path.to_str().unwrap(),
            )
            .expect("Failed to write partition table");
        }
        println!("Flash image path: {:?}", flash_image_path);
        (soc_images_paths, flash_image_path)
    }

    // Helper function to create a PLDM firmware package from the provided manifest
    fn create_pldm_fw_package(manifest: &FirmwareManifest) -> PathBuf {
        let pldm_fw_pkg_path = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .path()
            .to_str()
            .unwrap()
            .to_string();
        manifest
            .generate_firmware_package(&pldm_fw_pkg_path)
            .expect("Failed to generate firmware package");
        println!("PLDM Firmware Package: {:?}", pldm_fw_pkg_path);
        PathBuf::from(pldm_fw_pkg_path)
    }

    // Helper function to retrieve the streaming boot PLDM firmware manifest
    // Identifier and classification should match the device's component image information
    // found in platforms/emulator/runtime/userspace/apps/user/image-loader/config.rs
    fn get_streaming_boot_pldm_fw_manifest(dev_uuid: &[u8], image: &[u8]) -> FirmwareManifest {
        FirmwareManifest {
            package_header_information: PackageHeaderInformation {
                package_header_identifier: uuid::Uuid::parse_str(
                    "7B291C996DB64208801B02026E463C78",
                )
                .unwrap(),
                package_header_format_revision: 1,
                package_release_date_time: Utc.with_ymd_and_hms(2025, 3, 1, 0, 0, 0).unwrap(),
                package_version_string_type: StringType::Utf8,
                package_version_string: Some("0.0.0-release".to_string()),
                package_header_size: 0, // This will be computed during encoding
            },

            firmware_device_id_records: vec![FirmwareDeviceIdRecord {
                firmware_device_package_data: None,
                device_update_option_flags: 0x0,
                component_image_set_version_string_type: StringType::Utf8,
                component_image_set_version_string: Some("1.2.0".to_string()),
                applicable_components: Some(vec![0]),
                // The descriptor should match the device's ID record found in runtime/apps/pldm/pldm-lib/src/config.rs
                initial_descriptor: Descriptor {
                    descriptor_type: DescriptorType::Uuid,
                    descriptor_data: dev_uuid.to_vec(),
                },
                additional_descriptors: None,
                reference_manifest_data: None,
            }],
            downstream_device_id_records: None,
            component_image_information: vec![ComponentImageInformation {
                // Classification and identifier should match the device's component image information found in runtime/apps/pldm/pldm-lib/src/config.rs
                classification: 0x000A, // Firmware
                identifier: 0xffff,

                // Comparison stamp should be greater than the device's comparison stamp
                comparison_stamp: Some(0xffffffff),
                options: 0x0,
                requested_activation_method: 0x0002,
                version_string_type: StringType::Utf8,
                version_string: Some("soc-fw-1.2".to_string()),

                size: image.len() as u32,
                image_data: Some(image.to_vec()),
                ..Default::default()
            }],
        }
    }

    // Helper function to retrieve the device UUID
    fn get_device_uuid() -> [u8; 16] {
        // This an arbitrary UUID that should match the one used in the device's ID record
        // found in platforms/emulator/runtime/userspace/apps/user/image-loader/config.rs
        [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ]
    }

    fn run_runtime_with_options(opts: &TestOptions) -> i32 {
        runtime_command_with_options(opts)
            .status()
            .expect("Failed to run emulator")
            .code()
            .unwrap_or(1)
    }

    fn runtime_command_with_options(opts: &TestOptions) -> Command {
        // prevent warning on unused options, this will be used in the future
        let _ = &opts.soc_images_paths;
        let _ = &opts.partition_table;
        let _ = &opts.flash_offset;

        runtime_command(
            opts.feature,
            opts.rom.clone(),
            opts.runtime.clone(),
            opts.i3c_port.to_string(),
            true,
            DeviceLifecycle::Production,
            Some(opts.soc_images.clone()),
            opts.pldm_fw_pkg_path.clone(),
            opts.primary_flash_image_path.clone(),
            opts.secondary_flash_image_path.clone(),
            opts.builder.clone(),
            Some("2.1.0".to_string()),
            None,
            None,
            None,
            None,
        )
    }

    fn create_update_package() -> (PathBuf, PathBuf, PathBuf, String, PathBuf, Vec<PathBuf>) {
        // Build the update PLDM firmware package
        let update_soc_image_fw_1 = [0x66u8; 512];
        let update_soc_image_fw_2 = [0xBBu8; 256];
        let update_soc_images_paths = create_soc_images(vec![
            update_soc_image_fw_1.clone().to_vec(),
            update_soc_image_fw_2.clone().to_vec(),
        ]);
        let update_soc_images = vec![
            ImageCfg {
                path: update_soc_images_paths[0].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET,
                image_id: SOC_IMAGES_BASE_IDENTIFIER,
                component_id: SOC_IMAGES_BASE_IDENTIFIER,
                exec_bit: 100,
                ..Default::default()
            },
            ImageCfg {
                path: update_soc_images_paths[1].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS
                    + MCU_MBOX_SRAM1_OFFSET
                    + update_soc_image_fw_1.len() as u64,
                image_id: SOC_IMAGES_BASE_IDENTIFIER + 1,
                component_id: SOC_IMAGES_BASE_IDENTIFIER + 1,
                exec_bit: 101,
                ..Default::default()
            },
        ];
        let feature = "test-flash-based-boot";
        let update_runtime_firmware = compile_runtime(Some(feature), false);
        let mcu_cfg = ImageCfg {
            path: update_runtime_firmware.clone(),
            load_addr: MCI_BASE_AXI_ADDRESS + MCU_SRAM_OFFSET,
            staging_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET + (512 * 1024) as u64,
            image_id: MCU_RT_IDENTIFIER,
            component_id: MCU_RT_IDENTIFIER,
            exec_bit: 2,
            feature: feature.to_string(),
            ..Default::default()
        };

        let mut update_builder = CaliptraBuilder::new(&CaliptraBuildArgs {
            mcu_firmware: Some(update_runtime_firmware.clone()),
            soc_images: Some(update_soc_images.clone()),
            mcu_image_cfg: Some(mcu_cfg.clone()),
            ..Default::default()
        });
        let update_caliptra_fw = update_builder
            .get_caliptra_fw()
            .expect("Failed to build Caliptra firmware for update");
        let update_soc_manifest = update_builder
            .get_soc_manifest(None)
            .expect("Failed to build SOC manifest for update");

        let temp_soc_manifest = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .path()
            .to_str()
            .unwrap()
            .to_string();

        std::fs::copy(update_soc_manifest.clone(), temp_soc_manifest.clone())
            .expect("Failed to copy SOC manifest");
        let (_, update_flash_image_path) = create_flash_image(
            Some(update_caliptra_fw.clone()),
            Some(temp_soc_manifest.clone().into()),
            Some(update_runtime_firmware.clone()),
            None,
            0,
            update_soc_images_paths.clone(),
        );

        // Generate the corresponding PLDM package from the flash image
        let device_uuid = get_device_uuid();
        let flash_image =
            std::fs::read(update_flash_image_path.clone()).expect("Failed to read flash image");
        let pldm_manifest = get_streaming_boot_pldm_fw_manifest(&device_uuid, &flash_image);
        (
            create_pldm_fw_package(&pldm_manifest),
            update_flash_image_path,
            update_caliptra_fw,
            temp_soc_manifest,
            update_runtime_firmware,
            update_soc_images_paths,
        )
    }

    fn update_package_options(opts: &TestOptions) -> TestOptions {
        let mut new_opts = opts.clone();
        let flash_image = std::fs::read(new_opts.update_flash_image_path.as_ref().unwrap())
            .expect("Failed to read flash image");
        let pldm_manifest = get_streaming_boot_pldm_fw_manifest(&get_device_uuid(), &flash_image);
        let pldm_fw_pkg_path = create_pldm_fw_package(&pldm_manifest);
        new_opts.pldm_fw_pkg_path = Some(pldm_fw_pkg_path);
        new_opts
    }

    /// Leave a valid stale tail in staging; verification must still reject the truncated download.
    fn truncated_update_options(success_opts: &TestOptions, transfer_size: usize) -> TestOptions {
        let mut new_opts = success_opts.clone();
        let update_flash_image_path = new_opts.update_flash_image_path.as_ref().unwrap().clone();
        let flash_image =
            std::fs::read(update_flash_image_path.clone()).expect("Failed to read flash image");

        assert!(transfer_size < flash_image.len());
        let truncated_flash_image = &flash_image[..transfer_size];
        let pldm_manifest =
            get_streaming_boot_pldm_fw_manifest(&get_device_uuid(), truncated_flash_image);
        let pldm_fw_pkg_path = create_pldm_fw_package(&pldm_manifest);
        new_opts.pldm_fw_pkg_path = Some(pldm_fw_pkg_path);

        let secondary_flash_image_path = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .path()
            .to_path_buf();

        // Pre-populate secondary flash with full valid image
        let mut secondary_flash_content = flash_image.clone().to_vec();
        let download_partition_offset = STAGING_PARTITION.offset;
        if secondary_flash_content.len() < download_partition_offset {
            secondary_flash_content.resize(download_partition_offset, 0);
        }
        secondary_flash_content.append(&mut flash_image.clone());

        std::fs::write(secondary_flash_image_path.clone(), secondary_flash_content)
            .expect("Failed to write secondary flash image");

        new_opts.secondary_flash_image_path = Some(secondary_flash_image_path.clone());
        new_opts
    }

    /// Test case: happy path
    fn test_successful_update(opts: &TestOptions) {
        let test = run_runtime_with_options(opts);
        assert_eq!(0, test);
    }

    fn test_missing_caliptra_image(opts: &TestOptions) {
        let mut opts = opts.clone();

        // Create a new PLDM package without Caliptra Image
        let (_, update_flash_image_path) = create_flash_image(
            None,
            opts.update_soc_manifest.clone(),
            opts.update_runtime_firmware.clone(),
            None,
            0,
            opts.update_soc_images_paths.clone(),
        );

        opts.update_flash_image_path = Some(update_flash_image_path);
        let opts = update_package_options(&opts);
        let test = run_runtime_with_options(&opts);
        assert_ne!(0, test);
    }

    fn test_invalid_caliptra_image(opts: &TestOptions) {
        let mut opts = opts.clone();

        // Create an invalid Caliptra Image
        let invalid_caliptra_fw_path = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .path()
            .to_path_buf();
        std::fs::write(
            &invalid_caliptra_fw_path,
            [0xde, 0xad, 0xbe, 0xef].repeat(1024),
        )
        .expect("Failed to write invalid caliptra fw");

        let (_, update_flash_image_path) = create_flash_image(
            Some(invalid_caliptra_fw_path),
            opts.update_soc_manifest.clone(),
            opts.update_runtime_firmware.clone(),
            None,
            0,
            opts.update_soc_images_paths.clone(),
        );

        opts.update_flash_image_path = Some(update_flash_image_path);
        let opts = update_package_options(&opts);
        let test = run_runtime_with_options(&opts);
        assert_ne!(0, test);
    }

    fn test_invalid_manifest(opts: &TestOptions) {
        let mut opts = opts.clone();

        // Create a temp file of 1024 bytes with just 0xdeadbeef
        let invalid_manifest_path = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .path()
            .to_path_buf();
        std::fs::write(
            &invalid_manifest_path,
            [0xde, 0xad, 0xbe, 0xef].repeat(1024),
        )
        .expect("Failed to write invalid manifest");

        // Create a new PLDM package without Caliptra Image
        let (_, update_flash_image_path) = create_flash_image(
            opts.update_caliptra_fw.clone(),
            Some(invalid_manifest_path),
            opts.update_runtime_firmware.clone(),
            None,
            0,
            opts.update_soc_images_paths.clone(),
        );

        opts.update_flash_image_path = Some(update_flash_image_path);
        let opts = update_package_options(&opts);
        let test = run_runtime_with_options(&opts);
        assert_ne!(0, test);
    }

    fn test_invalid_mcu_image(opts: &TestOptions) {
        let mut opts = opts.clone();

        // Create a temp file of 1024 bytes with just 0xdeadbeef
        let invalid_mcu_path = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .path()
            .to_path_buf();
        std::fs::write(&invalid_mcu_path, [0xde, 0xad, 0xbe, 0xef].repeat(1024))
            .expect("Failed to write invalid manifest");

        // Create a new PLDM package without Caliptra Image
        let (_, update_flash_image_path) = create_flash_image(
            opts.update_caliptra_fw.clone(),
            opts.update_soc_manifest.clone(),
            Some(invalid_mcu_path),
            None,
            0,
            opts.update_soc_images_paths.clone(),
        );

        opts.update_flash_image_path = Some(update_flash_image_path);
        let opts = update_package_options(&opts);
        let test = run_runtime_with_options(&opts);
        assert_ne!(0, test);
    }

    fn test_invalid_soc_image(opts: &TestOptions) {
        let mut opts = opts.clone();

        // Create a temp file of 1024 bytes with just 0xdeadbeef
        let invalid_soc_path = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .path()
            .to_path_buf();
        std::fs::write(&invalid_soc_path, [0xde, 0xad, 0xbe, 0xef].repeat(1024))
            .expect("Failed to write invalid manifest");

        let invalid_soc_image_paths = vec![invalid_soc_path];

        // Create a new PLDM package without Caliptra Image
        let (_, update_flash_image_path) = create_flash_image(
            opts.update_caliptra_fw.clone(),
            opts.update_soc_manifest.clone(),
            opts.update_runtime_firmware.clone(),
            None,
            0,
            invalid_soc_image_paths,
        );

        opts.update_flash_image_path = Some(update_flash_image_path);
        let opts = update_package_options(&opts);
        let test = run_runtime_with_options(&opts);
        assert_ne!(0, test);
    }

    // Creates test options for firmware update tests using prebuilt binaries when available
    fn create_firmware_update_test_options(use_flash: bool) -> TestOptions {
        let feature = if use_flash {
            "test-firmware-update-flash"
        } else {
            "test-firmware-update-streaming"
        };
        env::set_var(
            "CPTRA_EMULATOR_SS_MCI_OFFSET",
            format!("0x{:016x}", MCI_BASE_AXI_ADDRESS),
        );

        let i3c_port = PortPicker::new().random(true).pick().unwrap().into();

        // Check if we have prebuilt binaries for this feature
        if has_prebuilt_binaries(feature) {
            println!("Using prebuilt binaries for feature: {}", feature);
            return create_firmware_update_test_options_prebuilt(feature, use_flash, i3c_port);
        }

        println!("Building binaries for feature: {}", feature);
        create_firmware_update_test_options_build(feature, use_flash, i3c_port, None)
    }

    // Creates test options using prebuilt binaries from CPTRA_FIRMWARE_BUNDLE
    fn create_firmware_update_test_options_prebuilt(
        feature: &'static str,
        use_flash: bool,
        i3c_port: u32,
    ) -> TestOptions {
        let binaries = FirmwareBinaries::from_env().expect("CPTRA_FIRMWARE_BUNDLE not set");

        // Get prebuilt runtime
        let runtime_data = binaries
            .test_runtime(feature)
            .expect("Prebuilt runtime not found");
        let test_runtime = std::env::temp_dir().join(format!("runtime-{}.bin", feature));
        std::fs::write(&test_runtime, runtime_data).expect("Failed to write runtime");

        // Get prebuilt flash image (with partition table - for boot)
        let flash_image_data = binaries
            .test_flash_image(feature)
            .expect("Prebuilt flash image not found");
        let flash_image_path = std::env::temp_dir().join(format!("flash-image-{}.bin", feature));
        std::fs::write(&flash_image_path, &flash_image_data).expect("Failed to write flash image");

        // Get prebuilt update flash image (without partition table - for PLDM update)
        // Falls back to regular flash image if not available
        let update_flash_image_path =
            if let Ok(update_data) = binaries.test_update_flash_image(feature) {
                let path = std::env::temp_dir().join(format!("update-flash-image-{}.bin", feature));
                std::fs::write(&path, &update_data).expect("Failed to write update flash image");
                path
            } else {
                flash_image_path.clone()
            };

        // Get prebuilt PLDM package
        let pldm_data = binaries
            .test_pldm_fw_pkg(feature)
            .expect("Prebuilt PLDM package not found");
        let pldm_fw_pkg_path = std::env::temp_dir().join(format!("pldm-fw-pkg-{}.bin", feature));
        std::fs::write(&pldm_fw_pkg_path, pldm_data).expect("Failed to write PLDM package");

        // Get prebuilt feature-specific MCU ROM from the bundle
        let mcu_rom_path = std::env::temp_dir().join(format!("fw-update-mcu-rom-{}.bin", feature));
        let mcu_rom_data = binaries.test_feature_rom(feature);
        std::fs::write(&mcu_rom_path, mcu_rom_data).expect("Failed to write MCU ROM");
        let mcu_rom = mcu_rom_path;

        // Get prebuilt Caliptra ROM (needed for CaliptraBuilder)
        let caliptra_rom_path =
            std::env::temp_dir().join(format!("fw-update-caliptra-rom-{}.bin", feature));
        std::fs::write(&caliptra_rom_path, &binaries.caliptra_rom)
            .expect("Failed to write Caliptra ROM");

        // Get prebuilt Caliptra firmware (needed for CaliptraBuilder and update tests)
        let caliptra_fw_path =
            std::env::temp_dir().join(format!("fw-update-caliptra-fw-{}.bin", feature));
        std::fs::write(&caliptra_fw_path, &binaries.caliptra_fw)
            .expect("Failed to write Caliptra firmware");

        // Get prebuilt feature-specific SoC manifest (needed for CaliptraBuilder and update tests)
        let soc_manifest_data = binaries
            .test_soc_manifest(feature)
            .expect("Prebuilt SoC manifest not found");
        let soc_manifest_path =
            std::env::temp_dir().join(format!("fw-update-soc-manifest-{}.bin", feature));
        std::fs::write(&soc_manifest_path, &soc_manifest_data)
            .expect("Failed to write SoC manifest");

        // Compute vendor_pk_hash from the prebuilt caliptra firmware
        let manifest: ImageManifest = {
            let bundle: [u8; core::mem::size_of::<ImageManifest>()] = binaries.caliptra_fw
                [..core::mem::size_of::<ImageManifest>()]
                .try_into()
                .expect("Caliptra FW too small");
            transmute!(bundle)
        };
        let vendor_pk_hash: String = CaliptraBuilder::vendor_pk_hash(&manifest)
            .expect("Failed to compute vendor_pk_hash")
            .encode_hex();

        // Create SoC images (needed for tests that modify images)
        let soc_image_fw_1 = [0x55u8; 512];
        let soc_image_fw_2 = [0xAAu8; 256];
        let soc_images_paths: Vec<PathBuf> = [soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]
            .iter()
            .enumerate()
            .map(|(i, data)| {
                let path =
                    std::env::temp_dir().join(format!("fw-update-soc-image-{}-{}.bin", feature, i));
                std::fs::write(&path, data).expect("Failed to write SoC image");
                path
            })
            .collect();

        // Create SOC image metadata
        let soc_images = vec![
            ImageCfg {
                path: soc_images_paths[0].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET,
                staging_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET + (512 * 1024),
                image_id: SOC_IMAGES_BASE_IDENTIFIER,
                component_id: SOC_IMAGES_BASE_IDENTIFIER,
                exec_bit: 3,
                ..Default::default()
            },
            ImageCfg {
                path: soc_images_paths[1].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS
                    + MCU_MBOX_SRAM1_OFFSET
                    + soc_image_fw_1.len() as u64,
                staging_addr: MCI_BASE_AXI_ADDRESS
                    + MCU_MBOX_SRAM1_OFFSET
                    + (512 * 1024)
                    + soc_image_fw_1.len() as u64,
                image_id: SOC_IMAGES_BASE_IDENTIFIER + 1,
                component_id: SOC_IMAGES_BASE_IDENTIFIER + 1,
                exec_bit: 4,
                ..Default::default()
            },
        ];

        let mcu_cfg = ImageCfg {
            path: test_runtime.clone(),
            load_addr: MCI_BASE_AXI_ADDRESS + MCU_SRAM_OFFSET,
            staging_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET + (512 * 1024) as u64,
            image_id: MCU_RT_IDENTIFIER,
            component_id: MCU_RT_IDENTIFIER,
            exec_bit: 2,
            feature: feature.to_string(),
            ..Default::default()
        };

        // Build the Caliptra builder with prebuilt paths
        let builder = CaliptraBuilder::new(&CaliptraBuildArgs {
            caliptra_rom: Some(caliptra_rom_path),
            caliptra_firmware: Some(caliptra_fw_path.clone()),
            soc_manifest: Some(soc_manifest_path.clone()),
            vendor_pk_hash: Some(vendor_pk_hash),
            mcu_firmware: Some(test_runtime.clone()),
            soc_images: Some(soc_images.clone()),
            mcu_image_cfg: Some(mcu_cfg),
            ..Default::default()
        });

        // Create partition table matching what's used in the build path
        // This is needed for tests that modify flash images
        let mut partition_table = PartitionTable {
            active_partition: PartitionId::A as u32,
            partition_a_status: PartitionStatus::Valid as u16,
            partition_b_status: PartitionStatus::Invalid as u16,
            rollback_enable: RollbackEnable::Enabled as u32,
            ..Default::default()
        };
        let checksum_calculator = StandAloneChecksumCalculator::new();
        partition_table.populate_checksum(&checksum_calculator);

        let flash_offset = partition_table
            .get_active_partition()
            .1
            .map_or(0, |p| p.offset);

        let primary_flash_image_path = if use_flash {
            Some(flash_image_path.clone())
        } else {
            None
        };

        TestOptions {
            feature,
            rom: mcu_rom,
            runtime: test_runtime.clone(),
            i3c_port,
            soc_images,
            soc_images_paths: soc_images_paths.clone(),
            primary_flash_image_path: primary_flash_image_path.clone(),
            secondary_flash_image_path: primary_flash_image_path,
            update_flash_image_path: Some(update_flash_image_path),
            update_caliptra_fw: Some(caliptra_fw_path),
            update_soc_manifest: Some(soc_manifest_path),
            update_runtime_firmware: Some(test_runtime),
            update_soc_images_paths: soc_images_paths,
            pldm_fw_pkg_path: Some(pldm_fw_pkg_path),
            partition_table: Some(partition_table),
            builder: Some(builder),
            flash_offset,
        }
    }

    // Creates test options by building everything from scratch
    fn create_firmware_update_test_options_build(
        feature: &'static str,
        use_flash: bool,
        i3c_port: u32,
        rom: Option<PathBuf>,
    ) -> TestOptions {
        let soc_image_fw_1 = [0x55u8; 512]; // Example firmware data for SOC image 1
        let soc_image_fw_2 = [0xAAu8; 256]; // Example firmware data for SOC image 2

        // Build the PLDM firmware update package
        let (
            pldm_fw_pkg_path,
            update_flash_image_path,
            update_caliptra_fw,
            update_soc_manifest,
            update_runtime_firmware,
            update_soc_images_paths,
        ) = create_update_package();

        // Compile the runtime once with the appropriate feature
        let test_runtime = compile_runtime(Some(feature), false);

        let soc_images_paths = create_soc_images(vec![
            soc_image_fw_1.clone().to_vec(),
            soc_image_fw_2.clone().to_vec(),
        ]);

        // Create SOC image metadata that will be written to the SoC manifest
        let soc_images = vec![
            ImageCfg {
                path: soc_images_paths[0].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET,
                image_id: SOC_IMAGES_BASE_IDENTIFIER,
                component_id: SOC_IMAGES_BASE_IDENTIFIER,
                exec_bit: 100,
                ..Default::default()
            },
            ImageCfg {
                path: soc_images_paths[1].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS
                    + MCU_MBOX_SRAM1_OFFSET
                    + soc_image_fw_1.len() as u64,
                image_id: SOC_IMAGES_BASE_IDENTIFIER + 1,
                component_id: SOC_IMAGES_BASE_IDENTIFIER + 1,
                exec_bit: 101,
                ..Default::default()
            },
        ];

        let mcu_cfg = ImageCfg {
            path: test_runtime.clone(),
            load_addr: MCI_BASE_AXI_ADDRESS + MCU_SRAM_OFFSET,
            staging_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET + (512 * 1024) as u64,
            image_id: MCU_RT_IDENTIFIER,
            component_id: MCU_RT_IDENTIFIER,
            exec_bit: 2,
            feature: feature.to_string(),
            ..Default::default()
        };

        // Build the Runtime image
        let mut builder = CaliptraBuilder::new(&CaliptraBuildArgs {
            mcu_firmware: Some(test_runtime.clone()),
            soc_images: Some(soc_images.clone()),
            mcu_image_cfg: Some(mcu_cfg.clone()),
            ..Default::default()
        });

        // Build Caliptra firmware
        let caliptra_fw = builder
            .get_caliptra_fw()
            .expect("Failed to build Caliptra firmware");

        let soc_manifest = builder
            .get_soc_manifest(None)
            .expect("Failed to build SOC manifest");

        // Generate a flash image file to write to the primary flash
        let mut partition_table = PartitionTable {
            active_partition: PartitionId::A as u32,
            partition_a_status: PartitionStatus::Valid as u16,
            partition_b_status: PartitionStatus::Invalid as u16,
            rollback_enable: RollbackEnable::Enabled as u32,
            ..Default::default()
        };
        let checksum_calculator = StandAloneChecksumCalculator::new();
        partition_table.populate_checksum(&checksum_calculator);

        let flash_offset = partition_table
            .get_active_partition()
            .1
            .map_or(0, |p| p.offset);
        let (soc_images_paths, primary_flash_image_path) = create_flash_image(
            Some(caliptra_fw),
            Some(soc_manifest),
            Some(test_runtime.clone()),
            Some(partition_table.clone()),
            flash_offset,
            soc_images_paths.clone(),
        );

        // For non flash-based boot, the flash image path is not needeed to be passed to the emulator
        // as the firmware will be streamed from the PLDM package
        let flash_image_path = if use_flash {
            Some(primary_flash_image_path)
        } else {
            None
        };

        let mcu_rom = rom.unwrap_or_else(|| get_rom_with_feature(feature));

        // These are the options for a successful boot
        // Each test case will override the options to simulate different scenarios
        TestOptions {
            feature,
            rom: mcu_rom,
            runtime: test_runtime.clone(),
            i3c_port,
            soc_images: soc_images.clone(),
            soc_images_paths: soc_images_paths.clone(),
            primary_flash_image_path: flash_image_path.clone(),
            secondary_flash_image_path: flash_image_path.clone(),
            update_flash_image_path: Some(update_flash_image_path),
            update_caliptra_fw: Some(update_caliptra_fw),
            update_soc_manifest: Some(PathBuf::from(update_soc_manifest)),
            update_runtime_firmware: Some(update_runtime_firmware),
            update_soc_images_paths,
            pldm_fw_pkg_path: Some(pldm_fw_pkg_path),
            partition_table: None,
            builder: Some(builder.clone()),
            flash_offset: 0,
        }
    }

    // Flash-based firmware update tests
    #[test]
    fn test_firmware_update_flash_successful() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        test_successful_update(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn repackage_flash_image(bytes: &[u8], version: FlashImageVersion) -> Vec<u8> {
        use caliptra_mcu_builder::flash_image::{FirmwareImage, FlashImage};
        use caliptra_mcu_flash_image::{FlashHeader, ImageHeader};

        let header = FlashHeader::parse(bytes).unwrap();
        let format = header.format().unwrap();
        let images: Vec<_> = (0..header.image_count as usize)
            .map(|index| {
                let offset = header.image_header_offset(index).unwrap();
                let image = ImageHeader::parse(&bytes[offset..], format).unwrap();
                FirmwareImage::new(
                    image.identifier,
                    &bytes[image.offset as usize..image.offset as usize + image.size as usize],
                    None,
                )
                .unwrap()
            })
            .collect();
        let bytes = FlashImage::with_version(&images, version).to_bytes();
        FlashImage::verify_flash_image(&bytes).unwrap();
        bytes
    }

    #[test]
    fn test_repackage_flash_image_to_v2_preserves_payloads() {
        use caliptra_mcu_builder::flash_image::{FirmwareImage, FlashImage};

        let images = [
            FirmwareImage::new(MCU_RT_IDENTIFIER, &[1, 2, 3, 4], None).unwrap(),
            FirmwareImage::new(SOC_IMAGES_BASE_IDENTIFIER, &[5, 6, 7], None).unwrap(),
        ];
        let expected = FlashImage::with_version(&images, FlashImageVersion::V2).to_bytes();
        for version in [
            FlashImageVersion::V1,
            FlashImageVersion::V2,
            FlashImageVersion::V3,
        ] {
            let original = FlashImage::with_version(&images, version).to_bytes();
            assert_eq!(
                repackage_flash_image(&original, FlashImageVersion::V2),
                expected
            );
        }
    }

    /// Set MCU_ROM_V2_1_0 to an emulator-compatible legacy ROM binary, then run
    /// this test with `--ignored --nocapture`. Runtime is built from current sources.
    #[cfg(not(feature = "fpga_realtime"))]
    #[test]
    #[ignore = "requires an external v2-compatible MCU ROM in MCU_ROM_V2_1_0"]
    fn test_firmware_update_v2_with_external_rom_and_cold_boot() {
        use caliptra_mcu_config_emulator::flash::{IMAGE_A_PARTITION, IMAGE_B_PARTITION};
        use zerocopy::FromBytes;

        let rom = env::var_os("MCU_ROM_V2_1_0")
            .expect("Set MCU_ROM_V2_1_0 to the released v2.1.0 MCU ROM binary");
        let rom = std::fs::canonicalize(rom).expect("Cannot access MCU_ROM_V2_1_0");
        assert!(rom.is_file(), "MCU_ROM_V2_1_0 must name a ROM binary file");

        let lock = TEST_LOCK.lock().unwrap();
        env::set_var(
            "CPTRA_EMULATOR_SS_MCI_OFFSET",
            format!("0x{:016x}", MCI_BASE_AXI_ADDRESS),
        );
        let i3c_port = PortPicker::new().random(true).pick().unwrap().into();
        let mut opts = create_firmware_update_test_options_build(
            "test-firmware-update-flash",
            true,
            i3c_port,
            Some(rom),
        );
        let temp_dir = tempfile::tempdir().expect("Failed to create legacy ROM test directory");
        let initial_path = temp_dir.path().join("initial-v2.bin");
        let update_path = temp_dir.path().join("update-v2.bin");
        let blank_secondary_path = temp_dir.path().join("blank-secondary.bin");
        let primary_path = temp_dir.path().join("primary_flash");
        let secondary_path = temp_dir.path().join("secondary_flash");

        let mut initial = std::fs::read(opts.primary_flash_image_path.as_ref().unwrap()).unwrap();
        let initial_v2 =
            repackage_flash_image(&initial[IMAGE_A_PARTITION.offset..], FlashImageVersion::V2);
        initial.truncate(IMAGE_A_PARTITION.offset);
        initial.extend_from_slice(&initial_v2);
        std::fs::write(&initial_path, initial).unwrap();
        std::fs::write(&blank_secondary_path, []).unwrap();

        let update = std::fs::read(opts.update_flash_image_path.as_ref().unwrap()).unwrap();
        let update_v2 = repackage_flash_image(&update, FlashImageVersion::V2);
        std::fs::write(&update_path, &update_v2).unwrap();
        opts.primary_flash_image_path = Some(initial_path);
        opts.secondary_flash_image_path = Some(blank_secondary_path);
        opts.update_flash_image_path = Some(update_path);
        opts = update_package_options(&opts);

        let status = runtime_command_with_options(&opts)
            .arg("--flash-based-boot")
            .arg("--flash-storage-dir")
            .arg(temp_dir.path())
            .status()
            .expect("Failed to run v2 update with external ROM");
        assert!(
            status.success(),
            "V2 update with external ROM failed: {status}"
        );

        let primary = std::fs::read(&primary_path).expect("Missing persisted primary flash");
        let (table, _) = PartitionTable::read_from_prefix(&primary).unwrap();
        assert!(table.verify_checksum(&StandAloneChecksumCalculator::new()));
        assert_eq!(table.get_active_partition().0, PartitionId::B);
        assert_eq!(
            table.get_partition_status(PartitionId::B),
            PartitionStatus::BootSuccessful
        );
        let secondary = std::fs::read(&secondary_path).expect("Missing persisted secondary flash");
        assert_eq!(
            &secondary[IMAGE_B_PARTITION.offset..IMAGE_B_PARTITION.offset + update_v2.len()],
            update_v2.as_slice(),
            "Installed partition must contain the complete v2 update"
        );

        opts.feature = "test-flash-based-boot";
        opts.runtime = opts.update_runtime_firmware.clone().unwrap();
        opts.pldm_fw_pkg_path = None;
        // Reopen the emulator's backing files without reinitializing either flash.
        opts.primary_flash_image_path = None;
        opts.secondary_flash_image_path = None;
        opts.i3c_port = PortPicker::new().random(true).pick().unwrap().into();
        let output = runtime_command_with_options(&opts)
            .arg("--flash-based-boot")
            .arg("--flash-storage-dir")
            .arg(temp_dir.path())
            .output()
            .expect("Failed to cold boot with external ROM");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "Cold boot failed: {}\n{stdout}\n{stderr}",
            output.status
        );
        assert!(
            stdout.contains("[mcu-rom] Booting from Partition B")
                || stderr.contains("[mcu-rom] Booting from Partition B"),
            "Legacy ROM did not boot the updated partition\n{stdout}\n{stderr}"
        );
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn test_firmware_update_rejects_legacy_flash_format(version: FlashImageVersion) {
        let lock = TEST_LOCK.lock().unwrap();
        let original_opts = create_firmware_update_test_options(true);
        let original =
            std::fs::read(original_opts.update_flash_image_path.as_ref().unwrap()).unwrap();
        let bytes = repackage_flash_image(&original, version);
        let output = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(output.path(), bytes).unwrap();
        let mut opts = original_opts.clone();
        opts.update_flash_image_path = Some(output.path().to_path_buf());
        let opts = update_package_options(&opts);
        assert_ne!(run_runtime_with_options(&opts), 0);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_firmware_update_rejects_v1_with_v3_rom() {
        test_firmware_update_rejects_legacy_flash_format(FlashImageVersion::V1);
    }

    #[test]
    fn test_firmware_update_rejects_v2_with_v3_rom() {
        test_firmware_update_rejects_legacy_flash_format(FlashImageVersion::V2);
    }

    #[test]
    fn test_firmware_update_flash_rejects_truncated_download() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        let opts = truncated_update_options(&opts, 1024);
        assert_ne!(0, run_runtime_with_options(&opts));
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_firmware_update_flash_invalid_caliptra_image() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        test_invalid_caliptra_image(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Test that the firmware update is rejected when the on_fw_update_request hook returns Err.
    /// This exercises the flash wear-out protection mechanism (issue #1528).
    #[test]
    fn test_firmware_update_flash_reject() {
        let lock = TEST_LOCK.lock().unwrap();
        let feature: &'static str = "test-firmware-update-reject";
        env::set_var(
            "CPTRA_EMULATOR_SS_MCI_OFFSET",
            format!("0x{:016x}", MCI_BASE_AXI_ADDRESS),
        );
        let i3c_port: u32 = PortPicker::new().random(true).pick().unwrap().into();
        let opts = create_firmware_update_test_options_build(feature, true, i3c_port, None);
        let opts = update_package_options(&opts);
        let test = run_runtime_with_options(&opts);
        // The UA exits with 0 when the FD rejects the component update
        assert_eq!(0, test);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_firmware_update_flash_missing_caliptra_image() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        test_missing_caliptra_image(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_firmware_update_flash_invalid_manifest() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        test_invalid_manifest(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_firmware_update_flash_invalid_mcu_image() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        test_invalid_mcu_image(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_firmware_update_flash_invalid_soc_image() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        test_invalid_soc_image(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    // Stages the update in SRAM that Caliptra's DMA can read, so verification
    // hashes each image with CM_SHA_DMA. The firmware stops after verification.
    #[cfg(hw_capability = "cm-sha-dma")]
    fn run_axi_staging_update(soc_images: Option<Vec<PathBuf>>) -> (Option<i32>, String) {
        let feature = "test-firmware-update-axi-staging";
        env::set_var(
            "CPTRA_EMULATOR_SS_MCI_OFFSET",
            format!("0x{:016x}", MCI_BASE_AXI_ADDRESS),
        );
        let i3c_port = PortPicker::new().random(true).pick().unwrap().into();
        let mut opts = create_firmware_update_test_options_build(feature, true, i3c_port, None);
        if let Some(soc_images) = soc_images {
            let (_, update_flash_image_path) = create_flash_image(
                opts.update_caliptra_fw.clone(),
                opts.update_soc_manifest.clone(),
                opts.update_runtime_firmware.clone(),
                None,
                0,
                soc_images,
            );
            opts.update_flash_image_path = Some(update_flash_image_path);
            opts = update_package_options(&opts);
        }
        let output = runtime_command_with_options(&opts)
            .output()
            .expect("Failed to run emulator");
        let log = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            log.contains("[FW Upd] Hashing staged images with CM_SHA_DMA"),
            "{log}"
        );
        assert!(!log.contains("hashing with CM_SHA"), "{log}");
        (output.status.code(), log)
    }

    // One test, so that only one process builds this feature's firmware.
    #[cfg(hw_capability = "cm-sha-dma")]
    #[test]
    fn test_firmware_update_axi_staging_with_sha_dma() {
        let lock = TEST_LOCK.lock().unwrap();
        let (status, log) = run_axi_staging_update(None);
        assert_eq!(status, Some(0), "{log}");
        assert!(log.contains("[FW Upd] AXI-staged update verified"), "{log}");

        let invalid_soc_image = create_soc_images(vec![[0xde, 0xad, 0xbe, 0xef].repeat(1024)]);
        let (status, log) = run_axi_staging_update(Some(invalid_soc_image));
        assert_ne!(status, Some(0), "{log}");
        assert!(log.contains("digest mismatch"), "{log}");
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// PLDM transfer benchmark: transfers 64KB, then rejects the incomplete image.
    /// Run with RUST_LOG=info to see KB/s output from the UA.
    #[test]
    fn test_firmware_update_benchmark_64k() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_firmware_update_test_options(true);
        let bench_opts = truncated_update_options(&opts, 64 * 1024);
        let test = run_runtime_with_options(&bench_opts);
        assert_ne!(0, test);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    // TODO(#694): fails with
    //Timeout waiting for EXECUTE bit to clear
    //1,410,219,676 UART: Error copying from mailbox: MailboxCmdFailed(720898)
    //* TESTCASE FAILED
    //Emulator exited with error: firmware exited with failure
    /// FPGA-specific streaming firmware update test that uses cached PLDM_FW_PKG artifacts
    #[cfg(feature = "fpga_realtime")]
    #[ignore]
    #[test]
    fn test_firmware_update_streaming_fpga() {
        if env::var("PLDM_FW_PKG").is_err() {
            if let Ok(binaries) = caliptra_mcu_builder::FirmwareBinaries::from_env() {
                // If PLDM_FW_PKG is not specified, we will use the PLDM firmware package
                // for test-firmware-v2 that was built during the FPGA build.
                // We choose this package since it is small enough to fit in the
                // FPGA staging memory.
                let test_pldm_pkg_data = binaries.test_pldm_fw_pkg("test-firmware-v2").unwrap();
                let test_pldm_pkg_path = tempfile::NamedTempFile::new()
                    .expect("Failed to create temp file")
                    .path()
                    .to_path_buf();
                std::fs::write(&test_pldm_pkg_path, test_pldm_pkg_data)
                    .expect("Failed to write PLDM FW PKG temp file");
                env::set_var(
                    "PLDM_FW_PKG",
                    test_pldm_pkg_path.to_string_lossy().to_string(),
                );
            } else {
                println!("Skipping test_firmware_update_streaming_fpga as PLDM_FW_PKG is not set");
                return;
            }
        }
        crate::test_pldm_fw_update::test::start_pldm_test(
            "test_firmware_update_streaming",
            log::LevelFilter::Info,
        );
    }

    // TODO: Re-enable once the FPGA timeout observed in CI is root-caused and fixed.
    #[cfg(feature = "fpga_realtime")]
    #[ignore]
    #[test]
    fn test_firmware_activate_fpga() {
        use crate::test::{finish_runtime_hw_model, start_runtime_hw_model, TestParams};
        use crate::test_fpga_flash_ctrl::test::{
            run_imaginary_flash_controller_service,
            run_imaginary_flash_controller_service_with_init,
        };
        use caliptra_mcu_hw_model::McuHwModel;

        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let binaries = caliptra_mcu_builder::FirmwareBinaries::from_env()
            .expect("CPTRA_FIRMWARE_BUNDLE not set");

        let update_flash_image = binaries
            .test_flash_image("test-firmware-v2")
            .expect("Prebuilt flash image not found");

        let feature = "test-firmware-activate";
        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some(feature),
            i3c_port: Some(PortPicker::new().random(true).pick().unwrap()),
            ..Default::default()
        });

        hw.start_i3c_controller();

        let mci_ptr = hw.base.mmio.mci().unwrap().ptr as u64;
        run_imaginary_flash_controller_service_with_init(mci_ptr, Some(update_flash_image));
        hw.output().set_search_term("Running firmware v2");
        hw.step_until(|m| m.output().search_matched());

        let test = finish_runtime_hw_model(&mut hw);

        assert_eq!(0, test);
        caliptra_mcu_testing_common::stop_emulator();

        // force the compiler to keep the lock
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
