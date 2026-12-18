// Licensed under the Apache-2.0 license

#[cfg(test)]
mod test {
    use crate::test::{
        compile_runtime, get_rom_with_feature, has_prebuilt_binaries, run_runtime, TEST_LOCK,
    };
    use caliptra_image_types::ImageManifest;
    use caliptra_mcu_builder::{CaliptraBuildArgs, CaliptraBuilder, FirmwareBinaries, ImageCfg};
    use caliptra_mcu_config::boot::{PartitionId, PartitionStatus, RollbackEnable};
    use caliptra_mcu_config_emulator::flash::{
        PartitionTable, StandAloneChecksumCalculator, IMAGE_A_PARTITION, IMAGE_B_PARTITION,
    };
    use caliptra_mcu_flash_image::FlashHeaderV3;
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
    use zerocopy::{transmute, IntoBytes};

    // Set an arbitrary MCI base address
    const MCI_BASE_AXI_ADDRESS: u64 = 0xA800_0000;

    const MCU_MBOX_SRAM1_OFFSET: u64 = 0x80_0000;

    #[derive(Clone)]
    struct TestOptions {
        _temp_dir: std::sync::Arc<tempfile::TempDir>,
        feature: &'static str,
        rom: PathBuf,
        runtime: PathBuf,
        i3c_port: u32,
        soc_images: Vec<ImageCfg>,
        soc_images_paths: Vec<PathBuf>,
        owner_soc_images: Vec<ImageCfg>,
        primary_flash_image_path: Option<PathBuf>,
        secondary_flash_image_path: Option<PathBuf>,
        pldm_fw_pkg_path: Option<PathBuf>,
        partition_table: Option<PartitionTable>,
        builder: Option<CaliptraBuilder>,
        flash_offset: usize,
        fuse_soc_manifest_svn: Option<u8>,
        fuse_mcu_runtime_svn: Option<u8>,
        fuse_soc_manifest_max_svn: Option<u8>,
        device_security_state: Option<DeviceLifecycle>,
    }

    fn create_soc_images(soc_images: Vec<Vec<u8>>) -> Vec<PathBuf> {
        let soc_images_paths: Vec<PathBuf> = soc_images
            .iter()
            .map(|image| {
                let (_, soc_image_path) = tempfile::NamedTempFile::new()
                    .expect("Failed to create temp file")
                    .keep()
                    .expect("Failed to keep temp file");
                std::fs::write(&soc_image_path, image).expect("Failed to write temp file");
                soc_image_path
            })
            .collect();
        soc_images_paths
    }

    fn create_partition_table_flash(partition_table: &PartitionTable) -> PathBuf {
        let (_, flash_image_path) = tempfile::NamedTempFile::new()
            .expect("Failed to create flash image file")
            .keep()
            .expect("Failed to keep temp file");
        caliptra_mcu_builder::flash_image::write_partition_table(
            partition_table,
            0,
            flash_image_path.to_str().unwrap(),
        )
        .expect("Failed to write partition table");
        flash_image_path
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
        create_flash_image_with_owner_manifest(
            caliptra_fw_path,
            soc_manifest_path,
            mcu_runtime_path,
            None,
            None,
            None,
            None,
            partition_table,
            flash_offset,
            soc_images_paths,
        )
    }

    fn create_flash_image_with_owner_manifest(
        caliptra_fw_path: Option<PathBuf>,
        soc_manifest_path: Option<PathBuf>,
        mcu_runtime_path: Option<PathBuf>,
        owner_auth_manifest_path: Option<PathBuf>,
        owner_measurement_policy_path: Option<PathBuf>,
        soc_images: Option<Vec<ImageCfg>>,
        owner_soc_images: Option<Vec<ImageCfg>>,
        partition_table: Option<PartitionTable>,
        flash_offset: usize,
        soc_images_paths: Vec<PathBuf>,
    ) -> (Vec<PathBuf>, PathBuf) {
        let (_, flash_image_path) = tempfile::NamedTempFile::new()
            .expect("Failed to create flash image file")
            .keep()
            .expect("Failed to keep temp file");

        caliptra_mcu_builder::flash_image::flash_image_create(&CaliptraBuildArgs {
            caliptra_firmware: caliptra_fw_path,
            soc_manifest: soc_manifest_path,
            mcu_firmware: mcu_runtime_path,
            owner_auth_manifest: owner_auth_manifest_path,
            owner_measurement_policy: owner_measurement_policy_path,
            soc_images,
            owner_soc_images,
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
        let (_, pldm_fw_pkg_path) = tempfile::NamedTempFile::new()
            .expect("Failed to create temp file")
            .keep()
            .expect("Failed to keep temp file");
        let pldm_fw_pkg_str = pldm_fw_pkg_path.to_str().unwrap().to_string();
        manifest
            .generate_firmware_package(&pldm_fw_pkg_str)
            .expect("Failed to generate firmware package");
        println!("PLDM Firmware Package: {:?}", pldm_fw_pkg_path);
        pldm_fw_pkg_path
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
        run_runtime(
            opts.feature,
            opts.rom.clone(),
            opts.runtime.clone(),
            opts.i3c_port.to_string(),
            true,
            opts.device_security_state
                .unwrap_or(DeviceLifecycle::Production),
            Some(opts.soc_images.clone()),
            opts.pldm_fw_pkg_path.clone(),
            opts.primary_flash_image_path.clone(),
            opts.secondary_flash_image_path.clone(),
            opts.builder.clone(),
            Some("2.1.0".to_string()),
            opts.fuse_soc_manifest_svn,
            opts.fuse_mcu_runtime_svn,
            opts.fuse_soc_manifest_max_svn,
            None,
        )
    }

    /// Test case: happy path
    fn test_successful_boot(opts: &TestOptions) {
        let test = run_runtime_with_options(opts);
        assert_eq!(0, test);
    }

    fn test_soc_manifest_svn_lt_fuse(opts: &TestOptions) {
        let mut new_options = opts.clone();
        new_options
            .builder
            .as_mut()
            .unwrap()
            .replace_manifest_config(new_options.soc_images.clone(), Some(10))
            .unwrap();
        new_options.fuse_soc_manifest_svn = Some(12);
        new_options.fuse_soc_manifest_max_svn = Some(13);
        new_options.device_security_state = Some(DeviceLifecycle::Manufacturing);
        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    fn test_soc_manifest_svn_gt_max_svn(opts: &TestOptions) {
        let mut new_options = opts.clone();
        new_options
            .builder
            .as_mut()
            .unwrap()
            .replace_manifest_config(new_options.soc_images.clone(), Some(14))
            .unwrap();
        new_options.fuse_soc_manifest_svn = Some(12);
        new_options.fuse_soc_manifest_max_svn = Some(13);
        new_options.device_security_state = Some(DeviceLifecycle::Manufacturing);
        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    fn test_soc_manifest_good_svn(opts: &TestOptions) {
        let mut new_options = opts.clone();
        new_options
            .builder
            .as_mut()
            .unwrap()
            .replace_manifest_config(new_options.soc_images.clone(), Some(10))
            .unwrap();
        new_options.fuse_soc_manifest_svn = Some(9);
        new_options.fuse_soc_manifest_max_svn = Some(13);
        new_options.device_security_state = Some(DeviceLifecycle::Manufacturing);

        let new_soc_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_soc_manifest(None)
            .ok();
        let owner_auth_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_auth_manifest(None)
            .ok();
        let owner_measurement_policy = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_measurement_policy(None)
            .ok();

        if opts.primary_flash_image_path.is_some() {
            let flash_offset = opts
                .partition_table
                .as_ref()
                .and_then(|pt| pt.get_active_partition().1.as_ref().map(|p| p.offset))
                .unwrap_or(0);
            let (_, flash_image_path) = create_flash_image_with_owner_manifest(
                new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
                new_soc_manifest.clone(),
                Some(opts.runtime.clone()),
                owner_auth_manifest.clone(),
                owner_measurement_policy.clone(),
                Some(new_options.soc_images.clone()),
                Some(new_options.owner_soc_images.clone()),
                opts.partition_table.clone(),
                flash_offset,
                new_options.soc_images_paths.clone(),
            );
            new_options.primary_flash_image_path = Some(flash_image_path.clone());
            new_options.secondary_flash_image_path = Some(flash_image_path);
        }

        if opts.pldm_fw_pkg_path.is_some() {
            let (_, flash_image_path) = create_flash_image_with_owner_manifest(
                new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
                new_soc_manifest,
                Some(opts.runtime.clone()),
                owner_auth_manifest,
                owner_measurement_policy,
                Some(new_options.soc_images.clone()),
                Some(new_options.owner_soc_images.clone()),
                None,
                0,
                new_options.soc_images_paths.clone(),
            );
            let flash_image = std::fs::read(flash_image_path).expect("Failed to read flash image");
            let pldm_manifest =
                get_streaming_boot_pldm_fw_manifest(&get_device_uuid(), &flash_image);
            new_options.pldm_fw_pkg_path = Some(create_pldm_fw_package(&pldm_manifest));
        }

        let test = run_runtime_with_options(&new_options);
        assert_eq!(0, test);
    }

    #[cfg(hw_capability = "mcu-rt-svn-fuse")]
    fn rebuild_boot_images_for_manifest(opts: &TestOptions, new_options: &mut TestOptions) {
        let new_soc_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_soc_manifest(None)
            .ok();
        let owner_auth_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_auth_manifest(None)
            .ok();
        let owner_measurement_policy = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_measurement_policy(None)
            .ok();

        if opts.primary_flash_image_path.is_some() {
            let flash_offset = opts
                .partition_table
                .as_ref()
                .and_then(|pt| pt.get_active_partition().1.as_ref().map(|p| p.offset))
                .unwrap_or(0);
            let (_, flash_image_path) = create_flash_image_with_owner_manifest(
                new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
                new_soc_manifest.clone(),
                Some(opts.runtime.clone()),
                owner_auth_manifest.clone(),
                owner_measurement_policy.clone(),
                Some(new_options.soc_images.clone()),
                Some(new_options.owner_soc_images.clone()),
                opts.partition_table.clone(),
                flash_offset,
                new_options.soc_images_paths.clone(),
            );
            new_options.primary_flash_image_path = Some(flash_image_path.clone());
            new_options.secondary_flash_image_path = Some(flash_image_path);
        }

        if opts.pldm_fw_pkg_path.is_some() {
            let (_, flash_image_path) = create_flash_image_with_owner_manifest(
                new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
                new_soc_manifest,
                Some(opts.runtime.clone()),
                owner_auth_manifest,
                owner_measurement_policy,
                Some(new_options.soc_images.clone()),
                Some(new_options.owner_soc_images.clone()),
                None,
                0,
                new_options.soc_images_paths.clone(),
            );
            let flash_image = std::fs::read(flash_image_path).expect("Failed to read flash image");
            let pldm_manifest =
                get_streaming_boot_pldm_fw_manifest(&get_device_uuid(), &flash_image);
            new_options.pldm_fw_pkg_path = Some(create_pldm_fw_package(&pldm_manifest));
        }
    }

    #[cfg(hw_capability = "mcu-rt-svn-fuse")]
    fn test_mcu_runtime_svn_lt_fuse(opts: &TestOptions) {
        let mut new_options = opts.clone();
        let builder = new_options.builder.as_mut().unwrap();
        builder.set_mcu_runtime_svn(Some(8));
        builder
            .replace_manifest_config(new_options.soc_images.clone(), Some(10))
            .unwrap();
        new_options.fuse_soc_manifest_svn = Some(9);
        new_options.fuse_soc_manifest_max_svn = Some(13);
        new_options.fuse_mcu_runtime_svn = Some(10);
        new_options.device_security_state = Some(DeviceLifecycle::Manufacturing);
        rebuild_boot_images_for_manifest(opts, &mut new_options);
        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    #[cfg(hw_capability = "mcu-rt-svn-fuse")]
    fn test_mcu_runtime_svn_good(opts: &TestOptions) {
        let mut new_options = opts.clone();
        let builder = new_options.builder.as_mut().unwrap();
        // Set MCU Runtime SVN above FUSE_SOC_MANIFEST_MAX_SVN (13) and
        // distinct from SoC Manifest SVN (10) to confirm independence.
        builder.set_mcu_runtime_svn(Some(20));
        builder
            .replace_manifest_config(new_options.soc_images.clone(), Some(10))
            .unwrap();
        new_options.fuse_soc_manifest_svn = Some(9);
        new_options.fuse_soc_manifest_max_svn = Some(13);
        new_options.fuse_mcu_runtime_svn = Some(20);
        new_options.device_security_state = Some(DeviceLifecycle::Manufacturing);
        rebuild_boot_images_for_manifest(opts, &mut new_options);

        let test = run_runtime_with_options(&new_options);
        assert_eq!(0, test);
    }

    // Test case: Image ID in the SOC manifest is different from the one being authorized in the firmware
    fn test_boot_invalid_image_id(opts: &TestOptions) {
        let mut new_options = opts.clone();
        new_options.soc_images[0].image_id = 0xDEAD; // Change the image ID to an invalid one
        let soc_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .replace_manifest_config(new_options.soc_images.clone(), None)
            .unwrap();

        // Update the SOC manifest in the flash image
        let (_, flash_image_path) = create_flash_image(
            new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
            Some(soc_manifest),
            Some(new_options.runtime.clone()),
            new_options.partition_table.clone(),
            new_options.flash_offset,
            new_options.soc_images_paths.clone(),
        );

        new_options.primary_flash_image_path = if opts.primary_flash_image_path.is_some() {
            Some(flash_image_path)
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    // Test case: The FW to be streamed has been altered making it unauthorized
    fn test_boot_unathorized_image(opts: &TestOptions) {
        let mut new_options = opts.clone();

        // Create another flash image with a different content
        let soc_image_fw_1 = [0xDEu8; 512];
        let soc_image_fw_2 = [0xADu8; 256];
        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]);
        let flash_offset = opts
            .partition_table
            .as_ref()
            .and_then(|pt| pt.get_active_partition().1.as_ref().map(|p| p.offset))
            .unwrap_or(0);
        let (_, flash_image_path) = create_flash_image(
            new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
            new_options
                .builder
                .as_mut()
                .unwrap()
                .get_soc_manifest(None)
                .ok(),
            Some(opts.runtime.clone()),
            opts.partition_table.clone(),
            flash_offset,
            soc_images_paths.clone(),
        );

        // Generate the corresponding PLDM package for the altered flash image
        new_options.pldm_fw_pkg_path = if opts.pldm_fw_pkg_path.is_some() {
            let device_uuid = get_device_uuid();
            let (_, flash_image_path) =
                create_flash_image(None, None, None, None, 0, soc_images_paths.clone());
            let flash_image =
                std::fs::read(flash_image_path.clone()).expect("Failed to read flash image");
            let pldm_manifest = get_streaming_boot_pldm_fw_manifest(&device_uuid, &flash_image);
            Some(create_pldm_fw_package(&pldm_manifest))
        } else {
            None
        };

        new_options.primary_flash_image_path = if opts.primary_flash_image_path.is_some() {
            Some(flash_image_path)
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    // Test case: The load address in the SOC manifest is not a valid addressable AXI address
    fn test_invalid_load_address(opts: &TestOptions) {
        let mut new_options = opts.clone();
        // Change the load address in the SOC manifest to an invalid one
        new_options.soc_images[0].load_addr = 0xffff; // Invalid load address

        let soc_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .replace_manifest_config(new_options.soc_images.clone(), None)
            .unwrap();

        // Update the SOC manifest in the flash image
        let owner_auth_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_auth_manifest(None)
            .unwrap();
        let owner_measurement_policy = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_measurement_policy(None)
            .unwrap();
        let (_, flash_image_path) = create_flash_image_with_owner_manifest(
            new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
            Some(soc_manifest),
            Some(new_options.runtime.clone()),
            Some(owner_auth_manifest),
            Some(owner_measurement_policy),
            Some(new_options.soc_images.clone()),
            Some(new_options.owner_soc_images.clone()),
            new_options.partition_table.clone(),
            new_options.flash_offset,
            new_options.soc_images_paths.clone(),
        );
        new_options.primary_flash_image_path = if opts.primary_flash_image_path.is_some() {
            Some(flash_image_path)
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_eq!(1, test, "invalid image range must fail in MCU firmware");
    }

    // Test case: Test booting from secondary flash
    fn test_boot_secondary_flash(opts: TestOptions) {
        let mut new_options = opts.clone();

        // Create another flash image with a different content
        let soc_image_fw_1 = [0x55u8; 512];
        let soc_image_fw_2 = [0xAAu8; 256];
        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]);
        let mut new_partition_table = PartitionTable {
            active_partition: PartitionId::B as u32,
            partition_a_status: PartitionStatus::Invalid as u16,
            partition_b_status: PartitionStatus::Valid as u16, // Set partition B as valid
            ..Default::default()
        };
        let checksum_calculator = StandAloneChecksumCalculator::new();
        new_partition_table.populate_checksum(&checksum_calculator);
        let secondary_flash_image_path = if opts.secondary_flash_image_path.is_some() {
            let owner_auth_manifest = new_options
                .builder
                .as_mut()
                .unwrap()
                .get_owner_auth_manifest(None)
                .expect("Failed to build Owner Authorization Manifest");
            let owner_measurement_policy = new_options
                .builder
                .as_mut()
                .unwrap()
                .get_owner_measurement_policy(None)
                .ok();
            let (_, secondary_flash_image_path) = create_flash_image_with_owner_manifest(
                new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
                new_options
                    .builder
                    .as_mut()
                    .unwrap()
                    .get_soc_manifest(None)
                    .ok(),
                Some(opts.runtime.clone()),
                Some(owner_auth_manifest),
                owner_measurement_policy,
                None,
                Some(new_options.owner_soc_images.clone()),
                None,
                0,
                soc_images_paths.clone(),
            );
            Some(secondary_flash_image_path)
        } else {
            None
        };
        new_options.secondary_flash_image_path = secondary_flash_image_path.clone();

        // Update the partition table in the primary flash
        let primary_flash_image_path = if opts.primary_flash_image_path.is_some() {
            Some(create_partition_table_flash(&new_partition_table))
        } else {
            None
        };
        new_options.primary_flash_image_path = primary_flash_image_path.clone();

        let test = run_runtime_with_options(&new_options);
        assert_eq!(0, test);
    }

    fn create_flash_rollback_options(
        opts: &TestOptions,
        active_partition: PartitionId,
        fallback_status: PartitionStatus,
    ) -> TestOptions {
        let mut new_options = opts.clone();
        let mut primary_flash = std::fs::read(
            opts.primary_flash_image_path
                .as_ref()
                .expect("Primary flash image is required"),
        )
        .expect("Failed to read primary flash image");
        let mut secondary_flash = primary_flash
            .get(IMAGE_A_PARTITION.offset..)
            .expect("Primary flash image does not contain partition A")
            .to_vec();

        let mut partition_table = PartitionTable {
            active_partition: active_partition as u32,
            partition_a_status: if active_partition == PartitionId::A {
                PartitionStatus::Valid as u16
            } else {
                fallback_status as u16
            },
            partition_b_status: if active_partition == PartitionId::B {
                PartitionStatus::Valid as u16
            } else {
                fallback_status as u16
            },
            rollback_enable: RollbackEnable::Enabled as u32,
            ..Default::default()
        };
        partition_table.populate_checksum(&StandAloneChecksumCalculator::new());
        primary_flash[..core::mem::size_of::<PartitionTable>()]
            .copy_from_slice(partition_table.as_bytes());

        let corrupt_header = [0u8; core::mem::size_of::<FlashHeaderV3>()];
        match active_partition {
            PartitionId::A => {
                let header = &mut primary_flash
                    [IMAGE_A_PARTITION.offset..IMAGE_A_PARTITION.offset + corrupt_header.len()];
                header.copy_from_slice(&corrupt_header);
            }
            PartitionId::B => {
                secondary_flash[..corrupt_header.len()].copy_from_slice(&corrupt_header);
            }
            _ => panic!("Unsupported active partition"),
        }

        let primary_path = new_options._temp_dir.path().join(format!(
            "rollback-primary-{:?}-{:?}.bin",
            active_partition, fallback_status
        ));
        let secondary_path = new_options._temp_dir.path().join(format!(
            "rollback-secondary-{:?}-{:?}.bin",
            active_partition, fallback_status
        ));
        std::fs::write(&primary_path, primary_flash).expect("Failed to write primary flash image");
        std::fs::write(&secondary_path, secondary_flash)
            .expect("Failed to write secondary flash image");

        new_options.primary_flash_image_path = Some(primary_path);
        new_options.secondary_flash_image_path = Some(secondary_path);
        new_options.partition_table = Some(partition_table);
        new_options
    }

    // Test case: Partition table has invalid checksum
    fn test_boot_partition_table_invalid_checksum(opts: &TestOptions) {
        let mut new_options = opts.clone();

        // Create another flash image with a different content
        let soc_image_fw_1 = [0x55u8; 512];
        let soc_image_fw_2 = [0xAAu8; 256];
        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]);
        let new_partition_table = PartitionTable {
            active_partition: PartitionId::B as u32,
            partition_a_status: PartitionStatus::Invalid as u16,
            partition_b_status: PartitionStatus::Valid as u16, // Set partition B as valid
            ..Default::default()
        };
        // Do not populate the checksum
        new_options.secondary_flash_image_path = if opts.secondary_flash_image_path.is_some() {
            let (_, secondary_flash_image_path) = create_flash_image(
                new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
                new_options
                    .builder
                    .as_mut()
                    .unwrap()
                    .get_soc_manifest(None)
                    .ok(),
                Some(new_options.runtime.clone()),
                None,
                IMAGE_B_PARTITION.offset,
                soc_images_paths.clone(),
            );
            Some(secondary_flash_image_path)
        } else {
            None
        };

        // Update the partition table in the primary flash

        new_options.primary_flash_image_path = if opts.primary_flash_image_path.is_some() {
            Some(create_partition_table_flash(&new_partition_table))
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    // Test case: The PLDM descriptor in the PLDM package is different from the device's descriptor
    fn test_incorrect_pldm_descriptor(opts: &TestOptions) {
        let mut new_options = opts.clone();

        // Generate another PLDM Package with a different descriptor
        let mut device_uuid = get_device_uuid();
        device_uuid[0] = 0xFF; // Change the first byte of the UUID

        let soc_image_fw_1 = [0x55u8; 512]; // Example firmware data for SOC image 1
        let soc_image_fw_2 = [0xAAu8; 256]; // Example firmware data for SOC image 2
        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]);
        new_options.pldm_fw_pkg_path = if opts.pldm_fw_pkg_path.is_some() {
            let (_, flash_image_path) =
                create_flash_image(None, None, None, None, 0, soc_images_paths.clone());
            let flash_image = std::fs::read(flash_image_path).expect("Failed to read flash image");
            let pldm_manifest = get_streaming_boot_pldm_fw_manifest(&device_uuid, &flash_image);
            Some(create_pldm_fw_package(&pldm_manifest))
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    // Test case: The PLDM component ID in the PLDM package is not valid
    fn test_incorrect_pldm_component_id(opts: &TestOptions) {
        let mut new_options = opts.clone();
        let device_uuid = get_device_uuid();
        let soc_image_fw_1 = [0x55u8; 512]; // Example firmware data for SOC image 1
        let soc_image_fw_2 = [0xAAu8; 256]; // Example firmware data for SOC image 2
        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]);
        new_options.pldm_fw_pkg_path = if opts.pldm_fw_pkg_path.is_some() {
            let (_, flash_image_path) =
                create_flash_image(None, None, None, None, 0, soc_images_paths.clone());
            let flash_image = std::fs::read(flash_image_path).expect("Failed to read flash image");
            let mut pldm_manifest = get_streaming_boot_pldm_fw_manifest(&device_uuid, &flash_image);
            pldm_manifest.component_image_information[0].identifier = 0xDEAD; // Change the component ID to an invalid one
            Some(create_pldm_fw_package(&pldm_manifest))
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    // Test case: Corrupted PLDM FW package
    fn test_corrupted_pldm_fw_package(opts: &TestOptions) {
        let mut new_options = opts.clone();
        let device_uuid = get_device_uuid();
        let soc_image_fw_1 = [0x55u8; 512]; // Example firmware data for SOC image 1
        let soc_image_fw_2 = [0xAAu8; 256]; // Example firmware data for SOC image 2
        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]);
        new_options.pldm_fw_pkg_path = if opts.pldm_fw_pkg_path.is_some() {
            let (_, flash_image_path) =
                create_flash_image(None, None, None, None, 0, soc_images_paths.clone());
            let flash_image = std::fs::read(flash_image_path).expect("Failed to read flash image");
            let mut pldm_manifest = get_streaming_boot_pldm_fw_manifest(&device_uuid, &flash_image);
            pldm_manifest.component_image_information[0].image_data = Some(vec![0x00]); // Remove the image data to simulate corruption
            Some(create_pldm_fw_package(&pldm_manifest))
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    // Test case: PLDM FW package has lower version than device's active image version
    fn test_lower_version_pldm_fw_package(opts: &TestOptions) {
        let mut new_options = opts.clone();
        let device_uuid = get_device_uuid();
        let soc_image_fw_1 = [0x55u8; 512]; // Example firmware data for SOC image 1
        let soc_image_fw_2 = [0xAAu8; 256]; // Example firmware data for SOC image 2
        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.to_vec(), soc_image_fw_2.to_vec()]);

        new_options.pldm_fw_pkg_path = if opts.pldm_fw_pkg_path.is_some() {
            let (_, flash_image_path) =
                create_flash_image(None, None, None, None, 0, soc_images_paths.clone());
            let flash_image = std::fs::read(flash_image_path).expect("Failed to read flash image");
            let mut pldm_manifest = get_streaming_boot_pldm_fw_manifest(&device_uuid, &flash_image);
            pldm_manifest.component_image_information[0].options = 0x0001; // Enable comparison stamp option
            pldm_manifest.component_image_information[0].comparison_stamp = Some(0x00000000); // Set a lower version
            Some(create_pldm_fw_package(&pldm_manifest))
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_ne!(0, test);
    }

    fn test_one_component_id_for_all(opts: &TestOptions) {
        let mut new_options = opts.clone();

        // First soc_image metadata
        let first_soc_image_metadata = new_options.soc_images[0].clone();
        // Set all soc_images to have the same component ID as the first one
        for soc_image in new_options.soc_images.iter_mut() {
            soc_image.component_id = first_soc_image_metadata.component_id;
            soc_image.path = first_soc_image_metadata.path.clone();
        }

        new_options
            .builder
            .as_mut()
            .unwrap()
            .replace_manifest_config(new_options.soc_images.clone(), None)
            .unwrap();

        // Replace the SoC Manifest in the PLDM package
        let flash_offset = opts
            .partition_table
            .as_ref()
            .and_then(|pt| pt.get_active_partition().1.as_ref().map(|p| p.offset))
            .unwrap_or(0);

        // Same image for all SOCs
        let soc_images_paths =
            vec![new_options.soc_images_paths[0].clone(); new_options.soc_images.len()];

        let new_soc_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_soc_manifest(None)
            .ok();
        let owner_auth_manifest = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_auth_manifest(None)
            .expect("Failed to build Owner Authorization Manifest");
        let owner_measurement_policy = new_options
            .builder
            .as_mut()
            .unwrap()
            .get_owner_measurement_policy(None)
            .ok();

        // Create a flash image with the updated SOC manifest
        let (_, flash_image_path) = create_flash_image_with_owner_manifest(
            new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
            new_soc_manifest.clone(),
            Some(opts.runtime.clone()),
            Some(owner_auth_manifest.clone()),
            owner_measurement_policy.clone(),
            Some(new_options.soc_images.clone()),
            Some(new_options.owner_soc_images.clone()),
            opts.partition_table.clone(),
            flash_offset,
            soc_images_paths.clone(),
        );
        new_options.primary_flash_image_path = if opts.primary_flash_image_path.is_some() {
            Some(flash_image_path)
        } else {
            None
        };
        new_options.pldm_fw_pkg_path = if opts.pldm_fw_pkg_path.is_some() {
            let (_, flash_image_path) = create_flash_image_with_owner_manifest(
                new_options.builder.as_mut().unwrap().get_caliptra_fw().ok(),
                new_soc_manifest.clone(),
                Some(opts.runtime.clone()),
                Some(owner_auth_manifest),
                owner_measurement_policy,
                Some(new_options.soc_images.clone()),
                Some(new_options.owner_soc_images.clone()),
                None,
                0,
                soc_images_paths.clone(),
            );
            let flash_image = std::fs::read(flash_image_path).expect("Failed to read flash image");
            let pldm_manifest =
                get_streaming_boot_pldm_fw_manifest(&get_device_uuid(), &flash_image);
            Some(create_pldm_fw_package(&pldm_manifest))
        } else {
            None
        };

        let test = run_runtime_with_options(&new_options);
        assert_eq!(0, test);
    }

    // Helper to create test options for soc boot tests (prebuilt when available, identical images)
    fn create_soc_boot_options(is_flash_based_boot: bool) -> TestOptions {
        env::set_var(
            "CPTRA_EMULATOR_SS_MCI_OFFSET",
            format!("0x{:016x}", MCI_BASE_AXI_ADDRESS),
        );

        let feature = if is_flash_based_boot {
            "test-flash-based-boot"
        } else {
            "test-pldm-streaming-boot"
        };
        let i3c_port = PortPicker::new().random(true).pick().unwrap().into();

        // Check if we have prebuilt binaries for this feature
        if has_prebuilt_binaries(feature) {
            println!("Using prebuilt binaries for feature: {}", feature);
            create_soc_boot_test_options_prebuilt(feature, is_flash_based_boot, i3c_port)
        } else {
            println!("Building binaries for feature: {}", feature);
            create_soc_boot_test_options_build(feature, is_flash_based_boot, i3c_port, false)
        }
    }

    // Helper for non-identical SOC images test (always build path, exposes endianness bugs in root_bus)
    fn create_soc_boot_options_non_identical(is_flash_based_boot: bool) -> TestOptions {
        env::set_var(
            "CPTRA_EMULATOR_SS_MCI_OFFSET",
            format!("0x{:016x}", MCI_BASE_AXI_ADDRESS),
        );

        let feature = if is_flash_based_boot {
            "test-flash-based-boot"
        } else {
            "test-pldm-streaming-boot"
        };
        let i3c_port = PortPicker::new().random(true).pick().unwrap().into();

        create_soc_boot_test_options_build(feature, is_flash_based_boot, i3c_port, true)
    }

    // Creates test options using prebuilt binaries from CPTRA_FIRMWARE_BUNDLE
    fn create_soc_boot_test_options_prebuilt(
        feature: &'static str,
        is_flash_based_boot: bool,
        i3c_port: u32,
    ) -> TestOptions {
        let temp_dir = std::sync::Arc::new(tempfile::tempdir().expect("Failed to create tempdir"));
        let temp_path = temp_dir.path();
        let binaries = FirmwareBinaries::from_env().expect("CPTRA_FIRMWARE_BUNDLE not set");

        // Get prebuilt runtime
        let runtime_data = binaries
            .test_runtime(feature)
            .expect("Prebuilt runtime not found");
        let test_runtime = temp_path.join(format!("soc-boot-runtime-{}.bin", feature));
        std::fs::write(&test_runtime, runtime_data).expect("Failed to write runtime");

        // Get prebuilt flash image
        let flash_image_data = binaries
            .test_flash_image(feature)
            .expect("Prebuilt flash image not found");
        let flash_image_path = temp_path.join(format!("soc-boot-flash-image-{}.bin", feature));
        std::fs::write(&flash_image_path, &flash_image_data).expect("Failed to write flash image");

        // Get prebuilt PLDM package (only for streaming boot)
        let pldm_fw_pkg_path = if is_flash_based_boot {
            None
        } else {
            let pldm_data = binaries
                .test_pldm_fw_pkg(feature)
                .expect("Prebuilt PLDM package not found");
            let path = temp_path.join(format!("soc-boot-pldm-fw-pkg-{}.bin", feature));
            std::fs::write(&path, pldm_data).expect("Failed to write PLDM package");
            Some(path)
        };

        // Get prebuilt feature-specific MCU ROM from the bundle
        let mcu_rom_path = temp_path.join(format!("soc-boot-mcu-rom-{}.bin", feature));
        let mcu_rom_data = binaries.test_feature_rom(feature);
        std::fs::write(&mcu_rom_path, mcu_rom_data).expect("Failed to write MCU ROM");
        let mcu_rom = mcu_rom_path;

        // Get prebuilt Caliptra ROM (needed for CaliptraBuilder)
        let caliptra_rom_path = temp_path.join(format!("soc-boot-caliptra-rom-{}.bin", feature));
        std::fs::write(&caliptra_rom_path, &binaries.caliptra_rom)
            .expect("Failed to write Caliptra ROM");

        // Get prebuilt Caliptra firmware (needed for CaliptraBuilder)
        let caliptra_fw_path = temp_path.join(format!("soc-boot-caliptra-fw-{}.bin", feature));
        std::fs::write(&caliptra_fw_path, &binaries.caliptra_fw)
            .expect("Failed to write Caliptra firmware");

        // Get prebuilt feature-specific SoC manifest (needed for CaliptraBuilder)
        let soc_manifest_data = binaries
            .test_soc_manifest(feature)
            .expect("Prebuilt SoC manifest not found");
        let soc_manifest_path = temp_path.join(format!("soc-boot-soc-manifest-{}.bin", feature));
        std::fs::write(&soc_manifest_path, &soc_manifest_data)
            .expect("Failed to write SoC manifest");

        // Create SoC images (same as build path, needed for tests that modify manifest)
        let soc_image_fw_1 = [0x55u8; 512];
        let soc_image_fw_2 = [0xAAu8; 256];
        let soc_images_paths = create_soc_images(vec![
            soc_image_fw_1.clone().to_vec(),
            soc_image_fw_2.clone().to_vec(),
        ]);

        // Create SOC image metadata that will be written to the SoC manifest
        let soc_images = vec![
            ImageCfg {
                path: soc_images_paths[0].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET,
                image_id: 4096,
                component_id: 4096,
                exec_bit: 5,
                ..Default::default()
            },
            ImageCfg {
                path: soc_images_paths[1].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS
                    + MCU_MBOX_SRAM1_OFFSET
                    + soc_image_fw_1.len() as u64,
                image_id: 4097,
                component_id: 4097,
                exec_bit: 6,
                ..Default::default()
            },
        ];
        let owner_soc_images_paths = create_soc_images(vec![vec![0xCC; 128]]);
        let owner_soc_images = vec![ImageCfg {
            path: owner_soc_images_paths[0].clone(),
            load_addr: MCI_BASE_AXI_ADDRESS
                + MCU_MBOX_SRAM1_OFFSET
                + soc_image_fw_1.len() as u64
                + soc_image_fw_2.len() as u64,
            image_id: 0x10000,
            component_id: 0x10000,
            exec_bit: 7,
            ..Default::default()
        }];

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

        // Build the Caliptra builder with prebuilt paths (needed for tests that modify manifest)
        let builder = CaliptraBuilder::new(&CaliptraBuildArgs {
            target_dir: Some(temp_path.to_path_buf()),
            caliptra_rom: Some(caliptra_rom_path),
            caliptra_firmware: Some(caliptra_fw_path.clone()),
            soc_manifest: Some(soc_manifest_path.clone()),
            vendor_pk_hash: Some(vendor_pk_hash),
            mcu_firmware: Some(test_runtime.clone()),
            soc_images: Some(soc_images.clone()),
            owner_soc_images: Some(owner_soc_images.clone()),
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

        let primary_flash_image_path = if is_flash_based_boot {
            Some(flash_image_path.clone())
        } else {
            None
        };

        TestOptions {
            feature,
            rom: mcu_rom,
            runtime: test_runtime,
            i3c_port,
            soc_images,
            soc_images_paths,
            owner_soc_images,
            primary_flash_image_path: primary_flash_image_path.clone(),
            secondary_flash_image_path: primary_flash_image_path,
            pldm_fw_pkg_path,
            partition_table: Some(partition_table),
            builder: Some(builder),
            flash_offset,
            fuse_soc_manifest_svn: None,
            fuse_mcu_runtime_svn: None,
            fuse_soc_manifest_max_svn: None,
            device_security_state: None,
            _temp_dir: temp_dir,
        }
    }

    // Creates test options by building everything from scratch
    fn create_soc_boot_test_options_build(
        feature: &'static str,
        is_flash_based_boot: bool,
        i3c_port: u32,
        use_non_identical_soc_images: bool,
    ) -> TestOptions {
        let temp_dir = std::sync::Arc::new(tempfile::tempdir().expect("Failed to create tempdir"));
        let temp_path = temp_dir.path();

        // Non-identical bytes expose endianness bugs (to_be_bytes vs to_le_bytes in root_bus McuMbox1Sram read)
        let (soc_image_fw_1, soc_image_fw_2): (Vec<u8>, Vec<u8>) = if use_non_identical_soc_images {
            let fw_1 = [0x55u8, 0x56, 0x57, 0x58].repeat(128); // 4 * 128 = 512 bytes
            let fw_2 = [0xAAu8, 0xAB, 0xAC, 0xAD].repeat(64); // 4 * 64 = 256 bytes
            (fw_1, fw_2)
        } else {
            ([0x55u8; 512].to_vec(), [0xAAu8; 256].to_vec())
        };

        let soc_images_paths =
            create_soc_images(vec![soc_image_fw_1.clone(), soc_image_fw_2.clone()]);
        let owner_soc_images_paths = create_soc_images(vec![vec![0xCC; 128]]);

        // Create SOC image metadata that will be written to the SoC manifest
        let soc_images = vec![
            ImageCfg {
                path: soc_images_paths[0].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS + MCU_MBOX_SRAM1_OFFSET,
                image_id: 4096,
                component_id: 4096,
                exec_bit: 5,
                ..Default::default()
            },
            ImageCfg {
                path: soc_images_paths[1].clone(),
                load_addr: MCI_BASE_AXI_ADDRESS
                    + MCU_MBOX_SRAM1_OFFSET
                    + soc_image_fw_1.len() as u64,
                image_id: 4097,
                component_id: 4097,
                exec_bit: 6,
                ..Default::default()
            },
        ];
        let owner_soc_images = vec![ImageCfg {
            path: owner_soc_images_paths[0].clone(),
            load_addr: MCI_BASE_AXI_ADDRESS
                + MCU_MBOX_SRAM1_OFFSET
                + soc_image_fw_1.len() as u64
                + soc_image_fw_2.len() as u64,
            image_id: 0x10000,
            component_id: 0x10000,
            exec_bit: 7,
            ..Default::default()
        }];

        let soc_image_load_list = soc_images.clone();

        CaliptraBuilder::new(&CaliptraBuildArgs {
            target_dir: Some(temp_path.to_path_buf()),
            ..Default::default()
        })
        .write_attestation_manifest_config(&soc_image_load_list)
        .expect("Failed to write attestation manifest config");

        // Get runtime after writing descriptors so user-app embeds this load list.
        let test_runtime = if let Ok(binaries) = FirmwareBinaries::from_env() {
            let runtime_data = binaries
                .test_runtime(feature)
                .expect("Prebuilt runtime not found");
            let path = temp_path.join(format!("soc-boot-build-runtime-{}.bin", feature));
            std::fs::write(&path, runtime_data).expect("Failed to write runtime");
            path
        } else {
            compile_runtime(Some(feature), false)
        };

        // When prebuilt binaries are available, pass the Caliptra ROM/FW paths
        // to the builder so it doesn't try to compile them from scratch.
        let (prebuilt_caliptra_rom, prebuilt_caliptra_fw, prebuilt_vendor_pk_hash) =
            if let Ok(binaries) = FirmwareBinaries::from_env() {
                let rom_path =
                    temp_path.join(format!("soc-boot-build-caliptra-rom-{}.bin", feature));
                std::fs::write(&rom_path, &binaries.caliptra_rom)
                    .expect("Failed to write prebuilt Caliptra ROM");
                let fw_path = temp_path.join(format!("soc-boot-build-caliptra-fw-{}.bin", feature));
                std::fs::write(&fw_path, &binaries.caliptra_fw)
                    .expect("Failed to write prebuilt Caliptra FW");
                let vendor_pk_hash = hex::encode(
                    binaries
                        .vendor_pk_hash()
                        .expect("Failed to get vendor PK hash from prebuilt binaries"),
                );
                (Some(rom_path), Some(fw_path), Some(vendor_pk_hash))
            } else {
                (None, None, None)
            };

        // Build the Caliptra runtime
        let mut builder = CaliptraBuilder::new(&CaliptraBuildArgs {
            target_dir: Some(temp_path.to_path_buf()),
            caliptra_rom: prebuilt_caliptra_rom,
            caliptra_firmware: prebuilt_caliptra_fw,
            vendor_pk_hash: prebuilt_vendor_pk_hash,
            mcu_firmware: Some(test_runtime.clone()),
            soc_images: Some(soc_images.clone()),
            owner_soc_images: Some(owner_soc_images.clone()),
            ..Default::default()
        });

        // Build Caliptra firmware
        let caliptra_fw = builder
            .get_caliptra_fw()
            .expect("Failed to build Caliptra firmware");

        let soc_manifest_path = tempfile::NamedTempFile::new()
            .expect("Failed to create SoC manifest temp file")
            .into_temp_path()
            .keep()
            .expect("Failed to persist SoC manifest temp file");
        let soc_manifest = builder
            .get_soc_manifest(soc_manifest_path.to_str())
            .expect("Failed to build SOC manifest");
        let owner_auth_manifest_path = tempfile::NamedTempFile::new()
            .expect("Failed to create Owner Authorization Manifest temp file")
            .into_temp_path()
            .keep()
            .expect("Failed to persist Owner Authorization Manifest temp file");
        let owner_auth_manifest = builder
            .get_owner_auth_manifest(owner_auth_manifest_path.to_str())
            .expect("Failed to build Owner Authorization Manifest");

        // Generate a valid flash image file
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
        let owner_measurement_policy = builder
            .get_owner_measurement_policy(None)
            .expect("Failed to build Owner Measurement Policy");
        let (_, flash_image_path) = create_flash_image_with_owner_manifest(
            Some(caliptra_fw.clone()),
            Some(soc_manifest.clone()),
            Some(test_runtime.clone()),
            Some(owner_auth_manifest.clone()),
            Some(owner_measurement_policy.clone()),
            Some(soc_image_load_list.clone()),
            Some(owner_soc_images.clone()),
            Some(partition_table.clone()),
            flash_offset,
            soc_images_paths.clone(),
        );

        // Generate the corresponding PLDM package from the flash image
        let pldm_fw_pkg_path = if is_flash_based_boot {
            None
        } else {
            let device_uuid = get_device_uuid();
            let (_, flash_image_path) = create_flash_image_with_owner_manifest(
                Some(caliptra_fw.clone()),
                Some(soc_manifest.clone()),
                Some(test_runtime.clone()),
                Some(owner_auth_manifest.clone()),
                Some(owner_measurement_policy.clone()),
                Some(soc_image_load_list),
                Some(owner_soc_images.clone()),
                None,
                0,
                soc_images_paths.clone(),
            );
            let flash_image =
                std::fs::read(flash_image_path.clone()).expect("Failed to read flash image");
            let pldm_manifest = get_streaming_boot_pldm_fw_manifest(&device_uuid, &flash_image);
            Some(create_pldm_fw_package(&pldm_manifest))
        };

        // For non flash-based boot, the flash image path is not needed to be passed to the emulator
        // as the firmware will be streamed from the PLDM package
        let flash_image_path = if is_flash_based_boot {
            Some(flash_image_path)
        } else {
            None
        };

        let mcu_rom = get_rom_with_feature(feature);

        TestOptions {
            feature,
            rom: mcu_rom,
            runtime: test_runtime.clone(),
            i3c_port,
            soc_images: soc_images.clone(),
            soc_images_paths: soc_images_paths.clone(),
            owner_soc_images,
            primary_flash_image_path: flash_image_path.clone(),
            secondary_flash_image_path: flash_image_path.clone(),
            pldm_fw_pkg_path: pldm_fw_pkg_path.clone(),
            partition_table: Some(partition_table.clone()),
            builder: Some(builder.clone()),
            flash_offset,
            fuse_soc_manifest_svn: None,
            fuse_mcu_runtime_svn: None,
            fuse_soc_manifest_max_svn: None,
            device_security_state: None,
            _temp_dir: temp_dir,
        }
    }

    // ==================== Flash-based boot tests ====================

    #[test]
    fn test_flash_soc_boot_successful() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_successful_boot(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_measurement_api_initial_load_smoke() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_successful_boot(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_secondary_flash() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_boot_secondary_flash(opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_rolls_back_from_partition_a_to_b() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        let recovery_opts =
            create_flash_rollback_options(&opts, PartitionId::A, PartitionStatus::Valid);
        test_successful_boot(&recovery_opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_rolls_back_from_partition_b_to_a() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        let recovery_opts =
            create_flash_rollback_options(&opts, PartitionId::B, PartitionStatus::Valid);
        test_successful_boot(&recovery_opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_does_not_use_invalid_rollback_partition() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        let recovery_opts =
            create_flash_rollback_options(&opts, PartitionId::A, PartitionStatus::Invalid);
        assert_ne!(0, run_runtime_with_options(&recovery_opts));
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_invalid_image_id() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_boot_invalid_image_id(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_unauthorized_image() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_boot_unathorized_image(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_invalid_load_address() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_invalid_load_address(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_partition_table_invalid_checksum() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_boot_partition_table_invalid_checksum(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_flash_soc_boot_one_component_id_for_all() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(true);
        test_one_component_id_for_all(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    // ==================== Streaming boot tests ====================

    #[test]
    fn test_streaming_soc_boot_successful() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_successful_boot(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Regression test: non-identical SOC image bytes expose endianness bugs.
    /// Would fail if root_bus.rs McuMbox1Sram read used to_be_bytes instead of to_le_bytes
    /// (must match axicdma's from_le_bytes when writing).
    #[test]
    fn test_streaming_soc_boot_successful_non_identical() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options_non_identical(false);
        test_successful_boot(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_invalid_image_id() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_boot_invalid_image_id(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_unauthorized_image() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_boot_unathorized_image(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_invalid_load_address() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_invalid_load_address(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_incorrect_pldm_descriptor() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_incorrect_pldm_descriptor(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_incorrect_pldm_component_id() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_incorrect_pldm_component_id(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_corrupted_pldm_fw_package() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_corrupted_pldm_fw_package(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_lower_version_pldm_fw_package() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_lower_version_pldm_fw_package(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_manifest_svn_lt_fuse() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_soc_manifest_svn_lt_fuse(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_manifest_svn_gt_max_svn() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_soc_manifest_svn_gt_max_svn(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_manifest_good_svn() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_soc_manifest_good_svn(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(hw_capability = "mcu-rt-svn-fuse")]
    #[test]
    fn test_streaming_soc_boot_mcu_runtime_svn_lt_fuse() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_mcu_runtime_svn_lt_fuse(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(hw_capability = "mcu-rt-svn-fuse")]
    #[test]
    fn test_streaming_soc_boot_mcu_runtime_svn_good() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_mcu_runtime_svn_good(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[test]
    fn test_streaming_soc_boot_one_component_id_for_all() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_soc_boot_options(false);
        test_one_component_id_for_all(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Test case: simple successful boot using McuHwModel trait
    /// This test uses the hardware model abstraction instead of spawning a subprocess
    #[test]
    fn test_successful_boot_hw_model() {
        use crate::test::{finish_runtime_hw_model, start_runtime_hw_model, TestParams, TEST_LOCK};
        use std::sync::atomic::Ordering;

        let lock = TEST_LOCK.lock().unwrap();
        lock.fetch_add(1, Ordering::Relaxed);

        // Use the exit-immediately feature for a simple boot test
        let feature = "test-exit-immediately";

        let mut hw = start_runtime_hw_model(TestParams {
            feature: Some(feature),
            i3c_port: PortPicker::new().pick().ok(),
            flash_boot: true,
            ..Default::default()
        });

        let result = finish_runtime_hw_model(&mut hw);
        assert_eq!(0, result, "Boot should complete successfully");

        lock.fetch_add(1, Ordering::Relaxed);
    }

    fn create_streaming_boot_flash_write_back_options() -> TestOptions {
        let feature = "test-streaming-boot-flash-write-back";
        env::set_var(
            "CPTRA_EMULATOR_SS_MCI_OFFSET",
            format!("0x{:016x}", MCI_BASE_AXI_ADDRESS),
        );

        let i3c_port = PortPicker::new().random(true).pick().unwrap().into();

        // Build the base options as streaming boot (provides PLDM package, no flash)
        let mut opts = if has_prebuilt_binaries(feature) {
            println!("Using prebuilt binaries for feature: {}", feature);
            create_soc_boot_test_options_prebuilt(feature, false, i3c_port)
        } else {
            println!("Building binaries for feature: {}", feature);
            create_soc_boot_test_options_build(feature, false, i3c_port, false)
        };

        // The firmware update writes to the staging partition on secondary flash,
        // so both flash devices must exist in the emulator.
        // Create empty flash images for primary and secondary flash.
        let primary_flash = tempfile::NamedTempFile::new()
            .expect("Failed to create primary flash temp file")
            .into_temp_path()
            .to_path_buf();
        std::fs::write(
            &primary_flash,
            vec![0xFFu8; IMAGE_A_PARTITION.offset + IMAGE_A_PARTITION.size],
        )
        .expect("Failed to write primary flash");

        let secondary_flash = tempfile::NamedTempFile::new()
            .expect("Failed to create secondary flash temp file")
            .into_temp_path()
            .to_path_buf();
        std::fs::write(
            &secondary_flash,
            vec![0xFFu8; IMAGE_B_PARTITION.size + IMAGE_A_PARTITION.size],
        )
        .expect("Failed to write secondary flash");

        opts.primary_flash_image_path = Some(primary_flash);
        opts.secondary_flash_image_path = Some(secondary_flash);
        opts
    }

    #[test]
    fn test_streaming_boot_flash_write_back() {
        let lock = TEST_LOCK.lock().unwrap();
        let opts = create_streaming_boot_flash_write_back_options();
        test_successful_boot(&opts);
        lock.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
