// Licensed under the Apache-2.0 license

use crate::runtime::start_command_authorized_runtime;
use crate::test::{start_runtime_hw_model, TestParams};
use anyhow::Result;
use caliptra_mcu_hw_model::McuHwModel;
use caliptra_mcu_mbox_common::messages::{
    DpeSignerContextCertReq, EndorsementAlgorithm, OcpLockProgramHekReq, OcpLockProgramHekResp,
    OcpLockRotateHekReq, OcpLockRotateHekResp, OcpLockSetPermaHekReq, OcpLockSetPermaHekResp,
    OcpLockZeroHekReq, OcpLockZeroHekResp,
};
use caliptra_mcu_registers_generated::fuses;
use caliptra_mcu_romtime::McuBootMilestones;
use fips204::traits::{SerDes, Verifier as MldsaVerifier};
use openssl::x509::X509;
use sha2::{Digest, Sha384};
use std::collections::HashSet;
use x509_parser::der_parser::ber::parse_ber_sequence;
use x509_parser::nom::Parser;
use x509_parser::prelude::{X509Certificate, X509CertificateParser};

/// The serial number that the default `RuntimeConfig::endorsement_cert_serial_number` gives
/// `cert`: 20 bytes of SHA-384 over the endorsed HPKE public key from offset `start` (0 for an
/// ECDSA-signed certificate, 20 for an ML-DSA-signed one), with the sign bit cleared and the
/// first octet forced non-zero.
fn expected_endorsement_serial(cert: &X509Certificate<'_>, start: usize) -> [u8; 20] {
    let pub_key: &[u8] = &cert.tbs_certificate.public_key().subject_public_key.data;
    let digest = Sha384::digest(pub_key);
    let mut serial_number = [0u8; 20];
    serial_number.copy_from_slice(&digest[start..start + 20]);
    serial_number[0] &= 0x7F;
    serial_number[0] |= 0x04;
    serial_number
}

#[test]
fn test_otp_perma_hek_mailbox() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut otp = vec![0u8; 4096];
    for slot in 0..8 {
        crate::test_hek::test::setup_otp_hek(&mut otp, slot, true, false);
    }

    let mut hw = start_command_authorized_runtime(TestParams {
        otp_memory: Some(otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    // wait for the mailbox to come up
    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    // 1. Verify initial state in OTP memory is 0
    let otp_before = hw.read_otp_memory();
    assert_eq!(otp_before[fuses::PERMA_HEK_EN.byte_offset] & 0x7, 0);

    // 2. Write to set Perma HEK
    let write_req = OcpLockSetPermaHekReq::default();
    let _write_resp: OcpLockSetPermaHekResp =
        super::execute_authorized_req(&mut hw, write_req).unwrap();

    // 3. Verify OTP memory has been updated
    let otp_after = hw.read_otp_memory();
    assert_eq!(otp_after[fuses::PERMA_HEK_EN.byte_offset] & 0x7, 0x7);

    Ok(())
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_otp_perma_hek_mailbox_not_zeroized_failure() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut otp = vec![0u8; 4096];
    // Program a valid HEK in slot 0 (so it is not zeroized)
    crate::test_hek::test::setup_otp_hek(&mut otp, 0, false, false);
    for slot in 1..8 {
        crate::test_hek::test::setup_otp_hek(&mut otp, slot, true, false);
    }

    let mut hw = start_command_authorized_runtime(TestParams {
        otp_memory: Some(otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    // wait for the mailbox to come up
    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    // 1. Verify initial state in OTP memory is 0
    let otp_before = hw.read_otp_memory();
    assert_eq!(otp_before[fuses::PERMA_HEK_EN.byte_offset] & 0x7, 0);

    // 2. Write to set Perma HEK (should fail because slot 0 is not zeroized)
    let write_req = OcpLockSetPermaHekReq::default();
    let result = super::execute_authorized_req(&mut hw, write_req);
    assert!(result.is_err());

    // 3. Verify OTP memory has NOT been updated
    let otp_after = hw.read_otp_memory();
    assert_eq!(otp_after[fuses::PERMA_HEK_EN.byte_offset] & 0x7, 0);

    Ok(())
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_otp_program_hek_mailbox() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut otp = vec![0u8; 4096];
    crate::test_hek::test::setup_otp_hek(&mut otp, 0, false, false);

    let mut hw = start_command_authorized_runtime(TestParams {
        otp_memory: Some(otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    let slot_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_1_BYTE_OFFSET;
    let otp_before = hw.read_otp_memory();
    assert_eq!(&otp_before[slot_offset..slot_offset + 48], &[0; 48]);

    let req = OcpLockProgramHekReq {
        hek_slot: 1,
        ..Default::default()
    };
    let _resp: OcpLockProgramHekResp = super::execute_authorized_req(&mut hw, req)?;

    let otp_after = hw.read_otp_memory();
    let seed = &otp_after[slot_offset..slot_offset + 32];
    assert_ne!(seed, &[0; 32]);
    let digest = u64::from_le_bytes(
        otp_after[slot_offset + 32..slot_offset + 40]
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        digest,
        caliptra_mcu_otp_digest::caliptra_mcu_otp_digest(
            seed,
            caliptra_mcu_otp_digest::OTP_DIGEST_IV,
            caliptra_mcu_otp_digest::OTP_DIGEST_CONST,
        )
    );

    Ok(())
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_otp_program_hek_mailbox_used_slot_failure() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut otp = vec![0u8; 4096];
    crate::test_hek::test::setup_otp_hek(&mut otp, 0, false, false);

    let mut hw = start_command_authorized_runtime(TestParams {
        otp_memory: Some(otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    let slot_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_0_BYTE_OFFSET;
    let otp_before = hw.read_otp_memory();
    let req = OcpLockProgramHekReq {
        hek_slot: 0,
        ..Default::default()
    };
    assert!(super::execute_authorized_req(&mut hw, req).is_err());
    assert_eq!(
        &hw.read_otp_memory()[slot_offset..slot_offset + 48],
        &otp_before[slot_offset..slot_offset + 48]
    );

    Ok(())
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_otp_zero_hek_mailbox() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut otp = vec![0u8; 4096];
    crate::test_hek::test::setup_otp_hek(&mut otp, 0, false, false);

    let mut hw = start_command_authorized_runtime(TestParams {
        otp_memory: Some(otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    let slot_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_1_BYTE_OFFSET;
    let otp_before = hw.read_otp_memory();
    assert_eq!(&otp_before[slot_offset..slot_offset + 48], &[0; 48]);

    let req = OcpLockZeroHekReq {
        hek_slot: 1,
        ..Default::default()
    };
    let _resp: OcpLockZeroHekResp = super::execute_authorized_req(&mut hw, req)?;

    assert_eq!(
        &hw.read_otp_memory()[slot_offset..slot_offset + 48],
        &[0xFF; 48]
    );

    Ok(())
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_otp_zero_hek_mailbox_used_slot_failure() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut otp = vec![0u8; 4096];
    crate::test_hek::test::setup_otp_hek(&mut otp, 0, false, false);

    let mut hw = start_command_authorized_runtime(TestParams {
        otp_memory: Some(otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    let slot_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_0_BYTE_OFFSET;
    let otp_before = hw.read_otp_memory();
    let req = OcpLockZeroHekReq {
        hek_slot: 0,
        ..Default::default()
    };
    assert!(super::execute_authorized_req(&mut hw, req).is_err());
    assert_eq!(
        &hw.read_otp_memory()[slot_offset..slot_offset + 48],
        &otp_before[slot_offset..slot_offset + 48]
    );

    Ok(())
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_otp_rotate_hek_mailbox() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut otp = vec![0u8; 4096];

    // Program valid HEK in slot 0 (slot 1 starts empty)
    crate::test_hek::test::setup_otp_hek(&mut otp, 0, false, false);

    let mut hw = start_command_authorized_runtime(TestParams {
        otp_memory: Some(otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    // Wait for the mailbox to come up
    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    // Check initial active slot in output
    let initial_output = hw.output().peek();
    assert!(initial_output.contains("[mcu-runtime] HEK state from handoff"));
    assert!(initial_output.contains("active_state=Programmed"));
    assert!(initial_output.contains("active_slot=0"));
    assert!(initial_output.contains("total_slots=8"));

    // OTP offsets for Slot 0 and 1
    let slot0_offset =
        caliptra_mcu_registers_generated::fuses::CPTRA_SS_LOCK_HEK_PROD_0_BYTE_OFFSET;
    let slot1_offset =
        caliptra_mcu_registers_generated::fuses::CPTRA_SS_LOCK_HEK_PROD_1_BYTE_OFFSET;

    // Verify initial OTP state (Slot 0 and Slot 1 are not sanitized)
    let otp_before = hw.read_otp_memory();
    assert_ne!(otp_before[slot0_offset], 0x00);
    assert_ne!(otp_before[slot0_offset], 0xFF);
    assert_ne!(otp_before[slot1_offset], 0xFF);
    assert_eq!(otp_before[slot1_offset], 0x00);

    // Send MC_OCP_LOCK_ROTATE_HEK
    let rotate_req = OcpLockRotateHekReq {
        hek_slot: 1,
        ..Default::default()
    };
    let _rotate_resp: OcpLockRotateHekResp = super::execute_authorized_req(&mut hw, rotate_req)?;

    // Verify Slot 0 OTP memory is sanitized (all 0xFF)
    let otp_after = hw.read_otp_memory();
    for i in 0..48 {
        assert_eq!(
            otp_after[slot0_offset + i],
            0xFF,
            "Slot 0 word {i} should be sanitized (0xFF)"
        );
    }

    // Verify Slot 1 is still valid and modified (since it was programmed with a new random seed)
    let new_seed = &otp_after[slot1_offset..slot1_offset + 32];
    let new_digest_bytes = &otp_after[slot1_offset + 32..slot1_offset + 40];
    let new_digest = u64::from_le_bytes(new_digest_bytes.try_into().unwrap());

    let expected_digest = caliptra_mcu_otp_digest::caliptra_mcu_otp_digest(
        new_seed,
        caliptra_mcu_otp_digest::OTP_DIGEST_IV,
        caliptra_mcu_otp_digest::OTP_DIGEST_CONST,
    );
    assert_eq!(
        new_digest, expected_digest,
        "New digest in Slot 1 should be valid"
    );

    // Reboot the model
    let modified_otp = otp_after;
    drop(hw);

    let mut hw_after_reboot = start_command_authorized_runtime(TestParams {
        otp_memory: Some(modified_otp),
        ocp_lock_en: true,
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ..Default::default()
    });

    // Wait for the mailbox to come up
    hw_after_reboot.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    // Verify that Slot 1 is now the active slot!
    let reboot_output = hw_after_reboot.output().peek();
    assert!(reboot_output.contains("[mcu-runtime] HEK state from handoff"));
    assert!(reboot_output.contains("active_state=Programmed"));
    assert!(reboot_output.contains("active_slot=1"));
    assert!(reboot_output.contains("total_slots=8"));

    Ok(())
}

#[test]
fn test_get_ocp_lock_endorsement_cert_cmd() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut hw = start_runtime_hw_model(TestParams {
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ocp_lock_en: true,
        ..Default::default()
    });

    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    // 1. Fetch DPE Signer Context Certificate via MC_DPE_SIGNER_CONTEXT_CERT
    let dpe_req = DpeSignerContextCertReq {
        algorithm: EndorsementAlgorithm::ECDSA_384,
        ..Default::default()
    };
    let dpe_resp = hw.mailbox_execute_req(dpe_req)?;
    let dpe_cert_len = dpe_resp.hdr.data_len as usize;
    assert!(
        dpe_cert_len > 0,
        "DPE Signer Context Certificate length should be greater than 0"
    );
    let dpe_cert_der = &dpe_resp.cert_data[..dpe_cert_len];
    assert_eq!(
        dpe_cert_der[0], 0x30,
        "DPE Signer Context Certificate should start with ASN.1 SEQUENCE tag 0x30"
    );
    let dpe_cert = X509::from_der(dpe_cert_der)
        .expect("Failed to parse DPE signer context certificate as DER");
    let dpe_pubkey = dpe_cert
        .public_key()
        .expect("Failed to extract public key from DPE signer context certificate");

    let enum_cmd = caliptra_mcu_mbox_common::messages::OcpLockEnumerateHpkeHandlesReq::default();
    let enum_resp = hw.mailbox_execute_req(enum_cmd)?;

    let handles = &enum_resp.hpke_handles[..enum_resp.hpke_handle_count as usize];
    assert_eq!(handles.len(), 3, "Expected 3 HPKE handles");

    let mut serial_numbers = HashSet::new();
    for handle in handles {
        // 2. Get OCP LOCK Endorsement Certificate (ECDSA P-384) from MCU Mailbox
        let cmd = caliptra_mcu_mbox_common::messages::GetOcpLockEndorsementCertReq {
            hpke_handle: handle.clone(),
            algorithm: EndorsementAlgorithm::ECDSA_384,
            ..Default::default()
        };

        let resp = hw.mailbox_execute_req(cmd)?;

        let cert_len = resp.hdr.data_len as usize;
        assert!(cert_len > 0, "Certificate length should be greater than 0");
        assert!(
            cert_len <= caliptra_mcu_mbox_common::messages::MAX_ENDORSEMENT_CERT_SIZE,
            "Certificate length should be within limits"
        );

        // Verify it looks like a DER certificate (starts with 0x30)
        assert_eq!(
            resp.data[0], 0x30,
            "Certificate should start with ASN.1 SEQUENCE tag (0x30)"
        );

        let endorsement_cert_der = &resp.data[..cert_len];
        let endorsement_cert = X509::from_der(endorsement_cert_der)
            .expect("Failed to parse endorsement certificate as DER");

        // Verify that the certificate from MC_DPE_SIGNER_CONTEXT_CERT is the signing issuer of the OCP LOCK endorsement certificate
        assert!(
            endorsement_cert
                .verify(&dpe_pubkey)
                .expect("Failed to verify endorsement cert against DPE signer cert public key"),
            "DPE signer context certificate should be the valid signing issuer of the OCP LOCK endorsement certificate"
        );

        // Verify the issuer name is what we expected ("DPE Leaf")
        let issuer_name = endorsement_cert.issuer_name();
        let issuer_entry = issuer_name
            .entries()
            .next()
            .expect("No entries in issuer name");
        assert_eq!(
            issuer_entry.data().as_slice(),
            b"DPE Leaf",
            "Issuer name should match what we requested"
        );

        // Verify the subject name is what we expected
        let subject_name = endorsement_cert.subject_name();
        let entry = subject_name
            .entries()
            .next()
            .expect("No entries in subject name");
        assert_eq!(
            entry.data().as_slice(),
            b"Caliptra MCU OCP LOCK Endorsement",
            "Subject name should match what we requested"
        );

        // 3. Verify HPKE Identifiers Extension is present and correct (using x509_parser)
        let mut parser = X509CertificateParser::new().with_deep_parse_extensions(true);
        let parsed_cert = match parser.parse(endorsement_cert_der) {
            Ok((_, parsed_cert)) => parsed_cert,
            Err(e) => panic!("x509 parsing failed: {:?}", e),
        };

        // Verify the serial number is derived from the endorsed HPKE public key
        let serial_number = expected_endorsement_serial(&parsed_cert, 0);
        assert_eq!(
            parsed_cert.tbs_certificate.raw_serial(),
            &serial_number[..],
            "Certificate serial number should be derived from the HPKE public key"
        );
        // All certificates have the same issuer, so RFC 5280 requires distinct serial numbers
        assert!(
            serial_numbers.insert(serial_number),
            "Certificates of the same issuer must have distinct serial numbers"
        );

        // Verify Basic Constraints (critical, not a CA)
        let basic_constraints = parsed_cert
            .basic_constraints()
            .expect("Failed to parse basic constraints")
            .expect("Basic constraints extension missing");
        assert!(
            basic_constraints.critical,
            "Basic constraints should be critical"
        );
        assert!(
            !basic_constraints.value.ca,
            "Certificate should not be a CA"
        );

        // Verify Key Usage (critical, key encipherment only)
        let key_usage = parsed_cert
            .key_usage()
            .expect("Failed to parse key usage")
            .expect("Key usage extension missing");
        assert!(key_usage.critical, "Key usage should be critical");
        assert!(
            key_usage.value.key_encipherment(),
            "Key usage should allow key encipherment"
        );
        assert!(
            !key_usage.value.key_cert_sign(),
            "Key usage should not allow key cert sign"
        );
        assert!(
            !key_usage.value.digital_signature(),
            "Key usage should not allow digital signature"
        );

        let hpke_oid = x509_parser::oid_registry::asn1_rs::oid!(2.23.133 .21 .1 .1);
        let hpke_ext = parsed_cert
            .tbs_certificate
            .extensions()
            .iter()
            .find(|e| e.oid == hpke_oid)
            .expect("HPKE Identifiers extension not found in certificate!");

        // Verify HPKE Identifiers Extension is NOT critical
        assert!(
            !hpke_ext.critical,
            "HPKE Identifiers extension should not be critical"
        );

        let (_, seq) =
            parse_ber_sequence(hpke_ext.value).expect("Failed to parse HPKE identifiers sequence");

        let items = seq
            .content
            .as_sequence()
            .expect("HPKE Identifiers extension is not a sequence");

        assert_eq!(
            items.len(),
            3,
            "HPKE Identifiers sequence must have exactly 3 items"
        );

        let kem_id = items[0]
            .as_u32()
            .expect("Failed to parse KEM ID as integer");
        let kdf_id = items[1]
            .as_u32()
            .expect("Failed to parse KDF ID as integer");
        let aead_id = items[2]
            .as_u32()
            .expect("Failed to parse AEAD ID as integer");

        let expected_kem_id = match handle.hpke_algorithm {
            caliptra_api::mailbox::HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => 17,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => 66,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => 81,
            _ => panic!("Unknown HPKE algorithm"),
        };

        assert_eq!(kem_id, expected_kem_id, "KEM ID mismatch");
        assert_eq!(kdf_id, 2, "KDF ID mismatch (expected 2 for HKDF-SHA384)");
        assert_eq!(aead_id, 2, "AEAD ID mismatch (expected 2 for AES-256-GCM)");

        // Verify SPKI Algorithm OID
        let expected_spki_oid = match handle.hpke_algorithm {
            caliptra_api::mailbox::HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => {
                x509_parser::oid_registry::asn1_rs::oid!(1.2.840.10045.2.1)
            }
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => {
                x509_parser::oid_registry::asn1_rs::oid!(2.16.840.1.101.3.4.4.3)
            }
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => {
                x509_parser::oid_registry::asn1_rs::oid!(1.3.6.1.5.5.7.6.63)
            }
            _ => panic!("Unknown HPKE algorithm"),
        };

        assert_eq!(
            parsed_cert.tbs_certificate.public_key().algorithm.algorithm,
            expected_spki_oid,
            "SPKI Algorithm OID mismatch"
        );

        let expected_key_len = match handle.hpke_algorithm {
            caliptra_api::mailbox::HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => 97,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => 1568,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => 1665,
            _ => panic!("Unknown HPKE algorithm"),
        };
        assert_eq!(
            parsed_cert
                .tbs_certificate
                .public_key()
                .subject_public_key
                .data
                .len(),
            expected_key_len,
            "Public key length mismatch"
        );
    }

    Ok(())
}

#[test]
fn test_get_ocp_lock_endorsement_cert_mldsa_cmd() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let mut hw = start_runtime_hw_model(TestParams {
        feature: Some("test-ocp-lock"),
        rom_feature: Some("ocp-lock"),
        ocp_lock_en: true,
        ..Default::default()
    });

    hw.step_until(|hw| {
        hw.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_MAILBOX_READY)
    });

    // 1. Fetch DPE Signer Context Certificate via MC_DPE_SIGNER_CONTEXT_CERT (ML-DSA-87)
    let dpe_req = DpeSignerContextCertReq {
        algorithm: EndorsementAlgorithm::MLDSA_87,
        ..Default::default()
    };
    let dpe_resp = hw.mailbox_execute_req(dpe_req)?;
    let dpe_cert_len = dpe_resp.hdr.data_len as usize;
    assert!(
        dpe_cert_len > 0,
        "DPE Signer Context Certificate length should be greater than 0"
    );
    let dpe_cert_der = &dpe_resp.cert_data[..dpe_cert_len];
    assert_eq!(
        dpe_cert_der[0], 0x30,
        "DPE Signer Context Certificate should start with ASN.1 SEQUENCE tag 0x30"
    );

    let mut dpe_parser = X509CertificateParser::new().with_deep_parse_extensions(true);
    let (_, parsed_dpe_cert) = dpe_parser
        .parse(dpe_cert_der)
        .expect("Failed to parse ML-DSA DPE signer context certificate");
    let dpe_mldsa_pubkey_bytes = &parsed_dpe_cert
        .tbs_certificate
        .public_key()
        .subject_public_key
        .data;
    assert_eq!(
        dpe_mldsa_pubkey_bytes.len(),
        2592,
        "ML-DSA-87 public key must be 2592 bytes"
    );
    let dpe_mldsa_pubkey_arr: [u8; 2592] = dpe_mldsa_pubkey_bytes
        .as_ref()
        .try_into()
        .expect("Invalid ML-DSA-87 public key size");
    let mldsa_verifying_key = fips204::ml_dsa_87::PublicKey::try_from_bytes(dpe_mldsa_pubkey_arr)
        .expect("Failed to construct ML-DSA-87 PublicKey");

    let enum_cmd = caliptra_mcu_mbox_common::messages::OcpLockEnumerateHpkeHandlesReq::default();
    let enum_resp = hw.mailbox_execute_req(enum_cmd)?;

    let handles = &enum_resp.hpke_handles[..enum_resp.hpke_handle_count as usize];
    assert_eq!(handles.len(), 3, "Expected 3 HPKE handles");

    let mut serial_numbers = HashSet::new();
    for handle in handles {
        // 2. Get OCP LOCK Endorsement Certificate (ML-DSA-87) from MCU Mailbox
        let mldsa_cmd = caliptra_mcu_mbox_common::messages::GetOcpLockEndorsementCertReq {
            hpke_handle: handle.clone(),
            algorithm: EndorsementAlgorithm::MLDSA_87,
            ..Default::default()
        };

        let mldsa_resp = hw.mailbox_execute_req(mldsa_cmd)?;

        let mldsa_cert_len = mldsa_resp.hdr.data_len as usize;
        assert!(
            mldsa_cert_len > 0,
            "ML-DSA Certificate length should be greater than 0"
        );
        assert!(
            mldsa_cert_len <= caliptra_mcu_mbox_common::messages::MAX_ENDORSEMENT_CERT_SIZE,
            "ML-DSA Certificate length should be within limits"
        );

        // Verify it looks like a DER certificate (starts with 0x30)
        assert_eq!(
            mldsa_resp.data[0], 0x30,
            "ML-DSA Certificate should start with ASN.1 SEQUENCE tag (0x30)"
        );

        let mldsa_cert_der = &mldsa_resp.data[..mldsa_cert_len];
        let mldsa_endorsement_cert = X509::from_der(mldsa_cert_der)
            .expect("Failed to parse ML-DSA endorsement certificate as DER");

        // Verify the issuer name is what we expected ("DPE Leaf")
        let mldsa_issuer_name = mldsa_endorsement_cert.issuer_name();
        let mldsa_issuer_entry = mldsa_issuer_name
            .entries()
            .next()
            .expect("No entries in ML-DSA issuer name");
        assert_eq!(
            mldsa_issuer_entry.data().as_slice(),
            b"DPE Leaf",
            "ML-DSA Issuer name should match what we requested"
        );

        // Verify the subject name is what we expected
        let mldsa_subject_name = mldsa_endorsement_cert.subject_name();
        let mldsa_subj_entry = mldsa_subject_name
            .entries()
            .next()
            .expect("No entries in ML-DSA subject name");
        assert_eq!(
            mldsa_subj_entry.data().as_slice(),
            b"Caliptra MCU OCP LOCK Endorsement",
            "ML-DSA Subject name should match what we requested"
        );

        // Verify ML-DSA certificate structure with x509_parser
        let mut mldsa_parser = X509CertificateParser::new().with_deep_parse_extensions(true);
        let parsed_mldsa_cert = match mldsa_parser.parse(mldsa_cert_der) {
            Ok((_, parsed_cert)) => parsed_cert,
            Err(e) => panic!("ML-DSA x509 parsing failed: {:?}", e),
        };

        // Verify that the ML-DSA endorsement certificate is signed by the ML-DSA DPE signer context
        let tbs_digest: [u8; 48] =
            Sha384::digest(parsed_mldsa_cert.tbs_certificate.as_ref()).into();
        let mldsa_sig: [u8; 4627] = parsed_mldsa_cert
            .signature_value
            .data
            .as_ref()
            .try_into()
            .expect("ML-DSA-87 signature length mismatch");
        assert!(
            mldsa_verifying_key.verify(&tbs_digest, &mldsa_sig, &[]),
            "ML-DSA DPE signer context certificate should be the valid signing issuer of the OCP LOCK endorsement certificate"
        );

        // Verify the serial number is derived from the endorsed HPKE public key
        let serial_number = expected_endorsement_serial(&parsed_mldsa_cert, 20);
        assert_eq!(
            parsed_mldsa_cert.tbs_certificate.raw_serial(),
            &serial_number[..],
            "ML-DSA Certificate serial number should be derived from the HPKE public key"
        );
        // All certificates have the same issuer, so RFC 5280 requires distinct serial numbers
        assert!(
            serial_numbers.insert(serial_number),
            "ML-DSA Certificates of the same issuer must have distinct serial numbers"
        );

        // Verify Basic Constraints (critical, not a CA)
        let mldsa_bc = parsed_mldsa_cert
            .basic_constraints()
            .expect("Failed to parse ML-DSA basic constraints")
            .expect("ML-DSA Basic constraints extension missing");
        assert!(
            mldsa_bc.critical,
            "ML-DSA Basic constraints should be critical"
        );
        assert!(!mldsa_bc.value.ca, "ML-DSA Certificate should not be a CA");

        // Verify Key Usage (critical, key encipherment only)
        let mldsa_ku = parsed_mldsa_cert
            .key_usage()
            .expect("Failed to parse ML-DSA key usage")
            .expect("ML-DSA Key usage extension missing");
        assert!(mldsa_ku.critical, "ML-DSA Key usage should be critical");
        assert!(
            mldsa_ku.value.key_encipherment(),
            "ML-DSA Key usage should allow key encipherment"
        );
        assert!(
            !mldsa_ku.value.key_cert_sign(),
            "ML-DSA Key usage should not allow key cert sign"
        );
        assert!(
            !mldsa_ku.value.digital_signature(),
            "ML-DSA Key usage should not allow digital signature"
        );

        // Verify Signature Algorithm OID is ML-DSA-87 (2.16.840.1.101.3.4.3.19)
        let mldsa_sig_oid = x509_parser::oid_registry::asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .3 .19);
        assert_eq!(
            parsed_mldsa_cert.signature_algorithm.algorithm, mldsa_sig_oid,
            "ML-DSA-87 signature algorithm OID mismatch"
        );

        // Verify ML-DSA-87 signature length is exactly 4627 bytes (NIST FIPS 204)
        assert_eq!(
            parsed_mldsa_cert.signature_value.data.len(),
            4627,
            "ML-DSA-87 signature value length mismatch"
        );

        // Verify HPKE Identifiers extension is present and correct
        let hpke_oid = x509_parser::oid_registry::asn1_rs::oid!(2.23.133 .21 .1 .1);
        let mldsa_hpke_ext = parsed_mldsa_cert
            .tbs_certificate
            .extensions()
            .iter()
            .find(|e| e.oid == hpke_oid)
            .expect("HPKE Identifiers extension not found in ML-DSA certificate!");
        assert!(
            !mldsa_hpke_ext.critical,
            "HPKE Identifiers extension should not be critical on ML-DSA cert"
        );

        let (_, mldsa_seq) = parse_ber_sequence(mldsa_hpke_ext.value)
            .expect("Failed to parse ML-DSA HPKE identifiers sequence");
        let mldsa_items = mldsa_seq
            .content
            .as_sequence()
            .expect("ML-DSA HPKE Identifiers extension is not a sequence");
        assert_eq!(
            mldsa_items.len(),
            3,
            "ML-DSA HPKE Identifiers sequence must have exactly 3 items"
        );
        let expected_kem_id: u32 = match handle.hpke_algorithm {
            caliptra_api::mailbox::HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => 0x0011,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => 0x0042,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => 0x0051,
            _ => panic!("Unknown HPKE algorithm"),
        };
        assert_eq!(
            mldsa_items[0].as_u32().unwrap(),
            expected_kem_id,
            "ML-DSA KEM ID mismatch"
        );
        assert_eq!(
            mldsa_items[1].as_u32().unwrap(),
            2,
            "ML-DSA KDF ID mismatch"
        );
        assert_eq!(
            mldsa_items[2].as_u32().unwrap(),
            2,
            "ML-DSA AEAD ID mismatch"
        );

        // Verify SPKI Algorithm OID
        let expected_spki_oid = match handle.hpke_algorithm {
            caliptra_api::mailbox::HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => {
                x509_parser::oid_registry::asn1_rs::oid!(1.2.840 .10045 .2 .1)
            }
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => {
                x509_parser::oid_registry::asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .4 .3)
            }
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => {
                x509_parser::oid_registry::asn1_rs::oid!(1.3.6 .1 .5 .5 .7 .6 .63)
            }
            _ => panic!("Unknown HPKE algorithm"),
        };
        assert_eq!(
            parsed_mldsa_cert
                .tbs_certificate
                .public_key()
                .algorithm
                .algorithm,
            expected_spki_oid,
            "ML-DSA SPKI Algorithm OID mismatch"
        );
        let expected_key_len = match handle.hpke_algorithm {
            caliptra_api::mailbox::HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => 97,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => 1568,
            caliptra_api::mailbox::HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => 1665,
            _ => panic!("Unknown HPKE algorithm"),
        };
        assert_eq!(
            parsed_mldsa_cert
                .tbs_certificate
                .public_key()
                .subject_public_key
                .data
                .len(),
            expected_key_len,
            "ML-DSA Public key length mismatch"
        );
    }

    Ok(())
}
