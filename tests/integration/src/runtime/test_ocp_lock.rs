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
use x509_parser::der_parser::ber::parse_ber_sequence;
use x509_parser::nom::Parser;
use x509_parser::prelude::X509CertificateParser;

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

/// An endorsement certificate has to name the certificate of its signing key the way X.509 path
/// building expects (RFC 5280 4.1.2.4 and 4.2.1.1): its Issuer is that certificate's Subject, byte
/// for byte, and its Authority Key Identifier that certificate's Subject Key Identifier.
fn assert_issued_by_dpe_signer(endorsement_cert: &X509, dpe_cert: &X509) {
    assert_eq!(
        endorsement_cert
            .issuer_name()
            .to_der()
            .expect("Failed to encode the endorsement certificate issuer name"),
        dpe_cert
            .subject_name()
            .to_der()
            .expect("Failed to encode the DPE signer context certificate subject name"),
        "Issuer of the endorsement certificate should be the Subject of the DPE signer context certificate"
    );
    let authority_key_id = endorsement_cert
        .authority_key_id()
        .expect("Endorsement certificate has no authority key identifier");
    let subject_key_id = dpe_cert
        .subject_key_id()
        .expect("DPE signer context certificate has no subject key identifier");
    assert_eq!(
        authority_key_id.as_slice(),
        subject_key_id.as_slice(),
        "Authority key identifier should be the subject key identifier of the DPE signer context certificate"
    );
    // OpenSSL's own check that `dpe_cert` could have issued `endorsement_cert`: names, key
    // identifiers and key usage.
    assert_eq!(
        dpe_cert.issued(endorsement_cert),
        openssl::x509::X509VerifyResult::OK,
        "OpenSSL should accept the DPE signer context certificate as the issuer"
    );
}

/// The DPE signer context certificate (`MC_DPE_SIGNER_CONTEXT_CERT`) for `algorithm`, which also
/// derives the exported CDI that signs the endorsement certificates.
fn dpe_signer_cert(hw: &mut impl McuHwModel, algorithm: EndorsementAlgorithm) -> Result<X509> {
    let resp = hw.mailbox_execute_req(DpeSignerContextCertReq {
        algorithm,
        ..Default::default()
    })?;
    Ok(X509::from_der(
        &resp.cert_data[..resp.hdr.data_len as usize],
    )?)
}

/// The OCP LOCK endorsement certificate of `handle` for `algorithm`, or the mailbox error.
fn endorsement_cert(
    hw: &mut impl McuHwModel,
    handle: &caliptra_mcu_mbox_common::messages::HpkeHandle,
    algorithm: EndorsementAlgorithm,
) -> Result<X509> {
    let resp = hw.mailbox_execute_req(
        caliptra_mcu_mbox_common::messages::GetOcpLockEndorsementCertReq {
            hpke_handle: handle.clone(),
            algorithm,
            ..Default::default()
        },
    )?;
    Ok(X509::from_der(&resp.data[..resp.hdr.data_len as usize])?)
}

/// The first HPKE handle of a freshly started emulator with OCP LOCK.
fn start_with_hpke_handle() -> (
    impl McuHwModel,
    caliptra_mcu_mbox_common::messages::HpkeHandle,
) {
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
    let enum_resp = hw
        .mailbox_execute_req(
            caliptra_mcu_mbox_common::messages::OcpLockEnumerateHpkeHandlesReq::default(),
        )
        .unwrap();
    assert!(enum_resp.hpke_handle_count > 0, "Expected HPKE handles");
    let handle = enum_resp.hpke_handles[0].clone();
    (hw, handle)
}

/// The signer derives the exported CDI itself when it has not been derived, so an endorsement
/// certificate does not need a prior `MC_DPE_SIGNER_CONTEXT_CERT`. It names the certificate that
/// call returns afterwards, because deriving the same CDI again gives the same key and name.
#[test]
fn test_get_ocp_lock_endorsement_cert_without_a_prior_dpe_signer_cert() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let (mut hw, handle) = start_with_hpke_handle();

    let cert = endorsement_cert(&mut hw, &handle, EndorsementAlgorithm::ECDSA_384)?;
    let dpe_cert = dpe_signer_cert(&mut hw, EndorsementAlgorithm::ECDSA_384)?;
    assert_issued_by_dpe_signer(&cert, &dpe_cert);
    Ok(())
}

/// The certificate that DPE emitted names the key of the algorithm it was derived for. When the
/// other algorithm is asked for, the signer derives the exported CDI again for it. The
/// certificates the host already holds stay valid issuers: the same CDI gives the same keys.
#[test]
fn test_get_ocp_lock_endorsement_cert_for_either_algorithm() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let (mut hw, handle) = start_with_hpke_handle();

    let ecdsa_dpe_cert = dpe_signer_cert(&mut hw, EndorsementAlgorithm::ECDSA_384)?;

    // The exported CDI was derived for ECDSA, the signer derives it for ML-DSA.
    let mldsa_cert = endorsement_cert(&mut hw, &handle, EndorsementAlgorithm::MLDSA_87)?;
    let mldsa_dpe_cert = dpe_signer_cert(&mut hw, EndorsementAlgorithm::MLDSA_87)?;
    assert_issued_by_dpe_signer(&mldsa_cert, &mldsa_dpe_cert);

    // And back: it names the ECDSA certificate that was returned before.
    let ecdsa_cert = endorsement_cert(&mut hw, &handle, EndorsementAlgorithm::ECDSA_384)?;
    assert_issued_by_dpe_signer(&ecdsa_cert, &ecdsa_dpe_cert);
    Ok(())
}

/// A second `MC_DPE_SIGNER_CONTEXT_CERT` revokes the exported CDI and derives it again. The
/// endorsement certificate names the certificate that call returned.
#[test]
fn test_get_ocp_lock_endorsement_cert_follows_a_repeated_dpe_signer_cert() -> Result<()> {
    let _lock = crate::test::TEST_LOCK.lock().unwrap();
    let (mut hw, handle) = start_with_hpke_handle();

    let _first = dpe_signer_cert(&mut hw, EndorsementAlgorithm::ECDSA_384)?;
    let second = dpe_signer_cert(&mut hw, EndorsementAlgorithm::ECDSA_384)?;
    let cert = endorsement_cert(&mut hw, &handle, EndorsementAlgorithm::ECDSA_384)?;
    assert_issued_by_dpe_signer(&cert, &second);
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

        // Verify the certificate names the DPE signer context certificate as its issuer
        assert_issued_by_dpe_signer(&endorsement_cert, &dpe_cert);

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

        // Verify Serial Number is the expected 20-byte constant [0x7F; 20]
        assert_eq!(
            parsed_cert.tbs_certificate.serial.to_bytes_be(),
            &[0x7F; 20],
            "Certificate serial number mismatch!"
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

        // DER (RFC 5280 Appendix B): the keyUsage named bit list omits its trailing zero bits, so
        // keyEncipherment alone is BIT STRING `03 02 05 20`, not `03 02 00 20`.
        let key_usage_ext = parsed_cert
            .tbs_certificate
            .extensions()
            .iter()
            .find(|e| e.oid == x509_parser::oid_registry::OID_X509_EXT_KEY_USAGE)
            .expect("Key usage extension missing");
        assert_eq!(
            key_usage_ext.value,
            &[0x03, 0x02, 0x05, 0x20],
            "Key usage extnValue should be the DER named bit list"
        );

        // RFC 5280 4.1.2.5: validity dates through 2049 are UTCTime (tag 0x17), 2050 or later
        // GeneralizedTime (tag 0x18). notBefore is 2023-01-01, notAfter 9999-12-31.
        let validity_der: &[u8] = &[
            0x30, 0x20, // SEQUENCE
            0x17, 0x0D, b'2', b'3', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0',
            b'Z', // notBefore UTCTime 230101000000Z
            0x18, 0x0F, b'9', b'9', b'9', b'9', b'1', b'2', b'3', b'1', b'2', b'3', b'5', b'9',
            b'5', b'9', b'Z', // notAfter GeneralizedTime 99991231235959Z
        ];
        assert!(
            parsed_cert
                .tbs_certificate
                .as_ref()
                .windows(validity_der.len())
                .any(|w| w == validity_der),
            "Validity should be a UTCTime notBefore and a GeneralizedTime notAfter"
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

    let dpe_cert = X509::from_der(dpe_cert_der)
        .expect("Failed to parse ML-DSA DPE signer context certificate as DER");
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

        // Verify the certificate names the ML-DSA DPE signer context certificate as its issuer
        assert_issued_by_dpe_signer(&mldsa_endorsement_cert, &dpe_cert);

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

        // Verify Serial Number is the expected 20-byte constant [0x7F; 20]
        assert_eq!(
            parsed_mldsa_cert.tbs_certificate.serial.to_bytes_be(),
            &[0x7F; 20],
            "ML-DSA Certificate serial number mismatch!"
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
