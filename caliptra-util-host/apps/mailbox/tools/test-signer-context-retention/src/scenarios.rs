// Licensed under the Apache-2.0 license

use anyhow::{ensure, Context, Result};
use caliptra_api::mailbox::CommandId;
use caliptra_mcu_mbox_common::messages::{
    calc_checksum, CommandId as McuCommandId, DpeSignerContextCertReq, DpeSignerContextSignReq,
    EndorsementAlgorithm, GetDpeCertChainReq, GetOcpLockEpochKeyReportReq, MailboxRespHeader,
    MailboxRespHeaderVarSize, McuMailboxReq, SekState, MAX_RESP_DATA_SIZE,
};
use sha2::{Digest, Sha384};
use std::mem::size_of;
use x509_parser::certificate::X509Certificate;
use zerocopy::{FromBytes, IntoBytes};

pub(crate) trait SignerContextRequester {
    /// Start a fresh boot and return the PL0 and PL1 AXI user IDs.
    fn boot(&mut self, ekp: bool) -> Result<(Vec<u32>, Vec<u32>)>;
    fn mailbox_execute(&mut self, cmd: u32, data: &[u8]) -> Result<Option<Vec<u8>>>;
    fn caliptra_mailbox_execute(&mut self, cmd: u32, data: &[u8]) -> Result<Option<Vec<u8>>>;
    fn set_mcu_mbox_axi_user(&mut self, user: u32) -> Result<()>;
}

pub(crate) fn run_suite<T: SignerContextRequester>(hw: &mut T, mailbox_only: bool) -> Result<()> {
    type Scenario<T> = (&'static str, fn(&mut T) -> Result<()>);
    let scenarios: [Scenario<T>; 11] = [
        ("A1 ECC trust chain", a1_ecc_chain),
        ("A1 ML-DSA trust chain", a1_mldsa_chain),
        ("A2 multiple objects", sign_multiple_objects),
        ("A3 input limits", sign_rejects_invalid_inputs),
        ("A4 malformed frames", malformed_frames),
        ("A5 targets", targets),
        ("A6 access control", access_control),
        ("A7 missing state", sign_requires_export),
        (
            "A8 cross-algorithm replacement",
            cross_algorithm_replacement,
        ),
        ("A9 same-state re-export", same_state_reexport),
        ("A10 EKP re-export", ekp_reexport),
    ];
    let count = if mailbox_only { 10 } else { scenarios.len() };
    for (label, run) in scenarios.into_iter().take(count) {
        println!("[test-signer-context-retention] Running {label}");
        run(hw).with_context(|| format!("{label} failed"))?;
        println!("[test-signer-context-retention] PASS {label}");
    }
    Ok(())
}

fn ekp_reexport(hw: &mut impl SignerContextRequester) -> Result<()> {
    for algorithm in SIGNER_ALGORITHMS {
        hw.boot(true)?;
        for nonce in [[0xa0; 32], [0xa1; 32]] {
            let cert = export_signer(hw, algorithm, 0)?;
            let report = execute_var_mcu_req(
                hw,
                McuMailboxReq::GetOcpLockEpochKeyReport(GetOcpLockEpochKeyReportReq {
                    nonce,
                    sek_state: SekState::Programmed as u16,
                    algorithm,
                    ..Default::default()
                }),
            )?;
            verify_ekp_report(&report, &nonce, algorithm, &cert)?;
        }
    }
    Ok(())
}

fn verify_ekp_report(
    report: &[u8],
    nonce: &[u8; 32],
    algorithm: EndorsementAlgorithm,
    cert: &[u8],
) -> Result<()> {
    let mut envelope = minicbor::Decoder::new(report);
    ensure!(envelope.tag()?.as_u64() == 18, "expected COSE_Sign1 tag");
    ensure!(envelope.array()? == Some(4), "invalid COSE_Sign1 envelope");
    let protected = envelope.bytes()?;
    ensure!(protected == [0xa0], "unexpected protected header");
    ensure!(envelope.map()? == Some(0), "unexpected unprotected headers");
    let payload = envelope.bytes()?;
    let signature = envelope.bytes()?;
    ensure!(envelope.position() == report.len(), "trailing COSE data");

    let mut tbs = Vec::new();
    minicbor::Encoder::new(&mut tbs)
        .array(4)?
        .str("Signature1")?
        .bytes(protected)?
        .bytes(&[])?
        .bytes(payload)?;
    verify_signer_signature(algorithm, cert, &Sha384::digest(&tbs), signature)?;

    let mut claims = minicbor::Decoder::new(payload);
    ensure!(claims.map()? == Some(9), "invalid EKP claim count");
    let mut seen = [false; 9];
    for _ in 0..seen.len() {
        let key = usize::from(claims.u8()?);
        ensure!(key < seen.len() && !seen[key], "invalid EKP claim {key}");
        seen[key] = true;
        let valid = match key {
            0 => claims.str()? == "TCG EKP Feature Set Evidence",
            1 => claims.str()? == "1.00",
            2 => claims.bytes()? == nonce,
            3 => !claims.bool()?,
            4 => claims.u16()? == 8,
            5 => claims.u16()? == 6,
            6 | 7 => claims.u16()? == 1,
            8 => {
                ensure!(claims.array()? == Some(8), "invalid HEK state list length");
                for expected in [5, 1, 0, 5, 1, 0, 0, 1] {
                    ensure!(claims.u16()? == expected, "unexpected HEK slot state");
                }
                true
            }
            _ => unreachable!(),
        };
        ensure!(valid, "unexpected value for EKP claim {key}");
    }
    ensure!(claims.position() == payload.len(), "trailing EKP data");
    Ok(())
}

fn assert_response_checksum(response: &[u8]) {
    assert!(response.len() >= size_of::<u32>());
    assert_eq!(
        u32::from_le_bytes(response[..size_of::<u32>()].try_into().unwrap()),
        calc_checksum(0, &response[size_of::<u32>()..])
    );
}

fn raw_request(cmd: u32, payload: &[u8]) -> Vec<u8> {
    let mut request = calc_checksum(cmd, payload).to_le_bytes().to_vec();
    request.extend_from_slice(payload);
    request
}

fn execute_raw_mcu_req(
    hw: &mut impl SignerContextRequester,
    mut request: McuMailboxReq,
) -> Result<Vec<u8>> {
    request
        .populate_chksum()
        .expect("failed to populate checksum");
    let cmd = request.cmd_code().0;
    Ok(hw
        .mailbox_execute(cmd, request.as_bytes().expect("failed to encode request"))?
        .expect("command returned no response"))
}

fn execute_var_mcu_req(
    hw: &mut impl SignerContextRequester,
    request: McuMailboxReq,
) -> Result<Vec<u8>> {
    let response = execute_raw_mcu_req(hw, request)?;
    Ok(var_mcu_response_body(&response).to_vec())
}

fn var_mcu_response_body(response: &[u8]) -> &[u8] {
    assert_response_checksum(response);
    let (header, body) =
        MailboxRespHeaderVarSize::ref_from_prefix(response).expect("invalid response header");
    assert_eq!(
        header.hdr.fips_status,
        MailboxRespHeader::FIPS_STATUS_APPROVED
    );
    assert_eq!(
        response.len(),
        size_of::<MailboxRespHeaderVarSize>() + header.data_len as usize
    );
    body
}

fn assert_mcu_req_fails(hw: &mut impl SignerContextRequester, mut request: McuMailboxReq) {
    request
        .populate_chksum()
        .expect("failed to populate checksum");
    assert_mailbox_cmd_failed(hw.mailbox_execute(
        request.cmd_code().0,
        request.as_bytes().expect("failed to encode request"),
    ));
}

fn assert_mailbox_cmd_failed<T>(result: Result<T>) {
    let error = match result {
        Ok(_) => panic!("mailbox command unexpectedly succeeded"),
        Err(error) => error,
    };
    let message = error.to_string();
    assert!(
        message.contains("firmware error"),
        "expected mailbox command failure, got {error:#}"
    );
}

const SIGNER_ALGORITHMS: [EndorsementAlgorithm; 2] = [
    EndorsementAlgorithm::ECDSA_384,
    EndorsementAlgorithm::MLDSA_87,
];

fn a1_ecc_chain(hw: &mut impl SignerContextRequester) -> Result<()> {
    hw.boot(false)?;
    let chain_der = chain_ecc(hw)?;
    let chain_certs = parse_ecc_chain(&chain_der)?;
    let cert_der = export_signer(hw, EndorsementAlgorithm::ECDSA_384, 0)?;
    let cert = parse_cert(&cert_der)?;

    assert!(
        !cert.raw_serial().is_empty(),
        "Serial number should not be empty"
    );

    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .expect("DPE leaf certificate must have a Common Name entry in Subject");
    let subject_cn_str = subject_cn.as_str()?;
    assert_eq!(subject_cn_str, "DPE Exported CDI");

    verify_ecc_leaf_issuer(&cert, &chain_certs)?;
    let mut links = 0;
    for child in &chain_certs {
        if let Some(parent) = chain_certs
            .iter()
            .find(|parent| !std::ptr::eq(child, *parent) && child.issuer() == parent.subject())
        {
            child
                .verify_signature(Some(parent.public_key()))
                .context("invalid ECC chain signature")?;
            links += 1;
        }
    }
    assert_eq!(links + 1, chain_certs.len(), "disconnected ECC chain");

    for request in [
        McuMailboxReq::GetDpeCertChain(GetDpeCertChainReq {
            offset: 0,
            size: MAX_RESP_DATA_SIZE as u32 + 1,
            ..Default::default()
        }),
        McuMailboxReq::GetDpeCertChain(GetDpeCertChainReq {
            offset: u32::MAX,
            size: 1,
            ..Default::default()
        }),
    ] {
        assert_mcu_req_fails(hw, request);
    }

    Ok(())
}

fn export_signer(
    hw: &mut impl SignerContextRequester,
    algorithm: EndorsementAlgorithm,
    target_fw_id: u32,
) -> Result<Vec<u8>> {
    execute_var_mcu_req(
        hw,
        McuMailboxReq::DpeSignerContextCert(DpeSignerContextCertReq {
            algorithm,
            target_fw_id,
            ..Default::default()
        }),
    )
}

fn sign_req(
    algorithm: EndorsementAlgorithm,
    target_fw_id: u32,
    data: &[u8],
) -> DpeSignerContextSignReq {
    let mut req = DpeSignerContextSignReq {
        target_fw_id,
        algorithm,
        data_len: u32::try_from(data.len()).expect("SIGN payload length exceeds u32"),
        ..Default::default()
    };
    assert!(
        data.len() <= req.data.len(),
        "SIGN payload exceeds request buffer"
    );
    req.data[..data.len()].copy_from_slice(data);
    req
}

fn verify_ecdsa(cert_der: &[u8], digest: &[u8], signature: &[u8]) -> Result<()> {
    use p384::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};

    ensure!(digest.len() == 48, "ECDSA digest must be SHA-384");
    ensure!(
        signature.len() == 96,
        "ECDSA P-384 signature must be 96 bytes"
    );
    let cert = parse_cert(cert_der)?;
    let public_key = VerifyingKey::from_sec1_bytes(&cert.public_key().subject_public_key.data)?;
    public_key
        .verify_prehash(digest, &Signature::from_slice(signature)?)
        .context("ECDSA signature did not verify against exported-CDI certificate")?;
    Ok(())
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|error| anyhow::anyhow!("invalid certificate DER: {error}"))?;
    ensure!(rest.is_empty(), "trailing certificate data");
    Ok(cert)
}

fn parse_ecc_chain(mut der: &[u8]) -> Result<Vec<X509Certificate<'_>>> {
    let mut certs = Vec::new();
    while !der.is_empty() {
        let (rest, cert) = x509_parser::parse_x509_certificate(der)
            .map_err(|error| anyhow::anyhow!("invalid certificate chain DER: {error}"))?;
        certs.push(cert);
        der = rest;
    }
    Ok(certs)
}

fn verify_ecc_leaf_issuer(cert: &X509Certificate<'_>, chain: &[X509Certificate<'_>]) -> Result<()> {
    const RT_ALIAS_CN: &str = "Caliptra 2.1 Ecc384 Rt Alias";
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .context("DPE leaf certificate is missing an issuer Common Name")?;
    ensure!(
        issuer_cn.as_str()? == RT_ALIAS_CN,
        "unexpected ECC leaf issuer"
    );
    let issuer = chain
        .iter()
        .find(|candidate| {
            candidate
                .subject()
                .iter_common_name()
                .last()
                .and_then(|cn| cn.as_str().ok())
                == Some(RT_ALIAS_CN)
        })
        .context("runtime alias certificate missing from DPE certificate chain")?;
    cert.verify_signature(Some(issuer.public_key()))
        .context("invalid ECC leaf signature")
}

fn verify_mldsa(cert_der: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    use fips204::traits::{SerDes, Verifier as MldsaVerifier};

    let (remaining, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|error| anyhow::anyhow!("invalid ML-DSA certificate DER: {error}"))?;
    ensure!(remaining.is_empty(), "trailing ML-DSA certificate data");
    let public_key_bytes: [u8; fips204::ml_dsa_87::PK_LEN] = cert
        .tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected ML-DSA-87 public key length"))?;
    let public_key = fips204::ml_dsa_87::PublicKey::try_from_bytes(public_key_bytes)
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA-87 public key in certificate"))?;
    let signature: [u8; fips204::ml_dsa_87::SIG_LEN] = signature
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected ML-DSA-87 signature length"))?;
    ensure!(
        public_key.verify(message, &signature, &[]),
        "ML-DSA-87 signature did not verify against exported-CDI certificate"
    );
    Ok(())
}

fn assert_signer_intact(
    hw: &mut impl SignerContextRequester,
    algorithm: EndorsementAlgorithm,
    cert_der: &[u8],
    message: &[u8],
) -> Result<()> {
    sign_and_verify(
        hw,
        algorithm,
        0,
        &signer_input(algorithm, message),
        cert_der,
    )
}

fn signer_input(algorithm: EndorsementAlgorithm, message: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha384};

    match algorithm {
        EndorsementAlgorithm::ECDSA_384 => Sha384::digest(message).to_vec(),
        EndorsementAlgorithm::MLDSA_87 => message.to_vec(),
        _ => unreachable!("unsupported test signing algorithm"),
    }
}

fn chain_ecc(hw: &mut impl SignerContextRequester) -> Result<Vec<u8>> {
    let mut chain_der = Vec::new();
    let mut offset = 0u32;
    loop {
        let chunk = execute_var_mcu_req(
            hw,
            McuMailboxReq::GetDpeCertChain(GetDpeCertChainReq {
                offset,
                size: 1024,
                ..Default::default()
            }),
        )?;
        ensure!(chunk.len() <= 1024, "oversized DPE certificate-chain chunk");
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u32;
        let is_last_chunk = chunk.len() < 1024;
        chain_der.extend_from_slice(&chunk);
        if is_last_chunk {
            break;
        }
    }
    ensure!(!chain_der.is_empty(), "DPE certificate chain is empty");
    ensure!(chain_der[0] == 0x30, "DPE certificate chain is not DER");

    Ok(chain_der)
}

fn sign_and_verify(
    hw: &mut impl SignerContextRequester,
    algorithm: EndorsementAlgorithm,
    target_fw_id: u32,
    data: &[u8],
    cert_der: &[u8],
) -> Result<()> {
    let signature = execute_var_mcu_req(
        hw,
        McuMailboxReq::DpeSignerContextSign(sign_req(algorithm, target_fw_id, data)),
    )?;
    verify_signer_signature(algorithm, cert_der, data, &signature)
}

fn verify_signer_signature(
    algorithm: EndorsementAlgorithm,
    cert_der: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<()> {
    match algorithm {
        EndorsementAlgorithm::ECDSA_384 => verify_ecdsa(cert_der, data, signature),
        EndorsementAlgorithm::MLDSA_87 => verify_mldsa(cert_der, data, signature),
        _ => anyhow::bail!("unsupported exported-CDI signing algorithm"),
    }
}

fn a1_mldsa_chain(hw: &mut impl SignerContextRequester) -> Result<()> {
    hw.boot(false)?;
    assert_mcu_req_fails(
        hw,
        McuMailboxReq::DpeSignerContextCert(DpeSignerContextCertReq {
            algorithm: EndorsementAlgorithm(u32::MAX),
            ..Default::default()
        }),
    );
    let cert_der = export_signer(hw, EndorsementAlgorithm::MLDSA_87, 0)?;
    let (remaining, cert) = x509_parser::parse_x509_certificate(&cert_der)
        .map_err(|error| anyhow::anyhow!("invalid ML-DSA certificate DER: {error}"))?;
    ensure!(remaining.is_empty(), "trailing ML-DSA certificate data");
    let mldsa87_oid = x509_parser::oid_registry::asn1_rs::oid!(2.16.840 .1 .101 .3 .4 .3 .19);
    assert_eq!(
        cert.tbs_certificate.subject_pki.algorithm.algorithm,
        mldsa87_oid
    );
    assert_eq!(cert.signature_algorithm.algorithm, mldsa87_oid);
    assert_signer_intact(
        hw,
        EndorsementAlgorithm::MLDSA_87,
        &cert_der,
        b"ML-DSA leaf signing check",
    )?;

    let rt = core_mldsa_cert(hw, CommandId::GET_RT_ALIAS_MLDSA87_CERT)?;
    let fmc = core_mldsa_cert(hw, CommandId::GET_FMC_ALIAS_MLDSA87_CERT)?;
    let ldev = core_mldsa_cert(hw, CommandId::GET_LDEV_MLDSA87_CERT)?;
    for (child, parent) in [(&cert_der, &rt), (&rt, &fmc), (&fmc, &ldev)] {
        let (_, child) = x509_parser::parse_x509_certificate(child)
            .map_err(|error| anyhow::anyhow!("invalid ML-DSA child certificate DER: {error}"))?;
        verify_mldsa(
            parent,
            child.tbs_certificate.as_ref(),
            &child.signature_value.data,
        )?;
    }
    Ok(())
}

fn core_mldsa_cert(hw: &mut impl SignerContextRequester, cmd: CommandId) -> Result<Vec<u8>> {
    let cmd = u32::from(cmd);
    let response = hw
        .caliptra_mailbox_execute(cmd, &raw_request(cmd, &[]))?
        .ok_or_else(|| anyhow::anyhow!("missing certificate response for {cmd:#010x}"))?;
    Ok(var_mcu_response_body(&response).to_vec())
}

fn sign_multiple_objects(hw: &mut impl SignerContextRequester) -> Result<()> {
    hw.boot(false)?;
    for algorithm in SIGNER_ALGORITHMS {
        let cert = export_signer(hw, algorithm, 0)?;
        let inputs = match algorithm {
            EndorsementAlgorithm::ECDSA_384 => [
                signer_input(algorithm, b"first distinct ECDSA test message"),
                signer_input(algorithm, b"second distinct ECDSA test message"),
                signer_input(algorithm, b"third distinct ECDSA test message"),
            ],
            EndorsementAlgorithm::MLDSA_87 => [vec![0x11; 1], vec![0x22; 512], vec![0x33; 1024]],
            _ => unreachable!(),
        };
        let mut signatures = Vec::new();
        for input in &inputs {
            let signature = execute_var_mcu_req(
                hw,
                McuMailboxReq::DpeSignerContextSign(sign_req(algorithm, 0, input)),
            )?;
            verify_signer_signature(algorithm, &cert, input, &signature)?;
            signatures.push(signature);
        }
        for (index, signature) in signatures.iter().enumerate() {
            let other = &inputs[(index + 1) % inputs.len()];
            assert!(verify_signer_signature(algorithm, &cert, other, signature).is_err());
        }
    }
    Ok(())
}

fn access_control(hw: &mut impl SignerContextRequester) -> Result<()> {
    for algorithm in SIGNER_ALGORITHMS {
        let (pl0_users, pl1_users) = hw.boot(false)?;
        hw.set_mcu_mbox_axi_user(pl0_users[0])?;
        let ecc_chain = if algorithm == EndorsementAlgorithm::ECDSA_384 {
            Some(chain_ecc(hw)?)
        } else {
            None
        };
        export_signer(hw, algorithm, 0)?;
        hw.set_mcu_mbox_axi_user(pl1_users[0])?;
        let cert_der = export_signer(hw, algorithm, 0)?;
        if let Some(chain_der) = &ecc_chain {
            verify_ecc_leaf_issuer(&parse_cert(&cert_der)?, &parse_ecc_chain(chain_der)?).context(
                "ECDSA certificate issued to PL1 did not verify against the runtime alias",
            )?;
        }
        let signing_input = signer_input(algorithm, b"exported-CDI PL0 access-control test");
        for &pl1_user in &pl1_users {
            hw.set_mcu_mbox_axi_user(pl1_user)?;
            assert_mcu_req_fails(
                hw,
                McuMailboxReq::DpeSignerContextSign(sign_req(algorithm, 0, &signing_input)),
            );
        }

        for &pl0_user in &pl0_users {
            hw.set_mcu_mbox_axi_user(pl0_user)?;
            sign_and_verify(hw, algorithm, 0, &signing_input, &cert_der)?;
        }
    }
    Ok(())
}

fn sign_requires_export(hw: &mut impl SignerContextRequester) -> Result<()> {
    for algorithm in SIGNER_ALGORITHMS {
        hw.boot(false)?;
        let signing_input = signer_input(algorithm, b"exported-CDI missing-state test");
        assert_mcu_req_fails(
            hw,
            McuMailboxReq::DpeSignerContextSign(sign_req(algorithm, 0, &signing_input)),
        );

        let cert_der = export_signer(hw, algorithm, 0)?;
        sign_and_verify(hw, algorithm, 0, &signing_input, &cert_der)?;
    }
    Ok(())
}

fn sign_rejects_invalid_inputs(hw: &mut impl SignerContextRequester) -> Result<()> {
    hw.boot(false)?;
    let cmd = McuCommandId::MC_DPE_SIGNER_CONTEXT_SIGN.0;
    for (algorithm, lengths, accepted) in [
        (
            EndorsementAlgorithm::ECDSA_384,
            &[0, 32, 47, 48, 49][..],
            &[48][..],
        ),
        (
            EndorsementAlgorithm::MLDSA_87,
            &[0, 1, 1024, 1025, 4096, 4097][..],
            &[1, 1024][..],
        ),
    ] {
        let cert = export_signer(hw, algorithm, 0)?;
        for &length in lengths {
            let data = vec![0x42; length];
            if accepted.contains(&length) {
                sign_and_verify(hw, algorithm, 0, &data, &cert)?;
            } else if length <= DpeSignerContextSignReq::MAX_DATA_SIZE {
                assert_mcu_req_fails(
                    hw,
                    McuMailboxReq::DpeSignerContextSign(sign_req(algorithm, 0, &data)),
                );
            } else {
                let mut payload = sign_req(algorithm, 0, &[]).as_bytes()[4..16].to_vec();
                payload[8..12].copy_from_slice(&(length as u32).to_le_bytes());
                payload.extend_from_slice(&data);
                assert_mailbox_cmd_failed(hw.mailbox_execute(cmd, &raw_request(cmd, &payload)));
            }
        }
        assert_mcu_req_fails(
            hw,
            McuMailboxReq::DpeSignerContextSign(sign_req(
                EndorsementAlgorithm(u32::MAX),
                0,
                &[0; 48],
            )),
        );
        assert_signer_intact(hw, algorithm, &cert, b"after rejected sizes")?;
    }
    Ok(())
}

fn malformed_frames(hw: &mut impl SignerContextRequester) -> Result<()> {
    hw.boot(false)?;
    let sign_cmd = McuCommandId::MC_DPE_SIGNER_CONTEXT_SIGN.0;
    let cert_cmd = McuCommandId::MC_DPE_SIGNER_CONTEXT_CERT.0;
    for algorithm in SIGNER_ALGORITHMS {
        let cert = export_signer(hw, algorithm, 0)?;
        let data = [0x42; 48];
        let mut req = sign_req(algorithm, 0, &data);
        req.data[data.len()..].fill(0xa5);
        let payload = &req.as_bytes()[4..];
        let header_len = DpeSignerContextSignReq::HEADER_SIZE - 4;
        for length in [header_len - 1, header_len + 20, header_len + data.len() + 1] {
            assert_mailbox_cmd_failed(
                hw.mailbox_execute(sign_cmd, &raw_request(sign_cmd, &payload[..length])),
            );
        }
        let cert_req = DpeSignerContextCertReq {
            algorithm,
            ..Default::default()
        };
        assert_mailbox_cmd_failed(hw.mailbox_execute(
            cert_cmd,
            &raw_request(
                cert_cmd,
                &cert_req.as_bytes()[4..size_of::<DpeSignerContextCertReq>() - 1],
            ),
        ));
        let response = hw
            .mailbox_execute(sign_cmd, &raw_request(sign_cmd, payload))?
            .expect("full-size SIGN returned no response");
        verify_signer_signature(algorithm, &cert, &data, var_mcu_response_body(&response))?;
    }
    Ok(())
}

fn targets(hw: &mut impl SignerContextRequester) -> Result<()> {
    const MCU_RT: u32 = 0x2;
    const UNKNOWN: u32 = 0xdead_beef;

    hw.boot(false)?;
    for algorithm in SIGNER_ALGORITHMS {
        let cert = export_signer(hw, algorithm, 0)?;
        let input = signer_input(algorithm, b"explicit MCU_RT target");
        sign_and_verify(hw, algorithm, MCU_RT, &input, &cert)?;
        assert_mcu_req_fails(
            hw,
            McuMailboxReq::DpeSignerContextSign(sign_req(algorithm, UNKNOWN, &input)),
        );
        assert_mcu_req_fails(
            hw,
            McuMailboxReq::DpeSignerContextCert(DpeSignerContextCertReq {
                target_fw_id: UNKNOWN,
                algorithm,
                ..Default::default()
            }),
        );
        assert_signer_intact(hw, algorithm, &cert, b"after unknown target rejection")?;
    }
    Ok(())
}

fn cross_algorithm_replacement(hw: &mut impl SignerContextRequester) -> Result<()> {
    for [first, second] in [
        SIGNER_ALGORITHMS,
        [SIGNER_ALGORITHMS[1], SIGNER_ALGORITHMS[0]],
    ] {
        hw.boot(false)?;
        let original = export_signer(hw, first, 0)?;
        assert_signer_intact(hw, first, &original, b"before cross-algorithm replacement")?;
        let replacement = export_signer(hw, second, 0)?;
        assert_signer_intact(
            hw,
            second,
            &replacement,
            b"after cross-algorithm replacement",
        )?;
        let input = signer_input(first, b"previous algorithm after replacement");
        let signature = execute_var_mcu_req(
            hw,
            McuMailboxReq::DpeSignerContextSign(sign_req(first, 0, &input)),
        )?;
        verify_signer_signature(first, &original, &input, &signature)?;
        assert_signer_intact(
            hw,
            second,
            &replacement,
            b"after previous-algorithm request",
        )?;
    }
    Ok(())
}

fn same_state_reexport(hw: &mut impl SignerContextRequester) -> Result<()> {
    hw.boot(false)?;
    for algorithm in SIGNER_ALGORITHMS {
        let original = export_signer(hw, algorithm, 0)?;
        let input = signer_input(algorithm, b"object signed before re-export");
        let signature = execute_var_mcu_req(
            hw,
            McuMailboxReq::DpeSignerContextSign(sign_req(algorithm, 0, &input)),
        )?;
        let replacement = export_signer(hw, algorithm, 0)?;
        assert_signer_intact(
            hw,
            algorithm,
            &replacement,
            b"object signed after re-export",
        )?;
        verify_signer_signature(algorithm, &original, &input, &signature)?;
    }
    Ok(())
}
