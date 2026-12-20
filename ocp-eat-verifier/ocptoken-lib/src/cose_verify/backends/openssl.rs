// Licensed under the Apache-2.0 license

use crate::cose_verify::{CoseSign1Error, CryptoBackend, SigningAlgorithm};
use crate::key_profile::{classify_key, ProfileKey};

use openssl::{bn::BigNum, ecdsa::EcdsaSig, hash::MessageDigest, sign::Verifier, x509::X509};

/// OpenSSL-based implementation of `CryptoBackend`.
///
/// ES384 and ESP384 require a P-384 signer and use SHA-384. ML-DSA-87
/// requires an ML-DSA-87 signer and uses no external digest.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenSslBackend;

impl CryptoBackend for OpenSslBackend {
    fn verify_signature(
        &self,
        algorithm: SigningAlgorithm,
        cert_der: &[u8],
        signature: &[u8],
        to_be_signed: &[u8],
    ) -> Result<(), CoseSign1Error> {
        let cert = X509::from_der(cert_der).map_err(|e| {
            CoseSign1Error::CertificateError(format!("Failed to parse X.509 certificate: {}", e))
        })?;

        let pubkey = cert.public_key().map_err(|e| {
            CoseSign1Error::CertificateError(format!("Failed to extract public key: {}", e))
        })?;

        let key = classify_key(&pubkey).map_err(CoseSign1Error::UnsupportedKey)?;
        let (verifier, der_signature) = match (algorithm, key) {
            (SigningAlgorithm::ES384 | SigningAlgorithm::ESP384, ProfileKey::P384) => (
                Verifier::new(MessageDigest::sha384(), &pubkey),
                Some(p384_signature_to_der(signature)?),
            ),
            (SigningAlgorithm::MLDSA87, ProfileKey::MlDsa87) => {
                (Verifier::new_without_digest(&pubkey), None)
            }
            (algorithm, key) => {
                return Err(CoseSign1Error::UnsupportedKey(format!(
                    "COSE algorithm {algorithm:?} does not match certificate key {key:?}"
                )));
            }
        };

        let valid = verifier
            .map_err(|e| CoseSign1Error::CryptoError(format!("Verifier init failed: {e}")))?
            .verify_oneshot(der_signature.as_deref().unwrap_or(signature), to_be_signed)
            .map_err(|e| CoseSign1Error::CryptoError(e.to_string()))?;

        if valid {
            Ok(())
        } else {
            Err(CoseSign1Error::SignatureVerification)
        }
    }
}

/// Convert a raw COSE P-384 r||s signature to the DER encoding OpenSSL expects.
fn p384_signature_to_der(signature: &[u8]) -> Result<Vec<u8>, CoseSign1Error> {
    const COORD_SIZE: usize = 48;
    if signature.len() != 2 * COORD_SIZE {
        return Err(CoseSign1Error::SignatureVerification);
    }

    let (r, s) = signature.split_at(COORD_SIZE);
    let r = BigNum::from_slice(r).map_err(|_| CoseSign1Error::SignatureVerification)?;
    let s = BigNum::from_slice(s).map_err(|_| CoseSign1Error::SignatureVerification)?;
    EcdsaSig::from_private_components(r, s)
        .and_then(|sig| sig.to_der())
        .map_err(|_| CoseSign1Error::SignatureVerification)
}
