// Licensed under the Apache-2.0 license

use crate::key_profile::classify_key;
use crate::ta_store::{TrustAnchorError, TrustAnchorStore};
use openssl::stack::Stack;
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::{X509StoreContext, X509StoreContextRef, X509};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

type CertificateDer = Zeroizing<Vec<u8>>;

/// Filesystem-backed Trust Anchor Store.
///
/// Loads root CA certificates and signing certificates from a directory
/// and uses OpenSSL for certificate chain validation.
///
/// # Directory layout
///
/// ```text
/// ta_store_path/
/// ├── roots/              # Root CA certificates (PEM or DER)
/// └── endorsement-certs/  # Endorsement certificates indexed by kid (PEM or DER)
/// ```
///
/// Configured roots are trust anchors, but every key in the validated path
/// must be P-384 or ML-DSA-87. Endorsement certificates are indexed by their
/// Subject Key Identifier (SKI) X.509 extension, which is used as the `kid`
/// for lookup.
pub struct FsTrustAnchorStore {
    /// Trusted root CA certificates in canonical DER form.
    roots: Vec<CertificateDer>,
    /// Endorsement certificate DER indexed by kid (Subject Key Identifier).
    endorsement_certs: HashMap<Vec<u8>, CertificateDer>,
}

impl FsTrustAnchorStore {
    /// Load a Trust Anchor Store from a directory.
    pub fn load(ta_store_path: &Path) -> Result<Self, TrustAnchorError> {
        let roots_dir = ta_store_path.join("roots");
        let signing_dir = ta_store_path.join("endorsement-certs");

        // Load root CAs
        let roots = if roots_dir.is_dir() {
            load_certs_from_dir(&roots_dir)?
        } else {
            return Err(TrustAnchorError::Load(format!(
                "Roots directory not found: {}",
                roots_dir.display()
            )));
        };

        if roots.is_empty() {
            return Err(TrustAnchorError::Load(
                "No root CA certificates found".into(),
            ));
        }

        // Load endorsement certs and index by kid (SKI)
        let endorsement_certs = if signing_dir.is_dir() {
            load_and_index_endorsement_certs(&signing_dir)?
        } else {
            HashMap::new()
        };

        Ok(Self {
            roots,
            endorsement_certs,
        })
    }

    /// Check if a certificate is one of the trusted root CAs by comparing
    /// the Subject Key Identifier, falling back to DER comparison.
    fn is_trusted_root(&self, cert: &X509) -> Result<bool, TrustAnchorError> {
        let candidate_ski = subject_key_identifier(cert)?;
        for root_der in &self.roots {
            let root = X509::from_der(root_der)?;
            let root_ski = subject_key_identifier(&root)?;
            if let (Some(c), Some(r)) = (&candidate_ski, &root_ski) {
                if c == r {
                    return Ok(true);
                }
            }
        }

        // Fallback: compare DER-encoded forms directly
        let candidate_der = Zeroizing::new(cert.to_der()?);
        for root_der in &self.roots {
            if root_der.as_slice() == candidate_der.as_slice() {
                return Ok(true);
            }
        }

        Ok(false)
    }
}

impl Drop for FsTrustAnchorStore {
    fn drop(&mut self) {
        for root in &mut self.roots {
            root.zeroize();
        }
        for (mut kid, mut cert) in self.endorsement_certs.drain() {
            kid.zeroize();
            cert.zeroize();
        }
    }
}

impl TrustAnchorStore for FsTrustAnchorStore {
    fn authenticate_by_kid(&self, kid: &[u8]) -> Result<Vec<u8>, TrustAnchorError> {
        let cert_der = self
            .endorsement_certs
            .get(kid)
            .ok_or_else(|| TrustAnchorError::UnknownKid(hex::encode(kid)))?;
        let cert = X509::from_der(cert_der)?;
        let store = build_x509_store(&self.roots)?;

        // Validate the endorsement cert against the trusted roots
        let empty_chain = Stack::new()?;
        if !verify_profiled_chain(&store, &cert, &empty_chain)? {
            return Err(TrustAnchorError::ChainValidation(format!(
                "Endorsement certificate (kid={}) does not chain to a trusted root",
                hex::encode(kid),
            )));
        }

        Ok(cert_der.to_vec())
    }

    fn authenticate_chain(&self, chain: &[Vec<u8>]) -> Result<Vec<u8>, TrustAnchorError> {
        if chain.is_empty() {
            return Err(TrustAnchorError::EmptyChain);
        }

        // Parse all certs in the chain
        let parsed: Vec<X509> = chain
            .iter()
            .map(|der| X509::from_der(der).map_err(TrustAnchorError::OpenSsl))
            .collect::<Result<Vec<_>, _>>()?;

        let leaf = &parsed[0];
        let store = build_x509_store(&self.roots)?;

        // Check that the root of the provided chain is in our trusted roots
        let chain_root = &parsed[parsed.len() - 1];
        if !self.is_trusted_root(chain_root)? {
            return Err(TrustAnchorError::UntrustedRoot);
        }

        // Build the untrusted intermediate chain (everything except the leaf)
        let mut untrusted = Stack::new()?;
        for cert in &parsed[1..] {
            untrusted.push(cert.clone())?;
        }

        // Validate: leaf → intermediates → trusted root
        if !verify_profiled_chain(&store, leaf, &untrusted)? {
            return Err(TrustAnchorError::ChainValidation(
                "Certificate chain validation failed".into(),
            ));
        }

        Ok(chain[0].clone())
    }
}

fn verify_profiled_chain(
    store: &X509Store,
    leaf: &X509,
    untrusted: &Stack<X509>,
) -> Result<bool, TrustAnchorError> {
    let mut ctx = X509StoreContext::new()?;
    ctx.init(store, leaf, untrusted, |ctx| {
        if ctx.verify_cert()? {
            Ok(check_chain_key_profile(ctx).map(|()| true))
        } else {
            Ok(Ok(false))
        }
    })?
}

fn check_chain_key_profile(ctx: &X509StoreContextRef) -> Result<(), TrustAnchorError> {
    // Check the path OpenSSL actually built, including its selected anchor.
    let chain = ctx
        .chain()
        .filter(|chain| !chain.is_empty())
        .ok_or_else(|| TrustAnchorError::ChainValidation("Missing validated chain".into()))?;
    for (depth, cert) in chain.iter().enumerate() {
        let key = cert.public_key()?;
        classify_key(&key).map_err(|reason| TrustAnchorError::UnsupportedKey { depth, reason })?;
    }
    Ok(())
}

/// Build an OpenSSL `X509Store` from a list of trusted root certificates.
fn build_x509_store(roots: &[CertificateDer]) -> Result<X509Store, TrustAnchorError> {
    let mut builder = X509StoreBuilder::new()?;
    for root_der in roots {
        builder.add_cert(X509::from_der(root_der)?)?;
    }
    Ok(builder.build())
}

/// Load all PEM and DER certificate files from a directory (non-recursive).
fn load_certs_from_dir(dir: &Path) -> Result<Vec<CertificateDer>, TrustAnchorError> {
    let mut certs = Vec::new();

    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let data = Zeroizing::new(fs::read(&path)?);

        let cert = if looks_like_pem(&data) {
            X509::from_pem(&data)
        } else {
            X509::from_der(&data)
        };

        match cert {
            Ok(c) => certs.push(Zeroizing::new(c.to_der()?)),
            Err(e) => {
                return Err(TrustAnchorError::Load(format!(
                    "Failed to parse certificate '{}': {}",
                    path.display(),
                    e
                )));
            }
        }
    }

    Ok(certs)
}

/// Load endorsement certificates from a directory and index them by their
/// Subject Key Identifier (SKI).
fn load_and_index_endorsement_certs(
    dir: &Path,
) -> Result<HashMap<Vec<u8>, CertificateDer>, TrustAnchorError> {
    let certs = load_certs_from_dir(dir)?;
    let mut map = HashMap::new();

    for cert_der in certs {
        let cert = X509::from_der(&cert_der)?;
        let ski = subject_key_identifier(&cert)?.ok_or_else(|| {
            TrustAnchorError::Load(format!(
                "Endorsement certificate has no Subject Key Identifier extension: {:?}",
                cert.subject_name()
            ))
        })?;
        map.insert(ski, cert_der);
    }

    Ok(map)
}

/// Extract the Subject Key Identifier (SKI) extension value from a certificate.
/// Returns `None` if the extension is not present.
fn subject_key_identifier(cert: &X509) -> Result<Option<Vec<u8>>, TrustAnchorError> {
    match cert.subject_key_id() {
        Some(ski) => Ok(Some(ski.as_slice().to_vec())),
        None => Ok(None),
    }
}

/// Heuristic check: does the data look like PEM-encoded content?
fn looks_like_pem(data: &[u8]) -> bool {
    data.starts_with(b"-----BEGIN ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Time,
        bn::{BigNum, MsbOption},
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::{KeyType, PKey, Private},
        x509::{extension::BasicConstraints, X509NameBuilder},
    };

    fn ec_key(curve: Nid) -> PKey<Private> {
        let group = EcGroup::from_curve_name(curve).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn issue_test_cert(
        cn: &str,
        key: PKey<Private>,
        issuer: Option<&(X509, PKey<Private>)>,
        is_ca: bool,
    ) -> (X509, PKey<Private>) {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::ONE, false).unwrap();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(issuer.map_or(name.as_ref(), |(cert, _)| cert.subject_name()))
            .unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.set_pubkey(&key).unwrap();
        if is_ca {
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
        }
        cert.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha384())
            .unwrap();
        (cert.build(), key)
    }

    #[test]
    fn loads_roots_into_zeroizing_der_storage() {
        let store_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../ocptoken/test-data/ta-store");
        let store = FsTrustAnchorStore::load(&store_path).unwrap();

        assert_eq!(store.roots.len(), 2);
        for root_der in &store.roots {
            let root = X509::from_der(root_der).unwrap();
            assert!(store.is_trusted_root(&root).unwrap());
            // Authenticate each root cert chain against the trust anchor store
            assert_eq!(
                store.authenticate_chain(&[root_der.to_vec()]).unwrap(),
                root_der.to_vec()
            );
        }
    }

    #[test]
    fn authenticating_peer_chains_checks_keys_at_each_verified_depth() {
        let p384 = Nid::SECP384R1;
        let p256 = Nid::X9_62_PRIME256V1;
        let root = issue_test_cert("P-384 root", ec_key(p384), None, true);
        let other_root = issue_test_cert("P-256 root", ec_key(p256), None, true);
        let root_der = root.0.to_der().unwrap();
        let store = FsTrustAnchorStore {
            roots: vec![
                Zeroizing::new(root_der.clone()),
                Zeroizing::new(other_root.0.to_der().unwrap()),
            ],
            endorsement_certs: HashMap::new(),
        };

        for rejected_depth in [None, Some(0), Some(1), Some(2)] {
            let issuer = if rejected_depth == Some(2) {
                &other_root
            } else {
                &root
            };
            let intermediate_key = ec_key(if rejected_depth == Some(1) {
                p256
            } else {
                p384
            });
            let intermediate =
                issue_test_cert("intermediate", intermediate_key, Some(issuer), true);
            let leaf_key = match rejected_depth {
                None => {
                    PKey::private_key_from_seed(None, KeyType::ML_DSA_87, None, &[42; 32]).unwrap()
                }
                Some(0) => ec_key(p256),
                _ => ec_key(p384),
            };
            let leaf = issue_test_cert("signer", leaf_key, Some(&intermediate), false);
            // In the depth-2 case, OpenSSL selects the P-256 anchor from the
            // store instead of the P-384 root at the end of the peer's chain.
            let chain = [
                leaf.0.to_der().unwrap(),
                intermediate.0.to_der().unwrap(),
                root_der.clone(),
            ];
            let result = store.authenticate_chain(&chain);
            if let Some(expected_depth) = rejected_depth {
                assert!(
                    matches!(result, Err(TrustAnchorError::UnsupportedKey { depth, .. })
                        if depth == expected_depth),
                    "expected a policy error at depth {expected_depth}, got {result:?}"
                );
            } else {
                assert_eq!(result.unwrap(), chain[0]);
            }
        }
    }

    #[test]
    fn authenticating_by_kid_checks_the_verified_anchor() {
        let kid = b"endorsement".to_vec();
        for (curve, supported) in [(Nid::SECP384R1, true), (Nid::X9_62_PRIME256V1, false)] {
            let root = issue_test_cert("root", ec_key(curve), None, true);
            let (leaf, _) = issue_test_cert("signer", ec_key(Nid::SECP384R1), Some(&root), false);
            let cert_der = leaf.to_der().unwrap();
            let store = FsTrustAnchorStore {
                roots: vec![Zeroizing::new(root.0.to_der().unwrap())],
                endorsement_certs: HashMap::from([(kid.clone(), Zeroizing::new(cert_der.clone()))]),
            };
            let result = store.authenticate_by_kid(&kid);
            if supported {
                assert_eq!(result.unwrap(), cert_der);
            } else {
                assert!(
                    matches!(
                        result,
                        Err(TrustAnchorError::UnsupportedKey { depth: 1, .. })
                    ),
                    "expected an anchor policy error, got {result:?}"
                );
            }
        }
    }
}
