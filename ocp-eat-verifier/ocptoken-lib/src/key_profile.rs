// Licensed under the Apache-2.0 license

use openssl::{
    nid::Nid,
    pkey::{KeyType, PKeyRef, Public},
};

#[derive(Debug)]
pub(crate) enum ProfileKey {
    P384,
    MlDsa87,
}

pub(crate) fn classify_key(key: &PKeyRef<Public>) -> Result<ProfileKey, String> {
    if key.is_a(KeyType::EC) {
        let ec = key
            .ec_key()
            .map_err(|e| format!("Cannot read EC key: {e}"))?;
        match ec.group().curve_name() {
            Some(Nid::SECP384R1) => Ok(ProfileKey::P384),
            Some(nid) => Err(format!(
                "EC curve {} is not P-384",
                nid.short_name().unwrap_or("unknown")
            )),
            None => Err("EC key does not identify a named P-384 curve".into()),
        }
    } else if key.is_a(KeyType::ML_DSA_87) {
        Ok(ProfileKey::MlDsa87)
    } else {
        Err("Expected a P-384 or ML-DSA-87 public key".into())
    }
}
