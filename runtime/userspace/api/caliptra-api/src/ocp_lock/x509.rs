// Licensed under the Apache-2.0 license

//! The OCP LOCK endorsement certificate, built from fixed DER pieces plus the serial number,
//! issuer, public key and signature. The bytes equal the `der` encoding it replaced (see `tests`).

use super::issuer::{EndorsementIssuer, ISSUER_KEY_ID_LEN, MAX_ISSUER_NAME_DER_LEN};
use super::{
    EndorsementAlgorithm, HpkeAlgorithms, OcpLock, OcpLockGetHpkePubKeyResp,
    MLKEM1024_ENCAPS_KEY_SIZE, OCP_LOCK_MAX_HPKE_PUBKEY_LEN, SHA384_HASH_SIZE,
};
use crate::dpe::{DPE_MLDSA87_SIGNATURE_SIZE, SIGN_WITH_EXPORTED_MLDSA_RESP_LEN};
use crate::error::{CaliptraApiError, CaliptraApiResult, OcpLockError};
use core::mem::{offset_of, size_of};

/// The TBS is written after room for the longest outer header (`30 82 LL LL`).
pub(super) const TBS_START: usize = 4;

pub(super) const PUB_KEY_RESP_LEN: usize = size_of::<OcpLockGetHpkePubKeyResp>();
const PUB_KEY_LEN_OFF: usize = offset_of!(OcpLockGetHpkePubKeyResp, pub_key_len);
const PUB_KEY_OFF: usize = offset_of!(OcpLockGetHpkePubKeyResp, pub_key);

const P384_SCALAR_SIZE: usize = OcpLock::<'static>::P384_SCALAR_SIZE;
const P384_SIGNATURE_SIZE: usize = OcpLock::<'static>::P384_SIGNATURE_SIZE;

/// `[0] EXPLICIT INTEGER` v3.
const VERSION: [u8; 5] = [0xA0, 0x03, 0x02, 0x01, OcpLock::<'static>::X509_VERSION_3];

/// AlgorithmIdentifier ecdsa-with-SHA384 and id-ml-dsa-87, both without parameters.
const ALG_ECDSA_SHA384: [u8; 12] = [
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03,
];
const ALG_ML_DSA_87: [u8; 13] = [
    0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
];

/// SubjectPublicKeyInfo algorithms: id-ecPublicKey with secp384r1, ML-KEM-1024
/// (2.16.840.1.101.3.4.4.3) and the ML-KEM-1024 + ECDH-P384 hybrid (1.3.6.1.5.5.7.6.63).
const SPKI_EC_P384: [u8; 18] = [
    0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04,
    0x00, 0x22,
];
const SPKI_ML_KEM_1024: [u8; 13] = [
    0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
];
const SPKI_HYBRID: [u8; 12] = [
    0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x3F,
];

// TODO(clundin): Use a newer date ?
/// `VALIDITY_NOT_BEFORE` as a UTCTime and `VALIDITY_NOT_AFTER` as a GeneralizedTime.
const VALIDITY: [u8; 34] = validity(
    OcpLock::<'static>::VALIDITY_NOT_BEFORE,
    OcpLock::<'static>::VALIDITY_NOT_AFTER,
);
const SUBJECT: [u8; OcpLock::<'static>::ENDORSEMENT_CERT_CN.len() + 13] =
    cn_name(OcpLock::<'static>::ENDORSEMENT_CERT_CN);

/// `[3]` extensions: TCG HPKE identifiers (KDF 2, AEAD 2), then critical BasicConstraints {},
/// critical KeyUsage keyEncipherment and a non-critical AuthorityKeyIdentifier that holds only a
/// keyIdentifier. Byte `EXT_KEM_ID` is the KEM id; the `ISSUER_KEY_ID_LEN` bytes from
/// `EXT_KEY_ID` are the key identifier.
const EXTENSIONS: [u8; 90] = [
    0xA3, 0x58, 0x30, 0x56, 0x30, 0x15, 0x06, 0x06, 0x67, 0x81, 0x05, 0x15, 0x01, 0x01, 0x04, 0x0B,
    0x30, 0x09, 0x02, 0x01, 0x00, 0x02, 0x01, 0x02, 0x02, 0x01, 0x02, 0x30, 0x0C, 0x06, 0x03, 0x55,
    0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F,
    0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x05, 0x20, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23,
    0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const EXT_KEM_ID: usize = 20;
/// The KeyUsage bits: the last byte of the KeyUsage extension, which precedes the
/// AuthorityKeyIdentifier. The byte before them is the BIT STRING's unused-bit count.
const EXT_KEY_USAGE_BITS: usize = 56;
const EXT_KEY_ID: usize = EXTENSIONS.len() - ISSUER_KEY_ID_LEN;
// The KeyUsage bits above are `KEY_USAGE_KEY_ENCIPHERMENT`.
const _: () = assert!(
    OcpLock::<'static>::KEY_USAGE_KEY_ENCIPHERMENT.len() == 1
        && OcpLock::<'static>::KEY_USAGE_KEY_ENCIPHERMENT[0] == EXTENSIONS[EXT_KEY_USAGE_BITS]
);
// DER named bit list (RFC 5280 Appendix B): trailing zero bits are not encoded, so the unused-bit
// count is the number of trailing zero bits of the last byte. keyEncipherment alone is 0x20: 5.
const _: () = assert!(
    EXTENSIONS[EXT_KEY_USAGE_BITS - 1] as u32 == EXTENSIONS[EXT_KEY_USAGE_BITS].trailing_zeros()
        && EXTENSIONS[EXT_KEY_USAGE_BITS] != 0
);
// The AuthorityKeyIdentifier extension is the last 33 bytes, its key identifier the last 20.
const _: () = assert!(EXT_KEY_ID == 70 && EXTENSIONS[EXT_KEY_ID - 1] == 0x14);

/// `Name` with one RDN holding a UTF8String commonName. Its 13 header bytes are the 2-byte
/// headers of SEQUENCE, SET, SEQUENCE and UTF8String plus the 5-byte OID 2.5.4.3.
const fn cn_name<const N: usize>(cn: &[u8]) -> [u8; N] {
    let len = cn.len();
    assert!(N == len + 13 && len + 11 < 0x80);
    #[rustfmt::skip]
    let hdr = [
        0x30, (len + 11) as u8,       // Name: SEQUENCE OF RelativeDistinguishedName
        0x31, (len + 9) as u8,        // RelativeDistinguishedName: SET OF AttributeTypeAndValue
        0x30, (len + 7) as u8,        // AttributeTypeAndValue: SEQUENCE
        0x06, 0x03, 0x55, 0x04, 0x03, // type: OID 2.5.4.3 (commonName)
        0x0C, len as u8,              // value: UTF8String
    ];
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = if i < hdr.len() {
            hdr[i]
        } else {
            cn[i - hdr.len()]
        };
        i += 1;
    }
    out
}

/// `Validity ::= SEQUENCE { notBefore, notAfter }` (RFC 5280 4.1.2.5): notBefore is a UTCTime
/// because its year is through 2049, notAfter a GeneralizedTime because it is 2050 or later.
/// 2-byte SEQUENCE header (0x30, 32 B) + UTCTime (2-byte header + 13 characters) + GeneralizedTime
/// (2-byte header + 15 characters) = 34 B.
const fn validity(not_before: &str, not_after: &str) -> [u8; 34] {
    let mut out = [0u8; 34];
    out[0] = 0x30;
    out[1] = 0x20;
    utc_time(&mut out, 2, not_before);
    generalized_time(&mut out, 2 + 15, not_after);
    out
}

/// Writes UTCTime (tag 0x17, 13 B) at `out[at..]`: `YYYY-MM-DDTHH:MM:SSZ` becomes
/// `YYMMDDHHMMSSZ`. The year must be 2000 to 2049, the range RFC 5280 4.1.2.5 reads `YY` as.
const fn utc_time(out: &mut [u8; 34], at: usize, time: &str) {
    let time = time.as_bytes();
    assert!(time.len() == 20);
    assert!(time[0] == b'2' && time[1] == b'0' && time[2] <= b'4');
    out[at] = 0x17;
    out[at + 1] = 0x0D;
    // Skip the century, then copy the digits and the trailing `Z`.
    let (mut i, mut n) = (2, at + 2);
    while i < time.len() {
        if !matches!(time[i], b'-' | b'T' | b':') {
            out[n] = time[i];
            n += 1;
        }
        i += 1;
    }
    assert!(n == at + 15);
}

/// Writes GeneralizedTime (tag 0x18, 15 B) at `out[at..]`: `YYYY-MM-DDTHH:MM:SSZ` becomes
/// `YYYYMMDDHHMMSSZ`. The year must be 2050 or later (RFC 5280 4.1.2.5).
const fn generalized_time(out: &mut [u8; 34], at: usize, time: &str) {
    let time = time.as_bytes();
    assert!(time.len() == 20);
    assert!(time[0] > b'2' || (time[0] == b'2' && (time[1] > b'0' || time[2] >= b'5')));
    out[at] = 0x18;
    out[at + 1] = 0x0F;
    let (mut i, mut n) = (0, at + 2);
    while i < time.len() {
        if !matches!(time[i], b'-' | b'T' | b':') {
            out[n] = time[i];
            n += 1;
        }
        i += 1;
    }
    assert!(n == at + 17);
}

fn cert_format_error() -> CaliptraApiError {
    CaliptraApiError::OcpLock(OcpLockError::RUNTIME_HPKE_INVALID_CERT_FORMAT)
}

fn sig_alg_id(alg: EndorsementAlgorithm) -> &'static [u8] {
    match alg {
        EndorsementAlgorithm::EcdsaP384Sha384 => &ALG_ECDSA_SHA384,
        EndorsementAlgorithm::MlDsa87 => &ALG_ML_DSA_87,
    }
}

/// Size of a minimal DER header for `len` content bytes; `DerWriter` writes up to 0xFFFF.
const fn header_len(len: usize) -> usize {
    match len {
        0..=0x7F => 2,
        0x80..=0xFF => 3,
        0x100..=0xFFFF => 4,
        _ => 5,
    }
}

const fn tlv_len(len: usize) -> usize {
    header_len(len) + len
}

/// SubjectPublicKeyInfo content length: the algorithm, then the key BIT STRING.
const fn spki_len(spki_alg_len: usize, pk_len: usize) -> usize {
    spki_alg_len + tlv_len(pk_len + 1)
}

/// TBS content length for a serial with `serial_len` INTEGER content bytes and an issuer name of
/// `issuer_len` DER bytes.
const fn tbs_len(serial_len: usize, sig_alg_len: usize, issuer_len: usize, spki: usize) -> usize {
    VERSION.len()
        + tlv_len(serial_len)
        + sig_alg_len
        + issuer_len
        + VALIDITY.len()
        + SUBJECT.len()
        + tlv_len(spki)
        + EXTENSIONS.len()
}

/// `cert_buf` length in-place ML-DSA-87 signing needs for the longest TBS `write_tbs` accepts
/// (widest SPKI algorithm, longest key, 20 B serial with the top bit set, longest issuer name):
/// TBS, signature headers, DPE staging and digest.
pub(super) const IN_PLACE_SIGN_LEN: usize = {
    let mut alg = SPKI_EC_P384.len();
    if SPKI_ML_KEM_1024.len() > alg {
        alg = SPKI_ML_KEM_1024.len();
    }
    if SPKI_HYBRID.len() > alg {
        alg = SPKI_HYBRID.len();
    }
    let spki = spki_len(alg, OCP_LOCK_MAX_HPKE_PUBKEY_LEN);
    let tbs_end = TBS_START
        + tlv_len(tbs_len(
            20 + 1,
            ALG_ML_DSA_87.len(),
            MAX_ISSUER_NAME_DER_LEN,
            spki,
        ));
    let sig_off = sig_offset(
        tbs_end,
        EndorsementAlgorithm::MlDsa87,
        DPE_MLDSA87_SIGNATURE_SIZE,
    );
    sig_off + SIGN_WITH_EXPORTED_MLDSA_RESP_LEN + SHA384_HASH_SIZE
};

/// Big-endian unsigned value without redundant leading zeros, as `der::asn1::UintRef` keeps it.
fn strip_zeros(mut v: &[u8]) -> &[u8] {
    while let [0, rest @ ..] = v {
        if rest.is_empty() {
            break;
        }
        v = rest;
    }
    v
}

/// INTEGER content length of `v`: a 0x00 goes first when the top bit is set.
fn uint_len(v: &[u8]) -> usize {
    let v = strip_zeros(v);
    v.len() + usize::from(v.first().is_some_and(|b| *b >= 0x80))
}

struct DerWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl DerWriter<'_> {
    fn put(&mut self, bytes: &[u8]) -> CaliptraApiResult<()> {
        let end = self.pos + bytes.len();
        self.buf
            .get_mut(self.pos..end)
            .ok_or_else(cert_format_error)?
            .copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn header(&mut self, tag: u8, len: usize) -> CaliptraApiResult<()> {
        let [_, _, hi, lo] = (len as u32).to_be_bytes();
        match header_len(len) {
            2 => self.put(&[tag, lo]),
            3 => self.put(&[tag, 0x81, lo]),
            4 => self.put(&[tag, 0x82, hi, lo]),
            _ => Err(cert_format_error()),
        }
    }

    fn uint(&mut self, v: &[u8]) -> CaliptraApiResult<()> {
        let v = strip_zeros(v);
        let len = uint_len(v);
        self.header(0x02, len)?;
        if len > v.len() {
            self.put(&[0])?;
        }
        self.put(v)
    }
}

/// Where the GET_HPKE_PUB_KEY response goes: the 4-byte aligned tail of a `buf_len` buffer.
pub(super) fn pub_key_resp_offset(buf_len: usize) -> CaliptraApiResult<usize> {
    let off = buf_len
        .checked_sub(PUB_KEY_RESP_LEN)
        .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
    Ok(off & !3)
}

/// Where the signer writes. ML-DSA-87 signs straight into its final place after the
/// AlgorithmIdentifier, BIT STRING header and unused-bits byte; ECDSA r || s is re-encoded.
pub(super) const fn sig_offset(tbs_end: usize, alg: EndorsementAlgorithm, sig_len: usize) -> usize {
    match alg {
        EndorsementAlgorithm::EcdsaP384Sha384 => tbs_end,
        EndorsementAlgorithm::MlDsa87 => {
            tbs_end + ALG_ML_DSA_87.len() + header_len(sig_len + 1) + 1
        }
    }
}

/// Moves the public key from the GET_HPKE_PUB_KEY response at `rsp_off` to its place in the
/// TBS, then writes the rest of the TBS around it from `TBS_START`. The Issuer is the Subject
/// Name of `issuer` and the AuthorityKeyIdentifier its Subject Key Identifier. Returns the TBS
/// end.
pub(super) fn write_tbs(
    buf: &mut [u8],
    rsp_off: usize,
    hpke_alg: &HpkeAlgorithms,
    sig_alg: EndorsementAlgorithm,
    serial: &[u8; 20],
    issuer: &EndorsementIssuer,
) -> CaliptraApiResult<usize> {
    let pk_len = buf
        .get(rsp_off + PUB_KEY_LEN_OFF..)
        .and_then(|b| b.first_chunk::<4>())
        .map(|b| u32::from_le_bytes(*b) as usize)
        .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
    if pk_len > OCP_LOCK_MAX_HPKE_PUBKEY_LEN {
        return Err(CaliptraApiError::OcpLock(
            OcpLockError::RUNTIME_HPKE_PUB_KEY_EMPTY,
        ));
    }
    // The KEM ids are the `kem_id`s of `TryFrom<HpkeAlgorithms> for HpkeIdentifiers`.
    let (spki_alg, kem_id): (&[u8], u8) = match *hpke_alg {
        HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => (&SPKI_EC_P384, 0x11),
        HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => (&SPKI_ML_KEM_1024, 0x42),
        HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => {
            if pk_len < MLKEM1024_ENCAPS_KEY_SIZE + OcpLock::<'static>::P384_PUB_KEY_SIZE {
                return Err(CaliptraApiError::OcpLock(
                    OcpLockError::RUNTIME_HPKE_PUB_KEY_EMPTY,
                ));
            }
            (&SPKI_HYBRID, 0x51)
        }
        _ => {
            return Err(CaliptraApiError::OcpLock(
                OcpLockError::RUNTIME_HPKE_UNSUPPORTED_ALGORITHM,
            ))
        }
    };
    let sig_alg = sig_alg_id(sig_alg);
    // BIT STRING content: the unused-bits octet, then the key.
    let key_bits = pk_len + 1;
    let spki = spki_len(spki_alg.len(), pk_len);
    let tbs = tbs_len(uint_len(serial), sig_alg.len(), issuer.name().len(), spki);
    let tbs_end = TBS_START + tlv_len(tbs);
    let pk_src = rsp_off + PUB_KEY_OFF;
    if tbs_end > buf.len() || pk_src + pk_len > buf.len() {
        return Err(CaliptraApiError::InvalidArgBufferTooSmall);
    }
    // The key moves first; the TBS then overwrites what is left of the response.
    let pk_off = tbs_end - EXTENSIONS.len() - pk_len;
    buf.copy_within(pk_src..pk_src + pk_len, pk_off);

    let mut w = DerWriter {
        buf,
        pos: TBS_START,
    };
    w.header(0x30, tbs)?;
    w.put(&VERSION)?;
    w.uint(serial)?;
    w.put(sig_alg)?;
    w.put(issuer.name())?;
    w.put(&VALIDITY)?;
    w.put(&SUBJECT)?;
    w.header(0x30, spki)?;
    w.put(spki_alg)?;
    w.header(0x03, key_bits)?;
    w.put(&[0])?;
    w.pos += pk_len;
    let mut ext = EXTENSIONS;
    ext[EXT_KEM_ID] = kem_id;
    ext[EXT_KEY_ID..].copy_from_slice(issuer.key_id());
    w.put(&ext)?;
    Ok(w.pos)
}

/// Writes signatureAlgorithm and the signature BIT STRING around what the signer left at
/// `sig_off` (see `sig_offset`), then the outer header; zeroes the rest of `buf` and returns
/// the cert length.
pub(super) fn finish_cert(
    buf: &mut [u8],
    tbs_end: usize,
    sig_off: usize,
    sig_len: usize,
    alg: EndorsementAlgorithm,
) -> CaliptraApiResult<usize> {
    let alg_id = sig_alg_id(alg);
    let sig_end = sig_off + sig_len;
    let mut w = DerWriter { buf, pos: tbs_end };
    match alg {
        EndorsementAlgorithm::EcdsaP384Sha384 => {
            // r || s are copied out first: their DER form overlaps where the signer put them.
            let rs = *w
                .buf
                .get(sig_off..sig_end)
                .and_then(|s| s.first_chunk::<P384_SIGNATURE_SIZE>())
                .ok_or_else(cert_format_error)?;
            let (r, s) = rs.split_at(P384_SCALAR_SIZE);
            let seq = tlv_len(uint_len(r)) + tlv_len(uint_len(s));
            w.put(alg_id)?;
            w.header(0x03, 1 + tlv_len(seq))?;
            w.put(&[0])?;
            w.header(0x30, seq)?;
            w.uint(r)?;
            w.uint(s)?;
        }
        EndorsementAlgorithm::MlDsa87 => {
            // The signature is already in place; only its headers go in front of it.
            let bits = sig_len + 1;
            if sig_off != sig_offset(tbs_end, alg, sig_len) || sig_end > w.buf.len() {
                return Err(cert_format_error());
            }
            w.put(alg_id)?;
            w.header(0x03, bits)?;
            w.put(&[0])?;
            w.pos += sig_len;
        }
    }
    let end = w.pos;
    let body = end - TBS_START;
    let start = TBS_START
        .checked_sub(header_len(body))
        .ok_or_else(cert_format_error)?;
    w.pos = start;
    w.header(0x30, body)?;
    let buf = w.buf;
    // Real certificates have a 4-byte outer header, so `start` is 0 and nothing moves.
    if start != 0 {
        buf.copy_within(start..end, 0);
    }
    let cert_len = end - start;
    buf.get_mut(cert_len..)
        .ok_or_else(cert_format_error)?
        .fill(0);
    Ok(cert_len)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::ocp_lock::{
        AttributeTypeAndValue, BasicConstraints, Certificate, EcdsaSignature, Extension,
        HpkeIdentifiers, TbsCertificate, Validity, ID_ML_DSA_87, SHA384_HASH_SIZE,
    };
    use crate::sha::HASH_ALL_STAGED_WORK_SIZE;
    use const_oid::db::rfc5912::{ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, SECP_384_R_1};
    use core::str::FromStr;
    use der::{
        asn1::{
            BitStringRef, GeneralizedTime, ObjectIdentifier, OctetStringRef, SetOf, UintRef,
            UtcTime,
        },
        AnyRef, DateTime, Decode, Encode, Sequence, Tag,
    };
    use spki::{AlgorithmIdentifier, SubjectPublicKeyInfo};
    use std::vec::Vec;

    type Ocp = OcpLock<'static>;

    /// `AuthorityKeyIdentifier` with only the `[0]` keyIdentifier, as RFC 5280 4.2.1.1 has it.
    #[derive(Sequence)]
    struct AuthorityKeyIdentifier<'a> {
        #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
        key_identifier: Option<OctetStringRef<'a>>,
    }

    const ID_CE_AUTHORITY_KEY_IDENTIFIER: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.5.29.35");

    /// `Name` with one RDN holding a UTF8String commonName of `cn_len` bytes: `cn_len + 13` bytes.
    fn name_with_cn(cn_len: usize) -> Vec<u8> {
        assert!(cn_len + 11 < 0x80);
        let mut name = std::vec![
            0x30,
            (cn_len + 11) as u8,
            0x31,
            (cn_len + 9) as u8,
            0x30,
            (cn_len + 7) as u8,
            0x06,
            0x03,
            0x55,
            0x04,
            0x03,
            0x0C,
            cn_len as u8,
        ];
        name.extend((0..cn_len).map(|i| b'a' + (i % 26) as u8));
        name
    }

    /// Issuers whose names are as long as the placeholder one was (21 bytes), as the DPE exported
    /// CDI certificate's (104) and as the longest one accepted (128), with different key ids.
    fn issuers() -> Vec<EndorsementIssuer> {
        [8usize, 91, 115]
            .iter()
            .enumerate()
            .map(|(i, cn_len)| {
                let key_id = core::array::from_fn(|j| ((i * 0x35 + j * 7) as u8) ^ 0x80);
                EndorsementIssuer::new(&name_with_cn(*cn_len), key_id).unwrap()
            })
            .collect()
    }

    /// The app's buffer (`OCP_LOCK_IN_PLACE_SIGN_RESP_DATA_SIZE` in mcu-mbox-lib).
    const BUF_LEN: usize = 11_828;

    const ECDH: HpkeAlgorithms = HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM;
    const MLKEM: HpkeAlgorithms = HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM;
    const HYBRID: HpkeAlgorithms = HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM;
    const KEYS: [(HpkeAlgorithms, usize); 3] = [
        (ECDH, Ocp::P384_PUB_KEY_SIZE),
        (MLKEM, MLKEM1024_ENCAPS_KEY_SIZE),
        (HYBRID, OCP_LOCK_MAX_HPKE_PUBKEY_LEN),
    ];
    const SIG_ALGS: [EndorsementAlgorithm; 2] = [
        EndorsementAlgorithm::EcdsaP384Sha384,
        EndorsementAlgorithm::MlDsa87,
    ];
    const SERIAL: [u8; 20] = [0x7F; 20];

    // The previous `get_hpke_public_key_x509` encoding, kept as the reference.
    const TCG_HPKE_IDENTIFIERS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.21.1.1");
    const ID_ALG_ML_KEM_1024: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");
    const ID_ALG_HYBRID_MLKEM_1024_ECDH_P384: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.6.63");
    const ID_CE_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
    const ID_CE_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

    fn strip_leading_zeros(mut bytes: &[u8]) -> &[u8] {
        while !bytes.is_empty() && bytes[0] == 0 {
            bytes = &bytes[1..];
        }
        if bytes.is_empty() {
            &[0]
        } else {
            bytes
        }
    }

    fn encode_subject_name<'a>(cn: &[u8], buf: &'a mut [u8]) -> CaliptraApiResult<AnyRef<'a>> {
        let cn_oid = ObjectIdentifier::new_unwrap("2.5.4.3"); // Common Name
        let cn_val = AnyRef::new(Tag::Utf8String, cn)?;
        let atav = AttributeTypeAndValue {
            oid: cn_oid,
            value: cn_val,
        };
        let rdn = SetOf::try_from([atav])?;
        let subject_name = [rdn];

        let mut writer = der::SliceWriter::new(buf);
        writer.encode(&subject_name)?;
        let len: usize = subject_name.encoded_len()?.try_into()?;
        let bytes = &buf[..len];
        Ok(AnyRef::from_der(bytes)?)
    }

    /// Returns (TBS, certificate) as the `der` encoders produced them.
    fn der_cert(
        hpke_algorithm: &HpkeAlgorithms,
        sig_alg: EndorsementAlgorithm,
        serial: &[u8; 20],
        issuer: &EndorsementIssuer,
        pub_key: &[u8],
        sig_buf: &[u8],
    ) -> CaliptraApiResult<(Vec<u8>, Vec<u8>)> {
        let spki = match *hpke_algorithm {
            HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier {
                    oid: ID_EC_PUBLIC_KEY,
                    parameters: Some(AnyRef::from(&SECP_384_R_1)),
                },
                subject_public_key: BitStringRef::new(0, pub_key)?,
            },
            HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => SubjectPublicKeyInfo {
                algorithm: AlgorithmIdentifier {
                    oid: ID_ALG_ML_KEM_1024,
                    parameters: None,
                },
                subject_public_key: BitStringRef::new(0, pub_key)?,
            },
            HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => {
                if pub_key.len() < MLKEM1024_ENCAPS_KEY_SIZE + Ocp::P384_PUB_KEY_SIZE {
                    return Err(CaliptraApiError::OcpLock(
                        OcpLockError::RUNTIME_HPKE_PUB_KEY_EMPTY,
                    ));
                }
                SubjectPublicKeyInfo {
                    algorithm: AlgorithmIdentifier {
                        oid: ID_ALG_HYBRID_MLKEM_1024_ECDH_P384,
                        parameters: None,
                    },
                    subject_public_key: BitStringRef::new(0, pub_key)?,
                }
            }
            _ => Err(CaliptraApiError::OcpLock(
                OcpLockError::RUNTIME_HPKE_UNSUPPORTED_ALGORITHM,
            ))?,
        };

        let mut subject_der = [0u8; Ocp::SUBJECT_DER_BUF_SIZE];
        let subject = encode_subject_name(Ocp::ENDORSEMENT_CERT_CN, &mut subject_der)?;
        let issuer_name = AnyRef::from_der(issuer.name())?;

        let hpke_idents = HpkeIdentifiers::try_from(hpke_algorithm.clone())?;
        let mut hpke_idents_der = [0u8; Ocp::HPKE_IDENTS_DER_BUF_SIZE];
        let mut writer = der::SliceWriter::new(&mut hpke_idents_der);
        writer.encode(&hpke_idents)?;
        let hpke_idents_der_len: usize = hpke_idents.encoded_len()?.try_into()?;

        let basic_constraints = BasicConstraints {
            ca: None,
            path_len: None,
        };
        let mut bc_der = [0u8; Ocp::BASIC_CONSTRAINTS_DER_BUF_SIZE];
        let mut writer = der::SliceWriter::new(&mut bc_der);
        writer.encode(&basic_constraints)?;
        let bc_der_len: usize = basic_constraints.encoded_len()?.try_into()?;

        // keyEncipherment is bit 2 of the named bit list, so the DER drops the 5 trailing zero bits.
        let key_usage = BitStringRef::new(5, Ocp::KEY_USAGE_KEY_ENCIPHERMENT)?;
        let mut ku_der = [0u8; Ocp::KEY_USAGE_DER_BUF_SIZE];
        let mut writer = der::SliceWriter::new(&mut ku_der);
        writer.encode(&key_usage)?;
        let ku_der_len: usize = key_usage.encoded_len()?.try_into()?;

        let aki = AuthorityKeyIdentifier {
            key_identifier: Some(OctetStringRef::new(issuer.key_id())?),
        };
        let mut aki_der = [0u8; 4 + ISSUER_KEY_ID_LEN];
        let mut writer = der::SliceWriter::new(&mut aki_der);
        writer.encode(&aki)?;
        let aki_der_len: usize = aki.encoded_len()?.try_into()?;

        let tbs = TbsCertificate {
            version: Ocp::X509_VERSION_3,
            serial_number: UintRef::new(serial)?,
            signature: AlgorithmIdentifier {
                oid: sig_alg.signature_oid(),
                parameters: None,
            },
            issuer: issuer_name,
            validity: Validity {
                not_before: UtcTime::from_date_time(DateTime::from_str(Ocp::VALIDITY_NOT_BEFORE)?)?,
                not_after: GeneralizedTime::from_date_time(DateTime::from_str(
                    Ocp::VALIDITY_NOT_AFTER,
                )?),
            },
            subject,
            subject_public_key_info: spki,
            extensions: Some([
                Extension {
                    extn_id: TCG_HPKE_IDENTIFIERS,
                    critical: false,
                    extn_value: &hpke_idents_der[..hpke_idents_der_len],
                },
                Extension {
                    extn_id: ID_CE_BASIC_CONSTRAINTS,
                    critical: true,
                    extn_value: &bc_der[..bc_der_len],
                },
                Extension {
                    extn_id: ID_CE_KEY_USAGE,
                    critical: true,
                    extn_value: &ku_der[..ku_der_len],
                },
                Extension {
                    extn_id: ID_CE_AUTHORITY_KEY_IDENTIFIER,
                    critical: false,
                    extn_value: &aki_der[..aki_der_len],
                },
            ]),
        };
        let mut tbs_der = std::vec![0u8; BUF_LEN];
        let tbs_der = tbs.encode_to_slice(&mut tbs_der)?.to_vec();

        let mut sig_der = [0u8; Ocp::SIGNATURE_DER_BUF_SIZE];
        let cert = match sig_alg {
            EndorsementAlgorithm::EcdsaP384Sha384 => {
                let r_stripped = strip_leading_zeros(&sig_buf[..Ocp::P384_SCALAR_SIZE]);
                let s_stripped =
                    strip_leading_zeros(&sig_buf[Ocp::P384_SCALAR_SIZE..Ocp::P384_SIGNATURE_SIZE]);
                let sig = EcdsaSignature {
                    r: UintRef::new(r_stripped)?,
                    s: UintRef::new(s_stripped)?,
                };
                let mut writer = der::SliceWriter::new(&mut sig_der);
                writer.encode(&sig)?;
                let sig_der_len: usize = sig.encoded_len()?.try_into()?;
                Certificate {
                    tbs_certificate: tbs,
                    signature_algorithm: AlgorithmIdentifier {
                        oid: ECDSA_WITH_SHA_384,
                        parameters: None,
                    },
                    signature: BitStringRef::new(0, &sig_der[..sig_der_len])?,
                }
            }
            EndorsementAlgorithm::MlDsa87 => Certificate {
                tbs_certificate: tbs,
                signature_algorithm: AlgorithmIdentifier {
                    oid: ID_ML_DSA_87,
                    parameters: None,
                },
                signature: BitStringRef::new(0, sig_buf)?,
            },
        };
        let mut cert_der = std::vec![0u8; BUF_LEN];
        let cert_der = cert.encode_to_slice(&mut cert_der)?.to_vec();
        Ok((tbs_der, cert_der))
    }

    /// Drives `write_tbs` and `finish_cert` the way `get_hpke_public_key_x509` does, with stale
    /// bytes wherever the mailbox, CM_SHA staging and the signer leave them.
    #[allow(clippy::too_many_arguments)]
    fn template_cert(
        hpke_alg: &HpkeAlgorithms,
        sig_alg: EndorsementAlgorithm,
        serial: &[u8; 20],
        issuer: &EndorsementIssuer,
        pub_key_len: u32,
        pub_key: &[u8],
        sig: &[u8],
        buf: &mut [u8],
    ) -> CaliptraApiResult<(Vec<u8>, usize)> {
        buf.fill(0xEE);
        let rsp_off = pub_key_resp_offset(buf.len())?;
        let rsp = &mut buf[rsp_off..rsp_off + PUB_KEY_RESP_LEN];
        rsp.fill(0);
        rsp[PUB_KEY_LEN_OFF..PUB_KEY_LEN_OFF + 4].copy_from_slice(&pub_key_len.to_le_bytes());
        rsp[PUB_KEY_OFF..PUB_KEY_OFF + pub_key.len()].copy_from_slice(pub_key);
        let tbs_end = write_tbs(buf, rsp_off, hpke_alg, sig_alg, serial, issuer)?;
        // The bytes CM_SHA hashes and the signer signs.
        let tbs = buf[TBS_START..tbs_end].to_vec();
        let sig_off = sig_offset(tbs_end, sig_alg, sig.len());
        buf[tbs_end..].fill(0x5A);
        buf[sig_off..sig_off + sig.len()].copy_from_slice(sig);
        let cert_len = finish_cert(buf, tbs_end, sig_off, sig.len(), sig_alg)?;
        Ok((tbs, cert_len))
    }

    fn check(
        hpke_alg: &HpkeAlgorithms,
        sig_alg: EndorsementAlgorithm,
        serial: &[u8; 20],
        pub_key: &[u8],
        sig: &[u8],
    ) {
        for issuer in &issuers() {
            let (want_tbs, want_cert) =
                der_cert(hpke_alg, sig_alg, serial, issuer, pub_key, sig).unwrap();
            let len = pub_key.len() as u32;
            let name_len = issuer.name().len();
            // The app's buffer, then the smallest one that passes the size checks, where the key
            // can move over its own response.
            let tbs_end = TBS_START + want_tbs.len();
            let min_len = (sig_offset(tbs_end, sig_alg, sig.len()) + sig.len() + SHA384_HASH_SIZE)
                .max(tbs_end + HASH_ALL_STAGED_WORK_SIZE + SHA384_HASH_SIZE)
                .max(PUB_KEY_RESP_LEN);
            for buf_len in [BUF_LEN, min_len] {
                let mut buf = std::vec![0u8; buf_len];
                let (tbs, n) = template_cert(
                    hpke_alg, sig_alg, serial, issuer, len, pub_key, sig, &mut buf,
                )
                .unwrap();
                let at = std::format!("key {len}, issuer {name_len}, buf {buf_len}");
                assert_eq!(tbs, want_tbs, "TBS, {at}");
                assert_eq!(&buf[..n], &want_cert[..], "cert, {at}");
                assert!(buf[n..].iter().all(|b| *b == 0));
            }
        }
    }

    fn signature(alg: EndorsementAlgorithm, fill: u8) -> Vec<u8> {
        match alg {
            EndorsementAlgorithm::EcdsaP384Sha384 => std::vec![fill; Ocp::P384_SIGNATURE_SIZE],
            EndorsementAlgorithm::MlDsa87 => std::vec![fill; Ocp::MLDSA87_SIGNATURE_SIZE],
        }
    }

    fn pub_key() -> Vec<u8> {
        (0..OCP_LOCK_MAX_HPKE_PUBKEY_LEN).map(|i| i as u8).collect()
    }

    /// Every key length the response allows, so each header crosses its 0x80 / 0x100 boundary;
    /// ECDSA with the shortest, a 48-byte and a padded 49-byte r and s.
    #[test]
    fn every_key_length_matches_der() {
        let key = pub_key();
        for sig_alg in SIG_ALGS {
            let sigs: &[u8] = match sig_alg {
                EndorsementAlgorithm::EcdsaP384Sha384 => &[0x00, 0x11, 0x80],
                EndorsementAlgorithm::MlDsa87 => &[0xC3],
            };
            for fill in sigs {
                let sig = signature(sig_alg, *fill);
                for alg in [ECDH, MLKEM] {
                    for len in 0..=key.len() {
                        check(&alg, sig_alg, &SERIAL, &key[..len], &sig);
                    }
                }
                check(&HYBRID, sig_alg, &SERIAL, &key, &sig);
            }
        }
    }

    #[test]
    fn every_serial_shape_matches_der() {
        let mut serials = std::vec![[0u8; 20], [0xFF; 20]];
        for zeros in 0..20 {
            for top in [0x01, 0x7F, 0x80, 0xFF] {
                let mut serial = [0x5A; 20];
                serial[..zeros].fill(0);
                serial[zeros] = top;
                serials.push(serial);
            }
        }
        let key = pub_key();
        for (alg, key_len) in KEYS {
            for sig_alg in SIG_ALGS {
                let sig = signature(sig_alg, 0x80);
                for serial in &serials {
                    check(&alg, sig_alg, serial, &key[..key_len], &sig);
                }
            }
        }
    }

    #[test]
    fn every_ecdsa_integer_shape_matches_der() {
        let mut halves = std::vec![[0u8; 48], [0xFF; 48]];
        for zeros in 0..48 {
            for top in [0x01, 0x80] {
                let mut half = [0x5A; 48];
                half[..zeros].fill(0);
                half[zeros] = top;
                halves.push(half);
            }
        }
        let key = pub_key();
        let alg = EndorsementAlgorithm::EcdsaP384Sha384;
        for (hpke_alg, key_len) in KEYS {
            for half in &halves {
                for (r, s) in [(half, &halves[2]), (&halves[2], half), (half, half)] {
                    let sig = [&r[..], &s[..]].concat();
                    check(&hpke_alg, alg, &SERIAL, &key[..key_len], &sig);
                }
            }
        }
    }

    /// Expected errors, from the old code's checks.
    #[test]
    fn rejects_like_der() {
        let key = pub_key();
        let sig = signature(EndorsementAlgorithm::EcdsaP384Sha384, 0x11);
        let empty = Err(CaliptraApiError::OcpLock(
            OcpLockError::RUNTIME_HPKE_PUB_KEY_EMPTY,
        ));
        let unsupported = Err(CaliptraApiError::OcpLock(
            OcpLockError::RUNTIME_HPKE_UNSUPPORTED_ALGORITHM,
        ));
        let run = |alg: &HpkeAlgorithms, len: u32, buf: &mut [u8]| {
            let sig_alg = EndorsementAlgorithm::EcdsaP384Sha384;
            let key = &key[..(len as usize).min(key.len())];
            template_cert(alg, sig_alg, &SERIAL, &issuers()[1], len, key, &sig, buf).map(|_| ())
        };
        let mut buf = std::vec![0u8; BUF_LEN];
        let too_long = OCP_LOCK_MAX_HPKE_PUBKEY_LEN as u32 + 1;
        assert_eq!(run(&ECDH, too_long, &mut buf[..]), empty);
        assert_eq!(run(&HpkeAlgorithms::empty(), too_long, &mut buf[..]), empty);
        assert_eq!(run(&HYBRID, too_long - 2, &mut buf[..]), empty);
        assert_eq!(run(&HpkeAlgorithms::empty(), 97, &mut buf[..]), unsupported);
        assert_eq!(run(&(ECDH | MLKEM), 97, &mut buf[..]), unsupported);
        assert_eq!(
            run(&HYBRID, too_long - 1, &mut buf[..PUB_KEY_RESP_LEN]),
            Err(CaliptraApiError::InvalidArgBufferTooSmall)
        );
        assert_eq!(
            pub_key_resp_offset(PUB_KEY_RESP_LEN - 1),
            Err(CaliptraApiError::InvalidArgBufferTooSmall)
        );
    }
}
