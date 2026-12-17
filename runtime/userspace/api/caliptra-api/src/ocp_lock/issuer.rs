// Licensed under the Apache-2.0 license

//! The certificate of the key that signs an OCP LOCK endorsement certificate.
//!
//! An endorsement certificate names its signer the way X.509 path building expects: the Issuer is
//! the Subject Name of the signer's certificate, byte for byte (RFC 5280 4.1.2.4, DICE Certificate
//! Profiles 5.1.4), and the Authority Key Identifier is that certificate's Subject Key Identifier
//! (RFC 5280 4.2.1.1). [`EndorsementIssuer`] holds both, read from the certificate itself.

/// Longest Subject Name (complete DER, header included) an [`EndorsementIssuer`] holds. The DPE
/// exported CDI certificate names itself with `serialNumber` and `CN`, 104 bytes.
pub const MAX_ISSUER_NAME_DER_LEN: usize = 128;

/// Length of the Subject Key Identifier an [`EndorsementIssuer`] holds.
pub const ISSUER_KEY_ID_LEN: usize = 20;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
/// `[0]` version.
const TAG_VERSION: u8 = 0xA0;
/// `[1]` issuerUniqueID and `[2]` subjectUniqueID.
const TAG_ISSUER_UNIQUE_ID: u8 = 0x81;
const TAG_SUBJECT_UNIQUE_ID: u8 = 0x82;
/// `[3]` extensions.
const TAG_EXTENSIONS: u8 = 0xA3;

/// id-ce-subjectKeyIdentifier, 2.5.29.14.
const OID_SUBJECT_KEY_IDENTIFIER: [u8; 3] = [0x55, 0x1D, 0x0E];

/// Subject Name and Subject Key Identifier of the certificate of a signing key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndorsementIssuer {
    name: [u8; MAX_ISSUER_NAME_DER_LEN],
    name_len: usize,
    key_id: [u8; ISSUER_KEY_ID_LEN],
}

impl EndorsementIssuer {
    /// Reads the Subject Name and the Subject Key Identifier from the DER certificate `cert`.
    ///
    /// Returns `None` if `cert` is not a well formed certificate up to its extensions, has bytes
    /// after it, has no Subject Key Identifier or more than one, or if that identifier is not
    /// [`ISSUER_KEY_ID_LEN`] bytes or the Subject Name is empty or longer than
    /// [`MAX_ISSUER_NAME_DER_LEN`].
    ///
    /// This walks the certificate far enough to find those two values; it is not a certificate
    /// validator. It is meant for a certificate that Caliptra produced, and it neither checks the
    /// tags of the fields it skips nor insists on minimal DER lengths.
    pub fn from_cert(cert: &[u8]) -> Option<Self> {
        let (tag, certificate, trailing) = read_tlv(cert)?;
        if tag != TAG_SEQUENCE || !trailing.is_empty() {
            return None;
        }
        // The signatureAlgorithm and signature that follow the TBSCertificate are not read.
        let (tag, tbs, _) = read_tlv(certificate)?;
        if tag != TAG_SEQUENCE {
            return None;
        }

        // TBSCertificate: [0] version (optional), serialNumber, signature, issuer, validity,
        // subject, subjectPublicKeyInfo, [1] and [2] unique ids (optional), [3] extensions.
        let mut fields = tbs;
        if fields.first() == Some(&TAG_VERSION) {
            fields = read_tlv(fields)?.2;
        }
        for _ in 0..4 {
            fields = read_tlv(fields)?.2;
        }
        let (tag, _, after_subject) = read_tlv(fields)?;
        if tag != TAG_SEQUENCE {
            return None;
        }
        let subject = fields.get(..fields.len() - after_subject.len())?;
        fields = read_tlv(after_subject)?.2;
        while matches!(
            fields.first(),
            Some(&TAG_ISSUER_UNIQUE_ID) | Some(&TAG_SUBJECT_UNIQUE_ID)
        ) {
            fields = read_tlv(fields)?.2;
        }
        let (tag, extensions, after) = read_tlv(fields)?;
        if tag != TAG_EXTENSIONS || !after.is_empty() {
            return None;
        }
        let (tag, extensions, after) = read_tlv(extensions)?;
        if tag != TAG_SEQUENCE || !after.is_empty() {
            return None;
        }
        Self::new(subject, subject_key_id(extensions)?)
    }

    /// An issuer with the Subject Name `name` (complete DER `Name`) and Subject Key Identifier
    /// `key_id`. Returns `None` if `name` is not exactly one DER SEQUENCE, is empty (an Issuer
    /// has to be a non-empty distinguished name, RFC 5280 4.1.2.4) or is longer than
    /// [`MAX_ISSUER_NAME_DER_LEN`].
    pub fn new(name: &[u8], key_id: [u8; ISSUER_KEY_ID_LEN]) -> Option<Self> {
        let (tag, rdns, rest) = read_tlv(name)?;
        if tag != TAG_SEQUENCE || !rest.is_empty() || rdns.is_empty() {
            return None;
        }
        let mut stored = [0u8; MAX_ISSUER_NAME_DER_LEN];
        stored.get_mut(..name.len())?.copy_from_slice(name);
        Some(Self {
            name: stored,
            name_len: name.len(),
            key_id,
        })
    }

    /// The Subject Name as complete DER, the Issuer of the endorsement certificate.
    pub fn name(&self) -> &[u8] {
        self.name.get(..self.name_len).unwrap_or(&[])
    }

    /// The Subject Key Identifier, the Authority Key Identifier of the endorsement certificate.
    pub fn key_id(&self) -> &[u8; ISSUER_KEY_ID_LEN] {
        &self.key_id
    }
}

/// Splits one DER element off `buf`: its tag, its content and what follows it.
///
/// Only single byte tags and lengths up to two bytes are understood, which is all a certificate
/// holds up to its extensions.
fn read_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    if tag & 0x1F == 0x1F {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 2 {
            return None;
        }
        let (len_bytes, rest) = rest.split_at_checked(count)?;
        let len = len_bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, rest)
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((tag, content, rest))
}

/// The value of the one subjectKeyIdentifier extension in `extensions` (the content of the
/// `Extensions` SEQUENCE).
fn subject_key_id(extensions: &[u8]) -> Option<[u8; ISSUER_KEY_ID_LEN]> {
    let mut rest = extensions;
    let mut found = None;
    while !rest.is_empty() {
        let (tag, extension, after) = read_tlv(rest)?;
        rest = after;
        if tag != TAG_SEQUENCE {
            return None;
        }
        let (tag, oid, fields) = read_tlv(extension)?;
        if tag != TAG_OID {
            return None;
        }
        if oid != OID_SUBJECT_KEY_IDENTIFIER {
            continue;
        }
        if found.is_some() {
            return None;
        }
        // Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
        let (mut tag, mut value, mut after) = read_tlv(fields)?;
        if tag == TAG_BOOLEAN {
            (tag, value, after) = read_tlv(after)?;
        }
        if tag != TAG_OCTET_STRING || !after.is_empty() {
            return None;
        }
        // SubjectKeyIdentifier ::= KeyIdentifier ::= OCTET STRING
        let (tag, key_id, after) = read_tlv(value)?;
        if tag != TAG_OCTET_STRING || !after.is_empty() {
            return None;
        }
        found = Some(<[u8; ISSUER_KEY_ID_LEN]>::try_from(key_id).ok()?);
    }
    found
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// A CA certificate made by OpenSSL, shaped like the DPE exported CDI certificate: a Subject of
    /// a PrintableString `CN=DPE Exported CDI` and a 64 character `serialNumber`, in that order,
    /// and subjectKeyIdentifier, basicConstraints and keyUsage extensions.
    const OPENSSL_DPE_SHAPED_CERT: &str = concat!(
        "3082024e308201d3a003020102021449c09dae953c6e52f055f1e4aea99167a58ee8bb300a06082a8648ce3d04030330",
        "663119301706035504031310445045204578706f72746564204344493149304706035504051340303031313232333334",
        "343535363637373838393961616262636364646565666630303131323233333434353536363737383839396161626263",
        "63646465656666301e170d3236313231353137313633375a170d3336313231323137313633375a306631193017060355",
        "04031310445045204578706f727465642043444931493047060355040513403030313132323333343435353636373738",
        "383939616162626363646465656666303031313232333334343535363637373838393961616262636364646565666630",
        "76301006072a8648ce3d020106052b81040022036200046972fd75aa58ca88b4a07339d78ae003e84dc416295e30bacf",
        "31b789c6e7b3348cdc1adb86538492a73a08bb3b8aeb0128ee80e0d32046db0e75a3532b1521f9503d9c9bbd56df174b",
        "72ef6a28590fe7c038c588fd4953e3b2472cd0aa460111a3423040301d0603551d0e04160414e2c97e94d827b129419f",
        "cced3490dec60f8627ae300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020204300a06082a",
        "8648ce3d0403030369003066023100bbb7ddbfce537d55841a5ca97315d735e66a17440fb0954987719f1dfeb17d4024",
        "58962d9a2fcbe714ada47c7f271186023100be4f56d8976acd6cc51ba4ddb74a5ca4519855a8556d9a3424a65bf2f5c4",
        "803d52f36f41f4ac7ea64f5f4e62393fd431",
    );
    const OPENSSL_CERT_SKI: [u8; ISSUER_KEY_ID_LEN] = [
        0xE2, 0xC9, 0x7E, 0x94, 0xD8, 0x27, 0xB1, 0x29, 0x41, 0x9F, 0xCC, 0xED, 0x34, 0x90, 0xDE,
        0xC6, 0x0F, 0x86, 0x27, 0xAE,
    ];

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = std::vec![tag];
        match content.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n <= 0xFF => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    /// `Name` of two RDNs, `CN` then `serialNumber`, both PrintableString, in the order in which
    /// the DPE names its certificates.
    fn name(serial: &str, cn: &str) -> Vec<u8> {
        let rdn = |oid: &[u8], value: &str| {
            tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(TAG_OID, oid), tlv(0x13, value.as_bytes())].concat(),
                ),
            )
        };
        tlv(
            0x30,
            &[rdn(&[0x55, 4, 3], cn), rdn(&[0x55, 4, 5], serial)].concat(),
        )
    }

    fn dpe_name() -> Vec<u8> {
        name(&"ab".repeat(32), "DPE Exported CDI")
    }

    fn ski_ext(key_id: &[u8], critical: bool) -> Vec<u8> {
        let mut body = tlv(TAG_OID, &OID_SUBJECT_KEY_IDENTIFIER);
        if critical {
            body.extend(tlv(TAG_BOOLEAN, &[0xFF]));
        }
        body.extend(tlv(TAG_OCTET_STRING, &tlv(TAG_OCTET_STRING, key_id)));
        tlv(TAG_SEQUENCE, &body)
    }

    /// basicConstraints, critical, CA:TRUE.
    fn bc_ext() -> Vec<u8> {
        tlv(
            TAG_SEQUENCE,
            &[
                tlv(TAG_OID, &[0x55, 0x1D, 0x13]),
                tlv(TAG_BOOLEAN, &[0xFF]),
                tlv(
                    TAG_OCTET_STRING,
                    &tlv(TAG_SEQUENCE, &tlv(TAG_BOOLEAN, &[0xFF])),
                ),
            ]
            .concat(),
        )
    }

    /// A certificate with `subject` and the extensions `exts`; `unique_ids` adds the optional
    /// `[1]` and `[2]` fields before the extensions.
    fn cert_with(subject: &[u8], exts: &[Vec<u8>], unique_ids: bool) -> Vec<u8> {
        let sig_alg = tlv(
            TAG_SEQUENCE,
            &tlv(TAG_OID, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 3]),
        );
        let validity = tlv(
            TAG_SEQUENCE,
            &[tlv(0x18, b"20230101000000Z"), tlv(0x18, b"99991231235959Z")].concat(),
        );
        let spki = tlv(
            TAG_SEQUENCE,
            &[sig_alg.clone(), tlv(0x03, &[0, 1, 2, 3])].concat(),
        );
        let mut fields = [
            tlv(TAG_VERSION, &tlv(0x02, &[2])),
            tlv(0x02, &[0x7F, 1, 2, 3]),
            sig_alg.clone(),
            name(&"cd".repeat(32), "RT Alias"),
            validity,
            subject.to_vec(),
            spki,
        ]
        .concat();
        if unique_ids {
            fields.extend(tlv(TAG_ISSUER_UNIQUE_ID, &[0, 1, 2]));
            fields.extend(tlv(TAG_SUBJECT_UNIQUE_ID, &[0, 3, 4, 5]));
        }
        fields.extend(tlv(TAG_EXTENSIONS, &tlv(TAG_SEQUENCE, &exts.concat())));
        tlv(
            TAG_SEQUENCE,
            &[tlv(TAG_SEQUENCE, &fields), sig_alg, tlv(0x03, &[0, 9, 9])].concat(),
        )
    }

    fn cert(exts: &[Vec<u8>]) -> Vec<u8> {
        cert_with(&dpe_name(), exts, false)
    }

    const KEY_ID: [u8; ISSUER_KEY_ID_LEN] = [0x5A; ISSUER_KEY_ID_LEN];

    #[test]
    fn reads_an_openssl_certificate() {
        let der = unhex(OPENSSL_DPE_SHAPED_CERT);
        let issuer = EndorsementIssuer::from_cert(&der).unwrap();
        assert_eq!(issuer.key_id(), &OPENSSL_CERT_SKI);
        // The Subject Name is the 104 bytes that start at the subject field, and OpenSSL's
        // PrintableString name is the one this test builds.
        let want = name(
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "DPE Exported CDI",
        );
        assert_eq!(want.len(), 104);
        assert_eq!(issuer.name(), &want[..]);
        assert!(der.windows(want.len()).any(|w| w == &want[..]));
    }

    #[test]
    fn reads_the_subject_and_the_key_identifier() {
        let issuer =
            EndorsementIssuer::from_cert(&cert(&[bc_ext(), ski_ext(&KEY_ID, false)])).unwrap();
        assert_eq!(issuer.name(), &dpe_name()[..]);
        assert_eq!(issuer.key_id(), &KEY_ID);
    }

    #[test]
    fn reads_a_critical_key_identifier_before_other_extensions() {
        let issuer =
            EndorsementIssuer::from_cert(&cert(&[ski_ext(&KEY_ID, true), bc_ext()])).unwrap();
        assert_eq!(issuer.key_id(), &KEY_ID);
    }

    #[test]
    fn skips_the_optional_unique_ids() {
        let der = cert_with(&dpe_name(), &[ski_ext(&KEY_ID, false)], true);
        let issuer = EndorsementIssuer::from_cert(&der).unwrap();
        assert_eq!(issuer.name(), &dpe_name()[..]);
        assert_eq!(issuer.key_id(), &KEY_ID);
    }

    #[test]
    fn rejects_bytes_after_the_certificate() {
        let mut der = cert(&[ski_ext(&KEY_ID, false)]);
        der.push(0);
        assert_eq!(EndorsementIssuer::from_cert(&der), None);
    }

    #[test]
    fn rejects_a_missing_key_identifier() {
        assert_eq!(EndorsementIssuer::from_cert(&cert(&[bc_ext()])), None);
    }

    #[test]
    fn rejects_a_repeated_key_identifier() {
        let der = cert(&[ski_ext(&KEY_ID, false), bc_ext(), ski_ext(&KEY_ID, false)]);
        assert_eq!(EndorsementIssuer::from_cert(&der), None);
    }

    #[test]
    fn rejects_a_key_identifier_of_the_wrong_size() {
        for len in [0, 1, 19, 21, 32] {
            let der = cert(&[ski_ext(&std::vec![7u8; len], false)]);
            assert_eq!(EndorsementIssuer::from_cert(&der), None, "{len} bytes");
        }
    }

    #[test]
    fn rejects_a_subject_name_that_does_not_fit() {
        let fits = name(&"ab".repeat(32), &"c".repeat(16));
        assert!(fits.len() <= MAX_ISSUER_NAME_DER_LEN);
        assert!(
            EndorsementIssuer::from_cert(&cert_with(&fits, &[ski_ext(&KEY_ID, false)], false))
                .is_some()
        );
        // The name crosses 0x80 bytes, so its header gains a length byte.
        let longest = name(&"ab".repeat(32), &"c".repeat(MAX_ISSUER_NAME_DER_LEN));
        assert!(longest.len() > MAX_ISSUER_NAME_DER_LEN);
        assert_eq!(
            EndorsementIssuer::from_cert(&cert_with(&longest, &[ski_ext(&KEY_ID, false)], false)),
            None
        );
    }

    #[test]
    fn rejects_an_empty_subject_name() {
        // An Issuer has to be a non-empty distinguished name (RFC 5280 4.1.2.4).
        let empty = [TAG_SEQUENCE, 0x00];
        let der = cert_with(&empty, &[ski_ext(&KEY_ID, false)], false);
        assert_eq!(EndorsementIssuer::from_cert(&der), None);
        assert_eq!(EndorsementIssuer::new(&empty, KEY_ID), None);
    }

    #[test]
    fn rejects_every_truncation_without_panicking() {
        let der = unhex(OPENSSL_DPE_SHAPED_CERT);
        for len in 0..der.len() {
            assert_eq!(EndorsementIssuer::from_cert(&der[..len]), None, "{len}");
        }
    }

    #[test]
    fn new_wants_exactly_one_name() {
        let name = dpe_name();
        assert!(EndorsementIssuer::new(&name, KEY_ID).is_some());
        assert_eq!(
            EndorsementIssuer::new(&name[..name.len() - 1], KEY_ID),
            None
        );
        let mut two = name.clone();
        two.extend_from_slice(&name);
        assert_eq!(EndorsementIssuer::new(&two, KEY_ID), None);
        assert_eq!(EndorsementIssuer::new(&[0x31, 0x00], KEY_ID), None);
        assert_eq!(EndorsementIssuer::new(&[], KEY_ID), None);
    }
}
