// Licensed under the Apache-2.0 license

use crate::error::{CaliptraApiError, CaliptraApiResult, OcpLockError};
use crate::sha::{hash_all_staged, HashAlgo, HASH_ALL_STAGED_WORK_SIZE};
pub use caliptra_api::mailbox::{
    HpkeAlgorithms, HpkeHandle, InvokeDpeReq, OcpLockClearKeyCacheReq, OcpLockClearKeyCacheResp,
    OcpLockDeriveMekReq, OcpLockDeriveMekResp, OcpLockEnableMpkReq, OcpLockEnableMpkResp,
    OcpLockEnumerateHpkeHandlesReq, OcpLockEnumerateHpkeHandlesResp, OcpLockGenerateMekReq,
    OcpLockGenerateMekResp, OcpLockGenerateMpkReq, OcpLockGenerateMpkResp, OcpLockGetAlgorithmsReq,
    OcpLockGetAlgorithmsResp, OcpLockGetHpkePubKeyReq, OcpLockGetHpkePubKeyResp,
    OcpLockGetStatusReq, OcpLockGetStatusResp, OcpLockInitializeMekSecretReq,
    OcpLockInitializeMekSecretResp, OcpLockMixMpkReq, OcpLockMixMpkResp,
    OcpLockReportHekMetadataReq, OcpLockReportHekMetadataResp, OcpLockRewrapMpkReq,
    OcpLockRewrapMpkResp, OcpLockRotateHpkeKeyReq, OcpLockRotateHpkeKeyResp,
    OcpLockTestAccessKeyReq, OcpLockTestAccessKeyResp, OcpLockUnloadMekReq, OcpLockUnloadMekResp,
    Request, Response, SealedAccessKey, WrappedKey, MLKEM1024_ENCAPS_KEY_SIZE,
    OCP_LOCK_MAX_HPKE_PUBKEY_LEN,
};
use caliptra_mcu_libsyscall_caliptra::caliptra::Caliptra;
use caliptra_mcu_libsyscall_caliptra::mailbox::Mailbox;
use caliptra_mcu_libsyscall_caliptra::mailbox::MailboxError;
use caliptra_mcu_libsyscall_caliptra::otp::Otp;
use caliptra_mcu_libtock_platform::ErrorCode;
use caliptra_ocp_eat::CborEncoder;

use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use const_oid::db::rfc5912::ECDSA_WITH_SHA_384;
use der::asn1::{BitStringRef, GeneralizedTime, ObjectIdentifier, UintRef};
use der::{AnyRef, Sequence, ValueOrd};
use spki::{AlgorithmIdentifier, SubjectPublicKeyInfo};

mod x509;

/// Largest `cert_buf` length `get_hpke_public_key_x509` uses when ML-DSA-87 signs in place: the
/// longest TBS it accepts, the signature headers, the DPE staging and the digest.
pub const ENDORSEMENT_CERT_IN_PLACE_SIGN_LEN: usize = x509::IN_PLACE_SIGN_LEN;

const SHA384_HASH_SIZE: usize = 48;
const MAX_HEK_SLOTS: usize = 8;
const MIN_HEK_SLOTS: usize = 4;

// Mirrors the HEK state values returned by the Caliptra userspace driver.
#[derive(Debug, Clone, PartialEq, Eq, TryFromBytes, IntoBytes, KnownLayout, Immutable, Default)]
#[repr(u16)]
pub enum HekSeedState {
    #[default]
    Unused = 0x0,
    Programmed = 0x1,
    ProgrammedPendingReset = 0x2,
    ProgrammedCorrupted = 0x3,
    Permanent = 0x4,
    Sanitized = 0x5,
    SanitizedPendingReset = 0x6,
    SanitizedCorrupted = 0x7,
}

impl TryFrom<u16> for HekSeedState {
    type Error = ();

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unused),
            1 => Ok(Self::Programmed),
            2 => Ok(Self::ProgrammedPendingReset),
            3 => Ok(Self::ProgrammedCorrupted),
            4 => Ok(Self::Permanent),
            5 => Ok(Self::Sanitized),
            6 => Ok(Self::SanitizedPendingReset),
            7 => Ok(Self::SanitizedCorrupted),
            _ => Err(()),
        }
    }
}

impl HekSeedState {
    fn from_seed_bytes(seed_bytes: &[u8; 48], active_state: &HekSeedState) -> Self {
        if *active_state == HekSeedState::Permanent {
            return HekSeedState::Permanent;
        }
        if seed_bytes.iter().all(|&b| b == 0x00) {
            HekSeedState::Unused
        } else if seed_bytes.iter().all(|&b| b == 0xFF) {
            HekSeedState::Sanitized
        } else {
            HekSeedState::Programmed
        }
    }
}

pub trait RuntimeConfig: Send + Sync {
    /// Returns the serial number of the HPKE endorsement certificate.
    ///
    /// `hpke_pub_key_digest` is the SHA-384 digest of the raw HPKE public key that the
    /// certificate endorses, and `algorithm` is the algorithm that signs it. RFC 5280 section
    /// 4.1.2.2 requires the serial number to be unique for every certificate of an issuer, and
    /// TCG MEK-MPA requires it to be device unique, so it must not be a constant. The default
    /// takes 20 bytes of the digest, a different window for each algorithm so that the ECDSA-
    /// and ML-DSA-signed certificates of one key differ, then clears the sign bit and forces
    /// the first octet non-zero, the masking of caliptra-sw `x509::ecc_cert_sn`.
    fn endorsement_cert_serial_number(
        &self,
        hpke_pub_key_digest: &[u8; SHA384_HASH_SIZE],
        algorithm: EndorsementAlgorithm,
    ) -> [u8; 20] {
        let start = match algorithm {
            EndorsementAlgorithm::EcdsaP384Sha384 => 0,
            EndorsementAlgorithm::MlDsa87 => 20,
        };
        let mut serial_number = [0u8; 20];
        serial_number.copy_from_slice(&hpke_pub_key_digest[start..start + 20]);
        serial_number[0] &= 0x7F;
        serial_number[0] |= 0x04;
        serial_number
    }

    fn ekp_mode_active(&self) -> bool {
        false
    }
}

async fn execute_mailbox_cmd(
    mailbox: &Mailbox,
    cmd: u32,
    req_bytes: &mut [u8],
    resp_bytes: &mut [u8],
) -> CaliptraApiResult<usize> {
    mailbox
        .populate_checksum(cmd, req_bytes)
        .map_err(CaliptraApiError::Syscall)?;
    match mailbox.execute(cmd, req_bytes, resp_bytes).await {
        Ok(size) => Ok(size),
        Err(MailboxError::ErrorCode(ErrorCode::Busy)) => Err(CaliptraApiError::MailboxBusy),
        Err(e) => Err(CaliptraApiError::Mailbox(e)),
    }
}

pub const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum EndorsementAlgorithm {
    #[default]
    EcdsaP384Sha384,
    MlDsa87,
}

impl EndorsementAlgorithm {
    pub fn signature_oid(&self) -> ObjectIdentifier {
        match self {
            Self::EcdsaP384Sha384 => ECDSA_WITH_SHA_384,
            Self::MlDsa87 => ID_ML_DSA_87,
        }
    }
}

impl TryFrom<u32> for EndorsementAlgorithm {
    type Error = CaliptraApiError;

    fn try_from(algo: u32) -> Result<Self, Self::Error> {
        // MCU mailbox EndorsementAlgorithm wire values.
        match algo {
            0x1 => Ok(Self::EcdsaP384Sha384),
            0x2 => Ok(Self::MlDsa87),
            _ => Err(CaliptraApiError::AsymAlgoUnsupported),
        }
    }
}

impl From<EndorsementAlgorithm> for u32 {
    fn from(algo: EndorsementAlgorithm) -> Self {
        match algo {
            EndorsementAlgorithm::EcdsaP384Sha384 => 0x1,
            EndorsementAlgorithm::MlDsa87 => 0x2,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[repr(u16)]
pub enum SekState {
    #[default]
    Unused = 0x0,
    Programmed = 0x1,
    Sanitized = 0x2,
}

impl TryFrom<u16> for SekState {
    type Error = CaliptraApiError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Unused),
            1 => Ok(Self::Programmed),
            2 => Ok(Self::Sanitized),
            _ => Err(CaliptraApiError::InvalidArgSize),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct HpkeIdentifiers {
    pub kem_id: u16,
    pub kdf_id: u16,
    pub aead_id: u16,
}

impl TryFrom<HpkeIdentifiers> for HpkeAlgorithms {
    type Error = CaliptraApiError;

    fn try_from(idents: HpkeIdentifiers) -> Result<Self, Self::Error> {
        match (idents.kem_id, idents.kdf_id, idents.aead_id) {
            (0x0011, 2, 2) => Ok(HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM),
            (0x0042, 2, 2) => Ok(HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM),
            (0x0051, 2, 2) => Ok(HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM),
            _ => Err(CaliptraApiError::OcpLock(
                OcpLockError::RUNTIME_HPKE_UNSUPPORTED_ALGORITHM,
            )),
        }
    }
}

impl TryFrom<HpkeAlgorithms> for HpkeIdentifiers {
    type Error = CaliptraApiError;

    fn try_from(alg: HpkeAlgorithms) -> Result<Self, Self::Error> {
        match alg {
            HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM => Ok(HpkeIdentifiers {
                kem_id: 0x0011,
                kdf_id: 0x0002,
                aead_id: 0x0002,
            }),
            HpkeAlgorithms::ML_KEM_1024_HKDF_SHA384_AES_256_GCM => Ok(HpkeIdentifiers {
                kem_id: 0x0042,
                kdf_id: 0x0002,
                aead_id: 0x0002,
            }),
            HpkeAlgorithms::ML_KEM_1024_ECDH_P384_HKDF_SHA384_AES_256_GCM => Ok(HpkeIdentifiers {
                kem_id: 0x0051,
                kdf_id: 0x0002,
                aead_id: 0x0002,
            }),
            _ => Err(CaliptraApiError::OcpLock(
                OcpLockError::RUNTIME_HPKE_UNSUPPORTED_ALGORITHM,
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Extension<'a> {
    pub extn_id: ObjectIdentifier,
    #[asn1(default = "Default::default")]
    pub critical: bool,
    #[asn1(type = "OCTET STRING")]
    pub extn_value: &'a [u8],
}
// TODO(clundin): Should this be documented somewhere?
// TODO(clundin): Do we need to allow externally supplied labels (I don't think so)?

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EcdsaSignature<'a> {
    pub r: der::asn1::UintRef<'a>,
    pub s: der::asn1::UintRef<'a>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct BasicConstraints {
    pub ca: Option<bool>,
    pub path_len: Option<u8>,
}

/// Label used for DPE KDF

#[derive(Clone, Debug, Eq, PartialEq, Sequence, ValueOrd)]
pub struct AttributeTypeAndValue<'a> {
    pub oid: ObjectIdentifier,
    pub value: AnyRef<'a>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Validity {
    pub not_before: GeneralizedTime,
    pub not_after: GeneralizedTime,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct TbsCertificate<'a> {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", constructed = "true")]
    pub version: u8,
    pub serial_number: UintRef<'a>,
    pub signature: AlgorithmIdentifier<AnyRef<'a>>,
    pub issuer: AnyRef<'a>,
    pub validity: Validity,
    pub subject: AnyRef<'a>,
    pub subject_public_key_info: SubjectPublicKeyInfo<AnyRef<'a>, BitStringRef<'a>>,
    #[asn1(
        context_specific = "3",
        tag_mode = "EXPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub extensions: Option<[Extension<'a>; 3]>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Certificate<'a> {
    pub tbs_certificate: TbsCertificate<'a>,
    pub signature_algorithm: AlgorithmIdentifier<AnyRef<'a>>,
    pub signature: BitStringRef<'a>,
}

#[allow(async_fn_in_trait)]
pub trait OcpLockSigner {
    async fn sign(&self, label: &[u8], data: &[u8], signature: &mut [u8]) -> CaliptraApiResult<()>;
    fn signature_size(&self) -> usize;
    fn algorithm(&self) -> EndorsementAlgorithm;
}

/// SHA-384 of `data` via Caliptra `CM_SHA_*`, staging the mailbox I/O in the
/// first 416 B of `work`.
async fn cm_sha384(
    data: &[u8],
    work: &mut [u8],
    digest: &mut [u8; SHA384_HASH_SIZE],
) -> CaliptraApiResult<()> {
    let work = work
        .first_chunk_mut::<HASH_ALL_STAGED_WORK_SIZE>()
        .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
    hash_all_staged(HashAlgo::Sha384, data, work, digest)
        .await
        .map_err(|e| match e {
            mcu_error::codes::MAILBOX_BUSY => CaliptraApiError::MailboxBusy,
            _ => CaliptraApiError::InvalidResponse,
        })
}

pub struct OcpLock<'a> {
    mailbox: &'a Mailbox,
    config: &'static dyn RuntimeConfig,
}

impl OcpLock<'_> {
    // TODO(#2049): Calculate MAX_ENDORSEMENT_CERT_SIZE at build time based on the active algorithms.
    pub const MAX_ENDORSEMENT_CERT_SIZE: usize = 12 * 1024;
    pub const DPE_LABEL: &'static [u8] = b"MCU FW HPKE Endorsement";
    pub const EKP_DPE_LABEL: &'static [u8] = b"MCU EKP Attestation";
    pub const ENDORSEMENT_CERT_CN: &'static [u8] = b"Caliptra MCU OCP LOCK Endorsement";
    pub const ENDORSEMENT_CERT_ISSUER_CN: &'static [u8] = b"DPE Leaf";
    pub const KEY_USAGE_KEY_ENCIPHERMENT: &'static [u8] = &[0x20];

    pub const X509_VERSION_3: u8 = 2; // v3 is encoded as 2
    pub const VALIDITY_NOT_BEFORE: &'static str = "2023-01-01T00:00:00Z";
    pub const VALIDITY_NOT_AFTER: &'static str = "9999-12-31T23:59:59Z";

    // P384 signature components size
    pub const P384_SCALAR_SIZE: usize = 48;
    pub const P384_SIGNATURE_SIZE: usize = 96;
    pub const P384_PUB_KEY_SIZE: usize = 1 + 2 * Self::P384_SCALAR_SIZE;

    // ML-DSA-87 signature size (FIPS 204)
    pub const MLDSA87_SIGNATURE_SIZE: usize = 4627;

    // Temp buffer sizes
    pub const SUBJECT_DER_BUF_SIZE: usize = 64;
    pub const ISSUER_DER_BUF_SIZE: usize = 64;
    pub const HPKE_IDENTS_DER_BUF_SIZE: usize = 32;
    pub const BASIC_CONSTRAINTS_DER_BUF_SIZE: usize = 16;
    pub const KEY_USAGE_DER_BUF_SIZE: usize = 16;
    pub const SIGNATURE_DER_BUF_SIZE: usize = 128;
    pub const MAX_SIGNATURE_BYTES: usize = 4627;
}

impl<'a> OcpLock<'a> {
    pub fn new(mailbox: &'a Mailbox, config: &'static dyn RuntimeConfig) -> Self {
        Self { mailbox, config }
    }

    async fn execute<R: Request>(&self, req: &mut R) -> CaliptraApiResult<R::Resp>
    where
        R::Resp: Default,
    {
        let mut resp = R::Resp::default();
        execute_mailbox_cmd(
            self.mailbox,
            R::ID.into(),
            req.as_mut_bytes(),
            resp.as_mut_bytes(),
        )
        .await?;
        Ok(resp)
    }

    async fn execute_in_place<R: Request>(
        &self,
        req: &mut R,
        resp: &mut R::Resp,
    ) -> CaliptraApiResult<()> {
        execute_mailbox_cmd(
            self.mailbox,
            R::ID.into(),
            req.as_mut_bytes(),
            resp.as_mut_bytes(),
        )
        .await?;
        Ok(())
    }

    pub async fn report_hek_metadata(
        &self,
        req: &mut OcpLockReportHekMetadataReq,
    ) -> CaliptraApiResult<OcpLockReportHekMetadataResp> {
        self.execute(req).await
    }

    pub async fn get_algorithms(&self) -> CaliptraApiResult<OcpLockGetAlgorithmsResp> {
        let mut req = OcpLockGetAlgorithmsReq::default();
        self.execute(&mut req).await
    }

    pub async fn initialize_mek_secret(
        &self,
        req: &mut OcpLockInitializeMekSecretReq,
    ) -> CaliptraApiResult<OcpLockInitializeMekSecretResp> {
        self.execute(req).await
    }

    pub async fn mix_mpk(
        &self,
        req: &mut OcpLockMixMpkReq,
    ) -> CaliptraApiResult<OcpLockMixMpkResp> {
        self.execute(req).await
    }

    pub async fn derive_mek(
        &self,
        req: &mut OcpLockDeriveMekReq,
    ) -> CaliptraApiResult<OcpLockDeriveMekResp> {
        self.execute(req).await
    }

    pub async fn enumerate_hpke_handles(
        &self,
        resp: &mut OcpLockEnumerateHpkeHandlesResp,
    ) -> CaliptraApiResult<()> {
        let mut req = OcpLockEnumerateHpkeHandlesReq::default();
        self.execute_in_place(&mut req, resp).await
    }

    pub async fn rotate_hpke_key(
        &self,
        req: &mut OcpLockRotateHpkeKeyReq,
    ) -> CaliptraApiResult<OcpLockRotateHpkeKeyResp> {
        self.execute(req).await
    }

    pub async fn generate_mek(&self) -> CaliptraApiResult<OcpLockGenerateMekResp> {
        let mut req = OcpLockGenerateMekReq::default();
        self.execute(&mut req).await
    }

    pub async fn get_hpke_pub_key(
        &self,
        req: &mut OcpLockGetHpkePubKeyReq,
    ) -> CaliptraApiResult<OcpLockGetHpkePubKeyResp> {
        self.execute(req).await
    }

    /// Hashes the TBS at `cert_buf[TBS_START..tbs_end]`, then signs the digest into `cert_buf`
    /// from `sig_off`, so in-place ML-DSA-87 staging leaves the TBS intact.
    async fn hash_and_sign_tbs<S: OcpLockSigner>(
        cert_buf: &mut [u8],
        tbs_end: usize,
        sig_off: usize,
        signer: &S,
    ) -> CaliptraApiResult<()> {
        // The digest waits in the last 48 B of `cert_buf`, not in the future.
        let (buf, digest) = cert_buf
            .split_last_chunk_mut::<SHA384_HASH_SIZE>()
            .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
        let (tbs, work) = buf
            .split_at_mut_checked(tbs_end)
            .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
        let tbs = tbs
            .get(x509::TBS_START..)
            .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
        cm_sha384(tbs, work, digest).await?;
        let sig_buf = buf
            .get_mut(sig_off..)
            .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
        signer.sign(Self::DPE_LABEL, digest, sig_buf).await
    }

    /// Wraps `hpke_handle` with an X.509 certificate signed by the MCU FW DPE
    /// context using the signer's negotiated endorsement algorithm.
    /// `cert_buf` must hold the 1,684 B GET_HPKE_PUB_KEY response, the TBS plus 468 B (offset 4,
    /// CM_SHA staging and digest), and the signature plus the 48 B digest from the TBS end (18 B
    /// later for ML-DSA-87); ML-DSA-87 signs in place when 7,294 B follow the TBS. The serial
    /// number's key hash needs 464 B (CM_SHA staging and digest) ahead of the response, so
    /// `cert_buf` must be at least 2,148 B.
    pub async fn get_hpke_public_key_x509<S: OcpLockSigner>(
        &self,
        handle: &HpkeHandle,
        cert_buf: &mut [u8],
        signer: &S,
    ) -> CaliptraApiResult<usize> {
        // The response goes to the tail of `cert_buf`, so this future does not hold it.
        let rsp_off = x509::pub_key_resp_offset(cert_buf.len())?;
        let rsp = cert_buf
            .get_mut(rsp_off..rsp_off + x509::PUB_KEY_RESP_LEN)
            .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
        rsp.fill(0);
        let mut req = OcpLockGetHpkePubKeyReq {
            hpke_handle: handle.handle,
            ..Default::default()
        };
        execute_mailbox_cmd(
            self.mailbox,
            OcpLockGetHpkePubKeyReq::ID.into(),
            req.as_mut_bytes(),
            rsp,
        )
        .await?;

        // The serial number is derived from the endorsed key (see `RuntimeConfig`). The key is
        // hashed in the free space ahead of the response; nothing there needs to survive, and
        // `finish_cert` zeroes whatever the certificate does not use.
        let (head, rsp) = cert_buf.split_at_mut(rsp_off);
        let (work, digest) = head
            .split_last_chunk_mut::<SHA384_HASH_SIZE>()
            .ok_or(CaliptraApiError::InvalidArgBufferTooSmall)?;
        cm_sha384(x509::pub_key(rsp)?, work, digest).await?;

        let sig_alg = signer.algorithm();
        // Scoped so that the future does not hold the serial number across the later awaits.
        let tbs_end = {
            let serial_number = self.config.endorsement_cert_serial_number(digest, sig_alg);
            x509::write_tbs(
                cert_buf,
                rsp_off,
                &handle.hpke_algorithm,
                sig_alg,
                &serial_number,
            )?
        };
        let sig_len = signer.signature_size();
        // The signer gets the rest of `cert_buf` from `sig_off`, minus the digest.
        let sig_off = x509::sig_offset(tbs_end, sig_alg, sig_len);
        if cert_buf.len() < sig_off + sig_len + SHA384_HASH_SIZE {
            return Err(CaliptraApiError::InvalidArgBufferTooSmall);
        }
        Self::hash_and_sign_tbs(cert_buf, tbs_end, sig_off, signer).await?;
        x509::finish_cert(cert_buf, tbs_end, sig_off, sig_len, sig_alg)
    }

    pub async fn generate_mpk(
        &self,
        req: &mut OcpLockGenerateMpkReq,
    ) -> CaliptraApiResult<OcpLockGenerateMpkResp> {
        self.execute(req).await
    }

    pub async fn rewrap_mpk(
        &self,
        req: &mut OcpLockRewrapMpkReq,
    ) -> CaliptraApiResult<OcpLockRewrapMpkResp> {
        self.execute(req).await
    }

    pub async fn enable_mpk(
        &self,
        req: &mut OcpLockEnableMpkReq,
    ) -> CaliptraApiResult<OcpLockEnableMpkResp> {
        self.execute(req).await
    }

    pub async fn test_access_key(
        &self,
        req: &mut OcpLockTestAccessKeyReq,
    ) -> CaliptraApiResult<OcpLockTestAccessKeyResp> {
        self.execute(req).await
    }

    pub async fn get_status(&self) -> CaliptraApiResult<OcpLockGetStatusResp> {
        let mut req = OcpLockGetStatusReq::default();
        self.execute(&mut req).await
    }

    pub async fn clear_key_cache(
        &self,
        req: &mut OcpLockClearKeyCacheReq,
    ) -> CaliptraApiResult<OcpLockClearKeyCacheResp> {
        self.execute(req).await
    }

    pub async fn unload_mek(
        &self,
        req: &mut OcpLockUnloadMekReq,
    ) -> CaliptraApiResult<OcpLockUnloadMekResp> {
        self.execute(req).await
    }

    fn init_hek_state_list(
        &self,
        otp_driver: &Otp<caliptra_mcu_libsyscall_caliptra::DefaultSyscalls>,
        num_slots: usize,
        active_state: &HekSeedState,
    ) -> CaliptraApiResult<[HekSeedState; 8]> {
        if !(MIN_HEK_SLOTS..=MAX_HEK_SLOTS).contains(&num_slots) {
            return Err(CaliptraApiError::Syscall(ErrorCode::Invalid));
        }

        let mut hek_state_list = [
            HekSeedState::Unused,
            HekSeedState::Unused,
            HekSeedState::Unused,
            HekSeedState::Unused,
            HekSeedState::Unused,
            HekSeedState::Unused,
            HekSeedState::Unused,
            HekSeedState::Unused,
        ];

        for (idx, slot) in hek_state_list
            .get_mut(..num_slots)
            .into_iter()
            .flatten()
            .enumerate()
        {
            let reg = caliptra_mcu_libsyscall_caliptra::otp::reg::LOCK_HEK_PROD_ALL[idx];
            let mut slot_bytes = [0u8; 48];
            for word_idx in 0..12 {
                let word = otp_driver
                    .read(reg, word_idx as u32)
                    .map_err(CaliptraApiError::Syscall)?;
                slot_bytes[word_idx * 4..(word_idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
            }
            *slot = HekSeedState::from_seed_bytes(&slot_bytes, active_state);
        }

        Ok(hek_state_list)
    }

    /// `report_buf` stages the CM_SHA I/O before signing, so it must be at least 416 B.
    pub async fn get_ocp_lock_epoch_key_report<S: OcpLockSigner>(
        &self,
        nonce: &[u8; 32],
        sek_state: SekState,
        signer: &S,
        report_buf: &mut [u8],
    ) -> CaliptraApiResult<usize> {
        let caliptra_driver = Caliptra::<caliptra_mcu_libsyscall_caliptra::DefaultSyscalls>::new();

        let active_state = HekSeedState::try_from(
            caliptra_driver
                .get_hek_active_state()
                .map_err(CaliptraApiError::Syscall)?,
        )
        .map_err(|_| CaliptraApiError::Syscall(ErrorCode::Fail))?;
        let total_slots = caliptra_driver
            .get_hek_total_slots()
            .map_err(CaliptraApiError::Syscall)?;

        let otp_driver = Otp::<caliptra_mcu_libsyscall_caliptra::DefaultSyscalls>::new();
        let num_slots = total_slots as usize;
        let hek_state_list = self.init_hek_state_list(&otp_driver, num_slots, &active_state)?;

        let remaining_hek_sanitizations = hek_state_list[..num_slots]
            .iter()
            .filter(|&state| matches!(state, HekSeedState::Programmed | HekSeedState::Unused))
            .count();

        let ekp_allowed = self.config.ekp_mode_active();

        let evidence = EkpEvidence {
            nonce,
            ekp_allowed,
            max_hek_sanitizations: total_slots as u16,
            remaining_hek_sanitizations: remaining_hek_sanitizations as u16,
            hek_state: active_state,
            sek_state,
            hek_state_list: &hek_state_list[..num_slots],
        };

        self.sign_and_assemble_ekp_report(&evidence, signer, report_buf)
            .await
    }

    async fn sign_and_assemble_ekp_report<S: OcpLockSigner>(
        &self,
        evidence: &EkpEvidence<'_>,
        signer: &S,
        report_buf: &mut [u8],
    ) -> CaliptraApiResult<usize> {
        let mut evidence_buf = [0u8; 256];
        let mut evidence_encoder = CborEncoder::new(&mut evidence_buf);
        evidence.serialize(&mut evidence_encoder)?;
        let evidence_len = evidence_encoder.len();

        let mut sig_struct_buf = [0u8; 384];
        let mut sig_struct_encoder = CborEncoder::new(&mut sig_struct_buf);
        EkpEvidence::serialize_sig_structure(
            &evidence_buf[..evidence_len],
            &mut sig_struct_encoder,
        )?;
        let sig_struct_len = sig_struct_encoder.len();

        let mut digest = [0u8; SHA384_HASH_SIZE];
        // `report_buf` is free until signing, so it stages the CM_SHA mailbox I/O.
        cm_sha384(&sig_struct_buf[..sig_struct_len], report_buf, &mut digest).await?;

        let sig_len = signer.signature_size();
        if report_buf.len() < sig_len {
            return Err(CaliptraApiError::InvalidArgBufferTooSmall);
        }
        // Pass the full 4-byte-aligned `report_buf` into `signer.sign` first so
        // ML-DSA-87 can stage `SignWithExportedMldsaResp` (7,228 B) in-place
        // without allocating from the scratch pool, then move the 4,627-byte
        // signature to the tail so `out_buf` at the front can hold the
        // COSE_Sign1 report.
        signer
            .sign(Self::EKP_DPE_LABEL, &digest, report_buf)
            .await?;
        let split = report_buf.len() - sig_len;
        report_buf.copy_within(0..sig_len, split);
        let (out_buf, sig_buf) = report_buf.split_at_mut(split);

        let mut report_encoder = CborEncoder::new(out_buf);
        EkpEvidence::assemble_cose_sign1(
            &evidence_buf[..evidence_len],
            sig_buf,
            &mut report_encoder,
        )?;
        let report_len = report_encoder.len();
        report_buf[report_len..].fill(0);

        Ok(report_len)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EkpEvidence<'a> {
    pub nonce: &'a [u8; 32],
    pub ekp_allowed: bool,
    pub max_hek_sanitizations: u16,
    pub remaining_hek_sanitizations: u16,
    pub hek_state: HekSeedState,
    pub sek_state: SekState,
    pub hek_state_list: &'a [HekSeedState],
}

impl EkpEvidence<'_> {
    pub const MAP_HEADER_COUNT: u64 = 9;
    pub const MAP_LABEL: &'static str = "TCG EKP Feature Set Evidence";
    pub const VERSION: &'static str = "1.00";

    pub const CLAIM_MAP_LABEL: u64 = 0;
    pub const CLAIM_VERSION: u64 = 1;
    pub const CLAIM_NONCE: u64 = 2;
    pub const CLAIM_EKP_ALLOWED: u64 = 3;
    pub const CLAIM_MAX_HEK_SANITIZATIONS: u64 = 4;
    pub const CLAIM_REMAINING_HEK_SANITIZATIONS: u64 = 5;
    pub const CLAIM_HEK_STATE: u64 = 6;
    pub const CLAIM_SEK_STATE: u64 = 7;
    pub const CLAIM_HEK_STATE_LIST: u64 = 8;

    pub fn serialize(&self, encoder: &mut CborEncoder) -> Result<(), CaliptraApiError> {
        encoder.encode_map_header(Self::MAP_HEADER_COUNT)?;

        encoder.encode_uint(Self::CLAIM_MAP_LABEL)?;
        encoder.encode_text(Self::MAP_LABEL)?;

        encoder.encode_uint(Self::CLAIM_VERSION)?;
        encoder.encode_text(Self::VERSION)?;

        encoder.encode_uint(Self::CLAIM_NONCE)?;
        encoder.encode_bytes(self.nonce)?;

        encoder.encode_uint(Self::CLAIM_EKP_ALLOWED)?;
        encoder.encode_bool(self.ekp_allowed)?;

        encoder.encode_uint(Self::CLAIM_MAX_HEK_SANITIZATIONS)?;
        encoder.encode_uint(self.max_hek_sanitizations as u64)?;

        encoder.encode_uint(Self::CLAIM_REMAINING_HEK_SANITIZATIONS)?;
        encoder.encode_uint(self.remaining_hek_sanitizations as u64)?;

        encoder.encode_uint(Self::CLAIM_HEK_STATE)?;
        encoder.encode_uint(self.hek_state.clone() as u64)?;

        encoder.encode_uint(Self::CLAIM_SEK_STATE)?;
        encoder.encode_uint(self.sek_state.clone() as u64)?;

        encoder.encode_uint(Self::CLAIM_HEK_STATE_LIST)?;
        encoder.encode_array_header(self.hek_state_list.len() as u64)?;
        for state in self.hek_state_list {
            encoder.encode_uint(state.clone() as u64)?;
        }

        Ok(())
    }

    pub fn serialize_sig_structure(
        ekp_evidence: &[u8],
        encoder: &mut CborEncoder,
    ) -> Result<(), CaliptraApiError> {
        encoder.encode_array_header(4)?;
        encoder.encode_text("Signature1")?;
        encoder.encode_bytes(&[0xA0])?;
        encoder.encode_bytes(&[])?;
        encoder.encode_bytes(ekp_evidence)?;
        Ok(())
    }

    pub fn assemble_cose_sign1(
        ekp_evidence: &[u8],
        signature: &[u8],
        encoder: &mut CborEncoder,
    ) -> Result<(), CaliptraApiError> {
        encoder.encode_cose_sign1_tag()?;
        encoder.encode_array_header(4)?;
        encoder.encode_bytes(&[0xA0])?;
        encoder.encode_map_header(0)?;
        encoder.encode_bytes(ekp_evidence)?;
        encoder.encode_bytes(signature)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DefaultConfig;
    impl RuntimeConfig for DefaultConfig {}

    #[test]
    fn default_endorsement_cert_serial_number_masks_the_key_digest() {
        let mut digest = [0u8; SHA384_HASH_SIZE];
        for (i, b) in digest.iter_mut().enumerate() {
            *b = i as u8;
        }
        // (first octet of the window, serial[0]): sign bit cleared, first octet never zero.
        let cases = [
            (0x00, 0x04),
            (0x38, 0x3C),
            (0x7F, 0x7F),
            (0x80, 0x04),
            (0xDB, 0x5F),
        ];
        // Each algorithm takes its own 20-byte window of the digest.
        for (algorithm, start) in [
            (EndorsementAlgorithm::EcdsaP384Sha384, 0),
            (EndorsementAlgorithm::MlDsa87, 20),
        ] {
            for (first, want) in cases {
                let mut window_digest = digest;
                window_digest[start] = first;
                let serial_number =
                    DefaultConfig.endorsement_cert_serial_number(&window_digest, algorithm);
                assert_eq!(serial_number[0], want);
                assert_eq!(serial_number[1..], window_digest[start + 1..start + 20]);
            }
        }
        // The ECDSA- and ML-DSA-signed certificates of one key get different serial numbers.
        let ecdsa = EndorsementAlgorithm::EcdsaP384Sha384;
        let mldsa = EndorsementAlgorithm::MlDsa87;
        assert_ne!(
            DefaultConfig.endorsement_cert_serial_number(&digest, ecdsa),
            DefaultConfig.endorsement_cert_serial_number(&digest, mldsa)
        );
    }
}
