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
/// Number of HEK slots the OTP layout provides (`LOCK_HEK_PROD_0..7`).
const HEK_SLOTS: usize = caliptra_mcu_libsyscall_caliptra::otp::reg::LOCK_HEK_PROD_ALL.len();
/// Size in bytes of the seed within a HEK slot; the digest (8 bytes) and the ZER marker (8 bytes) follow it.
const HEK_SEED_BYTES: usize = 32;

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
    /// State of one HEK slot from its 48-byte OTP content (seed, digest, ZER marker), as it is now.
    ///
    /// - all 0x00: `Unused`; all 0xFF: `Sanitized`;
    /// - the stored digest matches the digest of the seed and the ZER marker is clear: `Programmed`;
    /// - anything else is corrupted. A sanitize overwrites the slot with 0xFF word by word, so a slot
    ///   with an all-ones word is a half-sanitized slot (`SanitizedCorrupted`); the rest is a damaged
    ///   programmed slot (`ProgrammedCorrupted`).
    fn from_seed_bytes(raw: &[u8; 48]) -> Self {
        if raw.iter().all(|&b| b == 0x00) {
            return HekSeedState::Unused;
        }
        if raw.iter().all(|&b| b == 0xFF) {
            return HekSeedState::Sanitized;
        }
        let digest = caliptra_mcu_otp_digest::caliptra_mcu_otp_digest(
            &raw[..HEK_SEED_BYTES],
            caliptra_mcu_otp_digest::OTP_DIGEST_IV,
            caliptra_mcu_otp_digest::OTP_DIGEST_CONST,
        );
        let mut stored = [0u8; 8];
        stored.copy_from_slice(&raw[HEK_SEED_BYTES..HEK_SEED_BYTES + 8]);
        // A program writes the ZER marker (the last 8 bytes) as zero and a sanitize as all ones: a
        // valid digest with any other marker is a damaged slot.
        let zer_clear = raw[HEK_SEED_BYTES + 8..].iter().all(|&b| b == 0x00);
        if u64::from_le_bytes(stored) == digest && zer_clear {
            HekSeedState::Programmed
        } else if raw.chunks_exact(4).any(|word| word == [0xFF; 4]) {
            HekSeedState::SanitizedCorrupted
        } else {
            HekSeedState::ProgrammedCorrupted
        }
    }

    /// Value of this state as an element of the EKP `HEK_State_List` evidence claim.
    ///
    /// The list has its own five values (unused 0, programmed 1, programmed corrupted 2,
    /// sanitized 3, sanitized corrupted 4), which differ from `HekSeedState`'s numbering. A pending
    /// reset is recorded as the entry it will become, and a permanent HEK has no list value of its
    /// own: its slots were used and then sanitized.
    fn hek_state_list_value(&self) -> u64 {
        match self {
            HekSeedState::Unused => 0,
            HekSeedState::Programmed | HekSeedState::ProgrammedPendingReset => 1,
            HekSeedState::ProgrammedCorrupted => 2,
            HekSeedState::Sanitized
            | HekSeedState::SanitizedPendingReset
            | HekSeedState::Permanent => 3,
            HekSeedState::SanitizedCorrupted => 4,
        }
    }
}

/// `HEK_State` and `Remaining_HEK_Sanitizations` for the report, from the slots as they are now
/// (`list`) and the HEK the device booted with (`boot_state`, `boot_slot`, from the ROM handoff).
///
/// The OTP can change while the device runs (a HEK is programmed or sanitized), so the slots are the
/// source of truth. The boot state only says which HEK is in use: anything that differs from it,
/// another slot being programmed or the booted one being sanitized, is not in use until the next
/// reset, which is a pending reset.
fn summarize_hek_slots(
    boot_state: &HekSeedState,
    boot_slot: usize,
    list: &[HekSeedState],
) -> (HekSeedState, u16) {
    if *boot_state == HekSeedState::Permanent {
        // All slots are consumed.
        return (HekSeedState::Permanent, 0);
    }
    let remaining = list
        .iter()
        .filter(|&state| *state == HekSeedState::Unused)
        .count() as u16;
    let is_corrupted = |state: &HekSeedState| {
        matches!(
            state,
            HekSeedState::ProgrammedCorrupted | HekSeedState::SanitizedCorrupted
        )
    };
    let programmed_slot = list.iter().position(|s| *s == HekSeedState::Programmed);
    let state = match (boot_state, programmed_slot) {
        // The HEK the device booted with is still the programmed one.
        (HekSeedState::Programmed, Some(slot)) if slot == boot_slot => HekSeedState::Programmed,
        // A HEK was programmed after boot, or in a slot other than the one in use.
        (_, Some(_)) => HekSeedState::ProgrammedPendingReset,
        // The HEK the device booted with was sanitized, unless its slot is damaged: a corrupted
        // slot is reported as it is.
        (HekSeedState::Programmed, None) => match list.get(boot_slot) {
            Some(slot) if is_corrupted(slot) => slot.clone(),
            _ => HekSeedState::SanitizedPendingReset,
        },
        // No HEK in use: the last slot that holds the trace of a sanitize, or a damaged one, is
        // the HEK that was in use. Without such a slot nothing was ever programmed.
        (_, None) => list
            .iter()
            .rev()
            .find(|slot| **slot == HekSeedState::Sanitized || is_corrupted(slot))
            .cloned()
            .unwrap_or(HekSeedState::Unused),
    };
    (state, remaining)
}

pub trait RuntimeConfig: Send + Sync {
    fn endorsement_cert_serial_number(&self) -> &[u8; 20];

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
    /// later for ML-DSA-87); ML-DSA-87 signs in place when 7,294 B follow the TBS.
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

        let sig_alg = signer.algorithm();
        let tbs_end = x509::write_tbs(
            cert_buf,
            rsp_off,
            &handle.hpke_algorithm,
            sig_alg,
            self.config.endorsement_cert_serial_number(),
        )?;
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

    /// Reads every HEK slot from the OTP and classifies it.
    fn init_hek_state_list(
        &self,
        otp_driver: &Otp<caliptra_mcu_libsyscall_caliptra::DefaultSyscalls>,
    ) -> CaliptraApiResult<[HekSeedState; HEK_SLOTS]> {
        let mut hek_state_list = [const { HekSeedState::Unused }; HEK_SLOTS];

        for (slot, reg) in hek_state_list
            .iter_mut()
            .zip(caliptra_mcu_libsyscall_caliptra::otp::reg::LOCK_HEK_PROD_ALL)
        {
            let mut slot_bytes = [0u8; 48];
            for word_idx in 0..12 {
                let word = otp_driver
                    .read(reg, word_idx as u32)
                    .map_err(CaliptraApiError::Syscall)?;
                slot_bytes[word_idx * 4..(word_idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
            }
            *slot = HekSeedState::from_seed_bytes(&slot_bytes);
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

        // The HEK the device booted with (ROM handoff). It is Unused when no slot was programmed.
        let boot_state = HekSeedState::try_from(
            caliptra_driver
                .get_hek_active_state()
                .map_err(CaliptraApiError::Syscall)?,
        )
        .map_err(|_| CaliptraApiError::Syscall(ErrorCode::Fail))?;

        let otp_driver = Otp::<caliptra_mcu_libsyscall_caliptra::DefaultSyscalls>::new();
        // The slot the device booted with (0-based); the handoff has no slot when none was programmed.
        let (_, boot_slot) = otp_driver
            .get_hek_metadata()
            .map_err(CaliptraApiError::Syscall)?;
        let hek_state_list = self.init_hek_state_list(&otp_driver)?;
        let (hek_state, remaining_hek_sanitizations) =
            summarize_hek_slots(&boot_state, boot_slot as usize, &hek_state_list);

        let ekp_allowed = self.config.ekp_mode_active();

        let evidence = EkpEvidence {
            nonce,
            ekp_allowed,
            max_hek_sanitizations: HEK_SLOTS as u16,
            remaining_hek_sanitizations,
            hek_state,
            sek_state,
            hek_state_list: &hek_state_list,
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
            encoder.encode_uint(state.hek_state_list_value())?;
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
mod hek_report_tests {
    use super::*;
    use HekSeedState::*;

    fn seed(fill: u8) -> [u8; 48] {
        [fill; 48]
    }

    /// Eight slots in the same state.
    fn all(state: HekSeedState) -> [HekSeedState; 8] {
        core::array::from_fn(|_| state.clone())
    }

    /// A programmed slot: a seed, the digest of the seed, a clear ZER marker.
    fn programmed_slot(seed_byte: u8) -> [u8; 48] {
        let mut raw = [0u8; 48];
        raw[..HEK_SEED_BYTES].fill(seed_byte);
        let digest = caliptra_mcu_otp_digest::caliptra_mcu_otp_digest(
            &raw[..HEK_SEED_BYTES],
            caliptra_mcu_otp_digest::OTP_DIGEST_IV,
            caliptra_mcu_otp_digest::OTP_DIGEST_CONST,
        );
        raw[HEK_SEED_BYTES..HEK_SEED_BYTES + 8].copy_from_slice(&digest.to_le_bytes());
        raw
    }

    #[test]
    fn slot_state_follows_the_otp_content() {
        assert_eq!(HekSeedState::from_seed_bytes(&seed(0x00)), Unused);
        assert_eq!(HekSeedState::from_seed_bytes(&seed(0xFF)), Sanitized);
        assert_eq!(
            HekSeedState::from_seed_bytes(&programmed_slot(0x5A)),
            Programmed
        );
    }

    #[test]
    fn a_slot_whose_digest_does_not_match_the_seed_is_programmed_corrupted() {
        let mut bad_digest = programmed_slot(0x5A);
        bad_digest[HEK_SEED_BYTES] ^= 0x01;
        assert_eq!(
            HekSeedState::from_seed_bytes(&bad_digest),
            ProgrammedCorrupted
        );
        let mut bad_seed = programmed_slot(0x5A);
        bad_seed[0] ^= 0x01;
        assert_eq!(
            HekSeedState::from_seed_bytes(&bad_seed),
            ProgrammedCorrupted
        );
        // A valid digest does not make up for a ZER marker that is not clear.
        let mut bad_zer = programmed_slot(0x5A);
        bad_zer[HEK_SEED_BYTES + 8] = 0x01;
        assert_eq!(HekSeedState::from_seed_bytes(&bad_zer), ProgrammedCorrupted);
    }

    #[test]
    fn a_half_sanitized_slot_is_sanitized_corrupted() {
        // Sanitizing writes 0xFF word by word: the first words are done, the digest word is not.
        let mut partly_sanitized = seed(0xFF);
        partly_sanitized[HEK_SEED_BYTES] = 0xFE;
        assert_eq!(
            HekSeedState::from_seed_bytes(&partly_sanitized),
            SanitizedCorrupted
        );
        let mut seed_not_done = programmed_slot(0x5A);
        seed_not_done[HEK_SEED_BYTES + 8..].fill(0xFF);
        seed_not_done[..4].fill(0xFF);
        assert_eq!(
            HekSeedState::from_seed_bytes(&seed_not_done),
            SanitizedCorrupted
        );
    }

    #[test]
    fn a_corrupted_slot_in_use_is_reported_as_it_is() {
        let mut list = all(Unused);
        list[0] = ProgrammedCorrupted;
        // The device booted with slot 0, which is damaged now.
        assert_eq!(
            summarize_hek_slots(&Programmed, 0, &list),
            (ProgrammedCorrupted, 7)
        );
        list[0] = SanitizedCorrupted;
        assert_eq!(
            summarize_hek_slots(&Programmed, 0, &list),
            (SanitizedCorrupted, 7)
        );
        // A HEK programmed in another slot is still a pending reset.
        list[1] = Programmed;
        assert_eq!(
            summarize_hek_slots(&Programmed, 0, &list),
            (ProgrammedPendingReset, 6)
        );
    }

    #[test]
    fn without_a_booted_hek_the_last_sanitized_or_damaged_slot_is_the_state() {
        let mut list = all(Unused);
        list[0] = Sanitized;
        list[1] = SanitizedCorrupted;
        assert_eq!(
            summarize_hek_slots(&Unused, 0, &list),
            (SanitizedCorrupted, 6)
        );
        list[1] = Sanitized;
        assert_eq!(summarize_hek_slots(&Unused, 0, &list), (Sanitized, 6));
        list[2] = ProgrammedCorrupted;
        assert_eq!(
            summarize_hek_slots(&Unused, 0, &list),
            (ProgrammedCorrupted, 5)
        );
    }

    #[test]
    fn list_values_are_the_hek_state_list_values_not_the_enum_discriminants() {
        assert_eq!(Unused.hek_state_list_value(), 0);
        assert_eq!(Programmed.hek_state_list_value(), 1);
        assert_eq!(ProgrammedCorrupted.hek_state_list_value(), 2);
        assert_eq!(Sanitized.hek_state_list_value(), 3);
        assert_eq!(SanitizedCorrupted.hek_state_list_value(), 4);
        // A pending reset is the entry it will become; a permanent HEK keeps used slots sanitized.
        assert_eq!(ProgrammedPendingReset.hek_state_list_value(), 1);
        assert_eq!(SanitizedPendingReset.hek_state_list_value(), 3);
        assert_eq!(Permanent.hek_state_list_value(), 3);
    }

    #[test]
    fn nothing_programmed_reports_unused_with_every_slot_remaining() {
        assert_eq!(summarize_hek_slots(&Unused, 0, &all(Unused)), (Unused, 8));
    }

    #[test]
    fn one_programmed_slot_leaves_the_maximum_minus_one() {
        let mut list = all(Unused);
        list[0] = Programmed;
        assert_eq!(summarize_hek_slots(&Programmed, 0, &list), (Programmed, 7));
    }

    #[test]
    fn all_slots_sanitized_reports_sanitized_with_none_remaining() {
        assert_eq!(
            summarize_hek_slots(&Unused, 0, &all(Sanitized)),
            (Sanitized, 0)
        );
    }

    #[test]
    fn a_hek_programmed_after_boot_is_pending_reset() {
        let mut list = all(Unused);
        list[0] = Programmed;
        assert_eq!(
            summarize_hek_slots(&Unused, 0, &list),
            (ProgrammedPendingReset, 7)
        );
        // The device booted with every slot sanitized, then one was programmed.
        let mut after_sanitize = all(Sanitized);
        after_sanitize[7] = Programmed;
        assert_eq!(
            summarize_hek_slots(&Unused, 0, &after_sanitize),
            (ProgrammedPendingReset, 0)
        );
    }

    #[test]
    fn the_booted_hek_being_sanitized_is_pending_reset() {
        let mut list = all(Unused);
        list[0] = Sanitized;
        assert_eq!(
            summarize_hek_slots(&Programmed, 0, &list),
            (SanitizedPendingReset, 7)
        );
    }

    #[test]
    fn a_permanent_hek_has_no_slot_remaining() {
        let mut list = all(Unused);
        list[0] = Programmed;
        assert_eq!(summarize_hek_slots(&Permanent, 0, &list), (Permanent, 0));
    }

    #[test]
    fn a_hek_in_another_slot_than_the_booted_one_is_pending_reset() {
        // Booted with slot 1 in use; it was sanitized and slot 2 programmed before any reset.
        let mut list = all(Unused);
        list[0] = Sanitized;
        list[1] = Sanitized;
        list[2] = Programmed;
        assert_eq!(
            summarize_hek_slots(&Programmed, 1, &list),
            (ProgrammedPendingReset, 5)
        );
        // The same slot is simply in use.
        let mut in_use = all(Unused);
        in_use[1] = Programmed;
        assert_eq!(
            summarize_hek_slots(&Programmed, 1, &in_use),
            (Programmed, 7)
        );
    }
}
