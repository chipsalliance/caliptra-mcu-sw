// Licensed under the Apache-2.0 license

//! Caliptra Command Types
//!
//! Shared command definitions, types, and traits for Caliptra Utility Host Library

#![no_std]

use zerocopy::{FromBytes, Immutable, IntoBytes};

// Re-export zerocopy traits for convenience
pub use zerocopy::{
    FromBytes as ZeroCopyFromBytes, FromZeros as ZeroCopyFromZeros, IntoBytes as ZeroCopyIntoBytes,
};

pub mod attestation;
pub mod certificate;
pub mod crypto_aes;
pub mod crypto_asymmetric;
pub mod crypto_delete;
pub mod crypto_hash;
pub mod crypto_hmac;
pub mod crypto_import;
pub mod debug_unlock;
pub mod device_info;
pub mod device_log;
pub mod device_ownership_transfer;
pub mod error;
pub mod fuse;

// Re-export all types
pub use attestation::*;
pub use certificate::*;
pub use crypto_aes::*;
pub use crypto_asymmetric::*;
pub use crypto_delete::*;
pub use crypto_hash::*;
pub use crypto_hmac::*;
pub use crypto_import::*;
pub use debug_unlock::*;
pub use device_info::*;
pub use device_log::*;
pub use device_ownership_transfer::*;
pub use error::*;
pub use fuse::*;

/// Caliptra command IDs matching the documentation
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaliptraCommandId {
    // Device Info Commands (0x0001-0x000F)
    GetFirmwareVersion = 0x0001,
    GetDeviceCapabilities = 0x0002,
    FieldEntropyStatus = 0x0003,
    VendorPkHashStatus = 0x0004,
    HekStatus = 0x0005,

    // Certificate Commands (0x1001-0x101F)
    GetIdevidCert = 0x1001,
    GetLdevidCert = 0x1002,
    GetFmcAliasCert = 0x1003,
    GetRtAliasCert = 0x1004,
    ExportAttestedCsr = 0x1005,
    ExportIdevidCsr = 0x1006,
    GetAttestation = 0x1007,
    GetCertChainInfo = 0x1008,
    GetCertChain = 0x1010,
    StoreCertificate = 0x1011,
    GetCertificate = 0x1012, // Generic get certificate
    SetCertificate = 0x1013, // Generic set certificate
    SetCertChain = 0x1014,
    ProvisionIdevCert = 0x1015,
    DpeSignerContextCert = 0x1016,
    DpeSignerContextSign = 0x1017,

    // Hash Commands (0x2001-0x2003)
    HashInit = 0x2001,
    HashUpdate = 0x2002,
    HashFinalize = 0x2003,

    // HMAC and Key Commands (0x2013-0x2018)
    Hmac = 0x2013,
    HmacKdfCounter = 0x2014,
    Import = 0x2015,
    Delete = 0x2016,
    HkdfExtract = 0x2017,
    HkdfExpand = 0x2018,

    // Symmetric Crypto Commands (0x3001-0x3015)
    AesEncryptInit = 0x3001,
    AesEncryptUpdate = 0x3002,
    AesDecryptInit = 0x3003,
    AesDecryptUpdate = 0x3004,
    AesGcmEncryptInit = 0x3010,
    AesGcmEncryptUpdate = 0x3011,
    AesGcmEncryptFinal = 0x3012,
    AesGcmDecryptInit = 0x3013,
    AesGcmDecryptUpdate = 0x3014,
    AesGcmDecryptFinal = 0x3015,

    // Asymmetric Crypto Commands (0x4001-0x402F)
    EcdsaSign = 0x4001,
    EcdsaVerify = 0x4002,
    EcdhGenerate = 0x4003,
    EcdsaPublicKey = 0x4004,
    EcdhFinish = 0x4005,
    LmsKeygen = 0x4010,
    LmsSign = 0x4011,
    LmsVerify = 0x4012,
    MldsaKeygen = 0x4020,
    MldsaSign = 0x4021,
    MldsaVerify = 0x4022,

    // Debug Commands (0x7001-0x701F)
    DebugEcho = 0x7001,
    DebugGetStatus = 0x7002,
    DebugReadMemory = 0x7003,
    DebugWriteMemory = 0x7004,
    DebugGetLog = 0x7005,
    DebugSetConfig = 0x7006,
    DebugReset = 0x7007,
    DebugClearLog = 0x7008,

    // Debug Unlock Commands (0x7010-0x7011)
    ProdDebugUnlockReq = 0x7010,
    ProdDebugUnlockToken = 0x7011,

    // Fuse Commands (0x8001-0x801F)
    FuseRead = 0x8001,
    FuseWrite = 0x8002,
    FuseLock = 0x8003,
    FuseGetInfo = 0x8004,
    FuseProvision = 0x8005,
    FuseGetManifest = 0x8006,

    // Authorized Commands (0x8010-0x801F)
    GetAuthCmdChallenge = 0x8010,
    FeProg = 0x8011,
    ProvisionVendorPkHash = 0x8012,
    FuseIncreaseMinSvn = 0x8013,
    FuseRevokeVendorPubKey = 0x8014,
    FuseRevokeVendorPkHash = 0x8015,
    FuseLockPartition = 0x8016,
    ProvisionOwnerPkHash = 0x8017,
    OcpLockRotateHek = 0x8018,
    OcpLockSetPermaHek = 0x8019,
    AuthSetCertChain = 0x801A,

    // Device Ownership Transfer Commands (0x8020-0x802A)
    DotLock = 0x8020,
    DotDisable = 0x8021,
    DotUnlockChallenge = 0x8022,
    DotUnlock = 0x8023,
    DotRotate = 0x8024,
    GetDotBackupBlob = 0x8025,
    DotStatus = 0x8026,
    DotRecovery = 0x8027,
    DotOverrideChallenge = 0x8028,
    DotOverride = 0x8029,
    DotEnable = 0x802A,
}

/// Common response header for all commands
#[repr(C)]
#[derive(Debug, Default, Clone, IntoBytes, FromBytes, Immutable)]
pub struct CommonResponse {
    pub fips_status: u32, // FIPS compliance status
}

/// Trait for command request structures
pub trait CommandRequest: IntoBytes + FromBytes + Immutable + Sized {
    type Response: CommandResponse;
    const COMMAND_ID: CaliptraCommandId;

    /// Parse request from raw bytes
    fn from_bytes(data: &[u8]) -> Result<Self, CommandError> {
        zerocopy::FromBytes::read_from_bytes(data).map_err(|_| CommandError::InvalidResponseLength)
    }

    /// Serialize request to fixed buffer
    fn to_bytes(&self, buffer: &mut [u8]) -> Result<usize, CommandError> {
        let data = zerocopy::IntoBytes::as_bytes(self);
        if buffer.len() < data.len() {
            return Err(CommandError::BufferTooSmall);
        }
        buffer[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }
}

/// Trait for command response structures
pub trait CommandResponse: IntoBytes + FromBytes + Immutable + Sized {
    /// Parse response from raw bytes
    fn from_bytes(data: &[u8]) -> Result<Self, CommandError> {
        zerocopy::FromBytes::read_from_bytes(data).map_err(|_| CommandError::InvalidResponseLength)
    }

    /// Serialize response to fixed buffer
    fn to_bytes(&self, buffer: &mut [u8]) -> Result<usize, CommandError> {
        let data = zerocopy::IntoBytes::as_bytes(self);
        if buffer.len() < data.len() {
            return Err(CommandError::BufferTooSmall);
        }
        buffer[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }
}
