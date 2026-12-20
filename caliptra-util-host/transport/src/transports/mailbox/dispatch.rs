// Licensed under the Apache-2.0 license

//! Command dispatch module for mailbox transport
//!
//! This module provides centralized command routing for all mailbox commands.
//! It maps internal command IDs to their handlers and external command codes.

use super::command_traits::process_command_with_metadata;

// Import command metadata types from each command module
use super::aes::{
    AesDecryptInitCmd, AesDecryptUpdateCmd, AesEncryptInitCmd, AesEncryptUpdateCmd,
    AesGcmDecryptFinalCmd, AesGcmDecryptInitCmd, AesGcmDecryptUpdateCmd, AesGcmEncryptFinalCmd,
    AesGcmEncryptInitCmd, AesGcmEncryptUpdateCmd,
};
use super::attestation::GetAttestationCmd;
use super::certificate::{
    AuthSetCertChainCmd, DpeSignerContextCertCmd, DpeSignerContextSignCmd, ExportAttestedCsrCmd,
    GetCertChainCmd, GetCertChainInfoCmd, ProvisionIdevCertCmd, SetCertChainCmd,
};
use super::crypto_asymmetric::{
    EcdhFinishCmd, EcdhGenerateCmd, EcdsaPublicKeyCmd, EcdsaSignCmd, EcdsaVerifyCmd,
};
use super::debug_unlock::{ProdDebugUnlockReqCmd, ProdDebugUnlockTokenCmd};
use super::delete::DeleteCmd;
use super::device_info::{
    FieldEntropyStatusCmd, GetDeviceCapabilitiesCmd, GetFirmwareVersionCmd, HekStatusCmd,
    VendorPkHashStatusCmd,
};
use super::device_log::{DebugClearLogCmd, DebugGetLogCmd};
use super::device_ownership_transfer::{
    DotDisableCmd, DotEnableCmd, DotLockCmd, DotOverrideChallengeCmd, DotOverrideCmd,
    DotRecoveryCmd, DotRotateCmd, DotStatusCmd, DotUnlockChallengeCmd, DotUnlockCmd,
    GetDotBackupBlobCmd,
};
use super::fuse::{
    FeProgCmd, FuseIncreaseMinSvnCmd, FuseLockPartitionCmd, FuseRevokeVendorPkHashCmd,
    FuseRevokeVendorPubKeyCmd, GetAuthCmdChallengeCmd, OcpLockRotateHekCmd, OcpLockSetPermaHekCmd,
    ProvisionOwnerPkHashCmd, ProvisionVendorPkHashCmd,
};
use super::hmac::{HkdfExpandCmd, HkdfExtractCmd, HmacCmd, HmacKdfCounterCmd};
use super::import::ImportCmd;
use super::sha::{ShaFinalCmd, ShaInitCmd, ShaUpdateCmd};

/// Type alias for command handler function to reduce complexity
pub type CommandHandlerFn = fn(
    &[u8],
    &mut dyn crate::transports::mailbox::transport::MailboxDriver,
    &mut [u8],
) -> Result<usize, crate::TransportError>;

/// Get the command handler function for a given internal command ID.
///
/// # Arguments
/// * `command_id` - The internal command identifier
///
/// # Returns
/// * `Some(handler)` - The handler function for the command
/// * `None` - If the command ID is not recognized
pub fn get_command_handler(command_id: u32) -> Option<CommandHandlerFn> {
    match command_id {
        // Device Info Commands
        1 => Some(process_command_with_metadata::<GetFirmwareVersionCmd>), // GetFirmwareVersion
        2 => Some(process_command_with_metadata::<GetDeviceCapabilitiesCmd>), // GetDeviceCapabilities
        3 => Some(process_command_with_metadata::<FieldEntropyStatusCmd>),
        4 => Some(process_command_with_metadata::<VendorPkHashStatusCmd>),
        5 => Some(process_command_with_metadata::<HekStatusCmd>),
        // SHA Commands (0x2001-0x2003)
        0x2001 => Some(process_command_with_metadata::<ShaInitCmd>), // HashInit
        0x2002 => Some(process_command_with_metadata::<ShaUpdateCmd>), // HashUpdate
        0x2003 => Some(process_command_with_metadata::<ShaFinalCmd>), // HashFinalize
        // HMAC Commands (0x2013-0x2014)
        0x2013 => Some(process_command_with_metadata::<HmacCmd>), // Hmac
        0x2014 => Some(process_command_with_metadata::<HmacKdfCounterCmd>), // HmacKdfCounter
        0x2017 => Some(process_command_with_metadata::<HkdfExtractCmd>), // HkdfExtract
        0x2018 => Some(process_command_with_metadata::<HkdfExpandCmd>), // HkdfExpand
        // Import Command (0x2015)
        0x2015 => Some(process_command_with_metadata::<ImportCmd>), // Import
        // Delete Command (0x2016)
        0x2016 => Some(process_command_with_metadata::<DeleteCmd>), // Delete
        // AES Commands (0x3001-0x3004)
        0x3001 => Some(process_command_with_metadata::<AesEncryptInitCmd>), // AesEncryptInit
        0x3002 => Some(process_command_with_metadata::<AesEncryptUpdateCmd>), // AesEncryptUpdate
        0x3003 => Some(process_command_with_metadata::<AesDecryptInitCmd>), // AesDecryptInit
        0x3004 => Some(process_command_with_metadata::<AesDecryptUpdateCmd>), // AesDecryptUpdate
        // AES-GCM Commands (0x3010-0x3015)
        0x3010 => Some(process_command_with_metadata::<AesGcmEncryptInitCmd>), // AesGcmEncryptInit
        0x3011 => Some(process_command_with_metadata::<AesGcmEncryptUpdateCmd>), // AesGcmEncryptUpdate
        0x3012 => Some(process_command_with_metadata::<AesGcmEncryptFinalCmd>), // AesGcmEncryptFinal
        0x3013 => Some(process_command_with_metadata::<AesGcmDecryptInitCmd>),  // AesGcmDecryptInit
        0x3014 => Some(process_command_with_metadata::<AesGcmDecryptUpdateCmd>), // AesGcmDecryptUpdate
        0x3015 => Some(process_command_with_metadata::<AesGcmDecryptFinalCmd>), // AesGcmDecryptFinal
        // ECDSA Commands (0x4001-0x4004)
        0x4001 => Some(process_command_with_metadata::<EcdsaSignCmd>), // EcdsaSign
        0x4002 => Some(process_command_with_metadata::<EcdsaVerifyCmd>), // EcdsaVerify
        0x4003 => Some(process_command_with_metadata::<EcdhGenerateCmd>), // EcdhGenerate
        0x4004 => Some(process_command_with_metadata::<EcdsaPublicKeyCmd>), // EcdsaPublicKey
        0x4005 => Some(process_command_with_metadata::<EcdhFinishCmd>), // EcdhFinish
        // Debug Commands (0x7005, 0x7008)
        0x7005 => Some(process_command_with_metadata::<DebugGetLogCmd>), // DebugGetLog
        0x7008 => Some(process_command_with_metadata::<DebugClearLogCmd>), // DebugClearLog
        // Debug Unlock Commands (0x7010-0x7011)
        0x7010 => Some(process_command_with_metadata::<ProdDebugUnlockReqCmd>), // ProdDebugUnlockReq
        0x7011 => Some(process_command_with_metadata::<ProdDebugUnlockTokenCmd>), // ProdDebugUnlockToken
        // Certificate / Attestation Commands (0x1005, 0x1007-0x1017)
        0x1005 => Some(process_command_with_metadata::<ExportAttestedCsrCmd>), // ExportAttestedCsr
        0x1007 => Some(process_command_with_metadata::<GetAttestationCmd>),    // GetAttestation
        0x1008 => Some(process_command_with_metadata::<GetCertChainInfoCmd>),  // GetCertChainInfo
        0x1010 => Some(process_command_with_metadata::<GetCertChainCmd>),      // GetCertChain
        0x1014 => Some(process_command_with_metadata::<SetCertChainCmd>),      // SetCertChain
        0x1015 => Some(process_command_with_metadata::<ProvisionIdevCertCmd>), // ProvisionIdevCert
        0x1016 => Some(process_command_with_metadata::<DpeSignerContextCertCmd>), // DpeSignerContextCert
        0x1017 => Some(process_command_with_metadata::<DpeSignerContextSignCmd>), // DpeSignerContextSign
        // Authorized / Fuse Commands (0x8010-0x8016)
        0x8010 => Some(process_command_with_metadata::<GetAuthCmdChallengeCmd>), // GetAuthCmdChallenge
        0x8011 => Some(process_command_with_metadata::<FeProgCmd>),              // FeProg
        0x8012 => Some(process_command_with_metadata::<ProvisionVendorPkHashCmd>),
        0x8013 => Some(process_command_with_metadata::<FuseIncreaseMinSvnCmd>),
        0x8014 => Some(process_command_with_metadata::<FuseRevokeVendorPubKeyCmd>),
        0x8015 => Some(process_command_with_metadata::<FuseRevokeVendorPkHashCmd>),
        0x8016 => Some(process_command_with_metadata::<FuseLockPartitionCmd>),
        0x8017 => Some(process_command_with_metadata::<ProvisionOwnerPkHashCmd>),
        0x8018 => Some(process_command_with_metadata::<OcpLockRotateHekCmd>),
        0x8019 => Some(process_command_with_metadata::<OcpLockSetPermaHekCmd>),
        0x801A => Some(process_command_with_metadata::<AuthSetCertChainCmd>),
        // Device Ownership Transfer Commands (0x8020-0x802A)
        0x8020 => Some(process_command_with_metadata::<DotLockCmd>),
        0x8021 => Some(process_command_with_metadata::<DotDisableCmd>),
        0x8022 => Some(process_command_with_metadata::<DotUnlockChallengeCmd>),
        0x8023 => Some(process_command_with_metadata::<DotUnlockCmd>),
        0x8024 => Some(process_command_with_metadata::<DotRotateCmd>),
        0x8025 => Some(process_command_with_metadata::<GetDotBackupBlobCmd>),
        0x8026 => Some(process_command_with_metadata::<DotStatusCmd>),
        0x8027 => Some(process_command_with_metadata::<DotRecoveryCmd>),
        0x8028 => Some(process_command_with_metadata::<DotOverrideChallengeCmd>),
        0x8029 => Some(process_command_with_metadata::<DotOverrideCmd>),
        0x802A => Some(process_command_with_metadata::<DotEnableCmd>),
        _ => None,
    }
}

/// Get the external mailbox command code for a given internal command ID.
///
/// # Arguments
/// * `command_id` - The internal command identifier
///
/// # Returns
/// * `Some(code)` - The external mailbox command code (4-byte ASCII)
/// * `None` - If the command ID is not recognized
pub fn get_external_cmd_code(command_id: u32) -> Option<u32> {
    match command_id {
        // Device Info Commands
        1 => Some(0x4D46_5756), // GetFirmwareVersion -> MC_FIRMWARE_VERSION ("MFWV")
        2 => Some(0x4D43_4150), // GetDeviceCapabilities -> MC_DEVICE_CAPABILITIES ("MCAP")
        3 => Some(0x4D43_4653), // FieldEntropyStatus -> MC_FE_STATUS ("MCFS")
        4 => Some(0x4D56_5053), // VendorPkHashStatus -> MC_VENDOR_PK_HASH_STATUS ("MVPS")
        5 => Some(0x4D48_4B53), // HekStatus -> MC_HEK_STATUS ("MHKS")
        // SHA Commands
        0x2001 => Some(0x4D43_5349), // HashInit -> MC_SHA_INIT ("MCSI")
        0x2002 => Some(0x4D43_5355), // HashUpdate -> MC_SHA_UPDATE ("MCSU")
        0x2003 => Some(0x4D43_5346), // HashFinalize -> MC_SHA_FINAL ("MCSF")
        // HMAC Commands
        0x2013 => Some(0x4D43_484D), // Hmac -> MC_HMAC ("MCHM")
        0x2014 => Some(0x4D43_4B43), // HmacKdfCounter -> MC_HMAC_KDF_COUNTER ("MCKC")
        0x2017 => Some(0x4D43_4B54), // HkdfExtract -> MC_HKDF_EXTRACT ("MCKT")
        0x2018 => Some(0x4D43_4B50), // HkdfExpand -> MC_HKDF_EXPAND ("MCKP")
        // Import Command
        0x2015 => Some(0x4D43_494D), // Import -> MC_IMPORT ("MCIM")
        // Delete Command
        0x2016 => Some(0x4D43_444C), // Delete -> MC_DELETE ("MCDL")
        // AES Commands
        0x3001 => Some(0x4D43_4349), // AesEncryptInit -> MC_AES_ENCRYPT_INIT ("MCCI")
        0x3002 => Some(0x4D43_4355), // AesEncryptUpdate -> MC_AES_ENCRYPT_UPDATE ("MCCU")
        0x3003 => Some(0x4D43_414A), // AesDecryptInit -> MC_AES_DECRYPT_INIT ("MCAJ")
        0x3004 => Some(0x4D43_4155), // AesDecryptUpdate -> MC_AES_DECRYPT_UPDATE ("MCAU")
        // AES-GCM Commands
        0x3010 => Some(0x4D43_4749), // AesGcmEncryptInit -> MC_AES_GCM_ENCRYPT_INIT ("MCGI")
        0x3011 => Some(0x4D43_4755), // AesGcmEncryptUpdate -> MC_AES_GCM_ENCRYPT_UPDATE ("MCGU")
        0x3012 => Some(0x4D43_4746), // AesGcmEncryptFinal -> MC_AES_GCM_ENCRYPT_FINAL ("MCGF")
        0x3013 => Some(0x4D43_4449), // AesGcmDecryptInit -> MC_AES_GCM_DECRYPT_INIT ("MCDI")
        0x3014 => Some(0x4D43_4455), // AesGcmDecryptUpdate -> MC_AES_GCM_DECRYPT_UPDATE ("MCDU")
        0x3015 => Some(0x4D43_4446), // AesGcmDecryptFinal -> MC_AES_GCM_DECRYPT_FINAL ("MCDF")
        // ECDSA/ECDH Commands
        0x4001 => Some(0x4D43_4553), // EcdsaSign -> MC_ECDSA_CMK_SIGN ("MCES")
        0x4002 => Some(0x4D43_4556), // EcdsaVerify -> MC_ECDSA_CMK_VERIFY ("MCEV")
        0x4003 => Some(0x4D43_4547), // EcdhGenerate -> MC_ECDH_GENERATE ("MCEG")
        0x4004 => Some(0x4D43_4550), // EcdsaPublicKey -> MC_ECDSA_CMK_PUBLIC_KEY ("MCEP")
        0x4005 => Some(0x4D43_4546), // EcdhFinish -> MC_ECDH_FINISH ("MCEF")
        // Debug Commands
        0x7005 => Some(0x4D47_4C47), // DebugGetLog -> MC_GET_LOG ("MGLG")
        0x7008 => Some(0x4D43_4C47), // DebugClearLog -> MC_CLEAR_LOG ("MCLG")
        // Debug Unlock Commands
        0x7010 => Some(0x4D50_5552), // ProdDebugUnlockReq -> MC_PROD_DEBUG_UNLOCK_REQ ("MPUR")
        0x7011 => Some(0x4D50_5554), // ProdDebugUnlockToken -> MC_PROD_DEBUG_UNLOCK_TOKEN ("MPUT")
        // Certificate Commands
        0x1005 => Some(0x4D45_4143), // ExportAttestedCsr -> MC_EXPORT_ATTESTED_CSR ("MEAC")
        0x1007 => Some(0x4D47_4154), // GetAttestation -> MC_GET_ATTESTATION ("MGAT")
        0x1008 => Some(0x4D47_4349), // GetCertChainInfo -> MC_GET_CERT_CHAIN_INFO ("MGCI")
        0x1010 => Some(0x4D47_4343), // GetCertChain -> MC_GET_CERT_CHAIN ("MGCC")
        0x1014 => Some(0x4D53_4343), // SetCertChain -> MC_SET_CERT_CHAIN ("MSCC")
        0x1015 => Some(0x4D50_4943), // ProvisionIdevCert -> MC_PROVISION_IDEV_CERT ("MPIC")
        0x1016 => Some(0x4D44_5343), // DpeSignerContextCert -> MC_DPE_SIGNER_CONTEXT_CERT ("MDSC")
        0x1017 => Some(0x4D44_5353), // DpeSignerContextSign -> MC_DPE_SIGNER_CONTEXT_SIGN ("MDSS")
        // Authorized / Fuse Commands
        0x8010..=0x8017 => Some(0x0000_0012),
        0x8018..=0x801A => Some(0x0000_0012),
        0x8020 | 0x8021 | 0x8024 | 0x8025 | 0x802A => Some(0x0000_0012),
        0x8022 | 0x8023 | 0x8026..=0x8029 => Some(0x0000_0011),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_mcu_core_util_host_command_types::device_ownership_transfer::DOT_FAMILY_ID;
    use caliptra_mcu_core_util_host_command_types::CaliptraCommandId;

    #[test]
    fn dot_commands_use_authorized_or_native_envelopes() {
        let authorized = [
            CaliptraCommandId::DotEnable,
            CaliptraCommandId::DotLock,
            CaliptraCommandId::DotDisable,
            CaliptraCommandId::DotRotate,
            CaliptraCommandId::GetDotBackupBlob,
        ];
        let native = [
            CaliptraCommandId::DotUnlockChallenge,
            CaliptraCommandId::DotUnlock,
            CaliptraCommandId::DotStatus,
            CaliptraCommandId::DotRecovery,
            CaliptraCommandId::DotOverrideChallenge,
            CaliptraCommandId::DotOverride,
        ];

        for command in authorized {
            assert!(get_command_handler(command as u32).is_some());
            assert_eq!(get_external_cmd_code(command as u32), Some(0x12));
        }
        for command in native {
            assert!(get_command_handler(command as u32).is_some());
            assert_eq!(get_external_cmd_code(command as u32), Some(DOT_FAMILY_ID));
        }
    }

    #[test]
    fn authorized_ocp_lock_commands_use_authorized_envelope() {
        let commands = [
            CaliptraCommandId::OcpLockRotateHek,
            CaliptraCommandId::OcpLockSetPermaHek,
            CaliptraCommandId::AuthSetCertChain,
        ];

        for command in commands {
            assert!(get_command_handler(command as u32).is_some());
            assert_eq!(get_external_cmd_code(command as u32), Some(0x12));
        }
    }

    #[test]
    fn owner_hash_provisioning_uses_authorized_envelope() {
        let command = CaliptraCommandId::ProvisionOwnerPkHash;
        assert!(get_command_handler(command as u32).is_some());
        assert_eq!(get_external_cmd_code(command as u32), Some(0x12));
    }

    #[test]
    fn status_commands_are_dispatched() {
        for (command, external) in [
            (CaliptraCommandId::FieldEntropyStatus, 0x4D43_4653),
            (CaliptraCommandId::VendorPkHashStatus, 0x4D56_5053),
            (CaliptraCommandId::HekStatus, 0x4D48_4B53),
        ] {
            assert!(get_command_handler(command as u32).is_some());
            assert_eq!(get_external_cmd_code(command as u32), Some(external));
        }
    }
}
