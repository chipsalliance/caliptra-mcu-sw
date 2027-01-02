// Licensed under the Apache-2.0 license

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct McuRuntimeCapabilities: u32 {
        const FLASH_BOOT = 1 << 0;
        const STREAMING_BOOT = 1 << 1;
        const FIRMWARE_UPDATE = 1 << 2;
        const SPDM_RESPONDER = 1 << 3;
        const MCTP_VDM_RESPONDER = 1 << 4;
        const USERSPACE_DEBUG_LOG = 1 << 5;
        const MCI_MAILBOX_SERVICE = 1 << 6;
        const DOE = 1 << 7;
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ExternalCommandCapabilities: u32 {
        const FIRMWARE_VERSION = command_capability(0x01);
        const DEVICE_CAPABILITIES = command_capability(0x02);
        const GET_DEBUG_LOG = command_capability(0x03);
        const CLEAR_DEBUG_LOG = command_capability(0x04);
        const GET_ATTESTATION = command_capability(0x05);
        const REQUEST_DEBUG_UNLOCK = command_capability(0x06);
        const AUTHORIZE_DEBUG_UNLOCK_TOKEN = command_capability(0x07);
        const EXPORT_ATTESTED_CSR = command_capability(0x08);
        const PROVISION_IDEV_CERT = command_capability(0x09);
        const DEVICE_OWNERSHIP_TRANSFER = command_capability(0x11);
        const AUTHORIZED_COMMAND = command_capability(0x12);
        const OCP_LOCK = command_capability(0x13);
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct AuthorizedSubcommandCapabilities: u32 {
        const GET_AUTH_CHALLENGE = 1 << 0;
        const PROVISION_VENDOR_PK_HASH = 1 << 1;
        const FUSE_INCREASE_MIN_SVN = 1 << 2;
        const PROGRAM_FIELD_ENTROPY = 1 << 3;
        const FUSE_REVOKE_VENDOR_PUBLIC_KEY = 1 << 4;
        const FUSE_REVOKE_VENDOR_PK_HASH = 1 << 5;
        const FUSE_LOCK_PARTITION = 1 << 6;
        const PROVISION_OWNER_PK_HASH = 1 << 7;
        const DOT_LOCK = 1 << 8;
        const DOT_DISABLE = 1 << 9;
        const DOT_ROTATE = 1 << 10;
        const GET_DOT_BACKUP_BLOB = 1 << 11;
        const OCP_LOCK_ROTATE_HEK = 1 << 12;
        const OCP_LOCK_SET_PERMA_HEK = 1 << 13;
        const DOT_ENABLE = 1 << 14;
        const OCP_LOCK_PROGRAM_HEK = 1 << 15;
        const OCP_LOCK_ZERO_HEK = 1 << 16;
        // Bit 17 is reserved (retired ZEROIZE_UDS_FE_AND_ENTER_RMA).
        const AUTH_SET_CERT_CHAIN = 1 << 18;
        const LC_TRANSITION = 1 << 19;
    }
}

const fn command_capability(command_code: u8) -> u32 {
    assert!(command_code >= 0x01 && command_code <= 0x20);
    1u32 << (command_code as u32 - 1)
}

pub const fn encode_capabilities(capabilities: u32) -> [u8; 4] {
    capabilities.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_domains_are_independent() {
        let features =
            McuRuntimeCapabilities::FLASH_BOOT | McuRuntimeCapabilities::MCTP_VDM_RESPONDER;
        let commands = ExternalCommandCapabilities::FIRMWARE_VERSION
            | ExternalCommandCapabilities::DEVICE_CAPABILITIES;

        assert_eq!(
            encode_capabilities(features.bits()),
            [0x00, 0x00, 0x00, 0x11]
        );
        assert_eq!(
            encode_capabilities(commands.bits()),
            [0x00, 0x00, 0x00, 0x03]
        );
    }

    #[test]
    fn all_reserved_command_codes_fit_in_the_top_level_bitmap() {
        assert_eq!(command_capability(0x01), 1);
        assert_eq!(command_capability(0x20), 1u32 << 31);
    }

    #[test]
    fn authorized_subcommand_assignments_are_stable() {
        assert_eq!(
            AuthorizedSubcommandCapabilities::GET_AUTH_CHALLENGE.bits(),
            1
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::PROGRAM_FIELD_ENTROPY.bits(),
            1 << 3
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::FUSE_LOCK_PARTITION.bits(),
            1 << 6
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::PROVISION_OWNER_PK_HASH.bits(),
            1 << 7
        );
        assert_eq!(AuthorizedSubcommandCapabilities::DOT_LOCK.bits(), 1 << 8);
        assert_eq!(AuthorizedSubcommandCapabilities::DOT_DISABLE.bits(), 1 << 9);
        assert_eq!(AuthorizedSubcommandCapabilities::DOT_ROTATE.bits(), 1 << 10);
        assert_eq!(
            AuthorizedSubcommandCapabilities::GET_DOT_BACKUP_BLOB.bits(),
            1 << 11
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::OCP_LOCK_ROTATE_HEK.bits(),
            1 << 12
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::OCP_LOCK_SET_PERMA_HEK.bits(),
            1 << 13
        );
        assert_eq!(AuthorizedSubcommandCapabilities::DOT_ENABLE.bits(), 1 << 14);
        assert_eq!(
            AuthorizedSubcommandCapabilities::OCP_LOCK_PROGRAM_HEK.bits(),
            1 << 15
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::OCP_LOCK_ZERO_HEK.bits(),
            1 << 16
        );
        assert_eq!(
            ExternalCommandCapabilities::PROVISION_IDEV_CERT.bits(),
            1 << 8
        );
        assert_eq!(ExternalCommandCapabilities::OCP_LOCK.bits(), 1 << 18);
        assert_eq!(
            AuthorizedSubcommandCapabilities::FUSE_INCREASE_MIN_SVN.bits(),
            1 << 2
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::AUTH_SET_CERT_CHAIN.bits(),
            1 << 18
        );
        assert_eq!(
            AuthorizedSubcommandCapabilities::LC_TRANSITION.bits(),
            1 << 19
        );
    }

    #[test]
    fn authorized_subcommand_extensions_preserve_dot_enable_wire_bit() {
        assert_eq!(
            encode_capabilities(AuthorizedSubcommandCapabilities::DOT_ENABLE.bits()),
            [0x00, 0x00, 0x40, 0x00]
        );

        let new_commands = AuthorizedSubcommandCapabilities::OCP_LOCK_PROGRAM_HEK
            | AuthorizedSubcommandCapabilities::OCP_LOCK_ZERO_HEK;
        assert_eq!(
            encode_capabilities(new_commands.bits()),
            [0x00, 0x01, 0x80, 0x00]
        );
        assert!(!new_commands.intersects(AuthorizedSubcommandCapabilities::DOT_ENABLE));
    }

    #[test]
    fn retired_zeroization_capability_is_reserved() {
        assert_eq!(
            AuthorizedSubcommandCapabilities::all().bits() & (1 << 17),
            0
        );
    }
}
