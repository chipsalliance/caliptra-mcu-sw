// Licensed under the Apache-2.0 license

//! Secured SPDM message framing.
//!
//! Wire layout:
//! ```text
//! [ session_id(4) | length(2) | encrypted_data(N) | tag(16) ]
//! ```
//!
//! Plaintext inside `encrypted_data`:
//! ```text
//! [ app_data_length(2) | app_data(M) ]
//! ```
//!
//! AAD = `session_id(4) || length(2)` (no sequence number on wire).

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::WireError;

/// AES-256-GCM authentication tag size.
pub const AES_256_GCM_TAG_SIZE: usize = 16;

/// Secured message header size (session_id + length).
pub const SECURED_MSG_HDR_SIZE: usize = 6;

/// Size of the `app_data_length` field at the start of the plaintext.
pub const SECURED_APP_DATA_LEN_SIZE: usize = 2;

/// Bytes a secured message adds around the SPDM message it carries.
///
/// `DataTransferSize` excludes encryption headers and MAC (DSP0274), so a
/// receiver must reserve this on top of its MTU for secured requests.
pub const SECURED_MSG_OVERHEAD: usize =
    SECURED_MSG_HDR_SIZE + SECURED_APP_DATA_LEN_SIZE + AES_256_GCM_TAG_SIZE;

/// Secured message header (session_id + length), parsed from
/// incoming secured messages.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Copy, Clone, Debug)]
#[repr(C)]
pub struct SecuredMessageHeader {
    pub session_id: [u8; 4],
    pub length: [u8; 2],
}

const _: () = assert!(core::mem::size_of::<SecuredMessageHeader>() == SECURED_MSG_HDR_SIZE);

impl SecuredMessageHeader {
    /// Session ID as u32 (little-endian).
    #[inline]
    pub fn session_id_u32(&self) -> u32 {
        u32::from_le_bytes(self.session_id)
    }

    /// Length field as u16 (little-endian).
    /// This is `encrypted_data_len + tag_len`.
    #[inline]
    pub fn length_u16(&self) -> u16 {
        u16::from_le_bytes(self.length)
    }
}

/// Encode the AAD (Associated Authenticated Data) for AEAD.
///
/// AAD = session_id(4, LE) || length(2, LE).
pub fn encode_aad(session_id: u32, length: u16, out: &mut [u8]) -> Result<(), WireError> {
    let (header, _) = SecuredMessageHeader::mut_from_prefix(out).map_err(|_| WireError)?;
    *header = SecuredMessageHeader {
        session_id: session_id.to_le_bytes(),
        length: length.to_le_bytes(),
    };
    Ok(())
}
