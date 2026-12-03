// Licensed under the Apache-2.0 license

//! Error code constants produced by the spdm-lib codec.
//!
//! Subdomain bytes live in [`caliptra_mcu_spdm_errors`]; this module
//! owns the concrete codec error constants translated at the
//! `caliptra-mcu-spdm-stack` boundary.

use caliptra_mcu_spdm_errors::SUBDOMAIN_LOCAL;
use mcu_error::{domain, McuErrorCode};

/// Generic wire-format read/decode failure surfaced from codec parsers or
/// [`WireReader`](super::WireReader) / [`WireWriter`](super::WireWriter).
pub const WIRE: McuErrorCode = McuErrorCode::new(domain::SPDM, SUBDOMAIN_LOCAL, 0x0003);

/// Output buffer is too small to encode a wire structure.
pub const BUFFER_TOO_SMALL: McuErrorCode = McuErrorCode::new(domain::SPDM, SUBDOMAIN_LOCAL, 0x0004);

// Allow `?` on `Result<_, WireError>` inside any handler returning
// `McuResult<_>` / `SpdmResult<_>` — `WireError` is a ZST so the
// conversion is just "produce the WIRE constant".
impl From<super::WireError> for McuErrorCode {
    #[inline]
    fn from(_: super::WireError) -> Self {
        WIRE
    }
}
