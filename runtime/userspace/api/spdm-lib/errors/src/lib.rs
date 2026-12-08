// Licensed under the Apache-2.0 license

//! Subdomain registry for the SPDM stack.
//!
//! Every SPDM crate that produces errors picks a [subdomain
//! byte](#subdomains) from this central registry, then defines its
//! own concrete [`McuErrorCode`] constants in its own `errors` module
//! using `mcu_error::McuErrorCode::new(domain::SPDM, SUBDOMAIN_*, code)`.
//!
//! Centralizing **just the subdomain bytes** here gives:
//!
//! * Collision detection — one file lists every subdomain assigned
//!   under [`domain::SPDM`].
//! * Cross-crate classifier helpers ([`is_spdm_local`],
//!   [`is_mctp_error`], …) so a logger or responder boundary can
//!   inspect any [`McuErrorCode`] without depending on every owning
//!   crate.
//!
//! Specific error constants stay in the layer that produces them;
//! DSP0274 `ERROR` wire codes live solely in `caliptra-mcu-spdm-stack`.

#![no_std]
#![forbid(unsafe_code)]

use mcu_error::{domain, McuErrorCode};

// ----- Subdomain registry under [`mcu_error::domain::SPDM`] ------------------

/// spdm-lib codec local errors (never appear on the wire directly).
///
/// Used by `caliptra-mcu-spdm-codec` for parser/encoder failures.
pub const SUBDOMAIN_LOCAL: u8 = 0x00;

/// PAL certificate-store and platform backend errors.
///
/// Used by `caliptra-mcu-spdm-pal`; translated to SPDM `ERROR` codes at
/// the `caliptra-mcu-spdm-stack` boundary.
pub const SUBDOMAIN_PAL: u8 = 0x02;

/// MCTP transport (used by SPDM).
///
/// Used by `caliptra-mcu-spdm-transports::mctp`.
pub const SUBDOMAIN_MCTP: u8 = 0x10;

/// PCIe DOE transport (used by SPDM) — reserved for future use.
pub const SUBDOMAIN_DOE: u8 = 0x11;

/// VDM handler errors that affect responder framing rather than the
/// vendor-defined wire payload.
///
/// Used by `caliptra-mcu-spdm-vdm-handler`; translated to SPDM `ERROR`
/// codes at the `caliptra-mcu-spdm-stack` boundary.
pub const SUBDOMAIN_VDM: u8 = 0x20;

// ----- Classifier helpers ----------------------------------------------------

/// `true` if `e` is an spdm-lib codec local error.
#[inline]
pub const fn is_spdm_local(e: McuErrorCode) -> bool {
    e.domain() == domain::SPDM && e.subdomain() == SUBDOMAIN_LOCAL
}

/// `true` if `e` is a PAL error.
#[inline]
pub const fn is_pal_error(e: McuErrorCode) -> bool {
    e.domain() == domain::SPDM && e.subdomain() == SUBDOMAIN_PAL
}

/// `true` if `e` is a VDM handler error.
#[inline]
pub const fn is_vdm_error(e: McuErrorCode) -> bool {
    e.domain() == domain::SPDM && e.subdomain() == SUBDOMAIN_VDM
}

/// `true` if `e` is an MCTP-transport error.
#[inline]
pub const fn is_mctp_error(e: McuErrorCode) -> bool {
    e.domain() == domain::SPDM && e.subdomain() == SUBDOMAIN_MCTP
}
