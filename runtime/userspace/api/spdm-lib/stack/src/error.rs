// Licensed under the Apache-2.0 license

//! SPDM-level error type for handler ↔ dispatcher boundary.
//!
//! [`SpdmError`] carries the SPDM `ERROR` wire byte and up to four
//! associated extended-data bytes that an SPDM responder needs to put
//! into an `ERROR` PDU. Handlers return [`SpdmResult<T>`]; the
//! dispatcher catches `Err(SpdmError)` and emits the wire-format
//! response.
//!
//! Below the handler/dispatcher boundary this stack uses
//! the workspace-wide [`McuErrorCode`] / [`McuResult`] type for I/O,
//! allocation, codec, and transport errors. Conversion is implicit
//! via [`From<McuErrorCode> for SpdmError`] — `?` does the lifting at
//! every layer boundary, no `.map_err(...)` ever needed.

use caliptra_mcu_spdm_codec::errors::WIRE;
use caliptra_mcu_spdm_errors::{is_mctp_error, is_pal_error, is_vdm_error};
use mcu_error::{domain, McuErrorCode};

/// SPDM permits up to 32 bytes of extended error data. Caliptra's generic
/// error path currently retains at most four bytes.
pub(crate) const CALIPTRA_EXTENDED_ERROR_SIZE: usize = 4;

/// SPDM-level error suitable for emission as an `ERROR` PDU.
///
/// Carries the SPDM `ERROR` wire byte and the one-byte `Param2`
/// error data field used by errors such as `UnsupportedRequest`, plus
/// fixed-size extended data used by errors such as `ResponseTooLarge`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
// Word alignment and a fixed field order let the compiler copy the
// 7-byte error as two words instead of byte by byte.
#[repr(C, align(4))]
pub struct SpdmError {
    spec_byte: u8,
    error_data: u8,
    extended_data_len: u8,
    extended_data: [u8; CALIPTRA_EXTENDED_ERROR_SIZE],
}

/// Convenience alias for `core::result::Result<T, SpdmError>`.
pub type SpdmResult<T> = core::result::Result<T, SpdmError>;

impl SpdmError {
    /// Constructs a sentinel error that suppresses any SPDM response.
    #[inline]
    pub const fn no_response() -> Self {
        Self {
            spec_byte: 0,
            error_data: 0,
            extended_data_len: 0,
            extended_data: [0; CALIPTRA_EXTENDED_ERROR_SIZE],
        }
    }

    /// Returns true when this error should be dropped instead of serialized.
    #[inline]
    pub const fn is_no_response(&self) -> bool {
        self.spec_byte == 0
    }

    /// Constructs an [`SpdmError`] from an SPDM `ERROR` spec byte.
    ///
    /// # Parameters
    ///
    /// * `spec_byte` — The SPDM `ERROR` PDU `param1` byte (e.g.
    ///   `0x01` for `InvalidRequest`).
    ///
    /// # Returns
    ///
    /// A new `SpdmError` carrying `spec_byte`.
    #[inline]
    pub const fn new(spec_byte: u8) -> Self {
        Self {
            spec_byte,
            error_data: 0,
            extended_data_len: 0,
            extended_data: [0; CALIPTRA_EXTENDED_ERROR_SIZE],
        }
    }

    /// Constructs an [`SpdmError`] with an explicit ERROR Param2 byte.
    #[inline]
    pub const fn with_data(self, error_data: u8) -> Self {
        Self { error_data, ..self }
    }

    /// Attaches up to four bytes of extended error data.
    #[inline]
    pub const fn with_extended_data<const N: usize>(mut self, extended_data: [u8; N]) -> Self {
        assert!(N <= CALIPTRA_EXTENDED_ERROR_SIZE);
        let mut index = 0;
        while index < N {
            self.extended_data[index] = extended_data[index];
            index += 1;
        }
        self.extended_data_len = N as u8;
        self
    }

    /// Returns the SPDM `ERROR` wire byte for this error.
    ///
    /// # Returns
    ///
    /// The single-byte error code to place in the `ERROR` PDU's
    /// `param1` field.
    #[inline]
    pub const fn spec_byte(&self) -> u8 {
        self.spec_byte
    }

    /// Returns the ERROR Param2 byte associated with this error.
    #[inline]
    pub const fn error_data(&self) -> u8 {
        self.error_data
    }

    /// Returns the extended error data associated with this error.
    #[inline]
    pub fn extended_data(&self) -> &[u8] {
        &self.extended_data[..self.extended_data_len as usize]
    }
}

/// Implicit conversion from any [`McuErrorCode`] to the closest
/// matching SPDM `ERROR` wire byte.
///
/// This is the single classification point in the stack — handlers
/// just use `?` and the conversion happens automatically.
impl From<McuErrorCode> for SpdmError {
    fn from(e: McuErrorCode) -> Self {
        if is_vdm_error(e) || is_pal_error(e) {
            return Self::new(e.code() as u8);
        }
        if e == WIRE || is_mctp_error(e) {
            return SPDM_INVALID_REQUEST;
        }
        // Map remaining domains to closest spec bucket.
        match e.domain() {
            // Allocator pool exhausted → ask the requester to retry.
            domain::MEMORY => SPDM_BUSY,
            // Anything else (codec buffer shortfall, internal bugs, libtock
            // errors, …) is a catch-all unspecified failure on the responder side.
            _ => SPDM_UNSPECIFIED,
        }
    }
}

/// Implicit conversion from the codec's ZST [`WireError`] — every
/// wire-format read/write failure becomes
/// [`SPDM_INVALID_REQUEST`] when it bubbles up through `?`.
impl From<caliptra_mcu_spdm_codec::WireError> for SpdmError {
    #[inline]
    fn from(_: caliptra_mcu_spdm_codec::WireError) -> Self {
        SPDM_INVALID_REQUEST
    }
}

// ---- SPDM ERROR wire-byte constants -----------------------------------------

/// `InvalidRequest` — malformed or syntactically invalid request.
pub const SPDM_INVALID_REQUEST: SpdmError = SpdmError::new(0x01);
/// `Busy` — responder is unable to accept the request right now
/// (e.g. allocator exhausted). Requester should retry.
pub const SPDM_BUSY: SpdmError = SpdmError::new(0x03);
/// `UnexpectedRequest` — the request is well-formed but illegal in
/// the current connection phase.
pub const SPDM_UNEXPECTED_REQUEST: SpdmError = SpdmError::new(0x04);
/// `Unspecified` — catch-all responder-side failure.
pub const SPDM_UNSPECIFIED: SpdmError = SpdmError::new(0x05);
/// `UnsupportedRequest` — request code is recognised but not
/// implemented by this responder.
pub const SPDM_UNSUPPORTED_REQUEST: SpdmError = SpdmError::new(0x07);
/// `SessionRequired` — request must be issued inside an established
/// secure session.
pub const SPDM_SESSION_REQUIRED: SpdmError = SpdmError::new(0x0B);
/// `SessionLimitExceeded` — responder cannot establish more sessions.
pub const SPDM_SESSION_LIMIT_EXCEEDED: SpdmError = SpdmError::new(0x0A);
/// `ResetRequired` — responder requires a reset before the request can complete.
pub const SPDM_RESET_REQUIRED: SpdmError = SpdmError::new(0x0C);
/// `ResponseTooLarge` — response exceeds the requester's `MaxSPDMmsgSize`.
pub const SPDM_RESPONSE_TOO_LARGE: SpdmError = SpdmError::new(0x0D);
/// `DecryptError` — secured-message decryption / MAC verification
/// failed.
pub const SPDM_DECRYPT_ERROR: SpdmError = SpdmError::new(0x06);
/// `DataTooLarge` - Data is too large to be represented by message fields
pub const SPDM_DATA_TOO_LARGE: SpdmError = SpdmError::new(0x12);
/// `VersionMismatch` — requester's SPDM version is not supported.
pub const SPDM_VERSION_MISMATCH: SpdmError = SpdmError::new(0x41);
/// `ResponseNotReady` — responder needs more time; requester should
/// poll with `RESPOND_IF_READY`.
pub const SPDM_RESPONSE_NOT_READY: SpdmError = SpdmError::new(0x42);
/// `RequestResynch` — responder needs the requester to restart the
/// connection from `GET_VERSION`.
pub const SPDM_REQUEST_RESYNCH: SpdmError = SpdmError::new(0x43);
/// `OperationFailed` — requested operation failed in the responder.
pub const SPDM_OPERATION_FAILED: SpdmError = SpdmError::new(0x44);
/// `RequestSessionTerminated` — responder policy terminated the session
/// when `TerminationPolicy == 1`.
pub const SPDM_REQUEST_SESSION_TERMINATED: SpdmError = SpdmError::new(0x46);
/// `LargeResponse` — response exceeds the single-frame size; requester
/// must use chunked reads.
pub const SPDM_LARGE_RESPONSE: SpdmError = SpdmError::new(0x0F);
/// `VendorDefined` — vendor-specific error with extended data.
pub const SPDM_VENDOR_DEFINED: SpdmError = SpdmError::new(0xFF);
