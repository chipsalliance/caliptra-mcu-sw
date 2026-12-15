// Licensed under the Apache-2.0 license

//! TDISP protocol responder for PCI-SIG VDMs.
//!
//! This module implements a fixed-storage TDISP responder using static command
//! dispatch, no boxed futures, and no heap-backed handler tables. Request
//! decoding and response generation are handled command-by-command.

mod commands;
mod driver;
mod state;

use super::{VDM_INVALID_REQUEST, VDM_VERSION_MISMATCH};
use caliptra_mcu_spdm_codec::vendor_defined::pci_sig::tdisp::{
    TdispMessageHeader, TDISP_HEADER_LEN,
};
use caliptra_mcu_spdm_traits::{McuResult, SpdmPalAlloc, VdmResponse};

pub use caliptra_mcu_spdm_codec::vendor_defined::pci_sig::tdisp::{
    FunctionId, InterfaceId, TdiStatus, TdispCommand, TdispErrorCode, TdispLockInterfaceFlags,
    TdispLockInterfaceParam, TdispReqCapabilities, TdispRespCapabilities, TdispVersion,
    START_INTERFACE_NONCE_SIZE, TDISP_ERROR_BUSY, TDISP_ERROR_INSUFFICIENT_ENTROPY,
    TDISP_ERROR_INVALID_DEVICE_CONFIGURATION, TDISP_ERROR_INVALID_INTERFACE,
    TDISP_ERROR_INVALID_INTERFACE_STATE, TDISP_ERROR_INVALID_NONCE, TDISP_ERROR_INVALID_REQUEST,
    TDISP_ERROR_UNSPECIFIED, TDISP_ERROR_UNSUPPORTED_REQUEST, TDISP_ERROR_VENDOR_SPECIFIC_ERROR,
    TDISP_ERROR_VERSION_MISMATCH, TDISP_VERSION_1_0,
};
pub use driver::{TdispDriver, TdispDriverError, TdispDriverResult};
pub use state::{TdispSlot, MAX_TDISP_INTERFACES};

use state::TdispState;

/// TDISP responder with configurable interface-table storage.
pub struct TdispResponder<D, S = [TdispSlot; MAX_TDISP_INTERFACES]> {
    pub(crate) supported_versions: &'static [TdispVersion],
    pub(crate) driver: D,
    pub(crate) state: TdispState<S>,
}

impl<D> TdispResponder<D> {
    /// Creates a TDISP responder using the default inline table capacity
    /// ([`MAX_TDISP_INTERFACES`]).
    pub fn new(supported_versions: &'static [TdispVersion], driver: D) -> Option<Self> {
        if supported_versions.is_empty() {
            return None;
        }
        Some(Self {
            supported_versions,
            driver,
            state: TdispState::new(),
        })
    }
}

impl<D, S> TdispResponder<D, S> {
    /// Returns the inner driver.
    pub fn driver(&self) -> &D {
        &self.driver
    }
}

impl<D, S> TdispResponder<D, S>
where
    S: AsRef<[TdispSlot]>,
{
    /// Creates a TDISP responder backed by caller-supplied interface storage.
    ///
    /// Accepts an owned slot array or an exclusively borrowed `&mut [TdispSlot]`.
    /// On successful construction, all slots are reset to empty, discarding any
    /// previously tracked interfaces and pending nonces.
    ///
    /// Shared slices cannot be used as backing storage:
    ///
    /// ```compile_fail
    /// use caliptra_mcu_spdm_vdm_handler::pci_sig::tdisp::{
    ///     TdispResponder, TdispSlot, TdispVersion,
    /// };
    ///
    /// let slots = TdispSlot::array::<2>();
    /// let _ = TdispResponder::with_storage(&[TdispVersion::V10], (), &slots[..]);
    /// ```
    ///
    /// Returns `None` if `supported_versions` or `slots` is empty.
    pub fn with_storage(
        supported_versions: &'static [TdispVersion],
        driver: D,
        slots: S,
    ) -> Option<Self>
    where
        S: AsMut<[TdispSlot]>,
    {
        if supported_versions.is_empty() {
            return None;
        }
        Some(Self {
            supported_versions,
            driver,
            state: TdispState::with_storage(slots)?,
        })
    }

    /// Returns the maximum number of interfaces this responder can track simultaneously.
    pub fn capacity(&self) -> usize {
        self.state.capacity()
    }
}

impl<D, S> TdispResponder<D, S>
where
    D: TdispDriver,
    S: AsRef<[TdispSlot]>,
{
    /// Handles a TDISP payload excluding the PCI-SIG protocol id byte.
    pub async fn handle_tdisp_payload<Alloc>(
        &self,
        payload: &[u8],
        alloc: &Alloc,
        out: &mut [u8],
    ) -> McuResult<VdmResponse>
    where
        Alloc: SpdmPalAlloc,
    {
        let scratch = alloc;
        let (req_hdr, req_payload) = TdispMessageHeader::decode(payload)?;

        if TdispVersion::try_from(req_hdr.version).is_err() {
            return Err(VDM_VERSION_MISMATCH);
        }

        let req_code = match TdispCommand::try_from(req_hdr.message_type) {
            Ok(command) => command,
            Err(_) => {
                return commands::error_rsp::write_error(
                    req_hdr.version,
                    req_hdr.interface_id,
                    TDISP_ERROR_UNSUPPORTED_REQUEST,
                    req_hdr.message_type as u32,
                    out,
                );
            }
        };

        if req_payload.len() != req_code.payload_len() {
            return commands::error_rsp::write_error(
                req_hdr.version,
                req_hdr.interface_id,
                TDISP_ERROR_INVALID_REQUEST,
                0,
                out,
            );
        }

        let result = match req_code {
            TdispCommand::GetTdispVersion => {
                commands::get_tdisp_version::handle(self, req_hdr, out)
            }
            TdispCommand::GetTdispCapabilities => {
                commands::get_tdisp_capabilities::handle(self, req_hdr, req_payload, scratch, out)
                    .await
            }
            TdispCommand::LockInterface => {
                commands::lock_interface::handle(self, req_hdr, req_payload, scratch, out).await
            }
            TdispCommand::GetDeviceInterfaceReport => {
                commands::device_interface_report::handle(self, req_hdr, req_payload, scratch, out)
                    .await
            }
            TdispCommand::GetDeviceInterfaceState => {
                commands::device_interface_state::handle(self, req_hdr, scratch, out).await
            }
            TdispCommand::StartInterfaceRequest => {
                commands::start_interface::handle(self, req_hdr, req_payload, scratch).await
            }
            TdispCommand::StopInterfaceRequest => {
                commands::stop_interface::handle(self, req_hdr, scratch).await
            }
            TdispCommand::BindP2PStreamRequest
            | TdispCommand::UnbindP2PStreamRequest
            | TdispCommand::SetMmioAttributeRequest
            | TdispCommand::VdmRequest => Ok(TdispHandlerResult::Error(
                TDISP_ERROR_UNSUPPORTED_REQUEST,
                req_hdr.message_type as u32,
            )),
            _ => Err(VDM_INVALID_REQUEST),
        }?;

        match result {
            TdispHandlerResult::Response(payload_len) => {
                let Some(response_code) = req_code.response() else {
                    return Err(VDM_INVALID_REQUEST);
                };
                TdispMessageHeader::new(req_hdr.version, response_code, req_hdr.interface_id)
                    .encode(out)?;
                Ok(VdmResponse::Inline(TDISP_HEADER_LEN + payload_len))
            }
            TdispHandlerResult::Error(error, data) => commands::error_rsp::write_error(
                req_hdr.version,
                req_hdr.interface_id,
                error,
                data,
                out,
            ),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum TdispHandlerResult {
    Response(usize),
    Error(TdispErrorCode, u32),
}
