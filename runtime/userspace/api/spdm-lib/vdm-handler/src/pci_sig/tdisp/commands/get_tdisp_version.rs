// Licensed under the Apache-2.0 license

//! GET_TDISP_VERSION command handler.

use crate::pci_sig::VDM_BUFFER_TOO_SMALL;
use caliptra_mcu_spdm_traits::McuResult;

use crate::pci_sig::tdisp::{TdispHandlerResult, TdispResponder, TdispSlot};
use caliptra_mcu_spdm_codec::vendor_defined::pci_sig::tdisp::{
    TdispMessageHeader, TDISP_ERROR_INVALID_INTERFACE, TDISP_HEADER_LEN,
};

pub(crate) fn handle<D, S>(
    tdisp: &TdispResponder<D, S>,
    req_hdr: TdispMessageHeader,
    out: &mut [u8],
) -> McuResult<TdispHandlerResult>
where
    S: AsRef<[TdispSlot]>,
{
    if !tdisp.state.init_interface(req_hdr.interface_id) {
        return Ok(TdispHandlerResult::Error(TDISP_ERROR_INVALID_INTERFACE, 0));
    }

    let payload = out
        .get_mut(TDISP_HEADER_LEN..)
        .ok_or(VDM_BUFFER_TOO_SMALL)?;
    let needed = 1usize
        .checked_add(tdisp.supported_versions.len())
        .ok_or(VDM_BUFFER_TOO_SMALL)?;
    let payload = payload.get_mut(..needed).ok_or(VDM_BUFFER_TOO_SMALL)?;
    payload[0] = tdisp.supported_versions.len() as u8;
    for (dst, version) in payload[1..].iter_mut().zip(tdisp.supported_versions.iter()) {
        *dst = version.to_u8();
    }
    Ok(TdispHandlerResult::Response(needed))
}
