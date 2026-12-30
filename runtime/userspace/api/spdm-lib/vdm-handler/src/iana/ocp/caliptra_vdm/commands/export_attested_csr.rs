// Licensed under the Apache-2.0 license

//! EXPORT_ATTESTED_CSR (0x08): exports an attested CSR.
//!
//! This is the largest Caliptra VDM response and exercises the inline-or-large
//! response path. The CSR bytes are fetched through the shared command handler
//! into the `large` staging buffer's tail, then framed inline when the whole
//! response fits one transport frame, otherwise as a chunked large response.

use caliptra_mcu_common_commands::CaliptraCmdHandler;
use caliptra_mcu_spdm_traits::SpdmPalAlloc;

use caliptra_mcu_spdm_codec::vendor_defined::iana::ocp::caliptra::{
    CaliptraCompletionCode, CaliptraVdmCmdResult, CALIPTRA_VDM_COMMAND_VERSION,
};

const ATTESTED_REQ_LEN: usize = 4 + 4 + 32;
const CSR_LEN_FIELD: usize = 4;
const CSR_PAYLOAD_HEADER_LEN: usize = 2 + 1 + CSR_LEN_FIELD;
const INLINE_PREFIX_LEN: usize = 1 + CSR_LEN_FIELD;

fn finish_staged_csr_response(
    command_code: u8,
    inline_payload: &mut [u8],
    large: &mut [u8],
    data_len: usize,
) -> CaliptraVdmCmdResult {
    let Some((header, staged)) = large.split_first_chunk_mut::<CSR_PAYLOAD_HEADER_LEN>() else {
        return CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InsufficientResources);
    };
    let Some(csr) = staged.get(..data_len) else {
        return CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InsufficientResources);
    };

    if let Some(dst) = inline_payload.get_mut(INLINE_PREFIX_LEN..INLINE_PREFIX_LEN + data_len) {
        dst.copy_from_slice(csr);
        finish_inline_csr_response(inline_payload, data_len)
    } else {
        let [version, code, status, len @ ..] = header;
        *version = CALIPTRA_VDM_COMMAND_VERSION;
        *code = command_code;
        *status = CaliptraCompletionCode::Success as u8;
        *len = (data_len as u32).to_le_bytes();
        CaliptraVdmCmdResult::Large(CSR_PAYLOAD_HEADER_LEN + data_len)
    }
}

fn finish_inline_csr_response(inline_payload: &mut [u8], data_len: usize) -> CaliptraVdmCmdResult {
    let Some(total) = INLINE_PREFIX_LEN
        .checked_add(data_len)
        .filter(|&total| total <= inline_payload.len())
    else {
        return CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InsufficientResources);
    };
    // Cannot fail: `total` covers the prefix and fits in `inline_payload`.
    let Some(([status, len @ ..], _)) = inline_payload.split_first_chunk_mut::<INLINE_PREFIX_LEN>()
    else {
        return CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InsufficientResources);
    };
    *status = CaliptraCompletionCode::Success as u8;
    *len = (data_len as u32).to_le_bytes();
    CaliptraVdmCmdResult::Response(total)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle<H, A>(
    cmds: &H,
    req: &[u8],
    command_code: u8,
    inline_payload: &mut [u8],
    large: &mut [u8],
    scratch: &A,
) -> CaliptraVdmCmdResult
where
    H: CaliptraCmdHandler,
    A: SpdmPalAlloc,
{
    if req.len() != ATTESTED_REQ_LEN {
        return CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InvalidPayloadSize);
    }
    let device_key_id = u32::from_le_bytes([req[0], req[1], req[2], req[3]]);
    let algorithm = u32::from_le_bytes([req[4], req[5], req[6], req[7]]);
    let nonce: &[u8; 32] = match req[8..].try_into() {
        Ok(nonce) => nonce,
        Err(_) => return CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InvalidPayloadSize),
    };

    if let Some(staged) = large
        .get_mut(CSR_PAYLOAD_HEADER_LEN..)
        .filter(|staged| !staged.is_empty())
    {
        let data_len = match cmds
            .export_attested_csr(scratch.allocator(), device_key_id, algorithm, nonce, staged)
            .await
        {
            Ok(n) => n,
            Err(code) => {
                return CaliptraVdmCmdResult::Error(super::map_common_completion(code));
            }
        };
        finish_staged_csr_response(command_code, inline_payload, large, data_len)
    } else {
        let Some(out) = inline_payload.get_mut(INLINE_PREFIX_LEN..) else {
            return CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InsufficientResources);
        };
        let data_len = match cmds
            .export_attested_csr(scratch.allocator(), device_key_id, algorithm, nonce, out)
            .await
        {
            Ok(n) => n,
            Err(code) => {
                return CaliptraVdmCmdResult::Error(super::map_common_completion(code));
            }
        };
        finish_inline_csr_response(inline_payload, data_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_csr_length_overflow_returns_insufficient_resources() {
        let mut inline_payload = [0u8; 16];
        assert!(matches!(
            finish_inline_csr_response(&mut inline_payload, usize::MAX),
            CaliptraVdmCmdResult::Error(CaliptraCompletionCode::InsufficientResources)
        ));
    }
}
