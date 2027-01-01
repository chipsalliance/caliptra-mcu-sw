// Licensed under the Apache-2.0 license

//! CHUNK_SEND large-request reassembly.

use caliptra_mcu_spdm_codec::{
    CapFlags, CapabilitiesBody, ChunkSendAckBodyV13, ChunkSendAckBodyV14, ChunkSendReqBody,
    ReqRespCode, SpdmMsgHdrPdu, SpdmVersion, VendorDefinedReqPdu, VendorDefinedRspPdu, WireWriter,
    CHUNK_ACK_ATTR_EARLY_ERROR, CHUNK_ATTR_LAST_CHUNK,
};
use caliptra_mcu_spdm_traits::{
    PalBytes, SpdmPal, SpdmPalAlloc, SpdmPalIoTransport, SpdmVdmBackend, VdmRegistry, VdmResponse,
    VdmResponseBuffer,
};
use zerocopy::{
    little_endian::{U16, U32},
    FromBytes,
};

#[cfg(feature = "set-certificate")]
use super::StreamPrefixState;
#[cfg(any(test, feature = "generic-large-request"))]
use super::WipeOnDrop;
use super::{start_buffered_large_response, ActiveLargeRequest};
use crate::build::{alloc_padded, build_error_response, encode_error_response};
use crate::error::*;
#[cfg(any(test, feature = "generic-large-request"))]
use crate::key_exchange;
#[cfg(feature = "set-certificate")]
use crate::set_certificate;
use crate::stack::{ConnectionState, Phase, Sessions};
use crate::vendor_defined;

struct ChunkInfo {
    handle: u8,
    chunk_seq_num: u32,
    complete: bool,
}

/// Whether the bytes a transport delivered past the SPDM message are only framing.
///
/// A `CHUNK_SEND` frame carries `chunk_size` bytes of SPDM payload, but the
/// transport may hand up a longer buffer because its data units are coarser than
/// a byte. DOE objects are DWORD-granular, so a 634-byte message arrives as 636
/// bytes; requiring an exact match rejects every chunk whose length is not
/// already aligned.
///
/// `delivered` must be `>= payload`; callers establish that by slicing first.
fn trailing_slack_is_transport_padding<Pal: SpdmPal>(
    pal: &Pal,
    delivered: usize,
    payload: usize,
) -> bool {
    // TODO `send_len_alignment` is currently named for the outbound path,
    // but it describes the transport's frame granularity in both directions.
    // This applies to both the `SpdmPalIoTransport` and `SpdmPalTransport`.
    delivered - payload < pal.send_len_alignment()
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_chunk_send<
    'a,
    Pal: SpdmPal,
    Vdm: SpdmVdmBackend,
    const MAX_SESSIONS: usize,
>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    req: &[u8],
    session_id: Option<u32>,
    set_certificate_allowed: bool,
) -> SpdmResult<PalBytes<'a, Pal>> {
    let result = process_chunk_send(
        state,
        pal,
        io,
        vdm,
        req,
        session_id,
        set_certificate_allowed,
    )
    .await;
    match result {
        Ok(info) => {
            if info.complete {
                let rsp = build_final_chunk_send_ack(
                    state,
                    sessions,
                    pal,
                    io,
                    vdm,
                    info.handle,
                    info.chunk_seq_num,
                )
                .await;
                if state.large_msg_ctx.request_in_progress() {
                    state.reset_chunk_assembly();
                }
                rsp
            } else {
                build_chunk_send_ack(
                    pal,
                    io,
                    state.version,
                    false,
                    info.handle,
                    info.chunk_seq_num,
                    &[],
                )
            }
        }
        Err(ChunkProcessError::Spdm(e)) => Err(e),
        Err(ChunkProcessError::ErrorAck {
            handle,
            chunk_seq_num,
            error,
            early_error,
        }) => {
            abort_active_streaming_request(state, pal, io, vdm).await;
            state.reset_chunk_assembly();
            build_chunk_send_error_ack(
                pal,
                io,
                state.version,
                early_error,
                handle,
                chunk_seq_num,
                error,
            )
        }
    }
}

fn build_chunk_send_ack<'a, Pal: SpdmPal>(
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    version: SpdmVersion,
    early_error: bool,
    handle: u8,
    chunk_seq_num: u32,
    response_to_large_request: &[u8],
) -> SpdmResult<PalBytes<'a, Pal>> {
    let head = pal.header_size();
    let raw_len = if version <= SpdmVersion::V13 {
        head + SpdmMsgHdrPdu::SIZE + ChunkSendAckBodyV13::SIZE + response_to_large_request.len()
    } else {
        head + SpdmMsgHdrPdu::SIZE + ChunkSendAckBodyV14::SIZE + response_to_large_request.len()
    };
    let mut rsp = alloc_padded(pal, io, raw_len)?;
    let mut w = WireWriter::new(rsp.get_mut(head..).ok_or(SPDM_UNSPECIFIED)?);
    w.write(&SpdmMsgHdrPdu::new(version, ReqRespCode::CHUNK_SEND_ACK))?;
    if version <= SpdmVersion::V13 {
        w.write(&ChunkSendAckBodyV13 {
            chunk_receiver_attr: if early_error {
                CHUNK_ACK_ATTR_EARLY_ERROR
            } else {
                0
            },
            handle,
            chunk_seq_num: U16::new(u16::try_from(chunk_seq_num).map_err(|_| SPDM_UNSPECIFIED)?), // chunk_seq_num was already checked while parsing the request
        })?;
    } else {
        w.write(&ChunkSendAckBodyV14 {
            chunk_receiver_attr: if early_error {
                CHUNK_ACK_ATTR_EARLY_ERROR
            } else {
                0
            },
            handle,
            chunk_seq_num: U32::new(chunk_seq_num),
        })?;
    }
    w.write_bytes(response_to_large_request)?;
    Ok(rsp)
}

fn build_chunk_send_error_ack<'a, Pal: SpdmPal>(
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    version: SpdmVersion,
    early_error: bool,
    handle: u8,
    chunk_seq_num: u32,
    error: SpdmError,
) -> SpdmResult<PalBytes<'a, Pal>> {
    let mut response = [0u8; SpdmMsgHdrPdu::SIZE + 2 + CALIPTRA_EXTENDED_ERROR_SIZE];
    let response = encode_error_response(&mut response[..], version, error)?;
    build_chunk_send_ack(
        pal,
        io,
        version,
        early_error,
        handle,
        chunk_seq_num,
        response,
    )
}

/// Staging buffer size for `ResponseToLargeRequest` inside CHUNK_SEND_ACK.
const LARGE_REQUEST_RESPONSE_BUF_SIZE: usize = 512;
const DEBUG_UNLOCK_STANDARD_ID: u16 = 0x0004;
const DEBUG_UNLOCK_VENDOR_ID: [u8; 4] =
    caliptra_mcu_spdm_codec::vendor_defined::iana::ocp::caliptra::CALIPTRA_VENDOR_ID.to_le_bytes();

enum ChunkProcessError {
    Spdm(SpdmError),
    /// Error returned to the large request inside CHUNK_SEND_ACK.
    /// `early_error` is clear only when the error was found while
    /// processing a correctly framed last chunk.
    ErrorAck {
        handle: u8,
        chunk_seq_num: u32,
        error: SpdmError,
        early_error: bool,
    },
}

async fn process_chunk_send<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    req: &[u8],
    session_id: Option<u32>,
    set_certificate_allowed: bool,
) -> Result<ChunkInfo, ChunkProcessError> {
    if state.large_msg_ctx.response_in_progress()
        || (state.phase as u8) < (Phase::AfterCapabilities as u8)
        || !state.chunking_enabled()
    {
        return Err(ChunkProcessError::Spdm(SPDM_UNEXPECTED_REQUEST));
    }

    if state.large_msg_ctx.request_in_progress()
        && state.large_msg_ctx.state.session_id != session_id
    {
        return Err(ChunkProcessError::Spdm(SPDM_UNEXPECTED_REQUEST));
    }

    // Incoming chunks use our DataTransferSize; the peer's limit is outbound.
    if req.len() > pal.mtu() {
        return Err(ChunkProcessError::Spdm(SPDM_INVALID_REQUEST));
    }

    let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(req)
        .map_err(|_| ChunkProcessError::Spdm(SPDM_INVALID_REQUEST))?;
    if hdr.version != state.version.to_u8() {
        return Err(ChunkProcessError::Spdm(SPDM_VERSION_MISMATCH));
    }

    let (chunk_req, rest) = ChunkSendReqBody::ref_from_prefix(body)
        .map_err(|_| ChunkProcessError::Spdm(SPDM_INVALID_REQUEST))?;
    let handle = chunk_req.handle;
    let chunk_seq_num = chunk_req
        .get_chunk_seq_num(state.version)
        .ok()
        .ok_or(ChunkProcessError::Spdm(SPDM_INVALID_REQUEST))?;
    let chunk_size = chunk_req.chunk_size.get() as usize;
    let last_chunk = (chunk_req.chunk_sender_attr & CHUNK_ATTR_LAST_CHUNK) != 0;
    if (chunk_req.chunk_sender_attr & !CHUNK_ATTR_LAST_CHUNK) != 0 {
        return Err(ChunkProcessError::ErrorAck {
            handle,
            chunk_seq_num,
            error: SPDM_INVALID_REQUEST,
            early_error: true,
        });
    }

    // DSP0274 EarlyErrorDetected means an error found before the last
    // chunk. Once a correctly framed last chunk is received, a handler
    // error is the response to the large request.
    let (result, early_error) = if !state.large_msg_ctx.request_in_progress() {
        let result = process_first_chunk(
            state,
            pal,
            io,
            vdm,
            handle,
            chunk_seq_num,
            chunk_size,
            last_chunk,
            rest,
            session_id,
            set_certificate_allowed,
        )
        .await;
        (result, true)
    } else {
        match validate_next_chunk(
            state,
            pal,
            handle,
            chunk_seq_num,
            chunk_size,
            last_chunk,
            rest,
        ) {
            Some(chunk) => (
                process_next_chunk(state, pal, io, vdm, handle, chunk_seq_num, chunk).await,
                !last_chunk,
            ),
            None => (Err(SPDM_INVALID_REQUEST), true),
        }
    };
    result.map_err(|error| ChunkProcessError::ErrorAck {
        handle,
        chunk_seq_num,
        error,
        early_error,
    })?;

    Ok(ChunkInfo {
        handle,
        chunk_seq_num,
        complete: state.large_msg_ctx.request_in_progress()
            && state.large_msg_ctx.state.bytes_received == state.large_msg_ctx.state.large_msg_size,
    })
}

#[allow(clippy::too_many_arguments)]
async fn process_first_chunk<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    handle: u8,
    chunk_seq_num: u32,
    chunk_size: usize,
    last_chunk: bool,
    rest: &[u8],
    session_id: Option<u32>,
    set_certificate_allowed: bool,
) -> SpdmResult<()> {
    let Some((size_bytes, chunk_data)) = rest.split_first_chunk::<4>() else {
        return Err(SPDM_INVALID_REQUEST);
    };
    let large_msg_size = u32::from_le_bytes(*size_bytes) as usize;

    // `chunk_size` is authoritative for the SPDM message length; anything past it
    // is transport framing, not SPDM. Taking the slice first also proves
    // `chunk_data.len() >= chunk_size`, so the slack below cannot underflow.
    let Some(chunk) = chunk_data.get(..chunk_size) else {
        return Err(SPDM_INVALID_REQUEST);
    };
    if !trailing_slack_is_transport_padding(pal, chunk_data.len(), chunk_size) {
        return Err(SPDM_INVALID_REQUEST);
    }
    let min_chunk_size = CapabilitiesBody::MIN_DATA_TRANSFER_SIZE as usize
        - SpdmMsgHdrPdu::SIZE
        - ChunkSendReqBody::SIZE
        - 4;

    // CHUNK_SEND is valid only above our single-frame limit and within our
    // endpoint-wide logical request limit.
    let invalid = chunk_seq_num != 0
        || last_chunk
        || chunk_size < min_chunk_size
        || chunk_size >= large_msg_size
        || large_msg_size <= pal.mtu()
        || large_msg_size > pal.max_inbound_spdm_request_size();
    if invalid {
        return Err(SPDM_INVALID_REQUEST);
    }
    if chunk.first() != Some(&state.version.to_u8()) {
        return Err(SPDM_VERSION_MISMATCH);
    }
    #[cfg(feature = "set-certificate")]
    {
        if let Some(required_len) = required_stream_prefix_len(chunk) {
            if !set_certificate_allowed {
                return Err(SPDM_UNEXPECTED_REQUEST);
            }
            let mut prefix = StreamPrefixState {
                data: [0; super::STREAM_PREFIX_CAPACITY],
                len: chunk.len(),
            };
            prefix
                .data
                .get_mut(..chunk.len())
                .ok_or(SPDM_INVALID_REQUEST)?
                .copy_from_slice(chunk);
            if required_len > prefix.data.len() {
                return Err(SPDM_INVALID_REQUEST);
            }
            state.large_msg_ctx.init_streaming_request(
                handle,
                large_msg_size,
                chunk.len(),
                ActiveLargeRequest::Prefix(prefix),
                session_id,
            )?;
            return Ok(());
        }
    }
    if try_start_streaming_request(
        state,
        pal,
        io,
        vdm,
        handle,
        large_msg_size,
        chunk,
        session_id,
        set_certificate_allowed,
    )
    .await?
    {
        return Ok(());
    }
    #[cfg(any(test, feature = "generic-large-request"))]
    {
        // Only non-streamed requests consume the persistent scratch buffer.
        if large_msg_size > pal.large_buffered_msg_capacity() {
            return Err(SPDM_INVALID_REQUEST);
        }
        let rent_buf = match pal.alloc_large_buf(large_msg_size) {
            Ok(buf) => buf,
            Err(_) => return Err(SPDM_INVALID_REQUEST),
        };
        if state
            .large_msg_ctx
            .init_request(handle, large_msg_size, chunk, rent_buf, session_id)
            .is_err()
        {
            return Err(SPDM_INVALID_REQUEST);
        }
        Ok(())
    }
    #[cfg(not(any(test, feature = "generic-large-request")))]
    {
        Err(SPDM_INVALID_REQUEST)
    }
}

/// Validates the framing of a non-first chunk and returns its SPDM data.
fn validate_next_chunk<'r, Pal: SpdmPal>(
    state: &ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    handle: u8,
    chunk_seq_num: u32,
    chunk_size: usize,
    last_chunk: bool,
    rest: &'r [u8],
) -> Option<&'r [u8]> {
    let bytes_received = state.large_msg_ctx.state.bytes_received as usize;
    let large_msg_size = state.large_msg_ctx.state.large_msg_size as usize;
    let end = bytes_received.saturating_add(chunk_size);

    // See `process_first_chunk`: `chunk_size` bounds the SPDM message, and the
    // slice proves `rest.len() >= chunk_size` before the slack is computed.
    let chunk = rest.get(..chunk_size)?;
    if !trailing_slack_is_transport_padding(pal, rest.len(), chunk_size) {
        return None;
    }
    let min_chunk_size = CapabilitiesBody::MIN_DATA_TRANSFER_SIZE as usize
        - SpdmMsgHdrPdu::SIZE
        - ChunkSendReqBody::SIZE;
    let invalid = chunk_seq_num == 0
        || state.large_msg_ctx.state.handle != handle
        || state.large_msg_ctx.state.seq_num.wrapping_add(1) != chunk_seq_num
        || end > large_msg_size
        || (last_chunk && end != large_msg_size)
        || (!last_chunk && (end >= large_msg_size || chunk_size < min_chunk_size));
    (!invalid).then_some(chunk)
}

async fn process_next_chunk<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    handle: u8,
    chunk_seq_num: u32,
    chunk: &[u8],
) -> SpdmResult<()> {
    #[cfg(feature = "set-certificate")]
    let algo = state.asym_algo();
    match state.large_msg_ctx.active_request_mut() {
        #[cfg(any(test, feature = "generic-large-request"))]
        Some(ActiveLargeRequest::Buffered) => {
            if state
                .large_msg_ctx
                .append_request(handle, chunk_seq_num, chunk)
                .is_err()
            {
                return Err(SPDM_INVALID_REQUEST);
            }
        }
        #[cfg(feature = "set-certificate")]
        Some(ActiveLargeRequest::Prefix(_)) => {
            let consumed = continue_setcert_prefix(state, pal, io, handle, chunk).await?;
            let remaining = chunk.get(consumed..).ok_or(SPDM_INVALID_REQUEST)?;
            if !remaining.is_empty() {
                let active = state
                    .large_msg_ctx
                    .active_request_mut()
                    .ok_or(SPDM_INVALID_REQUEST)?;
                match active {
                    #[cfg(feature = "set-certificate")]
                    ActiveLargeRequest::SetCertificate(stream) => {
                        set_certificate::continue_set_certificate_stream(
                            pal, io, algo, stream, remaining,
                        )
                        .await?;
                    }
                    _ => return Err(SPDM_INVALID_REQUEST),
                }
            }
            state
                .large_msg_ctx
                .append_streaming_request(handle, chunk_seq_num, chunk.len())?;
        }
        #[cfg(feature = "set-certificate")]
        Some(ActiveLargeRequest::SetCertificate(stream)) => {
            set_certificate::continue_set_certificate_stream(pal, io, algo, stream, chunk).await?;
            state
                .large_msg_ctx
                .append_streaming_request(handle, chunk_seq_num, chunk.len())?;
        }
        Some(ActiveLargeRequest::AuthorizeDebugUnlockToken { .. }) => {
            vdm.continue_authorize_debug_unlock_token_stream(chunk, pal, io)
                .await?;
            state
                .large_msg_ctx
                .append_streaming_request(handle, chunk_seq_num, chunk.len())?;
        }
        None => return Err(SPDM_INVALID_REQUEST),
    }

    Ok(())
}

#[cfg(feature = "set-certificate")]
const SET_CERT_STREAM_PREFIX_LEN: usize =
    SpdmMsgHdrPdu::SIZE + caliptra_mcu_spdm_codec::SetCertificateReqBody::SIZE + 4 + 48;

#[cfg(feature = "set-certificate")]
fn required_stream_prefix_len(first: &[u8]) -> Option<usize> {
    if first.len() >= SET_CERT_STREAM_PREFIX_LEN {
        return None;
    }
    let (hdr, _) = SpdmMsgHdrPdu::ref_from_prefix(first).ok()?;
    (hdr.code == ReqRespCode::SET_CERTIFICATE).then_some(SET_CERT_STREAM_PREFIX_LEN)
}

#[cfg(feature = "set-certificate")]
async fn continue_setcert_prefix<Pal: SpdmPal>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    _handle: u8,
    chunk: &[u8],
) -> SpdmResult<usize> {
    let large_msg_size = state.large_msg_ctx.state.large_msg_size as usize;
    let prefix_data: [u8; super::STREAM_PREFIX_CAPACITY];
    let (prefix_len, consumed, complete) = {
        let Some(ActiveLargeRequest::Prefix(prefix)) = state.large_msg_ctx.active_request_mut()
        else {
            return Err(SPDM_INVALID_REQUEST);
        };
        let needed = SET_CERT_STREAM_PREFIX_LEN
            .checked_sub(prefix.len)
            .ok_or(SPDM_INVALID_REQUEST)?;
        let consumed = needed.min(chunk.len());
        if prefix.len + consumed > prefix.data.len() {
            return Err(SPDM_INVALID_REQUEST);
        }
        let end = prefix.len + consumed;
        prefix
            .data
            .get_mut(prefix.len..end)
            .ok_or(SPDM_INVALID_REQUEST)?
            .copy_from_slice(chunk.get(..consumed).ok_or(SPDM_INVALID_REQUEST)?);
        prefix.len = end;
        prefix_data = prefix.data;
        (
            prefix.len,
            consumed,
            prefix.len >= SET_CERT_STREAM_PREFIX_LEN,
        )
    };
    if complete {
        let stream = set_certificate::start_set_certificate_stream(
            state,
            pal,
            io,
            large_msg_size,
            prefix_data.get(..prefix_len).ok_or(SPDM_INVALID_REQUEST)?,
        )
        .await?;
        state
            .large_msg_ctx
            .replace_active_request(ActiveLargeRequest::SetCertificate(stream))?;
    }
    Ok(consumed)
}

pub(crate) async fn abort_active_streaming_request<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
) {
    match state.large_msg_ctx.active_request() {
        #[cfg(feature = "set-certificate")]
        Some(ActiveLargeRequest::SetCertificate(stream)) => {
            set_certificate::abort_set_certificate_stream(state, pal, io, stream).await;
        }
        Some(ActiveLargeRequest::AuthorizeDebugUnlockToken { .. }) => {
            vdm.abort_authorize_debug_unlock_token_stream(pal, io).await;
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_start_streaming_request<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    handle: u8,
    large_msg_size: usize,
    first: &[u8],
    session_id: Option<u32>,
    _set_certificate_allowed: bool,
) -> SpdmResult<bool> {
    let (hdr, body) = SpdmMsgHdrPdu::ref_from_prefix(first).map_err(|_| SPDM_INVALID_REQUEST)?;
    match hdr.code {
        #[cfg(feature = "set-certificate")]
        ReqRespCode::SET_CERTIFICATE => {
            if !_set_certificate_allowed {
                return Err(SPDM_UNEXPECTED_REQUEST);
            }
            let stream = set_certificate::start_set_certificate_stream(
                state,
                pal,
                io,
                large_msg_size,
                first,
            )
            .await?;
            state.large_msg_ctx.init_streaming_request(
                handle,
                large_msg_size,
                first.len(),
                ActiveLargeRequest::SetCertificate(stream),
                session_id,
            )?;
            Ok(true)
        }
        ReqRespCode::VENDOR_DEFINED_REQUEST => {
            let (vdm_hdr, rest) =
                VendorDefinedReqPdu::ref_from_prefix(body).map_err(|_| SPDM_INVALID_REQUEST)?;
            let is_large = vdm_hdr.param1.large();
            if is_large
                && (state.version < SpdmVersion::V14
                    || !state.advertised_cap_flags.contains(CapFlags::LARGE_RESP)
                    || !state.peer_cap_flags.contains(CapFlags::LARGE_RESP))
            {
                return Err(SPDM_INVALID_REQUEST);
            }
            if vdm_hdr.param1.reserved() != 0 || vdm_hdr.param2 != 0 {
                return Err(SPDM_INVALID_REQUEST);
            }
            let vendor_id_len = vdm_hdr.vendor_id_len as usize;
            if vendor_id_len > 4 {
                return Ok(false);
            }
            let vendor_id = rest.get(..vendor_id_len).ok_or(SPDM_INVALID_REQUEST)?;
            let req_len_offset = vendor_id_len;
            let (req_len, payload_start) = if is_large {
                let rsvd_bytes = rest
                    .get(req_len_offset..req_len_offset + 2)
                    .ok_or(SPDM_INVALID_REQUEST)?;
                if u16::from_le_bytes([rsvd_bytes[0], rsvd_bytes[1]]) != 0 {
                    return Err(SPDM_INVALID_REQUEST);
                }
                let req_len_bytes = rest
                    .get(req_len_offset + 2..req_len_offset + 6)
                    .ok_or(SPDM_INVALID_REQUEST)?;
                let req_len = u32::from_le_bytes([
                    req_len_bytes[0],
                    req_len_bytes[1],
                    req_len_bytes[2],
                    req_len_bytes[3],
                ]) as usize;
                (req_len, req_len_offset + 6)
            } else {
                let req_len_bytes = rest
                    .get(req_len_offset..req_len_offset + 2)
                    .ok_or(SPDM_INVALID_REQUEST)?;
                let req_len = u16::from_le_bytes([req_len_bytes[0], req_len_bytes[1]]) as usize;
                (req_len, req_len_offset + 2)
            };
            let payload = rest.get(payload_start..).ok_or(SPDM_INVALID_REQUEST)?;
            let expected = SpdmMsgHdrPdu::SIZE
                .checked_add(VendorDefinedReqPdu::SIZE)
                .and_then(|n| n.checked_add(vendor_id_len))
                .and_then(|n| n.checked_add(if is_large { 6 } else { 2 }))
                .and_then(|n| n.checked_add(req_len))
                .ok_or(SPDM_INVALID_REQUEST)?;
            if expected != large_msg_size || payload.len() > req_len {
                return Err(SPDM_INVALID_REQUEST);
            }
            let registry = VdmRegistry {
                standard_id: vdm_hdr.standard_id.get(),
                vendor_id,
                secure_session: session_id.is_some(),
            };
            if !vdm.match_id(&registry) {
                return Ok(false);
            }
            if !vdm
                .start_authorize_debug_unlock_token_stream(req_len, payload, pal, io)
                .await?
            {
                return Ok(false);
            }
            state.large_msg_ctx.init_streaming_request(
                handle,
                large_msg_size,
                first.len(),
                ActiveLargeRequest::AuthorizeDebugUnlockToken { is_large },
                session_id,
            )?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(any(test, feature = "generic-large-request"))]
struct LargeRequestError {
    spdm: SpdmError,
    early_error: bool,
}

#[cfg(any(test, feature = "generic-large-request"))]
impl From<SpdmError> for LargeRequestError {
    fn from(spdm: SpdmError) -> Self {
        Self {
            spdm,
            early_error: false,
        }
    }
}

// `sessions` is consumed only by the buffered KEY_EXCHANGE dispatch, which is
// compiled out when neither `test` nor `generic-large-request` is enabled.
#[cfg_attr(
    not(any(test, feature = "generic-large-request")),
    allow(unused_variables)
)]
async fn build_final_chunk_send_ack<
    'a,
    Pal: SpdmPal,
    Vdm: SpdmVdmBackend,
    const MAX_SESSIONS: usize,
>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    handle: u8,
    chunk_seq_num: u32,
) -> SpdmResult<PalBytes<'a, Pal>> {
    let active = state.large_msg_ctx.active_request().copied();
    let len = state.large_msg_ctx.state.large_msg_size as usize;

    #[cfg(any(test, feature = "generic-large-request"))]
    if matches!(active, Some(ActiveLargeRequest::Buffered)) {
        let is_key_exchange = state
            .large_msg_ctx
            .get_buffer()
            .and_then(|buf| buf.get(..len))
            .and_then(|req| SpdmMsgHdrPdu::ref_from_prefix(req).ok())
            .is_some_and(|(hdr, _)| hdr.code == ReqRespCode::KEY_EXCHANGE);
        // KEY_EXCHANGE_RSP may exceed the inline capacity of CHUNK_SEND_ACK.
        // Handle it directly so it can return standalone ERROR(LargeResponse).
        if is_key_exchange {
            return build_final_chunked_key_exchange_response(
                state,
                sessions,
                pal,
                io,
                handle,
                chunk_seq_num,
            )
            .await;
        }
    }

    let mut response_to_large_request =
        match SpdmPalAlloc::alloc(pal, io, [0u8; LARGE_REQUEST_RESPONSE_BUF_SIZE]) {
            Ok(response) => response,
            Err(_) => {
                match active {
                    #[cfg(any(test, feature = "generic-large-request"))]
                    Some(ActiveLargeRequest::Buffered) => {}
                    _ => abort_active_streaming_request(state, pal, io, vdm).await,
                }
                state.reset_chunk_assembly();
                return build_chunk_send_error_ack(
                    pal,
                    io,
                    state.version,
                    false,
                    handle,
                    chunk_seq_num,
                    SPDM_UNSPECIFIED,
                )
                .map_err(|_| SPDM_UNSPECIFIED);
            }
        };

    let (response_len, early_error) = match active {
        #[cfg(any(test, feature = "generic-large-request"))]
        Some(ActiveLargeRequest::Buffered) => {
            finish_buffered_request(state, pal, io, vdm, len, &mut response_to_large_request[..])
                .await?
        }
        active => {
            finish_streamed_request(
                state,
                pal,
                io,
                vdm,
                active,
                len,
                &mut response_to_large_request[..],
            )
            .await?
        }
    };

    deliver_final_chunk_response(
        state,
        pal,
        io,
        handle,
        chunk_seq_num,
        early_error,
        response_to_large_request
            .get(..response_len)
            .ok_or(SPDM_UNSPECIFIED)?,
    )
}

#[cfg(any(test, feature = "generic-large-request"))]
async fn finish_buffered_request<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    len: usize,
    response_to_large_request: &mut [u8],
) -> SpdmResult<(usize, bool)> {
    let secure_session = state.large_msg_ctx.state.session_id.is_some();
    match dispatch_buffered_request(
        state,
        pal,
        io,
        vdm,
        len,
        secure_session,
        response_to_large_request,
    )
    .await
    {
        Ok(response_len) => Ok((response_len, false)),
        Err(err) => Ok((
            encode_error_response(response_to_large_request, state.version, err.spdm)?.len(),
            err.early_error,
        )),
    }
}

async fn finish_streamed_request<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    active: Option<ActiveLargeRequest>,
    len: usize,
    response_to_large_request: &mut [u8],
) -> SpdmResult<(usize, bool)> {
    let result: SpdmResult<usize> = match active {
        #[cfg(feature = "set-certificate")]
        Some(ActiveLargeRequest::SetCertificate(stream)) => {
            match set_certificate::finish_set_certificate_stream(state, pal, io, &stream).await {
                Ok(slot_id) => {
                    let bytes = [
                        state.version.to_u8(),
                        ReqRespCode::SET_CERTIFICATE_RSP.0,
                        slot_id,
                        0,
                    ];
                    match response_to_large_request.get_mut(..bytes.len()) {
                        Some(dst) => {
                            dst.copy_from_slice(&bytes);
                            Ok(bytes.len())
                        }
                        None => Err(SPDM_UNSPECIFIED),
                    }
                }
                Err(spdm) => {
                    set_certificate::abort_set_certificate_stream(state, pal, io, &stream).await;
                    Err(spdm)
                }
            }
        }
        Some(ActiveLargeRequest::AuthorizeDebugUnlockToken { is_large }) => {
            const RSP_ENVELOPE_OVERHEAD: usize =
                VendorDefinedRspPdu::SIZE + core::mem::size_of::<u16>();
            const LARGE_RSP_ENVELOPE_OVERHEAD: usize = VendorDefinedRspPdu::SIZE
                + core::mem::size_of::<u16>()
                + core::mem::size_of::<u32>();

            let vendor_id = &DEBUG_UNLOCK_VENDOR_ID;
            let envelope_overhead = if is_large {
                LARGE_RSP_ENVELOPE_OVERHEAD
            } else {
                RSP_ENVELOPE_OVERHEAD
            };
            let envelope_len = SpdmMsgHdrPdu::SIZE + envelope_overhead + vendor_id.len();
            if let Some((envelope, inline)) =
                response_to_large_request.split_at_mut_checked(envelope_len)
            {
                let mut empty_large = [];
                let outcome = vdm
                    .finish_authorize_debug_unlock_token_stream(VdmResponseBuffer {
                        inline,
                        large: &mut empty_large,
                        alloc: pal,
                        io,
                    })
                    .await;
                match outcome {
                    Ok(VdmResponse::Inline(payload_len))
                        if payload_len <= inline.len()
                            && vendor_defined::write_vendor_defined_envelope(
                                state.version,
                                DEBUG_UNLOCK_STANDARD_ID,
                                vendor_id,
                                payload_len,
                                is_large,
                                envelope,
                            )
                            .is_ok() =>
                    {
                        Ok(envelope_len + payload_len)
                    }
                    _ => Err(SPDM_UNSPECIFIED),
                }
            } else {
                Err(SPDM_UNSPECIFIED)
            }
        }
        _ if len < SpdmMsgHdrPdu::SIZE => Err(SPDM_INVALID_REQUEST),
        #[cfg(any(test, feature = "generic-large-request"))]
        _ => Err(SPDM_INVALID_REQUEST),
        #[cfg(not(any(test, feature = "generic-large-request")))]
        _ => Err(SPDM_UNSUPPORTED_REQUEST),
    };
    let response_len = match result {
        Ok(response_len) => response_len,
        Err(err) => encode_error_response(response_to_large_request, state.version, err)?.len(),
    };
    Ok((response_len, false))
}

fn deliver_final_chunk_response<'a, Pal: SpdmPal>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    handle: u8,
    chunk_seq_num: u32,
    early_error: bool,
    response_to_large_request: &[u8],
) -> SpdmResult<PalBytes<'a, Pal>> {
    let ack_body_size = if state.version <= SpdmVersion::V13 {
        ChunkSendAckBodyV13::SIZE
    } else {
        ChunkSendAckBodyV14::SIZE
    };
    let max_response_len = state
        .effective_data_transfer_size(pal)
        .saturating_sub(SpdmMsgHdrPdu::SIZE + ack_body_size);
    if let Some(handle) = state.large_msg_ctx.response().map(|a| a.handle) {
        return build_error_response(
            pal,
            io,
            state.version,
            SPDM_LARGE_RESPONSE.with_extended_data([handle]),
        );
    }

    let response_len = response_to_large_request.len();
    if response_len > max_response_len {
        let mut response = pal.alloc_large_buf(response_len)?;
        response
            .get_mut(..response_len)
            .ok_or(SPDM_UNSPECIFIED)?
            .copy_from_slice(response_to_large_request);
        state.reset_chunk_assembly();
        state.large_msg_ctx.set_buffer(response);
        return match start_buffered_large_response(state, pal, io, response_len) {
            Ok((response, _)) => Ok(response),
            Err(err) => {
                state.reset_chunk_assembly();
                Err(err)
            }
        };
    }

    build_chunk_send_ack(
        pal,
        io,
        state.version,
        early_error,
        handle,
        chunk_seq_num,
        response_to_large_request,
    )
}

#[cfg(any(test, feature = "generic-large-request"))]
async fn build_final_chunked_key_exchange_response<'a, Pal: SpdmPal, const MAX_SESSIONS: usize>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    sessions: &mut Sessions<Pal, MAX_SESSIONS>,
    pal: &'a Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    handle: u8,
    chunk_seq_num: u32,
) -> SpdmResult<PalBytes<'a, Pal>> {
    let request_len = state.large_msg_ctx.state.large_msg_size as usize;
    let secure_session = state.large_msg_ctx.state.session_id.is_some();
    let guard = WipeOnDrop {
        buf: state.large_msg_ctx.take_buffer(),
    };

    let validation = guard.as_ref().and_then(|buf| {
        let req = buf.get(..request_len).ok_or(SPDM_INVALID_REQUEST)?;
        let (hdr, _) = SpdmMsgHdrPdu::ref_from_prefix(req).map_err(|_| SPDM_INVALID_REQUEST)?;
        if hdr.version != state.version.to_u8() {
            return Err(SPDM_VERSION_MISMATCH);
        }
        if hdr.code != ReqRespCode::KEY_EXCHANGE {
            return Err(SPDM_INVALID_REQUEST);
        }
        if secure_session {
            return Err(SPDM_UNEXPECTED_REQUEST);
        }
        Ok(())
    });

    if let Err(err) = validation {
        drop(guard);
        state.reset_chunk_assembly();
        return build_chunk_send_error_ack(
            pal,
            io,
            state.version,
            false,
            handle,
            chunk_seq_num,
            err,
        );
    }

    // The handler may now register the response in the same large-message
    // context. It owns the request guard and releases it after transcript use.
    state.large_msg_ctx.reset();
    let ack_body_size = if state.version <= SpdmVersion::V13 {
        ChunkSendAckBodyV13::SIZE
    } else {
        ChunkSendAckBodyV14::SIZE
    };
    let inline_response_limit = state
        .effective_data_transfer_size(pal)
        .saturating_sub(SpdmMsgHdrPdu::SIZE + ack_body_size);
    match key_exchange::handle_buffered_key_exchange_req(
        state,
        sessions,
        pal,
        io,
        guard,
        request_len,
        inline_response_limit,
    )
    .await
    {
        Ok((resp, spdm_len)) => {
            if state.large_msg_ctx.response_in_progress() {
                // SPDM 1.4 requires ERROR(LargeResponse) as a standalone
                // response, not nested in ResponseToLargeRequest.
                return Ok(resp);
            }

            let head = pal.header_size();
            let spdm = resp.get(head..head + spdm_len).ok_or(SPDM_UNSPECIFIED)?;
            build_chunk_send_ack(pal, io, state.version, false, handle, chunk_seq_num, spdm)
        }
        Err(err) => {
            build_chunk_send_error_ack(pal, io, state.version, false, handle, chunk_seq_num, err)
        }
    }
}

#[cfg(any(test, feature = "generic-large-request"))]
async fn dispatch_buffered_request<Pal: SpdmPal, Vdm: SpdmVdmBackend>(
    state: &mut ConnectionState<Pal::State, <Pal as SpdmPalAlloc>::LargeBuf>,
    pal: &Pal,
    io: &<Pal as SpdmPalIoTransport>::Io<'_>,
    vdm: &Vdm,
    len: usize,
    secure_session: bool,
    out: &mut [u8],
) -> Result<usize, LargeRequestError> {
    // Detach the buffer, but immediately place it in an auto-wiping RAII guard.
    let mut guard = WipeOnDrop {
        buf: state.large_msg_ctx.take_buffer(),
    };
    let large_buf = guard.buf.as_mut().ok_or(SPDM_INVALID_REQUEST)?;
    let buf = large_buf.as_mut();
    let large_req = buf.get(..len).ok_or(SPDM_INVALID_REQUEST)?;
    let (hdr, _) = SpdmMsgHdrPdu::ref_from_prefix(large_req).map_err(|_| SPDM_INVALID_REQUEST)?;
    if hdr.version != state.version.to_u8() {
        return Err(SPDM_INVALID_REQUEST.into());
    }
    if hdr.code == ReqRespCode::CHUNK_SEND || hdr.code == ReqRespCode::CHUNK_GET {
        return Err(LargeRequestError {
            spdm: SPDM_INVALID_REQUEST,
            early_error: true,
        });
    }

    match hdr.code {
        #[cfg(feature = "set-certificate")]
        ReqRespCode::SET_CERTIFICATE => {
            let slot_id =
                set_certificate::handle_set_certificate_request(state, pal, io, large_req).await?;
            let bytes = [
                state.version.to_u8(),
                ReqRespCode::SET_CERTIFICATE_RSP.0,
                slot_id,
                0,
            ];
            out.get_mut(..bytes.len())
                .ok_or(SPDM_UNSPECIFIED)?
                .copy_from_slice(&bytes);
            Ok(bytes.len())
        }
        ReqRespCode::VENDOR_DEFINED_REQUEST => vendor_defined::handle_large_vendor_defined_request(
            vdm,
            state,
            pal,
            io,
            large_req,
            secure_session,
            out,
        )
        .await
        .map_err(Into::into),
        // Handled before allocating the inline CHUNK_SEND_ACK response buffer.
        ReqRespCode::KEY_EXCHANGE => Err(SPDM_UNEXPECTED_REQUEST.into()),
        _ => Err(SPDM_UNSUPPORTED_REQUEST.into()),
    }
}

#[cfg(test)]
#[path = "../tests/support.rs"]
mod support;

#[cfg(test)]
mod tests {
    extern crate std;

    use core::cell::RefCell;

    use caliptra_mcu_spdm_codec::vendor_defined::iana::ocp::caliptra::{
        CaliptraVdmCommand, CALIPTRA_VDM_COMMAND_VERSION, CALIPTRA_VENDOR_ID,
    };
    use caliptra_mcu_spdm_codec::{
        AsymAlgos, KeyExSel, KeyExchangeReqBodyFixed, PqcAsymAlgos, ECC_P384_SIGNATURE_SIZE,
        ECDH_P384_EXCHANGE_DATA_SIZE, KEY_EXCHANGE_RANDOM_DATA_LEN,
        KEY_EXCHANGE_RSP_FIXED_BODY_SIZE, ML_KEM_1024_EXCHANGE_DATA_SIZE, SHA384_HASH_SIZE,
    };
    use caliptra_mcu_spdm_traits::{
        SpdmPalAlloc, SpdmPalIo, SpdmVdmBackend, VdmRegistry, VdmResponse, VdmResponseBuffer,
    };
    use futures::executor::block_on;
    use mcu_error::McuResult;
    use std::vec;
    use std::vec::Vec;
    use zerocopy::IntoBytes;

    use super::*;

    use super::support::{chunk_send_request, chunking_state, TestHashState, TestIo, TestPal};

    const CALIPTRA_VENDOR_ID_BYTES: [u8; 4] = CALIPTRA_VENDOR_ID.to_le_bytes();

    /// Empty session manager for tests that exercise non-KEY_EXCHANGE chunked requests.
    fn test_sessions() -> Sessions<TestPal, 1> {
        crate::session::SessionManager::new()
    }

    fn key_exchange_request(exchange_data_size: usize) -> Vec<u8> {
        let fixed = KeyExchangeReqBodyFixed {
            meas_summary_hash_type: 0,
            slot_id: 0,
            req_session_id: 0x1234u16.to_le_bytes(),
            session_policy: 0,
            _reserved: 0,
            random_data: [0x5a; KEY_EXCHANGE_RANDOM_DATA_LEN],
        };
        let mut request = vec![SpdmVersion::V14.to_u8(), ReqRespCode::KEY_EXCHANGE.0];
        request.extend_from_slice(fixed.as_bytes());
        request.resize(request.len() + exchange_data_size, 0x3c);
        request.extend_from_slice(&0u16.to_le_bytes());
        request
    }

    fn init_buffered_key_exchange(
        state: &mut ConnectionState<TestHashState, Vec<u8>>,
        request: &[u8],
        handle: u8,
    ) {
        state
            .large_msg_ctx
            .init_request(
                handle,
                request.len(),
                request,
                vec![0u8; request.len()],
                None,
            )
            .unwrap();
    }

    #[test]
    fn aligned_chunk_send_faults_release_buffer_and_allow_fresh_key_exchange() {
        let mut baseline = None;
        for (header_size, send_len_alignment) in [(1, 1), (8, 4)] {
            let mut results = Vec::new();
            for fault in 0..6 {
                let pal = TestPal {
                    header_size,
                    send_len_alignment,
                    large_buffered_msg_capacity: 8192,
                    max_inbound_spdm_request_size: 8192,
                    ..TestPal::default()
                };
                let io = TestIo::message(Vec::new());
                let mut state = chunking_state();
                state.version = SpdmVersion::V14;
                state.peer_max_spdm_msg_size = 8192;
                state.negotiated_key_ex_sel = KeyExSel::Kem;
                block_on(state.transcript.append_vca(&pal, &io, b"VCA")).unwrap();
                let request = key_exchange_request(ML_KEM_1024_EXCHANGE_DATA_SIZE);
                let make_chunk = |sequence: usize| {
                    let start = sequence * 253;
                    let end = (start + 253).min(request.len());
                    let mut chunk = chunk_send_request(
                        7,
                        sequence as u16,
                        end == request.len(),
                        (sequence == 0).then_some(request.len()),
                        &request[start..end],
                    );
                    chunk[0] = SpdmVersion::V14.to_u8();
                    chunk.resize(chunk.len().next_multiple_of(send_len_alignment), 0xa5);
                    chunk
                };
                let mut sessions = test_sessions();
                let first = make_chunk(0);
                let ack = block_on(handle_chunk_send(
                    &mut state,
                    &mut sessions,
                    &pal,
                    &io,
                    &caliptra_mcu_spdm_traits::NoVdmBackend,
                    &first,
                    None,
                    false,
                ))
                .unwrap();
                assert_eq!(ack[header_size + 1], ReqRespCode::CHUNK_SEND_ACK.0);
                assert_eq!(state.large_msg_ctx.state.bytes_received, 253);
                assert_eq!(
                    &state.large_msg_ctx.get_buffer().unwrap()[..253],
                    &request[..253]
                );
                let foreign = block_on(handle_chunk_send(
                    &mut state,
                    &mut sessions,
                    &pal,
                    &io,
                    &caliptra_mcu_spdm_traits::NoVdmBackend,
                    &make_chunk(1),
                    Some(0x1234_5678),
                    false,
                ));
                assert_eq!(foreign.err(), Some(SPDM_UNEXPECTED_REQUEST));
                assert_eq!(state.large_msg_ctx.state.bytes_received, 253);
                assert_eq!(
                    &state.large_msg_ctx.get_buffer().unwrap()[..253],
                    &request[..253]
                );
                let mut bad = make_chunk(1);
                match fault {
                    0 => bad[4..6].copy_from_slice(&0u16.to_le_bytes()),
                    1 => bad[4..6].copy_from_slice(&2u16.to_le_bytes()),
                    2 => bad[3] = 8,
                    3 => bad[6] = 1,
                    4 => bad.truncate(bad.len() - 4),
                    _ => bad.extend_from_slice(&[0; 4]),
                }
                let error_ack = block_on(handle_chunk_send(
                    &mut state,
                    &mut sessions,
                    &pal,
                    &io,
                    &caliptra_mcu_spdm_traits::NoVdmBackend,
                    &bad,
                    None,
                    false,
                ))
                .unwrap();
                assert_eq!(error_ack[header_size + 1], ReqRespCode::CHUNK_SEND_ACK.0);
                assert_ne!(error_ack[header_size + 2] & CHUNK_ACK_ATTR_EARLY_ERROR, 0);
                assert!(state.large_msg_ctx.is_idle());
                assert!(state.large_msg_ctx.get_buffer().is_none());
                assert!(!sessions.has_handshake_in_progress());
                assert_eq!(state.transcript.vca.as_ref().unwrap().bytes, b"VCA");

                let mut response = Vec::new();
                for sequence in 0..request.len().div_ceil(253) {
                    response = block_on(handle_chunk_send(
                        &mut state,
                        &mut sessions,
                        &pal,
                        &io,
                        &caliptra_mcu_spdm_traits::NoVdmBackend,
                        &make_chunk(sequence),
                        None,
                        false,
                    ))
                    .unwrap();
                    assert_eq!(response.len() % send_len_alignment, 0);
                }
                assert_eq!(response[header_size + 1], ReqRespCode::ERROR.0);
                assert_eq!(response[header_size + 2], SPDM_LARGE_RESPONSE.spec_byte());
                let handle = response[header_size + 4];
                let payload = block_on(support::drain_chunked_response(
                    &mut state, &pal, &io, handle,
                ))
                .unwrap();
                assert_eq!(payload[1], ReqRespCode::KEY_EXCHANGE_RSP.0);
                assert!(state.large_msg_ctx.is_idle());
                assert!(state.large_msg_ctx.get_buffer().is_none());
                assert!(sessions.has_handshake_in_progress());
                results.push((payload, pal.hash_finishes.borrow().clone()));
            }
            if let Some(expected) = &baseline {
                assert_eq!(&results, expected);
            } else {
                baseline = Some(results);
            }
        }
    }

    #[test]
    fn buffered_key_exchange_inline_response_is_wrapped_in_ack() {
        let pal = TestPal {
            large_buffered_msg_capacity: 8192,
            typed_alloc_error: Some(mcu_error::codes::OUT_OF_MEMORY),
            ..Default::default()
        };
        let io = TestIo::message(Vec::new());
        let mut state = chunking_state();
        state.version = SpdmVersion::V14;
        state.negotiated_key_ex_sel = KeyExSel::Dhe;
        block_on(state.transcript.append_vca(&pal, &io, &[0xaa])).unwrap();
        let request = key_exchange_request(ECDH_P384_EXCHANGE_DATA_SIZE);
        init_buffered_key_exchange(&mut state, &request, 7);
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();

        let response = block_on(build_final_chunk_send_ack(
            &mut state,
            &mut sessions,
            &pal,
            &io,
            &vdm,
            7,
            0,
        ))
        .unwrap();

        assert_eq!(response[1], ReqRespCode::CHUNK_SEND_ACK.0);
        let key_exchange_rsp_start = SpdmMsgHdrPdu::SIZE + ChunkSendAckBodyV14::SIZE;
        assert_eq!(
            response[key_exchange_rsp_start + 1],
            ReqRespCode::KEY_EXCHANGE_RSP.0
        );
        let exchange_data_start =
            key_exchange_rsp_start + SpdmMsgHdrPdu::SIZE + KEY_EXCHANGE_RSP_FIXED_BODY_SIZE;
        assert!(
            response[exchange_data_start..exchange_data_start + ECDH_P384_EXCHANGE_DATA_SIZE]
                .iter()
                .all(|&byte| byte == 0x4d)
        );
        assert!(!state.large_msg_ctx.response_in_progress());
    }

    #[test]
    fn buffered_key_exchange_accounts_for_ack_overhead() {
        let pal = TestPal {
            large_buffered_msg_capacity: 8192,
            ..Default::default()
        };
        let io = TestIo::message(Vec::new());
        let mut state = chunking_state();
        state.version = SpdmVersion::V14;
        state.peer_data_transfer_size = (SpdmMsgHdrPdu::SIZE
            + KEY_EXCHANGE_RSP_FIXED_BODY_SIZE
            + ECDH_P384_EXCHANGE_DATA_SIZE
            + 2
            + ECC_P384_SIGNATURE_SIZE
            + SHA384_HASH_SIZE) as u32;
        state.peer_max_spdm_msg_size = 8192;
        state.negotiated_key_ex_sel = KeyExSel::Dhe;
        block_on(state.transcript.append_vca(&pal, &io, &[0xaa])).unwrap();
        let request = key_exchange_request(ECDH_P384_EXCHANGE_DATA_SIZE);
        init_buffered_key_exchange(&mut state, &request, 9);
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();

        let response = block_on(build_final_chunk_send_ack(
            &mut state,
            &mut sessions,
            &pal,
            &io,
            &vdm,
            9,
            0,
        ))
        .unwrap();

        assert_eq!(response[1], ReqRespCode::ERROR.0);
        assert_eq!(response[2], SPDM_LARGE_RESPONSE.spec_byte());
        assert!(state.large_msg_ctx.response_in_progress());
    }

    #[test]
    fn buffered_mlkem_key_exchange_returns_standalone_large_response() {
        let pal = TestPal {
            large_buffered_msg_capacity: 8192,
            ..Default::default()
        };
        let io = TestIo::message(Vec::new());
        let mut state = chunking_state();
        state.version = SpdmVersion::V14;
        state.peer_max_spdm_msg_size = 8192;
        state.negotiated_base_asym_sel = AsymAlgos::EMPTY;
        state.negotiated_pqc_asym_sel = PqcAsymAlgos::ML_DSA_87;
        state.negotiated_key_ex_sel = KeyExSel::Kem;
        block_on(state.transcript.append_vca(&pal, &io, &[0xaa])).unwrap();
        let request = key_exchange_request(ML_KEM_1024_EXCHANGE_DATA_SIZE);
        init_buffered_key_exchange(&mut state, &request, 8);
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();

        let response = block_on(build_final_chunk_send_ack(
            &mut state,
            &mut sessions,
            &pal,
            &io,
            &vdm,
            8,
            0,
        ))
        .unwrap();

        assert_eq!(response[1], ReqRespCode::ERROR.0);
        assert_eq!(response[2], SPDM_LARGE_RESPONSE.spec_byte());
        assert!(state.large_msg_ctx.response_in_progress());
        let buffered = state.large_msg_ctx.get_buffer().unwrap();
        assert_eq!(buffered[1], ReqRespCode::KEY_EXCHANGE_RSP.0);
        let exchange_data_start = SpdmMsgHdrPdu::SIZE + KEY_EXCHANGE_RSP_FIXED_BODY_SIZE;
        assert!(buffered
            [exchange_data_start..exchange_data_start + ML_KEM_1024_EXCHANGE_DATA_SIZE]
            .iter()
            .all(|&byte| byte == 0x6b));
    }

    struct CaptureVdmBackend {
        captured_token_payload: RefCell<Option<Vec<u8>>>,
    }

    impl CaptureVdmBackend {
        fn new() -> Self {
            Self {
                captured_token_payload: RefCell::new(None),
            }
        }
    }

    impl SpdmVdmBackend for CaptureVdmBackend {
        fn match_id(&self, registry: &VdmRegistry<'_>) -> bool {
            registry.standard_id == 0x0004 && registry.vendor_id == CALIPTRA_VENDOR_ID_BYTES
        }

        async fn start_authorize_debug_unlock_token_stream<Alloc, Io>(
            &self,
            _req_len: usize,
            first: &[u8],
            _alloc: &Alloc,
            _io: &Io,
        ) -> McuResult<bool>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            assert_eq!(first.first().copied(), Some(CALIPTRA_VDM_COMMAND_VERSION));
            assert_eq!(
                first.get(1).copied(),
                Some(CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8)
            );
            self.captured_token_payload
                .replace(Some(first[2..].to_vec()));
            Ok(true)
        }

        async fn continue_authorize_debug_unlock_token_stream<Alloc, Io>(
            &self,
            chunk: &[u8],
            _alloc: &Alloc,
            _io: &Io,
        ) -> McuResult<()>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            self.captured_token_payload
                .borrow_mut()
                .as_mut()
                .expect("streaming request started")
                .extend_from_slice(chunk);
            Ok(())
        }

        async fn finish_authorize_debug_unlock_token_stream<Alloc, Io>(
            &self,
            rsp: VdmResponseBuffer<'_, Alloc, Io>,
        ) -> McuResult<VdmResponse>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            rsp.inline[..3].copy_from_slice(&[
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8,
                0,
            ]);
            Ok(VdmResponse::Inline(3))
        }

        async fn handle_request<Alloc, Io>(
            &self,
            req: &[u8],
            rsp: VdmResponseBuffer<'_, Alloc, Io>,
        ) -> McuResult<VdmResponse>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            assert_eq!(req.first().copied(), Some(CALIPTRA_VDM_COMMAND_VERSION));
            assert_eq!(
                req.get(1).copied(),
                Some(CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8)
            );
            self.captured_token_payload.replace(Some(req[2..].to_vec()));
            rsp.inline[..3].copy_from_slice(&[
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8,
                0,
            ]);
            Ok(VdmResponse::Inline(3))
        }
    }

    struct BufferedOnlyVdmBackend {
        captured_token_payload: RefCell<Option<Vec<u8>>>,
    }

    impl BufferedOnlyVdmBackend {
        fn new() -> Self {
            Self {
                captured_token_payload: RefCell::new(None),
            }
        }
    }

    struct OversizedResponseVdmBackend;

    impl SpdmVdmBackend for OversizedResponseVdmBackend {
        fn match_id(&self, registry: &VdmRegistry<'_>) -> bool {
            registry.standard_id == 0x0004 && registry.vendor_id == CALIPTRA_VENDOR_ID_BYTES
        }

        async fn start_authorize_debug_unlock_token_stream<Alloc, Io>(
            &self,
            _req_len: usize,
            _first: &[u8],
            _alloc: &Alloc,
            _io: &Io,
        ) -> McuResult<bool>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            Ok(false)
        }

        async fn handle_request<Alloc, Io>(
            &self,
            _req: &[u8],
            rsp: VdmResponseBuffer<'_, Alloc, Io>,
        ) -> McuResult<VdmResponse>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            const RESPONSE_SIZE: usize = 40;
            rsp.inline[..RESPONSE_SIZE].fill(0x5a);
            Ok(VdmResponse::Inline(RESPONSE_SIZE))
        }
    }

    impl SpdmVdmBackend for BufferedOnlyVdmBackend {
        fn match_id(&self, registry: &VdmRegistry<'_>) -> bool {
            registry.standard_id == 0x0004 && registry.vendor_id == CALIPTRA_VENDOR_ID_BYTES
        }

        async fn start_authorize_debug_unlock_token_stream<Alloc, Io>(
            &self,
            _req_len: usize,
            _first: &[u8],
            _alloc: &Alloc,
            _io: &Io,
        ) -> McuResult<bool>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            Ok(false)
        }

        async fn handle_request<Alloc, Io>(
            &self,
            req: &[u8],
            rsp: VdmResponseBuffer<'_, Alloc, Io>,
        ) -> McuResult<VdmResponse>
        where
            Alloc: SpdmPalAlloc,
            Io: SpdmPalIo,
        {
            assert_eq!(req.first().copied(), Some(CALIPTRA_VDM_COMMAND_VERSION));
            assert_eq!(
                req.get(1).copied(),
                Some(CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8)
            );
            self.captured_token_payload.replace(Some(req[2..].to_vec()));
            rsp.inline[..3].copy_from_slice(&[
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8,
                0,
            ]);
            Ok(VdmResponse::Inline(3))
        }
    }

    fn vendor_defined_authorize_debug_unlock_request(token_payload: &[u8]) -> Vec<u8> {
        let vdm_payload_len = 2 + token_payload.len();
        let mut req = vec![
            SpdmVersion::V12.to_u8(),
            ReqRespCode::VENDOR_DEFINED_REQUEST.0,
            0,
            0,
            0x04,
            0x00,
            CALIPTRA_VENDOR_ID_BYTES.len() as u8,
        ];
        req.extend_from_slice(&CALIPTRA_VENDOR_ID_BYTES);
        req.extend_from_slice(&(vdm_payload_len as u16).to_le_bytes());
        req.push(CALIPTRA_VDM_COMMAND_VERSION);
        req.push(CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8);
        req.extend_from_slice(token_payload);
        req
    }

    #[test]
    fn chunked_vendor_defined_debug_unlock_token_preserves_host_mailbox_payload() {
        let pal = TestPal {
            mtu: 96,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();

        // Host SPDM-VDM transport sends AuthorizeDebugUnlockToken as Caliptra RT
        // mailbox bytes: MailboxReqHeader/checksum followed by the token body.
        // The stack/backend must not strip, rewrite, or prepend this payload.
        let mut host_mailbox_payload = vec![0u8; 4 + 96];
        host_mailbox_payload[..4].copy_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        for (i, b) in host_mailbox_payload[4..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        let (first, second) = large_req.split_at(64);
        let first_chunk = chunk_send_request(9, 0, false, Some(large_req.len()), first);
        let second_chunk = chunk_send_request(9, 1, true, None, second);

        let first_io = TestIo::message(first_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(
            &rsp[..],
            &[
                SpdmVersion::V12.to_u8(),
                ReqRespCode::CHUNK_SEND_ACK.0,
                0,
                9,
                0,
                0,
            ]
        );
        assert!(state.large_msg_ctx.request_in_progress());
        assert!(state.large_msg_ctx.get_buffer().is_none());

        let second_io = TestIo::message(second_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &second_io,
            &vdm,
            &second_chunk,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(
            vdm.captured_token_payload.take(),
            Some(host_mailbox_payload)
        );
        assert!(!state.large_msg_ctx.request_in_progress());

        assert_eq!(
            &rsp[..],
            &[
                SpdmVersion::V12.to_u8(),
                ReqRespCode::CHUNK_SEND_ACK.0,
                0,
                9,
                1,
                0,
                SpdmVersion::V12.to_u8(),
                ReqRespCode::VENDOR_DEFINED_RESPONSE.0,
                0,
                0,
                0x04,
                0x00,
                CALIPTRA_VENDOR_ID_BYTES.len() as u8,
                CALIPTRA_VENDOR_ID_BYTES[0],
                CALIPTRA_VENDOR_ID_BYTES[1],
                CALIPTRA_VENDOR_ID_BYTES[2],
                CALIPTRA_VENDOR_ID_BYTES[3],
                3,
                0,
                CALIPTRA_VDM_COMMAND_VERSION,
                CaliptraVdmCommand::AuthorizeDebugUnlockToken as u8,
                0,
            ]
        );
    }

    #[test]
    fn final_response_allocation_failure_returns_ack_and_resets_request() {
        let pal = TestPal {
            mtu: 96,
            typed_alloc_error: Some(mcu_error::codes::OUT_OF_MEMORY),
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();
        let large_req = vendor_defined_authorize_debug_unlock_request(&[0x5a; 96]);
        let (first, second) = large_req.split_at(64);
        let first_chunk = chunk_send_request(14, 0, false, Some(large_req.len()), first);
        let second_chunk = chunk_send_request(14, 1, true, None, second);

        let first_io = TestIo::message(first_chunk.clone());
        block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();
        assert!(state.large_msg_ctx.request_in_progress());

        let second_io = TestIo::message(second_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &second_io,
            &vdm,
            &second_chunk,
            None,
            true,
        ))
        .unwrap();

        assert!(!state.large_msg_ctx.request_in_progress());
        assert_eq!(
            &rsp[..],
            &[
                SpdmVersion::V12.to_u8(),
                ReqRespCode::CHUNK_SEND_ACK.0,
                0,
                14,
                1,
                0,
                SpdmVersion::V12.to_u8(),
                ReqRespCode::ERROR.0,
                SPDM_UNSPECIFIED.spec_byte(),
                0,
            ]
        );
    }

    #[test]
    fn oversized_response_to_large_request_is_buffered() {
        let pal = TestPal {
            mtu: 96,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        state.peer_data_transfer_size = CapabilitiesBody::MIN_DATA_TRANSFER_SIZE;
        let vdm = OversizedResponseVdmBackend;
        let large_req = vendor_defined_authorize_debug_unlock_request(&[0x5a; 96]);
        let (first, second) = large_req.split_at(64);
        let first_chunk = chunk_send_request(15, 0, false, Some(large_req.len()), first);
        let second_chunk = chunk_send_request(15, 1, true, None, second);

        let first_io = TestIo::message(first_chunk.clone());
        block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();

        let second_io = TestIo::message(second_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &second_io,
            &vdm,
            &second_chunk,
            None,
            true,
        ))
        .unwrap();

        assert_eq!(rsp[1], ReqRespCode::ERROR.0);
        assert_eq!(rsp[2], SPDM_LARGE_RESPONSE.spec_byte());
        let active = state.large_msg_ctx.response().unwrap();
        assert_eq!(rsp[4], active.handle);
        assert!(
            active.response_size
                > state.effective_data_transfer_size(&pal)
                    - SpdmMsgHdrPdu::SIZE
                    - ChunkSendAckBodyV13::SIZE
        );
        let response = state.large_msg_ctx.get_buffer().unwrap();
        assert_eq!(response[0], SpdmVersion::V12.to_u8());
        assert_eq!(response[1], ReqRespCode::VENDOR_DEFINED_RESPONSE.0);
    }

    #[test]
    fn incoming_chunk_uses_local_data_transfer_size() {
        let pal = TestPal {
            mtu: 96,
            max_inbound_spdm_request_size: 256,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        state.peer_data_transfer_size = CapabilitiesBody::MIN_DATA_TRANSFER_SIZE;
        let vdm = CaptureVdmBackend::new();

        let host_mailbox_payload = vec![0x5au8; 4 + 96];
        let large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        assert!(large_req.len() > pal.mtu());

        let first_chunk = chunk_send_request(10, 0, false, Some(large_req.len()), &large_req[..64]);
        assert!(first_chunk.len() > state.peer_data_transfer_size as usize);
        assert!(first_chunk.len() <= pal.mtu());

        let first_io = TestIo::message(first_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();

        assert_eq!(rsp[1], ReqRespCode::CHUNK_SEND_ACK.0);
        assert_eq!(rsp[2] & CHUNK_ACK_ATTR_EARLY_ERROR, 0);
        assert!(state.large_msg_ctx.request_in_progress());
    }

    #[test]
    fn incoming_chunk_rejects_frame_over_local_data_transfer_size() {
        let pal = TestPal {
            mtu: 79,
            max_inbound_spdm_request_size: 256,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();
        let host_mailbox_payload = vec![0x5au8; 4 + 96];
        let large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        let first_chunk = chunk_send_request(11, 0, false, Some(large_req.len()), &large_req[..64]);
        assert!(first_chunk.len() > pal.mtu());

        let first_io = TestIo::message(first_chunk.clone());
        let err = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap_err();

        assert_eq!(err, SPDM_INVALID_REQUEST);
        assert!(!state.large_msg_ctx.request_in_progress());
    }

    #[test]
    fn incoming_chunk_rejects_non_large_logical_message() {
        let pal = TestPal {
            mtu: 128,
            max_inbound_spdm_request_size: 256,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();
        let host_mailbox_payload = vec![0x5au8; 4 + 96];
        let large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        assert!(large_req.len() <= pal.mtu());
        let first_chunk = chunk_send_request(12, 0, false, Some(large_req.len()), &large_req[..64]);

        let first_io = TestIo::message(first_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();

        assert_eq!(rsp[1], ReqRespCode::CHUNK_SEND_ACK.0);
        assert_ne!(rsp[2] & CHUNK_ACK_ATTR_EARLY_ERROR, 0);
        let error = &rsp[rsp.len() - 4..];
        assert_eq!(error[1], ReqRespCode::ERROR.0);
        assert_eq!(error[2], SPDM_INVALID_REQUEST.spec_byte());
        assert!(!state.large_msg_ctx.request_in_progress());
    }

    #[test]
    fn incoming_chunk_reports_version_mismatch_in_early_error() {
        let pal = TestPal {
            mtu: 96,
            large_buffered_msg_capacity: 256,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();
        let host_mailbox_payload = vec![0x5au8; 4 + 96];
        let mut large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        large_req[0] = SpdmVersion::V11.to_u8();
        let first_chunk = chunk_send_request(14, 0, false, Some(large_req.len()), &large_req[..64]);

        let first_io = TestIo::message(first_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();

        assert_eq!(rsp[1], ReqRespCode::CHUNK_SEND_ACK.0);
        assert_ne!(rsp[2] & CHUNK_ACK_ATTR_EARLY_ERROR, 0);
        let error = &rsp[rsp.len() - 4..];
        assert_eq!(error[1], ReqRespCode::ERROR.0);
        assert_eq!(error[2], SPDM_VERSION_MISMATCH.spec_byte());
        assert!(!state.large_msg_ctx.request_in_progress());
    }

    #[test]
    fn incoming_chunk_reports_streaming_handler_error_in_early_error() {
        struct FailingContinueVdmBackend;

        impl SpdmVdmBackend for FailingContinueVdmBackend {
            fn match_id(&self, registry: &VdmRegistry<'_>) -> bool {
                registry.standard_id == 0x0004 && registry.vendor_id == CALIPTRA_VENDOR_ID_BYTES
            }

            async fn start_authorize_debug_unlock_token_stream<Alloc, Io>(
                &self,
                _req_len: usize,
                _first: &[u8],
                _alloc: &Alloc,
                _io: &Io,
            ) -> McuResult<bool>
            where
                Alloc: SpdmPalAlloc,
                Io: SpdmPalIo,
            {
                Ok(true)
            }

            async fn continue_authorize_debug_unlock_token_stream<Alloc, Io>(
                &self,
                _chunk: &[u8],
                _alloc: &Alloc,
                _io: &Io,
            ) -> McuResult<()>
            where
                Alloc: SpdmPalAlloc,
                Io: SpdmPalIo,
            {
                Err(mcu_error::McuErrorCode::new(
                    mcu_error::domain::SPDM,
                    caliptra_mcu_spdm_errors::SUBDOMAIN_VDM,
                    SPDM_UNEXPECTED_REQUEST.spec_byte() as u16,
                ))
            }

            async fn handle_request<Alloc, Io>(
                &self,
                _req: &[u8],
                _rsp: VdmResponseBuffer<'_, Alloc, Io>,
            ) -> McuResult<VdmResponse>
            where
                Alloc: SpdmPalAlloc,
                Io: SpdmPalIo,
            {
                unreachable!()
            }
        }

        let pal = TestPal {
            mtu: 96,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = FailingContinueVdmBackend;
        let host_mailbox_payload = vec![0x5au8; 4 + 160];
        let large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        let first_chunk = chunk_send_request(15, 0, false, Some(large_req.len()), &large_req[..64]);
        let second_chunk = chunk_send_request(15, 1, false, None, &large_req[64..128]);

        let first_io = TestIo::message(first_chunk.clone());
        block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();
        assert!(state.large_msg_ctx.request_in_progress());

        let second_io = TestIo::message(second_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &second_io,
            &vdm,
            &second_chunk,
            None,
            true,
        ))
        .unwrap();

        assert_eq!(rsp[1], ReqRespCode::CHUNK_SEND_ACK.0);
        assert_ne!(rsp[2] & CHUNK_ACK_ATTR_EARLY_ERROR, 0);
        let error = &rsp[rsp.len() - 4..];
        assert_eq!(error[1], ReqRespCode::ERROR.0);
        assert_eq!(error[2], SPDM_UNEXPECTED_REQUEST.spec_byte());
        assert!(!state.large_msg_ctx.request_in_progress());

        // The same handler error on a correctly framed last chunk is the
        // response to the large request, so EarlyErrorDetected stays clear.
        let large_req = vendor_defined_authorize_debug_unlock_request(&[0x5au8; 4 + 100]);
        let first_chunk = chunk_send_request(16, 0, false, Some(large_req.len()), &large_req[..64]);
        let last_chunk = chunk_send_request(16, 1, true, None, &large_req[64..]);
        let first_io = TestIo::message(first_chunk.clone());
        block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();
        assert!(state.large_msg_ctx.request_in_progress());

        let last_io = TestIo::message(last_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &last_io,
            &vdm,
            &last_chunk,
            None,
            true,
        ))
        .unwrap();

        assert_eq!(rsp[1], ReqRespCode::CHUNK_SEND_ACK.0);
        assert_eq!(rsp[2] & CHUNK_ACK_ATTR_EARLY_ERROR, 0);
        let error = &rsp[rsp.len() - 4..];
        assert_eq!(error[1], ReqRespCode::ERROR.0);
        assert_eq!(error[2], SPDM_UNEXPECTED_REQUEST.spec_byte());
        assert!(!state.large_msg_ctx.request_in_progress());
    }

    #[test]
    fn incoming_chunk_rejects_logical_message_over_receive_limit() {
        let pal = TestPal {
            mtu: 96,
            max_inbound_spdm_request_size: 100,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = CaptureVdmBackend::new();
        let host_mailbox_payload = vec![0x5au8; 4 + 96];
        let large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        assert!(large_req.len() > pal.max_inbound_spdm_request_size());
        let first_chunk = chunk_send_request(13, 0, false, Some(large_req.len()), &large_req[..64]);

        let first_io = TestIo::message(first_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();

        assert_eq!(rsp[1], ReqRespCode::CHUNK_SEND_ACK.0);
        assert_ne!(rsp[2] & CHUNK_ACK_ATTR_EARLY_ERROR, 0);
        assert!(!state.large_msg_ctx.request_in_progress());
    }

    #[test]
    fn chunked_vendor_defined_debug_unlock_falls_back_when_streaming_declines() {
        let pal = TestPal {
            mtu: 96,
            large_buffered_msg_capacity: 256,
            ..TestPal::default()
        };
        let mut state = chunking_state();
        let mut sessions = test_sessions();
        let vdm = BufferedOnlyVdmBackend::new();

        let host_mailbox_payload = vec![0x5au8; 4 + 96];
        let large_req = vendor_defined_authorize_debug_unlock_request(&host_mailbox_payload);
        let (first, second) = large_req.split_at(64);
        let first_chunk = chunk_send_request(10, 0, false, Some(large_req.len()), first);
        let second_chunk = chunk_send_request(10, 1, true, None, second);

        let first_io = TestIo::message(first_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &first_io,
            &vdm,
            &first_chunk,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(
            &rsp[..],
            &[
                SpdmVersion::V12.to_u8(),
                ReqRespCode::CHUNK_SEND_ACK.0,
                0,
                10,
                0,
                0,
            ]
        );
        assert!(state.large_msg_ctx.request_in_progress());
        assert!(state.large_msg_ctx.get_buffer().is_some());

        let second_io = TestIo::message(second_chunk.clone());
        let rsp = block_on(handle_chunk_send(
            &mut state,
            &mut sessions,
            &pal,
            &second_io,
            &vdm,
            &second_chunk,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(
            vdm.captured_token_payload.take(),
            Some(host_mailbox_payload)
        );
        assert!(!state.large_msg_ctx.request_in_progress());
        assert_eq!(rsp[1], ReqRespCode::CHUNK_SEND_ACK.0);
    }
}
