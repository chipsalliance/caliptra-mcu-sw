// Licensed under the Apache-2.0 license

use crate::mctp::base_protocol::{valid_eid, MessageType, MCTP_NUM_MSG_TYPES_SUPPORTED};
use bitfield::bitfield;
use kernel::ErrorCode;
use zerocopy::{FromBytes, Immutable, IntoBytes};

pub const MCTP_CTRL_MSG_HEADER_LEN: usize = 3;

const MCTP_BASE_CONTROL_VERSIONS: [[u8; 4]; 4] = [
    [0xF1, 0xF0, 0xFF, 0x00], // 1.0
    [0xF1, 0xF1, 0xFF, 0x00], // 1.1
    [0xF1, 0xF2, 0xFF, 0x00], // 1.2
    [0xF1, 0xF3, 0xF3, 0x00], // 1.3.3
];

const PLDM_OVER_MCTP_VERSIONS: [[u8; 4]; 1] = [
    [0xF1, 0xF0, 0xF0, 0x00], // DSP0241 1.0.0
];

const SPDM_OVER_MCTP_VERSIONS: [[u8; 4]; 1] = [
    [0xF1, 0xF0, 0xF2, 0x00], // DSP0275 1.0.2
];

// Current Caliptra Secure SPDM support reports only DSP0276 2.0.0.
const SECURED_SPDM_OVER_MCTP_VERSIONS: [[u8; 4]; 1] = [
    [0xF2, 0xF0, 0xF0, 0x00], // DSP0276 2.0.0
];

const VENDOR_ID_SET_SELECTOR_FIRST: u8 = 0;
const VENDOR_ID_SET_SELECTOR_NO_MORE: u8 = 0xFF;
const VENDOR_ID_FORMAT_IANA: u8 = 0x01;
const GET_VENDOR_DEFINED_MSG_SUPPORT_EMPTY_RESP: [u8; 2] = [
    CmdCompletionCode::Success as u8,
    VENDOR_ID_SET_SELECTOR_NO_MORE,
];
const GET_VENDOR_DEFINED_MSG_SUPPORT_CALIPTRA_RESP: [u8; 9] = [
    CmdCompletionCode::Success as u8,
    VENDOR_ID_SET_SELECTOR_NO_MORE,
    VENDOR_ID_FORMAT_IANA,
    0x00,
    0x00,
    0xA6,
    0x7F,
    0x00,
    0x01,
];

bitfield! {
    #[derive(Default)]
    pub struct MCTPCtrlMsgHdr(u32);
    u8;
    pub msg_type, _: 6, 0;
    pub ic, _: 7, 7;
    pub instance_id, set_instance_id: 12, 8;
    rsvd, _: 13, 13;
    pub datagram, set_datagram: 14, 14;
    pub rq, set_rq : 15, 15;
    pub cmd, set_cmd: 23, 16;
}

impl MCTPCtrlMsgHdr {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prepare_header(&mut self, rq: u8, datagram: u8, instance_id: u8, cmd: u8) {
        self.set_rq(rq);
        self.set_datagram(datagram);
        self.set_instance_id(instance_id);
        self.set_cmd(cmd);
    }

    fn write_to_buf(&self, resp_buf: &mut [u8]) -> Result<(), ErrorCode> {
        resp_buf
            .get_mut(..MCTP_CTRL_MSG_HEADER_LEN)
            .ok_or(ErrorCode::INVAL)?
            .copy_from_slice(&self.0.to_le_bytes()[..MCTP_CTRL_MSG_HEADER_LEN]);
        Ok(())
    }
}

pub struct MCTPCtrlMsgResp {
    pub assigned_eid: Option<u8>,
    pub resp_len: usize,
}

pub fn process_mctp_control_msg(
    msg_buf: &[u8],
    local_eid: u8,
    supported_msg_types: &[MessageType],
    uuid: &[u8; 16],
    resp_buf: &mut [u8],
) -> Result<MCTPCtrlMsgResp, ErrorCode> {
    let (header, req_buf) = msg_buf
        .split_at_checked(MCTP_CTRL_MSG_HEADER_LEN)
        .ok_or(ErrorCode::INVAL)?;
    let mut hdr = [0; 4];
    hdr[..MCTP_CTRL_MSG_HEADER_LEN].copy_from_slice(header);
    let mctp_ctrl_msg_hdr = MCTPCtrlMsgHdr(u32::from_le_bytes(hdr));

    if mctp_ctrl_msg_hdr.rq() != 1 || mctp_ctrl_msg_hdr.datagram() != 0 {
        return Err(ErrorCode::INVAL);
    }

    let mut mctp_ctrl_msg_hdr_resp = MCTPCtrlMsgHdr::new();
    mctp_ctrl_msg_hdr_resp.prepare_header(
        0,
        mctp_ctrl_msg_hdr.datagram(),
        mctp_ctrl_msg_hdr.instance_id(),
        mctp_ctrl_msg_hdr.cmd(),
    );

    let mut assigned_eid = None;
    let resp_data_len = match MCTPCtrlCmd::try_from(mctp_ctrl_msg_hdr.cmd()) {
        Ok(mctp_ctrl_cmd) => {
            if req_buf.len() < mctp_ctrl_cmd.req_data_len() {
                return Err(ErrorCode::INVAL);
            }

            if resp_buf.len() < MCTP_CTRL_MSG_HEADER_LEN + mctp_ctrl_cmd.resp_data_len() {
                return Err(ErrorCode::NOMEM);
            }

            let rsp_payload = resp_buf
                .get_mut(MCTP_CTRL_MSG_HEADER_LEN..)
                .ok_or(ErrorCode::NOMEM)?;
            match mctp_ctrl_cmd {
                MCTPCtrlCmd::SetEID => mctp_ctrl_cmd
                    .process_set_endpoint_id(req_buf, rsp_payload)
                    .map(|eid| {
                        assigned_eid = eid;
                        mctp_ctrl_cmd.resp_data_len()
                    }),
                MCTPCtrlCmd::GetEID => mctp_ctrl_cmd
                    .process_get_endpoint_id(local_eid, rsp_payload)
                    .map(|_| mctp_ctrl_cmd.resp_data_len()),
                MCTPCtrlCmd::GetEndpointUUID => mctp_ctrl_cmd
                    .process_get_endpoint_uuid(uuid, rsp_payload)
                    .map(|_| mctp_ctrl_cmd.resp_data_len()),
                MCTPCtrlCmd::GetVersionSupport => mctp_ctrl_cmd.process_get_version_support(
                    req_buf,
                    rsp_payload,
                    supported_msg_types,
                ),
                MCTPCtrlCmd::GetMsgTypeSupport => mctp_ctrl_cmd.process_get_msg_type_support(
                    req_buf,
                    rsp_payload,
                    supported_msg_types,
                ),
                MCTPCtrlCmd::GetVendorDefinedMsgSupport => {
                    MCTPCtrlCmd::process_get_vendor_defined_msg_support(
                        req_buf,
                        rsp_payload,
                        supported_msg_types,
                    )
                }
            }
        }
        Err(()) => {
            if resp_buf.len() < MCTP_CTRL_MSG_HEADER_LEN + 1 {
                return Err(ErrorCode::NOMEM);
            }

            let rsp_payload = resp_buf
                .get_mut(MCTP_CTRL_MSG_HEADER_LEN..)
                .ok_or(ErrorCode::NOMEM)?;
            *rsp_payload.first_mut().ok_or(ErrorCode::NOMEM)? =
                CmdCompletionCode::ErrorNotSupportedCmd as u8;
            Ok(1)
        }
    }?;

    mctp_ctrl_msg_hdr_resp.write_to_buf(resp_buf)?;
    Ok(MCTPCtrlMsgResp {
        assigned_eid,
        resp_len: MCTP_CTRL_MSG_HEADER_LEN + resp_data_len,
    })
}

pub enum MCTPCtrlCmd {
    SetEID = 1,
    GetEID = 2,
    GetEndpointUUID = 3,
    GetVersionSupport = 4,
    GetMsgTypeSupport = 5,
    GetVendorDefinedMsgSupport = 6,
}

impl TryFrom<u8> for MCTPCtrlCmd {
    type Error = ();

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        Ok(match val {
            1 => Self::SetEID,
            2 => Self::GetEID,
            3 => Self::GetEndpointUUID,
            4 => Self::GetVersionSupport,
            5 => Self::GetMsgTypeSupport,
            6 => Self::GetVendorDefinedMsgSupport,
            _ => return Err(()),
        })
    }
}

impl MCTPCtrlCmd {
    pub fn req_data_len(&self) -> usize {
        match self {
            MCTPCtrlCmd::SetEID => 2,
            MCTPCtrlCmd::GetEID => 0,
            MCTPCtrlCmd::GetEndpointUUID => 0,
            MCTPCtrlCmd::GetVersionSupport => 1,
            MCTPCtrlCmd::GetMsgTypeSupport => 0,
            MCTPCtrlCmd::GetVendorDefinedMsgSupport => 1,
        }
    }

    pub fn resp_data_len(&self) -> usize {
        match self {
            MCTPCtrlCmd::SetEID => 4,
            MCTPCtrlCmd::GetEID => 4,
            MCTPCtrlCmd::GetEndpointUUID => 17,
            MCTPCtrlCmd::GetVersionSupport => 18, // 2 bytes header + 4 entries * 4 bytes each
            MCTPCtrlCmd::GetMsgTypeSupport => 2 + MCTP_NUM_MSG_TYPES_SUPPORTED, // 1 byte for completion code + 1 byte for count + supported message types
            MCTPCtrlCmd::GetVendorDefinedMsgSupport => {
                GET_VENDOR_DEFINED_MSG_SUPPORT_CALIPTRA_RESP.len()
            }
        }
    }

    pub fn process_set_endpoint_id(
        &self,
        req: &[u8],
        rsp_buf: &mut [u8],
    ) -> Result<Option<u8>, ErrorCode> {
        // Same bits as SetEIDReq and SetEIDResp: the op is byte 0 [1:0], the assign status
        // byte 1 [3:2] and the alloc status byte 1 [7:6].
        let [op, eid] = *req.first_chunk().ok_or(ErrorCode::NOMEM)?;
        let rsp_buf = rsp_buf.first_chunk_mut().ok_or(ErrorCode::NOMEM)?;
        let op = SetEIDOp::from(op & 0x03);
        let accepted =
            matches!(op, SetEIDOp::SetEID | SetEIDOp::ForceEID) && eid != 0 && valid_eid(eid);
        *rsp_buf = if accepted {
            [
                CmdCompletionCode::Success as u8,
                ((SetEIDStatus::Accepted as u8) << 2) | ((SetEIDAllocStatus::NoEIDPool as u8) << 6),
                eid,
                0,
            ]
        } else {
            [
                CmdCompletionCode::ErrorInvalidData as u8,
                (SetEIDStatus::Rejected as u8) << 2,
                0,
                0,
            ]
        };
        Ok(accepted.then_some(eid))
    }

    pub fn process_get_endpoint_id(
        &self,
        local_eid: u8,
        rsp_buf: &mut [u8],
    ) -> Result<(), ErrorCode> {
        // Same bits as GetEIDResp: the EID type is byte 2 [7:6].
        *rsp_buf.first_chunk_mut().ok_or(ErrorCode::NOMEM)? = [
            CmdCompletionCode::Success as u8,
            local_eid,
            (EIDType::DynamicOnly as u8) << 6,
            0,
        ];
        Ok(())
    }

    pub fn process_get_endpoint_uuid(
        &self,
        uuid: &[u8; 16],
        rsp_buf: &mut [u8],
    ) -> Result<(), ErrorCode> {
        let response = rsp_buf
            .get_mut(..self.resp_data_len())
            .ok_or(ErrorCode::NOMEM)?;
        let (completion, payload) = response.split_first_mut().ok_or(ErrorCode::NOMEM)?;
        *completion = CmdCompletionCode::Success as u8;
        uuid.write_to(payload).map_err(|_| ErrorCode::FAIL)
    }

    pub fn process_get_version_support(
        &self,
        req: &[u8],
        rsp_buf: &mut [u8],
        supported_msg_types: &[MessageType],
    ) -> Result<usize, ErrorCode> {
        if req.len() < self.req_data_len() {
            return Err(ErrorCode::INVAL);
        }
        rsp_buf
            .get_mut(..self.resp_data_len())
            .ok_or(ErrorCode::NOMEM)?
            .fill(0);
        match VersionSupportType::from(*req.first().ok_or(ErrorCode::INVAL)?) {
            VersionSupportType::BaseSpec | VersionSupportType::ControlProtocolMessage => {
                Self::write_get_version_support_success(rsp_buf, &MCTP_BASE_CONTROL_VERSIONS)
            }
            VersionSupportType::DSP0241 if supported_msg_types.contains(&MessageType::Pldm) => {
                Self::write_get_version_support_success(rsp_buf, &PLDM_OVER_MCTP_VERSIONS)
            }
            VersionSupportType::DSP0275 if supported_msg_types.contains(&MessageType::Spdm) => {
                Self::write_get_version_support_success(rsp_buf, &SPDM_OVER_MCTP_VERSIONS)
            }
            VersionSupportType::DSP0276
                if supported_msg_types.contains(&MessageType::SecureSpdm) =>
            {
                Self::write_get_version_support_success(rsp_buf, &SECURED_SPDM_OVER_MCTP_VERSIONS)
            }
            _ => Self::write_get_version_support_unsupported(rsp_buf),
        }
    }

    fn write_get_version_support_success(
        rsp_buf: &mut [u8],
        versions: &[[u8; 4]],
    ) -> Result<usize, ErrorCode> {
        let header = GetVersionSupportHeaderResp {
            completion_code: 0x00,
            entry_counter: versions.len() as u8,
        };
        let (header_buf, body) = rsp_buf.split_at_mut_checked(2).ok_or(ErrorCode::NOMEM)?;
        header.write_to(header_buf).map_err(|_| ErrorCode::FAIL)?;
        let body = body.get_mut(..versions.len() * 4).ok_or(ErrorCode::NOMEM)?;
        for (destination, version) in body.chunks_exact_mut(4).zip(versions) {
            destination.copy_from_slice(version);
        }

        Ok(2 + versions.len() * 4)
    }

    fn write_get_version_support_unsupported(rsp_buf: &mut [u8]) -> Result<usize, ErrorCode> {
        let header = GetVersionSupportHeaderResp {
            completion_code: 0x80,
            entry_counter: 0,
        };
        header
            .write_to(rsp_buf.get_mut(..2).ok_or(ErrorCode::NOMEM)?)
            .map_err(|_| ErrorCode::FAIL)?;
        Ok(2)
    }

    pub fn process_get_msg_type_support(
        &self,
        _req: &[u8],
        rsp_buf: &mut [u8],
        supported_msg_types: &[MessageType],
    ) -> Result<usize, ErrorCode> {
        let response = rsp_buf
            .get_mut(..2 + supported_msg_types.len())
            .ok_or(ErrorCode::NOMEM)?;
        let (header, types) = response
            .split_first_chunk_mut::<2>()
            .ok_or(ErrorCode::NOMEM)?;
        *header = [0x00, supported_msg_types.len() as u8];
        for (destination, msg_type) in types.iter_mut().zip(supported_msg_types) {
            *destination = *msg_type as u8;
        }

        Ok(2 + supported_msg_types.len())
    }

    pub fn process_get_vendor_defined_msg_support(
        req: &[u8],
        rsp_buf: &mut [u8],
        supported_msg_types: &[MessageType],
    ) -> Result<usize, ErrorCode> {
        if req.is_empty() {
            return Err(ErrorCode::INVAL);
        }

        if req[0] != VENDOR_ID_SET_SELECTOR_FIRST
            || !supported_msg_types.contains(&MessageType::Caliptra)
        {
            rsp_buf
                .get_mut(..GET_VENDOR_DEFINED_MSG_SUPPORT_EMPTY_RESP.len())
                .ok_or(ErrorCode::NOMEM)?
                .copy_from_slice(&GET_VENDOR_DEFINED_MSG_SUPPORT_EMPTY_RESP);
            return Ok(GET_VENDOR_DEFINED_MSG_SUPPORT_EMPTY_RESP.len());
        }

        rsp_buf
            .get_mut(..GET_VENDOR_DEFINED_MSG_SUPPORT_CALIPTRA_RESP.len())
            .ok_or(ErrorCode::NOMEM)?
            .copy_from_slice(&GET_VENDOR_DEFINED_MSG_SUPPORT_CALIPTRA_RESP);

        Ok(GET_VENDOR_DEFINED_MSG_SUPPORT_CALIPTRA_RESP.len())
    }
}

pub enum CmdCompletionCode {
    Success,
    Error,
    ErrorInvalidData,
    ErrorInvalidLength,
    ErrorNotReady,
    ErrorNotSupportedCmd,
}

impl From<u8> for CmdCompletionCode {
    fn from(val: u8) -> CmdCompletionCode {
        match val {
            0 => CmdCompletionCode::Success,
            1 => CmdCompletionCode::Error,
            2 => CmdCompletionCode::ErrorInvalidData,
            3 => CmdCompletionCode::ErrorInvalidLength,
            4 => CmdCompletionCode::ErrorNotReady,
            5 => CmdCompletionCode::ErrorNotSupportedCmd,
            _ => CmdCompletionCode::Error,
        }
    }
}

// Set EID Request
bitfield! {
    #[derive(Clone, FromBytes)]
    pub struct SetEIDReq(MSB0 [u8]);
    impl Debug;
    u8;
    rsvd, _: 5, 0;
    pub op, _: 7, 6;
    pub eid, _: 15, 8;
}

pub enum SetEIDOp {
    SetEID,
    ForceEID,
    ResetEID,
    SetDiscoveredFlag,
}

impl From<u8> for SetEIDOp {
    fn from(val: u8) -> SetEIDOp {
        match val {
            0 => SetEIDOp::SetEID,
            1 => SetEIDOp::ForceEID,
            2 => SetEIDOp::ResetEID,
            3 => SetEIDOp::SetDiscoveredFlag,
            _ => unreachable!("value should be 0, 1, 2, or 3"),
        }
    }
}

// Set EID Response
bitfield! {
    #[repr(C)]
    #[derive(Clone, FromBytes, IntoBytes, Immutable)]
    pub struct SetEIDResp([u8]);
    impl Debug;
    u8;
    pub completion_code, set_completion_code: 7, 0;
    rsvd1, _: 9, 8;
    pub eid_assign_status, set_eid_assign_status: 11, 10;
    rsvd2, _: 13, 12;
    pub eid_alloc_status, set_eid_alloc_status: 15, 14;
    pub assigned_eid, set_assigned_eid: 23, 16;
    pub eid_pool_size, set_eid_pool_size: 31, 24;
}

impl Default for SetEIDResp<[u8; 4]> {
    fn default() -> Self {
        SetEIDResp::new()
    }
}

impl SetEIDResp<[u8; 4]> {
    pub fn new() -> Self {
        SetEIDResp([0; 4])
    }
}

pub enum SetEIDStatus {
    Accepted = 0,
    Rejected = 1,
}

pub enum SetEIDAllocStatus {
    NoEIDPool,
}

// Get EID Request has no fields
// Get EID Response
bitfield! {
    #[repr(C)]
    #[derive(Clone, FromBytes, IntoBytes, Immutable)]
    pub struct GetEIDResp([u8]);
    impl Debug;
    u8;
    pub completion_code, set_completion_code: 7, 0;
    pub eid, set_eid: 15, 8;
    rsvd1, _: 17, 16;
    pub endpoint_type, _: 19, 18;
    rsvd2, _: 21, 20;
    pub eid_type, set_eid_type: 23, 22;
    pub medium_spec_info, _: 31, 24;
}

impl Default for GetEIDResp<[u8; 4]> {
    fn default() -> Self {
        GetEIDResp::new()
    }
}

impl GetEIDResp<[u8; 4]> {
    pub fn new() -> Self {
        GetEIDResp([0; 4])
    }
}

pub enum EndpointType {
    Simple,
    BusOwnerBridge,
}

impl From<u8> for EndpointType {
    fn from(val: u8) -> EndpointType {
        match val {
            0 => EndpointType::Simple,
            1 => EndpointType::BusOwnerBridge,
            _ => unreachable!("value should be 0 or 1"),
        }
    }
}

pub enum EIDType {
    DynamicOnly,
    Static,
    StaticMatching,
    StaticNonMatching,
}

impl From<u8> for EIDType {
    fn from(val: u8) -> EIDType {
        match val {
            0 => EIDType::DynamicOnly,
            1 => EIDType::Static,
            2 => EIDType::StaticMatching,
            3 => EIDType::StaticNonMatching,
            _ => unreachable!("value should be 0, 1, 2, or 3"),
        }
    }
}

// Get Version Support Request "Message Type Number" values.
enum VersionSupportType {
    BaseSpec,
    VendorDefinedPci,
    VendorDefinedIana,
    ControlProtocolMessage,
    DSP0241,
    DSP0261,
    DSP0275,
    DSP0276,
    Other,
}

impl From<u8> for VersionSupportType {
    fn from(val: u8) -> VersionSupportType {
        match val {
            0xff => VersionSupportType::BaseSpec,
            0x7e => VersionSupportType::VendorDefinedPci,
            0x7f => VersionSupportType::VendorDefinedIana,
            0x00 => VersionSupportType::ControlProtocolMessage,
            0x01 => VersionSupportType::DSP0241,
            0x02 | 0x03 => VersionSupportType::DSP0261,
            0x05 => VersionSupportType::DSP0275,
            0x06 => VersionSupportType::DSP0276,
            _ => VersionSupportType::Other,
        }
    }
}

// Get Version Support Response
#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes, Immutable)]
pub struct GetVersionSupportHeaderResp {
    pub completion_code: u8,
    pub entry_counter: u8,
}

impl Default for GetVersionSupportHeaderResp {
    fn default() -> Self {
        Self::new()
    }
}

impl GetVersionSupportHeaderResp {
    pub fn new() -> Self {
        GetVersionSupportHeaderResp {
            completion_code: 0,
            entry_counter: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes, Immutable)]
pub struct GetVersionSupportEntryResp {
    pub major: u8,
    pub minor: u8,
    pub update: u8,
    pub alpha: u8,
}

impl Default for GetVersionSupportEntryResp {
    fn default() -> Self {
        Self::new()
    }
}

impl GetVersionSupportEntryResp {
    pub fn new() -> Self {
        GetVersionSupportEntryResp {
            alpha: 0,
            update: 0,
            minor: 0,
            major: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mctp::base_protocol::MessageType;

    #[test]
    fn test_ctrl_msg_hdr() {
        let mut msg_hdr = MCTPCtrlMsgHdr::new();
        msg_hdr.prepare_header(0, 0, 0, MCTPCtrlCmd::SetEID as u8);
        assert_eq!(msg_hdr.ic(), 0);
        assert_eq!(msg_hdr.msg_type(), MessageType::MctpControl as u8);
        assert_eq!(msg_hdr.rq(), 0);
        assert_eq!(msg_hdr.datagram(), 0);
        assert_eq!(msg_hdr.instance_id(), 0);
        assert_eq!(msg_hdr.cmd(), MCTPCtrlCmd::SetEID as u8);
    }

    #[test]
    fn test_set_endpoint_id() {
        let msg_req = [0x00, 0x0A];

        let rsp_buf = &mut [0; 4];
        let eid = MCTPCtrlCmd::SetEID
            .process_set_endpoint_id(&msg_req, rsp_buf)
            .unwrap();
        assert!(eid.is_some());
        assert_eq!(eid.unwrap(), 0x0A);

        let rsp: SetEIDResp<[u8; 4]> = SetEIDResp::read_from_bytes(rsp_buf).unwrap();
        assert_eq!(rsp.completion_code(), CmdCompletionCode::Success as u8);
        assert_eq!(rsp.eid_assign_status(), SetEIDStatus::Accepted as u8);
        assert_eq!(rsp.eid_alloc_status(), SetEIDAllocStatus::NoEIDPool as u8);
        assert_eq!(rsp.assigned_eid(), 0x0A);
        assert_eq!(rsp.eid_pool_size(), 0);
    }

    #[test]
    fn test_set_and_get_eid_bytes_match_bitfields() {
        for op_byte in 0..=u8::MAX {
            for eid in [0x00, 0x01, 0x07, 0x08, 0x0A, 0x7F, 0xFE, 0xFF] {
                let req = [op_byte, eid];
                let fields: SetEIDReq<[u8; 2]> = SetEIDReq::read_from_bytes(&req).unwrap();
                let mut want = SetEIDResp::new();
                let mut want_eid = None;
                want.set_completion_code(CmdCompletionCode::ErrorInvalidData as u8);
                want.set_eid_assign_status(SetEIDStatus::Rejected as u8);
                if matches!(
                    SetEIDOp::from(fields.op()),
                    SetEIDOp::SetEID | SetEIDOp::ForceEID
                ) && fields.eid() != 0
                    && valid_eid(fields.eid())
                {
                    want.set_completion_code(CmdCompletionCode::Success as u8);
                    want.set_eid_assign_status(SetEIDStatus::Accepted as u8);
                    want.set_eid_alloc_status(SetEIDAllocStatus::NoEIDPool as u8);
                    want.set_assigned_eid(fields.eid());
                    want_eid = Some(fields.eid());
                }
                let mut rsp = [0xA5; 4];
                let got = MCTPCtrlCmd::SetEID
                    .process_set_endpoint_id(&req, &mut rsp)
                    .unwrap();
                assert_eq!((rsp, got), (want.0, want_eid), "req {:02x?}", req);
            }
        }
        for local_eid in [0x00, 0x08, 0x0A, 0xFE] {
            let mut want = GetEIDResp::new();
            want.set_completion_code(CmdCompletionCode::Success as u8);
            want.set_eid(local_eid);
            want.set_eid_type(EIDType::DynamicOnly as u8);
            let mut rsp = [0xA5; 4];
            MCTPCtrlCmd::GetEID
                .process_get_endpoint_id(local_eid, &mut rsp)
                .unwrap();
            assert_eq!(rsp, want.0);
        }
    }

    #[test]
    fn test_get_endpoint_uuid() {
        let uuid = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];
        let rsp_buf = &mut [0; 17];

        MCTPCtrlCmd::GetEndpointUUID
            .process_get_endpoint_uuid(&uuid, rsp_buf)
            .unwrap();

        assert_eq!(rsp_buf[0], CmdCompletionCode::Success as u8);
        assert_eq!(&rsp_buf[1..], &uuid);
    }

    #[test]
    fn test_process_mctp_control_msg_get_endpoint_uuid() {
        let mut msg_req = [0; MCTP_CTRL_MSG_HEADER_LEN];
        let mut msg_hdr = MCTPCtrlMsgHdr::new();
        msg_hdr.prepare_header(1, 0, 0, MCTPCtrlCmd::GetEndpointUUID as u8);
        msg_hdr.write_to_buf(&mut msg_req).unwrap();

        let uuid = [
            0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD,
            0xAE, 0xAF,
        ];
        let rsp_buf = &mut [0; MCTP_CTRL_MSG_HEADER_LEN + 17];
        let resp = process_mctp_control_msg(&msg_req, 0x0A, &[], &uuid, rsp_buf).unwrap();

        assert_eq!(resp.assigned_eid, None);
        assert_eq!(resp.resp_len, MCTP_CTRL_MSG_HEADER_LEN + 17);
        assert_eq!(
            rsp_buf[MCTP_CTRL_MSG_HEADER_LEN],
            CmdCompletionCode::Success as u8
        );
        assert_eq!(&rsp_buf[MCTP_CTRL_MSG_HEADER_LEN + 1..], &uuid);
    }

    #[test]
    fn test_process_mctp_control_msg_returns_assigned_eid() {
        let mut msg_req = [0; MCTP_CTRL_MSG_HEADER_LEN + 2];
        let mut msg_hdr = MCTPCtrlMsgHdr::new();
        msg_hdr.prepare_header(1, 0, 0, MCTPCtrlCmd::SetEID as u8);
        msg_hdr
            .write_to_buf(&mut msg_req[..MCTP_CTRL_MSG_HEADER_LEN])
            .unwrap();
        msg_req[MCTP_CTRL_MSG_HEADER_LEN..].copy_from_slice(&[0x00, 0x0A]);

        let rsp_buf = &mut [0; MCTP_CTRL_MSG_HEADER_LEN + 4];
        let resp = process_mctp_control_msg(&msg_req, 0, &[], &[0; 16], rsp_buf).unwrap();

        assert_eq!(resp.assigned_eid, Some(0x0A));
        assert_eq!(resp.resp_len, MCTP_CTRL_MSG_HEADER_LEN + 4);
    }

    #[test]
    fn test_get_vendor_defined_msg_support_returns_caliptra_iana_capability() {
        const INSTANCE_ID: u8 = 0x05;

        let mut msg_req = [0; MCTP_CTRL_MSG_HEADER_LEN + 1];
        let mut msg_hdr = MCTPCtrlMsgHdr::new();
        msg_hdr.prepare_header(
            1,
            0,
            INSTANCE_ID,
            MCTPCtrlCmd::GetVendorDefinedMsgSupport as u8,
        );
        msg_hdr
            .write_to_buf(&mut msg_req[..MCTP_CTRL_MSG_HEADER_LEN])
            .unwrap();
        msg_req[MCTP_CTRL_MSG_HEADER_LEN] = VENDOR_ID_SET_SELECTOR_FIRST;

        let rsp_buf = &mut [0xA5; MCTP_CTRL_MSG_HEADER_LEN + 9];
        let resp =
            process_mctp_control_msg(&msg_req, 0, &[MessageType::Caliptra], &[0; 16], rsp_buf)
                .unwrap();

        let mut hdr = [0; 4];
        hdr[..MCTP_CTRL_MSG_HEADER_LEN].copy_from_slice(&rsp_buf[..MCTP_CTRL_MSG_HEADER_LEN]);
        let rsp_hdr = MCTPCtrlMsgHdr(u32::from_le_bytes(hdr));

        assert_eq!(resp.assigned_eid, None);
        assert_eq!(resp.resp_len, MCTP_CTRL_MSG_HEADER_LEN + 9);
        assert_eq!(rsp_hdr.rq(), 0);
        assert_eq!(rsp_hdr.datagram(), 0);
        assert_eq!(rsp_hdr.instance_id(), INSTANCE_ID);
        assert_eq!(rsp_hdr.cmd(), MCTPCtrlCmd::GetVendorDefinedMsgSupport as u8);
        assert_eq!(
            &rsp_buf[MCTP_CTRL_MSG_HEADER_LEN..resp.resp_len],
            &[
                CmdCompletionCode::Success as u8,
                VENDOR_ID_SET_SELECTOR_NO_MORE,
                VENDOR_ID_FORMAT_IANA,
                0x00,
                0x00,
                0xA6,
                0x7F,
                0x00,
                0x01,
            ]
        );
    }

    #[test]
    fn test_unsupported_control_cmd_returns_not_supported_response() {
        const UNSUPPORTED_CMD: u8 = 0x15;
        const INSTANCE_ID: u8 = 0x05;

        let mut msg_req = [0; MCTP_CTRL_MSG_HEADER_LEN];
        let mut msg_hdr = MCTPCtrlMsgHdr::new();
        msg_hdr.prepare_header(1, 0, INSTANCE_ID, UNSUPPORTED_CMD);
        msg_hdr
            .write_to_buf(&mut msg_req[..MCTP_CTRL_MSG_HEADER_LEN])
            .unwrap();

        let rsp_buf = &mut [0xA5; MCTP_CTRL_MSG_HEADER_LEN + 1];
        let resp = process_mctp_control_msg(&msg_req, 0, &[], &[0; 16], rsp_buf).unwrap();

        let mut hdr = [0; 4];
        hdr[..MCTP_CTRL_MSG_HEADER_LEN].copy_from_slice(&rsp_buf[..MCTP_CTRL_MSG_HEADER_LEN]);
        let rsp_hdr = MCTPCtrlMsgHdr(u32::from_le_bytes(hdr));

        assert_eq!(resp.assigned_eid, None);
        assert_eq!(resp.resp_len, MCTP_CTRL_MSG_HEADER_LEN + 1);
        assert_eq!(rsp_hdr.rq(), 0);
        assert_eq!(rsp_hdr.datagram(), 0);
        assert_eq!(rsp_hdr.instance_id(), INSTANCE_ID);
        assert_eq!(rsp_hdr.cmd(), UNSUPPORTED_CMD);
        assert_eq!(
            rsp_buf[MCTP_CTRL_MSG_HEADER_LEN],
            CmdCompletionCode::ErrorNotSupportedCmd as u8
        );
    }

    #[test]
    fn test_set_null_endpoint_id() {
        let msg_req = [0x00, 0x00];

        let rsp_buf = &mut [0; 4];
        let eid = MCTPCtrlCmd::SetEID
            .process_set_endpoint_id(&msg_req, rsp_buf)
            .unwrap();
        assert!(eid.is_none());

        let rsp: SetEIDResp<[u8; 4]> = SetEIDResp::read_from_bytes(rsp_buf).unwrap();
        assert_eq!(
            rsp.completion_code(),
            CmdCompletionCode::ErrorInvalidData as u8
        );
    }

    #[test]
    fn test_set_broadcast_endpoint_id() {
        let msg_req = [0x00, 0xFF];

        let rsp_buf = &mut [0; 4];
        let eid = MCTPCtrlCmd::SetEID
            .process_set_endpoint_id(&msg_req, rsp_buf)
            .unwrap();
        assert!(eid.is_none());

        let rsp: SetEIDResp<[u8; 4]> = SetEIDResp::read_from_bytes(rsp_buf).unwrap();
        assert_eq!(
            rsp.completion_code(),
            CmdCompletionCode::ErrorInvalidData as u8
        );
    }

    #[test]
    fn test_get_endpoint_id() {
        let rsp_buf = &mut [0; 4];
        MCTPCtrlCmd::GetEID
            .process_get_endpoint_id(0x0A, rsp_buf)
            .unwrap();

        let rsp: GetEIDResp<[u8; 4]> = GetEIDResp::read_from_bytes(rsp_buf).unwrap();
        assert_eq!(rsp.completion_code(), CmdCompletionCode::Success as u8);
        assert_eq!(rsp.eid(), 0x0A);
        assert_eq!(rsp.eid_type(), EIDType::DynamicOnly as u8);
    }

    #[test]
    fn test_get_version_support() {
        let req = [0xff]; // BaseSpec version type
        let rsp_buf = &mut [0; 18];

        MCTPCtrlCmd::GetVersionSupport
            .process_get_version_support(&req, rsp_buf, &[])
            .unwrap();

        // Check header (first 2 bytes)
        let header: GetVersionSupportHeaderResp =
            GetVersionSupportHeaderResp::read_from_bytes(&rsp_buf[..2]).unwrap();
        assert_eq!(header.completion_code, 0x00); // Success
        assert_eq!(header.entry_counter, 4);

        // Check version 1.0 entry
        let version_1_0: GetVersionSupportEntryResp =
            GetVersionSupportEntryResp::read_from_bytes(&rsp_buf[2..6]).unwrap();
        assert_eq!(version_1_0.major, 0xF1);
        assert_eq!(version_1_0.minor, 0xF0);
        assert_eq!(version_1_0.update, 0xFF);
        assert_eq!(version_1_0.alpha, 0x00);

        // Check version 1.1 entry
        let version_1_1: GetVersionSupportEntryResp =
            GetVersionSupportEntryResp::read_from_bytes(&rsp_buf[6..10]).unwrap();
        assert_eq!(version_1_1.major, 0xF1);
        assert_eq!(version_1_1.minor, 0xF1);
        assert_eq!(version_1_1.update, 0xFF);
        assert_eq!(version_1_1.alpha, 0x00);

        // Check version 1.2 entry
        let version_1_2: GetVersionSupportEntryResp =
            GetVersionSupportEntryResp::read_from_bytes(&rsp_buf[10..14]).unwrap();
        assert_eq!(version_1_2.major, 0xF1);
        assert_eq!(version_1_2.minor, 0xF2);
        assert_eq!(version_1_2.update, 0xFF);
        assert_eq!(version_1_2.alpha, 0x00);

        // Check version 1.3.3 entry
        let version_1_3_3: GetVersionSupportEntryResp =
            GetVersionSupportEntryResp::read_from_bytes(&rsp_buf[14..18]).unwrap();
        assert_eq!(version_1_3_3.major, 0xF1);
        assert_eq!(version_1_3_3.minor, 0xF3);
        assert_eq!(version_1_3_3.update, 0xF3);
        assert_eq!(version_1_3_3.alpha, 0x00);
    }

    #[test]
    fn test_get_version_support_unsupported() {
        for type_num in [0x04, 0x09, 0x10] {
            let req = [type_num];
            let rsp_buf = &mut [0; 18];

            MCTPCtrlCmd::GetVersionSupport
                .process_get_version_support(&req, rsp_buf, &[])
                .unwrap();

            // Check header (first 2 bytes)
            let header: GetVersionSupportHeaderResp =
                GetVersionSupportHeaderResp::read_from_bytes(&rsp_buf[..2]).unwrap();
            assert_eq!(header.completion_code, 0x80); // Unsupported
            assert_eq!(header.entry_counter, 0);
        }
    }

    #[test]
    fn test_version_response_writers_reject_short_buffers() {
        for len in [0, 1, 2, 17] {
            let mut response = [0; 18];
            assert_eq!(
                MCTPCtrlCmd::write_get_version_support_success(
                    &mut response[..len],
                    &MCTP_BASE_CONTROL_VERSIONS,
                ),
                Err(ErrorCode::NOMEM)
            );
        }
        for len in [0, 1] {
            let mut response = [0; 2];
            assert_eq!(
                MCTPCtrlCmd::write_get_version_support_unsupported(&mut response[..len]),
                Err(ErrorCode::NOMEM)
            );
        }
    }

    #[test]
    fn test_get_version_support_short_request_returns_invalid() {
        let req = [];
        let rsp_buf = &mut [0; 18];

        let err = MCTPCtrlCmd::GetVersionSupport
            .process_get_version_support(&req, rsp_buf, &[])
            .unwrap_err();

        assert_eq!(err, ErrorCode::INVAL);
    }

    #[test]
    fn test_get_version_support_supported_message_types() {
        assert_get_version_support(
            &[MessageType::Pldm],
            MessageType::Pldm as u8,
            &[
                [0xF1, 0xF0, 0xF0, 0x00], // DSP0241 1.0.0
            ],
        );
        assert_get_version_support(
            &[MessageType::Spdm],
            MessageType::Spdm as u8,
            &[
                [0xF1, 0xF0, 0xF2, 0x00], // DSP0275 1.0.2
            ],
        );
        assert_get_version_support(
            &[MessageType::SecureSpdm],
            MessageType::SecureSpdm as u8,
            &[
                [0xF2, 0xF0, 0xF0, 0x00], // DSP0276 2.0.0
            ],
        );
    }

    #[test]
    fn test_get_version_support_vendor_defined_iana_unsupported() {
        let req = [MessageType::Caliptra as u8];
        let rsp_buf = &mut [0; 18];

        MCTPCtrlCmd::GetVersionSupport
            .process_get_version_support(&req, rsp_buf, &[MessageType::Caliptra])
            .unwrap();

        let header: GetVersionSupportHeaderResp =
            GetVersionSupportHeaderResp::read_from_bytes(&rsp_buf[..2]).unwrap();
        assert_eq!(header.completion_code, 0x80);
        assert_eq!(header.entry_counter, 0);
    }

    #[test]
    fn test_get_version_support_unadvertised_message_type() {
        let req = [MessageType::SecureSpdm as u8];
        let rsp_buf = &mut [0; 18];

        MCTPCtrlCmd::GetVersionSupport
            .process_get_version_support(&req, rsp_buf, &[MessageType::Pldm, MessageType::Spdm])
            .unwrap();

        let header: GetVersionSupportHeaderResp =
            GetVersionSupportHeaderResp::read_from_bytes(&rsp_buf[..2]).unwrap();
        assert_eq!(header.completion_code, 0x80);
        assert_eq!(header.entry_counter, 0);
    }

    #[test]
    fn test_version_support_consistent_with_msg_type_support() {
        let supported_msg_types = [
            MessageType::MctpControl,
            MessageType::Pldm,
            MessageType::Spdm,
            MessageType::SecureSpdm,
        ];

        for msg_type in supported_msg_types {
            let type_num = msg_type as u8;
            let req = [type_num];
            let rsp_buf = &mut [0; 18];
            MCTPCtrlCmd::GetVersionSupport
                .process_get_version_support(&req, rsp_buf, &supported_msg_types)
                .unwrap();

            let header: GetVersionSupportHeaderResp =
                GetVersionSupportHeaderResp::read_from_bytes(&rsp_buf[..2]).unwrap();
            assert_ne!(
                header.completion_code, 0x80,
                "msg type 0x{:02X} advertised but Get Version Support returned 0x80",
                type_num
            );
            assert!(
                header.entry_counter > 0,
                "msg type 0x{:02X} returned zero entries",
                type_num
            );
        }
    }

    #[test]
    fn test_get_msg_type_support() {
        let rsp_buf = &mut [0; 2 + MCTP_NUM_MSG_TYPES_SUPPORTED];
        let supported_msg_types = [
            MessageType::MctpControl,
            MessageType::Pldm,
            MessageType::Spdm,
            MessageType::Caliptra,
        ];
        MCTPCtrlCmd::GetMsgTypeSupport
            .process_get_msg_type_support(&[], rsp_buf, &supported_msg_types)
            .unwrap();

        assert_eq!(rsp_buf[0], 0x00); // Completion code: Success
        let supported_msg_types_count = rsp_buf[1] as usize;
        assert_eq!(supported_msg_types_count, supported_msg_types.len());
        for i in 0..supported_msg_types_count {
            assert_eq!(rsp_buf[2 + i], supported_msg_types[i] as u8);
        }
    }

    fn assert_get_version_support(
        supported_msg_types: &[MessageType],
        type_num: u8,
        expected_versions: &[[u8; 4]],
    ) {
        let req = [type_num];
        let rsp_buf = &mut [0xA5; 18];
        MCTPCtrlCmd::GetVersionSupport
            .process_get_version_support(&req, rsp_buf, supported_msg_types)
            .unwrap();

        let header: GetVersionSupportHeaderResp =
            GetVersionSupportHeaderResp::read_from_bytes(&rsp_buf[..2]).unwrap();
        assert_eq!(header.completion_code, 0x00);
        assert_eq!(header.entry_counter, expected_versions.len() as u8);

        for (i, expected_version) in expected_versions.iter().enumerate() {
            let offset = 2 + i * 4;
            assert_eq!(&rsp_buf[offset..offset + 4], expected_version);
        }

        let used_len = 2 + expected_versions.len() * 4;
        assert!(rsp_buf[used_len..].iter().all(|byte| *byte == 0));
    }
}
