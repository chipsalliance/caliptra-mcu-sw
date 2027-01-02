// Licensed under the Apache-2.0 license

#![cfg(any(feature = "streaming-boot", feature = "flash-boot",))]

pub mod streaming_boot_consts {
    use caliptra_mcu_pldm_common::protocol::base::PldmFailureResponse;
    use caliptra_mcu_pldm_common::util::mctp_transport::MCTP_PLDM_MSG_HDR_LEN;
    use caliptra_mcu_pldm_lib::config::PLDM_RESPONDER_MSG_SIZE;

    // DEVICE_IDENTIFIERS, FIRMWARE_PARAMETERS and COMPONENT, encoded by build.rs.
    include!(concat!(env!("OUT_DIR"), "/pldm_fd_identity.rs"));

    // Each response (MCTP type byte, header, completion code, body) fits the responder buffer.
    const RSP_HEAD_LEN: usize = MCTP_PLDM_MSG_HDR_LEN + core::mem::size_of::<PldmFailureResponse>();
    const _: () = assert!(
        RSP_HEAD_LEN + DEVICE_IDENTIFIERS.len() <= PLDM_RESPONDER_MSG_SIZE
            && RSP_HEAD_LEN + FIRMWARE_PARAMETERS.len() <= PLDM_RESPONDER_MSG_SIZE
    );
}
