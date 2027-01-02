// Licensed under the Apache-2.0 license

//! LC Status (`MLCS`) and the authorized LC Transition (`MLCT`) on a runtime booted in PROD.

use crate::runtime::{
    execute_authorized_req, execute_authorized_req_tampered, start_command_authorized_runtime,
};
use crate::test::TestParams;
use anyhow::Result;
use caliptra_api::calc_checksum;
use caliptra_hw_model::keys::DEFAULT_LIFECYCLE_RAW_TOKEN;
use caliptra_mcu_hw_model::{McuHwModel, McuManager};
use caliptra_mcu_mbox_common::messages::{
    CommandId, LcStatusReq, LcStatusResp, LcTransitionReq, MailboxReqHeader,
};
use caliptra_mcu_registers_generated::lc_ctrl::bits::Status;
use caliptra_mcu_romtime::lc_status_is_idle;
use caliptra_mcu_romtime::LifecycleControllerState::*;

const TOKEN: [u8; 16] = DEFAULT_LIFECYCLE_RAW_TOKEN.0;

fn start_in_prod() -> impl McuHwModel {
    start_command_authorized_runtime(TestParams {
        feature: Some("test-mcu-mbox-cmds"),
        lifecycle_controller_state: Some(Prod),
        ..Default::default()
    })
}

fn lc_status(hw: &mut impl McuHwModel) -> Result<LcStatusResp> {
    hw.mailbox_execute_req(LcStatusReq::default())
}

/// Returns `reset_required` from a successful transition.
fn transition(hw: &mut impl McuHwModel, target: u32, token: [u8; 16]) -> Result<u32> {
    let request = LcTransitionReq {
        target,
        token,
        ..Default::default()
    };
    Ok(execute_authorized_req(hw, request)?.reset_required)
}

/// The state and count the controller reads after the reset that applies a transition.
fn state_after_reset(hw: &mut impl McuHwModel) -> (u32, u32) {
    hw.warm_reset();
    let state = hw.mcu_manager().lc_ctrl().lc_state().read().state();
    let count = hw.mcu_manager().lc_ctrl().lc_transition_cnt().read().cnt();
    (state, count)
}

#[test]
fn test_lc_status_does_not_require_authorization() -> Result<()> {
    let mut hw = start_in_prod();
    let status = lc_status(&mut hw)?;
    assert!(lc_status_is_idle(status.status));
    assert_eq!(status.lc_state, Prod.mnemonic());

    let cmd = CommandId::MC_LC_STATUS.into();
    let mut oversized = [0u8; 8];
    oversized[4..].copy_from_slice(&1u32.to_le_bytes());
    let checksum = calc_checksum(cmd, &oversized[4..]);
    oversized[..4].copy_from_slice(&checksum.to_le_bytes());
    assert!(hw.mailbox_execute(cmd, &oversized).is_err());
    Ok(())
}

#[test]
fn test_lc_transition_prod_to_prod_end_applies_after_reset() -> Result<()> {
    let mut hw = start_in_prod();
    let count = lc_status(&mut hw)?.transition_count;

    assert_eq!(transition(&mut hw, ProdEnd as u32, TOKEN)?, 1);
    let after = lc_status(&mut hw)?;
    assert_ne!(after.status & Status::TransitionSuccessful::SET.value, 0);
    assert_eq!(after.lc_state, PostTransition.mnemonic());
    // The claim stays held, so the LC TAP cannot read the token back before reset.
    let claim = hw
        .mcu_manager()
        .lc_ctrl()
        .claim_transition_if()
        .read()
        .mutex();
    assert_eq!(claim, 0x96);
    // Firmware refuses a second attempt before the controller sees it.
    assert!(transition(&mut hw, Scrap as u32, [0; 16]).is_err());
    assert_eq!(lc_status(&mut hw)?, after);

    assert_eq!(state_after_reset(&mut hw), (ProdEnd.mnemonic(), count + 1));
    Ok(())
}

#[test]
fn test_lc_transition_refuses_before_the_controller_and_reports_a_rejection() -> Result<()> {
    let mut hw = start_in_prod();
    let before = lc_status(&mut hw)?;
    let refused = [
        // Not a target state, and a value `From<u32>` would mask to PROD_END.
        (PostTransition as u32, [0; 16]),
        (0x32, TOKEN),
        // Not an edge from PROD.
        (Dev as u32, TOKEN),
        // The wrong token kind for the edge.
        (ProdEnd as u32, [0; 16]),
        (Scrap as u32, TOKEN),
        // UDS and field entropy are not zeroized.
        (Rma as u32, TOKEN),
    ];
    for (target, token) in refused {
        assert!(
            transition(&mut hw, target, token).is_err(),
            "target {target:#x}"
        );
        assert_eq!(lc_status(&mut hw)?, before, "target {target:#x}");
    }

    // A token changed after signing must fail the signature check, not reach the controller.
    let token_offset = size_of::<MailboxReqHeader>() + 2 * size_of::<u32>();
    let tampered = execute_authorized_req_tampered(
        &mut hw,
        LcTransitionReq {
            target: ProdEnd as u32,
            token: TOKEN,
            ..Default::default()
        },
        |request| request[token_offset] ^= 1,
    );
    assert!(tampered.is_err());
    assert_eq!(lc_status(&mut hw)?, before);

    // A wrong token reaches the controller, which rejects it.
    assert!(transition(&mut hw, ProdEnd as u32, [0x5a; 16]).is_err());
    let after = lc_status(&mut hw)?;
    assert_ne!(after.status & Status::TokenError::SET.value, 0);
    assert_eq!(after.lc_state, PostTransition.mnemonic());
    Ok(())
}

// SCRAP needs the physical-presence strap; TestParams cannot raise it on the FPGA model.
#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_lc_transition_prod_to_scrap_takes_a_zero_token() -> Result<()> {
    let mut hw = start_in_prod();
    assert_eq!(transition(&mut hw, Scrap as u32, [0; 16])?, 1);
    assert_eq!(lc_status(&mut hw)?.lc_state, PostTransition.mnemonic());
    assert_eq!(state_after_reset(&mut hw).0, Scrap.mnemonic());
    Ok(())
}
