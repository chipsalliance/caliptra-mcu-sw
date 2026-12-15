// Licensed under the Apache-2.0 license
//
// Derived from OpenTitan project with original copyright:
//
// Copyright lowRISC contributors (OpenTitan project).
// Licensed under the Apache License, Version 2.0, see LICENSE for details.
// SPDX-License-Identifier: Apache-2.0

use std::iter;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use thiserror::Error;

use caliptra_hw_model::lcc::{LcCtrlReg, LcCtrlStatus, LcCtrlTransitionCmd};
use caliptra_hw_model::openocd::openocd_jtag_tap::{JtagTap, OpenOcdJtagTap};
use caliptra_mcu_poll_common::poll_until;
use caliptra_mcu_romtime::{Lifecycle, LifecycleControllerState};

/// Convert our local (romtime) `LifecycleControllerState` to the
/// `caliptra_hw_model::LifecycleControllerState` used by hw-model APIs
/// such as `ModelFpgaSubsystem::set_saved_lc_state`. Both enums share the
/// same `repr(u8)` mapping for values 0..=20; the romtime side adds a
/// `PostTransition = 21` sentinel that has no hw-model counterpart and
/// will be folded to `Scrap` (the highest valid OTP-encoded state).
pub fn to_cptra_lc_state(
    state: LifecycleControllerState,
) -> caliptra_hw_model::LifecycleControllerState {
    let raw: u8 = state.into();
    caliptra_hw_model::LifecycleControllerState::from(raw.min(20))
}

/// Errors related to the LCC operations below.
#[derive(Error, Debug)]
pub enum LccUtilError {
    #[error("LCC is not initialized; STATUS: {0}")]
    NotInitialized(u32),
    #[error("LCC transition mutex is already claimed.")]
    MutexAlreadyClaimed,
    #[error("Failed to claim the LCC transition mutex (value = 0x{0:x}).")]
    FailedToClaimMutex(u32),
    #[error("Status errors encountered (STATUS = {0:#b}).")]
    StatusErrors(LcCtrlStatus),
    #[error("Bad post transition state (state = {0}).")]
    BadPostTransitionState(String),
    #[error("Functionality unimplemented.")]
    Unimplemented,
}

pub fn lc_token_to_words(bytes: &[u8; 16]) -> [u32; 4] {
    let mut out_words = [0u32; 4];
    bytes
        .chunks_exact(std::mem::size_of::<u32>())
        .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
        .zip(&mut out_words)
        .for_each(|(word, out)| *out = word);
    out_words
}

/// Longest wait for the LCC to report that it is initialized and ready after a reset.
const LCC_INIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Waits until the LCC is initialized and ready, which takes a moment after a reset.
fn wait_for_initialized(tap: &mut OpenOcdJtagTap) -> Result<()> {
    let start = Instant::now();
    loop {
        let lcc_status = tap.read_reg(&LcCtrlReg::Status)?;
        if LcCtrlStatus::from_bits_truncate(lcc_status)
            == LcCtrlStatus::INITIALIZED | LcCtrlStatus::READY
        {
            return Ok(());
        }
        if start.elapsed() > LCC_INIT_TIMEOUT {
            bail!(LccUtilError::NotInitialized(lcc_status));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Read the LC state.
///
/// Waits up to `LCC_INIT_TIMEOUT` for the LCC to be initialized and ready, and fails with
/// `LccUtilError::NotInitialized` if it is not by then.
pub fn read_lc_state(tap: &mut OpenOcdJtagTap) -> Result<LifecycleControllerState> {
    wait_for_initialized(tap)?;

    // Read the state register.
    let lc_state = LifecycleControllerState::from(tap.read_reg(&LcCtrlReg::LcState)?);

    Ok(lc_state)
}

/// Perform an LC transition.
///
/// Waits up to `LCC_INIT_TIMEOUT` for the LCC to be initialized and ready before it starts.
pub fn lc_transition(
    tap: &mut OpenOcdJtagTap,
    target_lc_state: LifecycleControllerState,
    token: Option<[u32; 4]>,
) -> Result<LifecycleControllerState> {
    wait_for_initialized(tap)?;

    // Attempt to claim the LC transition mutex if it has not been claimed yet.
    const MULTI_TRUE: u32 = 0x96;
    if tap.read_reg(&LcCtrlReg::ClaimTransitionIf)? == MULTI_TRUE {
        bail!(LccUtilError::MutexAlreadyClaimed);
    }
    tap.write_reg(&LcCtrlReg::ClaimTransitionIf, MULTI_TRUE)?;
    let mutex_val = tap.read_reg(&LcCtrlReg::ClaimTransitionIf)?;
    if mutex_val != MULTI_TRUE {
        bail!(LccUtilError::FailedToClaimMutex(mutex_val));
    }

    // Program the target LC state.
    tap.write_reg(
        &LcCtrlReg::TransitionTarget,
        Lifecycle::calc_lc_state_mnemonic(target_lc_state),
    )?;

    // If the transition requires a token, write it to the multi-register.
    if let Some(token_words) = token {
        let token_regs = [
            &LcCtrlReg::TransitionToken0,
            &LcCtrlReg::TransitionToken1,
            &LcCtrlReg::TransitionToken2,
            &LcCtrlReg::TransitionToken3,
        ];

        for (reg, value) in iter::zip(token_regs, token_words) {
            tap.write_reg(reg, value)?;
        }
    }

    // Start the LC transition and wait for completion.
    tap.write_reg(&LcCtrlReg::TransitionCmd, LcCtrlTransitionCmd::START.bits())?;
    wait_for_status(
        tap,
        Duration::from_secs(3),
        LcCtrlStatus::TRANSITION_SUCCESSFUL,
    )
    .context("failed waiting for TRANSITION_SUCCESSFUL status.")?;

    // Check we have entered the post transition state.
    let post_transition_lc_state =
        LifecycleControllerState::from(tap.read_reg(&LcCtrlReg::LcState)?);
    if post_transition_lc_state != LifecycleControllerState::PostTransition {
        bail!(LccUtilError::BadPostTransitionState(
            post_transition_lc_state.to_string()
        ));
    }
    Ok(post_transition_lc_state)
}

fn wait_for_status(
    tap: &mut OpenOcdJtagTap,
    timeout: Duration,
    status: LcCtrlStatus,
) -> Result<()> {
    // Wait for LC controller to be ready.
    poll_until(timeout, Duration::from_millis(50), || {
        let polled_status = match tap.tap() {
            JtagTap::LccTap => tap.read_reg(&LcCtrlReg::Status).unwrap(),
            JtagTap::CaliptraCoreTap => bail!(LccUtilError::Unimplemented),
            JtagTap::CaliptraMcuTap => bail!(LccUtilError::Unimplemented),
            JtagTap::NoTap => bail!(LccUtilError::Unimplemented),
        };

        let polled_status =
            LcCtrlStatus::from_bits(polled_status).context("status has invalid bits set")?;

        // Check for any error bits set - however, we exclude the status that
        // we are looking for in this comparison, since otherwise this
        // function would just bail.
        if polled_status.intersects(LcCtrlStatus::ERRORS & !status) {
            bail!(LccUtilError::StatusErrors(polled_status));
        }

        Ok(polled_status.contains(status))
    })
}
