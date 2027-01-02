// Licensed under the Apache-2.0 license

extern crate alloc;
use super::pldm_context::State;
use super::pldm_context::{DOWNLOAD_CTX, PLDM_STATE};
use super::pldm_fdops::UpdateFdOps;
use super::StagingMemory;
use core::fmt::Write;

use caliptra_mcu_libtock_alarm::Milliseconds;
use caliptra_mcu_libtock_platform::ErrorCode;
use caliptra_mcu_pldm_common::message::firmware_update::apply_complete::ApplyOutcome;
use caliptra_mcu_pldm_common::message::firmware_update::get_fw_params::FirmwareParameters;
use caliptra_mcu_pldm_common::message::firmware_update::verify_complete::VerifyResult;
use caliptra_mcu_pldm_common::protocol::firmware_update::Descriptor;
use caliptra_mcu_pldm_lib::config::DEFAULT_FD_T1_TIMEOUT;
use caliptra_mcu_pldm_lib::daemon::PldmService;
use caliptra_mcu_pldm_lib::timer::AsyncAlarm;
use embassy_executor::Spawner;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::once_lock::OnceLock;
use embassy_sync::signal::Signal;

pub static FW_UPDATE_TASK_YIELD: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static PLDM_DAEMON_TASK_YIELD: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub(super) static APPLY_COMPLETE_REPORTED: Signal<CriticalSectionRawMutex, Result<(), ErrorCode>> =
    Signal::new();

// The PLDM tasks keep using these after initialize_pldm returns. PldmService is not Sync,
// which is fine because the app runs all its tasks on one thread.
static UPDATE_FD_OPS: UpdateFdOps = UpdateFdOps::new();
static PLDM_SERVICE: OnceLock<PldmService<'static>> = OnceLock::new();

pub async fn initialize_pldm(
    spawner: Spawner,
    descriptors: &'static [Descriptor],
    fw_params: &'static FirmwareParameters,
    staging_memory: &'static dyn StagingMemory,
) -> Result<(), ErrorCode> {
    let is_initialiazed = PLDM_STATE.lock(|state| {
        let mut state = state.borrow_mut();
        if *state == State::NotRunning {
            *state = State::Initialized;
            false
        } else {
            true
        }
    });
    if !is_initialiazed {
        if descriptors.is_empty() {
            panic!("PLDM descriptors cannot be empty");
        }
        PLDM_STATE.lock(|state| {
            let mut state = state.borrow_mut();
            *state = State::DownloadingImage;
        });

        DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            ctx.total_length = 0;
            ctx.initial_offset = 0;
            ctx.current_offset = 0;
            ctx.total_downloaded = 0;
            ctx.descriptors = Some(descriptors);
            ctx.fw_params = Some(fw_params);
            ctx.staging_memory = Some(staging_memory);
        });

        PLDM_SERVICE
            .get_or_init(|| PldmService::init(&UPDATE_FD_OPS, spawner))
            .start()
            .map_err(|_| {
                // Let a later call try again instead of waiting on a service that never ran.
                PLDM_STATE.lock(|state| *state.borrow_mut() = State::NotRunning);
                ErrorCode::Fail
            })?;
    }
    Ok(())
}

pub async fn pldm_wait(wait_state: State) -> Result<(), ErrorCode> {
    FW_UPDATE_TASK_YIELD.wait().await;
    let state = PLDM_STATE.lock(|state| *state.borrow());
    if state != wait_state {
        return Err(ErrorCode::Fail);
    }
    Ok(())
}

pub fn pldm_total_component_size() -> usize {
    DOWNLOAD_CTX.lock(|ctx| {
        let ctx = ctx.borrow();
        ctx.total_length
    })
}

pub fn pldm_set_verification_result(verify_result: VerifyResult) {
    DOWNLOAD_CTX.lock(|ctx| {
        let mut ctx = ctx.borrow_mut();
        ctx.verify_result = verify_result;
    });
    // Yield to the PLDM daemon task to complete verification
    PLDM_DAEMON_TASK_YIELD.signal(());
}

pub fn pldm_set_apply_outcome(outcome: ApplyOutcome) {
    APPLY_COMPLETE_REPORTED.reset();
    DOWNLOAD_CTX.lock(|ctx| {
        let mut ctx = ctx.borrow_mut();
        ctx.apply_outcome = outcome;
    });
    // Yield to the PLDM daemon task to complete application
    PLDM_DAEMON_TASK_YIELD.signal(());
}

pub async fn pldm_report_apply_outcome(outcome: ApplyOutcome) -> Result<(), ErrorCode> {
    pldm_set_apply_outcome(outcome);
    if outcome.result.is_success() {
        return Ok(());
    }

    // Alarm futures cannot be cancelled safely. Check the completion signal
    // between short, fully awaited sleeps instead of racing and dropping one.
    const POLL_INTERVAL_MS: u32 = 10;
    let result = async {
        for _ in 0..DEFAULT_FD_T1_TIMEOUT.div_ceil(u64::from(POLL_INTERVAL_MS)) {
            if let Some(result) = APPLY_COMPLETE_REPORTED.try_take() {
                return result;
            }
            AsyncAlarm::<caliptra_mcu_libsyscall_caliptra::DefaultSyscalls>::sleep_for(
                Milliseconds(POLL_INTERVAL_MS),
            )
            .await?;
        }
        APPLY_COMPLETE_REPORTED
            .try_take()
            .unwrap_or(Err(ErrorCode::NoAck))
    }
    .await;
    if let Err(error) = result {
        caliptra_mcu_libsyscall_caliptra::console_writeln!(
            caliptra_mcu_libtock_console::Console::<
                caliptra_mcu_libsyscall_caliptra::DefaultSyscalls,
            >::writer(),
            "[FW Upd] ApplyComplete reporting failed: {:?}",
            error
        );
    }
    Err(ErrorCode::Fail)
}
