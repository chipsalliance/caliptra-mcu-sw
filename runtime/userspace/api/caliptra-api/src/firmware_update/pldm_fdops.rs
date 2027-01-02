// Licensed under the Apache-2.0 license

extern crate alloc;

use super::pldm_client::{FW_UPDATE_TASK_YIELD, PLDM_DAEMON_TASK_YIELD};
use super::pldm_context::{State, DOWNLOAD_CTX, FW_UPDATE_HOOKS, PLDM_STATE};
use alloc::boxed::Box;
use async_trait::async_trait;
use caliptra_mcu_flash_image::MIN_FLASH_IMAGE_SIZE;
use caliptra_mcu_pldm_common::codec::PldmCodec;
use caliptra_mcu_pldm_common::message::firmware_update::apply_complete::{
    ApplyOutcome, ApplyResult,
};
use caliptra_mcu_pldm_common::message::firmware_update::get_fw_params::FirmwareParameters;
use caliptra_mcu_pldm_common::message::firmware_update::get_status::ProgressPercent;
use caliptra_mcu_pldm_common::message::firmware_update::request_fw_data::MAX_PLDM_FW_DATA_SIZE as MAX_PLDM_TRANSFER_SIZE;
use caliptra_mcu_pldm_common::message::firmware_update::transfer_complete::TransferResult;
use caliptra_mcu_pldm_common::message::firmware_update::verify_complete::VerifyResult;
use caliptra_mcu_pldm_common::protocol::firmware_update::{
    ComponentResponseCode, PLDM_FWUP_BASELINE_TRANSFER_SIZE,
};
use caliptra_mcu_pldm_common::util::fw_component::FirmwareComponent;
use caliptra_mcu_pldm_lib::errors as pldm_errors;
use caliptra_mcu_pldm_lib::firmware_device::fd_ops::{
    encode_device_identifiers, ComponentOperation, FdOps,
};
use mcu_error::McuResult;

const ESTIMATED_ACTIVATION_TIME_SECS: u16 = 600; // 10 minutes estimated activation time including reset

pub struct UpdateFdOps {}

impl UpdateFdOps {
    /// Creates a new instance of the UpdateFdOps.
    pub const fn new() -> Self {
        Self {}
    }

    fn firmware_parameters(&self) -> McuResult<&'static FirmwareParameters> {
        DOWNLOAD_CTX
            .lock(|ctx| ctx.borrow().fw_params)
            .ok_or(pldm_errors::FIRMWARE_PARAMETERS_ERROR)
    }

    async fn copy_data_to_buffer(&self, _offset: usize, data: &[u8]) -> McuResult<()> {
        let state = PLDM_STATE.lock(|state| *state.borrow());
        if state != State::DownloadingImage {
            return Err(pldm_errors::FW_DOWNLOAD_ERROR);
        }
        let write_offset = DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            ctx.total_downloaded += data.len();
            ctx.current_offset - ctx.initial_offset
        });
        let staging_memory = DOWNLOAD_CTX.lock(|ctx| ctx.borrow().staging_memory);
        if let Some(staging_area) = staging_memory {
            return staging_area
                .write(write_offset, data)
                .await
                .map_err(|_| pldm_errors::FW_DOWNLOAD_ERROR);
        }
        Err(pldm_errors::FW_DOWNLOAD_ERROR)
    }
}

#[async_trait(?Send)]
impl FdOps for UpdateFdOps {
    fn device_identifiers_bytes(&self, buf: &mut [u8]) -> McuResult<usize> {
        let descriptors = DOWNLOAD_CTX
            .lock(|ctx| ctx.borrow().descriptors)
            .ok_or(pldm_errors::DEVICE_IDENTIFIERS_ERROR)?;
        encode_device_identifiers(descriptors, buf)
    }

    fn firmware_parameters_bytes(&self, buf: &mut [u8]) -> McuResult<usize> {
        self.firmware_parameters()?
            .encode(buf)
            .map_err(|_| pldm_errors::BUFFER_TOO_SMALL)
    }

    async fn get_xfer_size(&self, ua_transfer_size: usize) -> McuResult<usize> {
        Ok(ua_transfer_size.min(MAX_PLDM_TRANSFER_SIZE))
    }

    fn handle_component(
        &self,
        component: &FirmwareComponent,
        _op: ComponentOperation,
    ) -> McuResult<ComponentResponseCode> {
        let fw_params = self.firmware_parameters()?;
        if let Some(size) = component.comp_image_size {
            if size < MIN_FLASH_IMAGE_SIZE as u32 {
                // Image size is too small
                // Return Ok with response code here to allow PLDM lib to pass it to UA
                // Returning an Err is considered fatal and will cause PLDM lib to halt PLDM process
                return Ok(ComponentResponseCode::CompPrerequisitesNotMet);
            }
        }
        let staging_memory = DOWNLOAD_CTX.lock(|ctx| ctx.borrow().staging_memory);
        if let Some(staging_area) = staging_memory {
            if staging_area.size() < component.comp_image_size.unwrap_or(0) as usize {
                // Staging area is not large enough for the component
                return Ok(ComponentResponseCode::CompPrerequisitesNotMet);
            }
        } else {
            return Ok(ComponentResponseCode::CompPrerequisitesNotMet);
        }

        // Notify the application that a firmware update is available.
        // The hook can reject the update to protect flash from wear-out.
        if _op == ComponentOperation::UpdateComponent {
            let hooks = FW_UPDATE_HOOKS.lock(|h| *h.borrow());
            if let Some(hooks) = hooks {
                if hooks.on_fw_update_request(component).is_err() {
                    return Ok(ComponentResponseCode::CompPrerequisitesNotMet);
                }
            }
        }

        DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            ctx.total_length = component.comp_image_size.unwrap_or(0) as usize;
        });

        Ok(component.evaluate_update_eligibility(fw_params))
    }

    async fn query_download_offset_and_length(
        &self,
        _component: &FirmwareComponent,
    ) -> McuResult<(usize, usize)> {
        let (offset, request_length) = DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();

            let length = if ctx.total_downloaded > ctx.total_length {
                PLDM_FWUP_BASELINE_TRANSFER_SIZE
            } else {
                let remaining = ctx.total_length - ctx.total_downloaded;
                remaining.clamp(PLDM_FWUP_BASELINE_TRANSFER_SIZE, MAX_PLDM_TRANSFER_SIZE)
            };

            ctx.last_requested_length = length;
            (ctx.current_offset, length)
        });

        Ok((offset, request_length))
    }

    async fn download_fw_data(
        &self,
        offset: usize,
        data: &[u8],
        _component: &FirmwareComponent,
    ) -> McuResult<TransferResult> {
        self.copy_data_to_buffer(offset, data).await?;
        // update self.download_ctx
        DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            if ctx.total_downloaded >= ctx.total_length {
                PLDM_STATE.lock(|state| {
                    let mut state = state.borrow_mut();
                    if *state == State::DownloadingImage {
                        *state = State::ImageDownloadComplete;
                    }
                })
            } else {
                ctx.current_offset += data.len();
            }
        });

        Ok(TransferResult::TransferSuccess)
    }

    fn is_download_complete(&self, _component: &FirmwareComponent) -> bool {
        PLDM_STATE.lock(|state| *state.borrow() == State::ImageDownloadComplete)
    }

    fn query_download_progress(
        &self,
        _component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<()> {
        *progress_percent = ProgressPercent::default();
        Ok(())
    }

    async fn verify(
        &self,
        _component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<VerifyResult> {
        // Transition to Verify state
        PLDM_STATE.lock(|state| {
            let mut state = state.borrow_mut();
            *state = State::Verifying;
        });
        // Pass control to firmware update task
        FW_UPDATE_TASK_YIELD.signal(());

        // Wait for the firmware update task to complete verification
        PLDM_DAEMON_TASK_YIELD.wait().await;

        *progress_percent = ProgressPercent::new(100).unwrap();
        let verify_result = DOWNLOAD_CTX.lock(|ctx| ctx.borrow().verify_result);
        Ok(verify_result)
    }

    async fn apply(
        &self,
        component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<ApplyResult> {
        Ok(self
            .apply_outcome(component, progress_percent)
            .await?
            .result)
    }

    async fn apply_outcome(
        &self,
        _component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<ApplyOutcome> {
        // Transition to Apply state
        PLDM_STATE.lock(|state| {
            let mut state = state.borrow_mut();
            *state = State::Apply;
        });
        // Pass control to firmware update task
        FW_UPDATE_TASK_YIELD.signal(());

        // Wait for the firmware update task to complete application
        PLDM_DAEMON_TASK_YIELD.wait().await;

        *progress_percent = ProgressPercent::new(100).unwrap();
        let outcome = DOWNLOAD_CTX.lock(|ctx| ctx.borrow().apply_outcome);
        Ok(outcome)
    }

    fn cancel_update_component(&self, _component: &FirmwareComponent) -> McuResult<()> {
        // TODO: Implement cancel update component logic if needed
        Ok(())
    }

    fn apply_complete_reported(&self, result: McuResult<()>) {
        super::pldm_client::APPLY_COMPLETE_REPORTED
            .signal(result.map_err(|_| caliptra_mcu_libtock_platform::ErrorCode::Fail));
    }

    fn activate(&self, _self_contained_activation: u8, estimated_time: &mut u16) -> McuResult<u8> {
        *estimated_time = ESTIMATED_ACTIVATION_TIME_SECS;
        PLDM_STATE.lock(|state| {
            let mut state = state.borrow_mut();
            *state = State::Activate;
        });
        FW_UPDATE_TASK_YIELD.signal(());
        Ok(0) // PLDM completion code for success
    }
}
