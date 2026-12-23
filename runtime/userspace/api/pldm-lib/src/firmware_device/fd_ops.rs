// Licensed under the Apache-2.0 license

extern crate alloc;
use alloc::boxed::Box;
use async_trait::async_trait;
use caliptra_mcu_libsyscall_caliptra::DefaultSyscalls;
use caliptra_mcu_pldm_common::codec::PldmCodec;
use caliptra_mcu_pldm_common::message::firmware_update::apply_complete::{
    ApplyOutcome, ApplyResult,
};
use caliptra_mcu_pldm_common::message::firmware_update::get_status::ProgressPercent;
use caliptra_mcu_pldm_common::message::firmware_update::request_cancel::{
    NonFunctioningComponentBitmap, NonFunctioningComponentIndication,
};
use caliptra_mcu_pldm_common::message::firmware_update::transfer_complete::TransferResult;
use caliptra_mcu_pldm_common::message::firmware_update::verify_complete::VerifyResult;
use caliptra_mcu_pldm_common::protocol::firmware_update::{
    ComponentResponseCode, Descriptor, PldmFdTime, MAX_DESCRIPTORS_COUNT,
};
use caliptra_mcu_pldm_common::util::fw_component::FirmwareComponent;
use mcu_error::{McuErrorCode, McuResult};

use crate::errors;
use crate::timer::AsyncAlarm;

/// DeviceIdentifiersLength (u32) and DescriptorCount (u8), before the descriptors.
pub const DEVICE_IDENTIFIERS_FIXED_LEN: usize = 5;

/// `FdOps::device_identifiers_bytes` for an FD that keeps its descriptors as structs.
pub fn encode_device_identifiers(descriptors: &[Descriptor], buf: &mut [u8]) -> McuResult<usize> {
    // The responder buffer is sized for at most this many descriptors.
    if descriptors.len() > MAX_DESCRIPTORS_COUNT {
        return Err(errors::DEVICE_IDENTIFIERS_ERROR);
    }
    let ids_len: usize = descriptors
        .iter()
        .map(Descriptor::codec_size_in_bytes)
        .sum();
    let head = buf
        .get_mut(..DEVICE_IDENTIFIERS_FIXED_LEN)
        .ok_or(errors::BUFFER_TOO_SMALL)?;
    head[..4].copy_from_slice(&(ids_len as u32).to_le_bytes());
    head[4] = descriptors.len() as u8;
    let mut offset = DEVICE_IDENTIFIERS_FIXED_LEN;
    for descriptor in descriptors {
        let rest = buf.get_mut(offset..).ok_or(errors::BUFFER_TOO_SMALL)?;
        offset += descriptor
            .encode(rest)
            .map_err(|_| errors::BUFFER_TOO_SMALL)?;
    }
    Ok(offset)
}

#[derive(Debug, Clone, PartialEq)]
pub enum ComponentOperation {
    PassComponent,
    UpdateComponent,
}

/// Trait for firmware device-specific operations.
///
/// This trait defines asynchronous methods for performing various firmware device operations,
/// including retrieving device identifiers, firmware parameters, and transfer sizes. It also
/// provides methods for handling firmware components, managing firmware data downloads, verifying
/// and applying firmware, activating new firmware, and obtaining the current timestamp.
#[async_trait(?Send)]
pub trait FdOps {
    /// Writes the QueryDeviceIdentifiers response body (after the completion code) into `buf`
    /// and returns its length, or `errors::BUFFER_TOO_SMALL` when it does not fit.
    fn device_identifiers_bytes(&self, buf: &mut [u8]) -> McuResult<usize>;

    /// Writes the GetFirmwareParameters response body (after the completion code) into `buf`
    /// and returns its length, or `errors::BUFFER_TOO_SMALL` when it does not fit.
    fn firmware_parameters_bytes(&self, buf: &mut [u8]) -> McuResult<usize>;

    /// Retrieves the transfer size for the firmware update operation.
    ///
    /// # Arguments
    ///
    /// * `ua_transfer_size` - The requested transfer size in bytes.
    ///
    /// # Returns
    ///
    /// * `McuResult<usize>` - On success, returns the transfer size in bytes.
    ///   On failure, returns an `McuErrorCode`.
    async fn get_xfer_size(&self, ua_transfer_size: usize) -> McuResult<usize>;

    /// Handles firmware component operations such as passing or updating components.
    ///
    /// # Arguments
    ///
    /// * `component` - A reference to the `FirmwareComponent` to be processed.
    /// * `op` - The `ComponentOperation` to be performed (e.g., pass or update).
    ///
    /// # Returns
    ///
    /// * `McuResult<ComponentResponseCode>` - On success, returns a `ComponentResponseCode`.
    ///   On failure, returns an `McuErrorCode`.
    fn handle_component(
        &self,
        component: &FirmwareComponent,
        op: ComponentOperation,
    ) -> McuResult<ComponentResponseCode>;

    /// Queries the download offset and length for a given firmware component.
    ///
    /// # Arguments
    ///
    /// * `component` - A reference to the `FirmwareComponent` for which the download offset and length are queried.
    ///
    /// # Returns
    ///
    /// * `McuResult<(usize, usize)>` - On success, returns a tuple containing the offset and length in bytes.
    ///   On failure, returns an `McuErrorCode`.
    async fn query_download_offset_and_length(
        &self,
        component: &FirmwareComponent,
    ) -> McuResult<(usize, usize)>;

    /// Handles firmware data downloading operations.
    ///
    /// # Arguments
    ///
    /// * `offset` - The offset in bytes where the firmware data should be written or processed.
    /// * `data` - A slice of bytes representing the firmware data to be handled.
    /// * `component` - A reference to the `FirmwareComponent` associated with the firmware data.
    ///
    /// # Returns
    ///
    /// * `McuResult<TransferResult>` - On success, returns a `TransferResult` indicating the outcome of the operation.
    ///   On failure, returns an `McuErrorCode`.
    async fn download_fw_data(
        &self,
        offset: usize,
        data: &[u8],
        component: &FirmwareComponent,
    ) -> McuResult<TransferResult>;

    /// Checks if the firmware download for a given component is complete.
    ///
    /// # Arguments
    ///
    /// * `component` - A reference to the `FirmwareComponent` for which the download completion status is checked.
    ///
    /// # Returns
    ///
    /// * `bool` - Returns `true` if the download is complete, otherwise `false`.
    fn is_download_complete(&self, component: &FirmwareComponent) -> bool;

    /// Queries the download progress for a given firmware component.
    ///
    /// # Arguments
    ///
    /// * `component` - A reference to the `FirmwareComponent` for which the download progress is queried.
    /// * `progress_percent` - A mutable reference to `ProgressPercent` to track the download progress.
    ///
    /// # Returns
    ///
    /// * `McuResult<()>` - On success, returns `Ok(())`. On failure, returns an `McuErrorCode`.
    fn query_download_progress(
        &self,
        component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<()>;

    /// Verifies the firmware component.
    ///
    /// # Arguments
    ///
    /// * `component` - A reference to the `FirmwareComponent` to be verified.
    /// * `progress_percent` - A mutable reference to `ProgressPercent` to track the verification progress.
    ///
    /// # Returns
    ///
    /// * `McuResult<VerifyResult>` - On success, returns a `VerifyResult` indicating the outcome of the verification.
    /// *   On failure, returns an `McuErrorCode`.
    async fn verify(
        &self,
        component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<VerifyResult>;

    /// Applies the firmware component.
    ///
    /// # Arguments
    ///
    /// * `component` - A reference to the `FirmwareComponent` to be applied.
    /// * `progress_percent` - A mutable reference to `ProgressPercent` to track the application progress.
    ///
    /// # Returns
    ///
    /// * `McuResult<ApplyResult>` - On success, returns an `ApplyResult` indicating the outcome of the application.
    /// *   On failure, returns an `McuErrorCode`.
    async fn apply(
        &self,
        component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<ApplyResult>;

    /// Applies firmware and reports any activation method changes.
    ///
    /// Existing implementations delegate to `apply` with no modification.
    /// Override this method to supply ComponentActivationMethodsModification.
    async fn apply_outcome(
        &self,
        component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<ApplyOutcome> {
        Ok(ApplyOutcome {
            result: self.apply(component, progress_percent).await?,
            ..ApplyOutcome::default()
        })
    }

    /// Called after the TransferComplete request/response transaction finishes.
    fn transfer_complete_reported(&self, _result: McuResult<()>) {}

    /// Called after the CancelUpdate or CancelUpdateComponent response finishes.
    fn cancel_update_reported(&self, _result: McuResult<()>) {}

    /// Called after the ApplyComplete request/response transaction finishes.
    ///
    /// An error means the outcome could not be reported successfully. Platforms
    /// can use this notification to keep the application alive until reporting
    /// finishes, rather than exiting immediately after producing a failure.
    fn apply_complete_reported(&self, _result: McuResult<()>) {}

    /// Activates new firmware.
    ///
    /// # Arguments
    ///
    /// * `self_contained_activation` - Indicates if self-contained activation is requested.
    /// * `estimated_time` - A mutable reference to store the estimated time (in seconds)
    ///   required to perform self-activation. This may be left as `None` if not needed.
    ///
    /// # Returns
    ///
    /// * `McuResult<u8>` - On success, returns a PLDM completion code.
    ///   On failure, returns an `McuErrorCode`.
    ///
    /// The device implementation is responsible for verifying that the expected components
    /// have been updated. If not, it should return `PLDM_FWUP_INCOMPLETE_UPDATE`.
    fn activate(&self, self_contained_activation: u8, estimated_time: &mut u16) -> McuResult<u8>;

    /// Cancels the update operation for a specific firmware component.
    ///
    /// # Arguments
    ///
    /// * `component` - A reference to the `FirmwareComponent` for which the update operation should be canceled.
    ///
    /// # Returns
    ///
    /// * `McuResult<()>` - On success, returns `Ok(())`. On failure, returns an `McuErrorCode`.
    fn cancel_update_component(&self, component: &FirmwareComponent) -> McuResult<()>;

    /// Indicates which components will be in a non-functioning state upon exiting update mode
    /// due to cancel update request from UA.
    ///
    /// # Returns
    ///
    /// * `Result<(NonFunctioningComponentIndication, NonFunctioningComponentBitmap), McuErrorCode>` -
    ///   On success, returns a tuple containing:
    ///     - `NonFunctioningComponentIndication`: Indicates whether components are functioning or not.
    ///     - `NonFunctioningComponentBitmap`: A bitmap representing non-functioning components.
    ///   On failure, returns an `McuErrorCode`.
    async fn get_non_functional_component_info(
        &self,
    ) -> Result<
        (
            NonFunctioningComponentIndication,
            NonFunctioningComponentBitmap,
        ),
        McuErrorCode,
    > {
        Ok((
            NonFunctioningComponentIndication::ComponentsFunctioning,
            NonFunctioningComponentBitmap::new(0),
        ))
    }

    /// Retrieves the current timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// * `PldmFdTime` - The current timestamp in milliseconds.
    fn now(&self) -> PldmFdTime {
        AsyncAlarm::<DefaultSyscalls>::get_milliseconds().unwrap()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use caliptra_mcu_pldm_common::message::firmware_update::query_devid::QueryDeviceIdentifiersResponse;
    use caliptra_mcu_pldm_common::protocol::base::PldmFailureResponse;
    use caliptra_mcu_pldm_common::protocol::firmware_update::DescriptorType;

    #[test]
    fn encode_device_identifiers_matches_the_response_encoder() {
        let uuid = Descriptor::new(DescriptorType::Uuid, &[0x5a; 16]).unwrap();
        let vendor = Descriptor::new(DescriptorType::PciVendorId, &[0x86, 0x80]).unwrap();
        let rsp = QueryDeviceIdentifiersResponse::new(1, 0, &uuid, Some(&[vendor])).unwrap();
        let mut expected = [0u8; 64];
        let expected_len = rsp.encode(&mut expected).unwrap();

        let mut body = [0u8; 64];
        let len = encode_device_identifiers(&[uuid, vendor], &mut body).unwrap();
        let body_offset = core::mem::size_of::<PldmFailureResponse>();
        assert_eq!(body[..len], expected[body_offset..expected_len]);
        assert_eq!(
            encode_device_identifiers(&[uuid, vendor], &mut body[..len - 1]),
            Err(errors::BUFFER_TOO_SMALL)
        );
    }
}
