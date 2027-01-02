// Licensed under the Apache-2.0 license

extern crate alloc;

use super::pldm_client::{IMAGE_LOADING_TASK_YIELD, PLDM_TASK_YIELD};
use super::pldm_context::{State, DOWNLOAD_CTX, PLDM_STATE};
use super::PldmFirmwareDeviceParams;
use alloc::boxed::Box;
use async_trait::async_trait;
use caliptra_mcu_flash_image::MIN_FLASH_IMAGE_SIZE;
use caliptra_mcu_libsyscall_caliptra::dma::{
    AXIAddr, DMAMapping, DMASource, DMATransaction, DMA as DMASyscall,
};
use caliptra_mcu_pldm_common::message::firmware_update::apply_complete::ApplyResult;
use caliptra_mcu_pldm_common::message::firmware_update::get_status::ProgressPercent;
use caliptra_mcu_pldm_common::message::firmware_update::request_fw_data::MAX_PLDM_FW_DATA_SIZE as MAX_PLDM_TRANSFER_SIZE;
use caliptra_mcu_pldm_common::message::firmware_update::transfer_complete::TransferResult;
use caliptra_mcu_pldm_common::message::firmware_update::verify_complete::VerifyResult;
use caliptra_mcu_pldm_common::protocol::firmware_update::{
    ComponentResponseCode, PLDM_FWUP_BASELINE_TRANSFER_SIZE,
};
use caliptra_mcu_pldm_common::util::fw_component::FirmwareComponent;
use caliptra_mcu_pldm_lib::errors as pldm_errors;
use caliptra_mcu_pldm_lib::firmware_device::fd_ops::{ComponentOperation, FdOps};
use mcu_error::McuResult;

// Not generic over the DMA mapping, so the PLDM tasks can use it from a static.
pub struct StreamingFdOps<'a> {
    params: PldmFirmwareDeviceParams<'a>,
    dma_mapping: &'a dyn DMAMapping,
}

impl<'a> StreamingFdOps<'a> {
    /// Creates a new instance of the StreamingFdOps.
    pub const fn new(
        params: PldmFirmwareDeviceParams<'a>,
        dma_mapping: &'a dyn DMAMapping,
    ) -> Self {
        Self {
            params,
            dma_mapping,
        }
    }

    async fn copy_buffer_to_load_address(
        &self,
        load_address: AXIAddr,
        offset: usize,
        data: &[u8],
        dma_mapping: &dyn DMAMapping,
    ) -> McuResult<()> {
        let dma_syscall: DMASyscall = DMASyscall::new();
        let source_address = dma_mapping
            .mcu_sram_to_mcu_axi(data.as_ptr() as u32)
            .map_err(|_| pldm_errors::FW_DOWNLOAD_ERROR)?;

        let transaction = DMATransaction {
            byte_count: data.len(),
            source: DMASource::Address(source_address),
            dest_addr: load_address + offset as u64,
        };
        dma_syscall
            .xfer(&transaction)
            .await
            .map_err(|_| pldm_errors::FW_DOWNLOAD_ERROR)?;

        Ok(())
    }

    async fn copy_data_to_buffer(&self, _offset: usize, data: &[u8]) -> McuResult<()> {
        let state = PLDM_STATE.lock(|state| *state.borrow());
        let dma_params = DOWNLOAD_CTX.lock(|ctx| -> McuResult<_> {
            let mut ctx = ctx.borrow_mut();
            let start = ctx.current_offset - ctx.initial_offset;

            if state == State::DownloadingHeader {
                let end = (start + data.len()).min(ctx.header.len());
                let dst = ctx
                    .header
                    .get_mut(start..end)
                    .ok_or(pldm_errors::FW_DOWNLOAD_ERROR)?;
                for (out, byte) in dst.iter_mut().zip(data) {
                    *out = *byte;
                }
                ctx.total_downloaded += data.len();
            } else if state == State::DownloadingToc {
                let end = (start + data.len()).min(ctx.image_info.len());
                let dst = ctx
                    .image_info
                    .get_mut(start..end)
                    .ok_or(pldm_errors::FW_DOWNLOAD_ERROR)?;
                for (out, byte) in dst.iter_mut().zip(data) {
                    *out = *byte;
                }
                ctx.total_downloaded += data.len();
            } else if state == State::DownloadingImage {
                let remaining = ctx
                    .total_length
                    .checked_sub(start)
                    .ok_or(pldm_errors::FW_DOWNLOAD_ERROR)?;
                // PLDM padding is not part of the validated image range.
                let bytes_to_copy = data.len().min(remaining);
                if bytes_to_copy == 0 {
                    return Ok(None);
                }
                return Ok(Some((ctx.load_address, start, bytes_to_copy)));
            } else if state == State::DownloadingPayload {
                let bytes_to_copy = data.len().min(ctx.total_length - ctx.total_downloaded);
                let end = start + bytes_to_copy;
                if ctx.payload_dst == 0 {
                    return Err(pldm_errors::FW_DOWNLOAD_ERROR);
                }
                // SAFETY: pldm_download_payload_chunk borrows this `total_length`-byte buffer until
                // its guard clears payload_dst on drop; leaking that future is not supported.
                let payload = unsafe {
                    core::slice::from_raw_parts_mut(ctx.payload_dst as *mut u8, ctx.total_length)
                };
                let dst = payload
                    .get_mut(start..end)
                    .ok_or(pldm_errors::FW_DOWNLOAD_ERROR)?;
                for (out, byte) in dst.iter_mut().zip(data) {
                    *out = *byte;
                }
                ctx.total_downloaded += bytes_to_copy;
            }

            Ok(None)
        })?;
        if let Some((load_address, start, bytes_to_copy)) = dma_params {
            self.copy_buffer_to_load_address(
                load_address,
                start,
                &data[..bytes_to_copy],
                self.dma_mapping,
            )
            .await?;
            DOWNLOAD_CTX.lock(|ctx| ctx.borrow_mut().total_downloaded += bytes_to_copy);
        }
        Ok(())
    }
}

#[async_trait(?Send)]
impl FdOps for StreamingFdOps<'_> {
    fn device_identifiers_bytes(&self, buf: &mut [u8]) -> McuResult<usize> {
        copy_body(self.params.device_identifiers, buf)
    }

    fn firmware_parameters_bytes(&self, buf: &mut [u8]) -> McuResult<usize> {
        copy_body(self.params.firmware_parameters, buf)
    }

    async fn get_xfer_size(&self, ua_transfer_size: usize) -> McuResult<usize> {
        Ok(ua_transfer_size.min(MAX_PLDM_TRANSFER_SIZE))
    }

    fn handle_component(
        &self,
        component: &FirmwareComponent,
        _op: ComponentOperation,
    ) -> McuResult<ComponentResponseCode> {
        if let Some(size) = component.comp_image_size {
            if size < MIN_FLASH_IMAGE_SIZE as u32 {
                // Image size is too small
                // Return Ok with response code here to allow PLDM lib to pass it to UA
                // Returning an Err is considered fatal and will cause PLDM lib to halt PLDM process
                return Ok(ComponentResponseCode::CompPrerequisitesNotMet);
            }
        }

        Ok(component.evaluate_against(self.params.component))
    }

    async fn query_download_offset_and_length(
        &self,
        component: &FirmwareComponent,
    ) -> McuResult<(usize, usize)> {
        let should_yield = PLDM_STATE.lock(|state| {
            let mut state = state.borrow_mut();
            if *state == State::Initializing {
                *state = State::Initialized;
                return true;
            } else if *state == State::HeaderDownloadComplete || *state == State::ImageDownloadReady
            {
                return true;
            }
            false
        });
        // The daemon queries again before sending TransferComplete, even after rejection.
        if should_yield && !self.is_download_complete(component) {
            IMAGE_LOADING_TASK_YIELD.signal(());
            PLDM_TASK_YIELD.wait().await;
        }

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
        if PLDM_STATE.lock(|state| *state.borrow() == State::ImageDownloadFailed) {
            return Ok(TransferResult::FdAbortedTransfer);
        }
        if let Err(error) = self.copy_data_to_buffer(offset, data).await {
            let failed_image = PLDM_STATE.lock(|state| {
                let mut state = state.borrow_mut();
                if *state == State::DownloadingImage {
                    *state = State::ImageDownloadFailed;
                    true
                } else {
                    false
                }
            });
            if failed_image {
                return Ok(TransferResult::FdAbortedTransfer);
            }
            return Err(error);
        }
        // update self.download_ctx
        let should_yield = DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            if ctx.total_downloaded >= ctx.total_length {
                PLDM_STATE.lock(|state| {
                    let mut state = state.borrow_mut();
                    if *state == State::DownloadingHeader {
                        *state = State::HeaderDownloadComplete;
                        return false;
                    } else if *state == State::DownloadingToc {
                        *state = State::TocDownloadComplete;
                        return true;
                    } else if *state == State::DownloadingImage {
                        *state = State::ImageDownloadComplete;
                        return true;
                    } else if *state == State::DownloadingPayload {
                        *state = State::PayloadDownloadComplete;
                        return true;
                    }
                    false
                })
            } else {
                ctx.current_offset += data.len();
                false
            }
        });

        if should_yield {
            IMAGE_LOADING_TASK_YIELD.signal(());
            PLDM_TASK_YIELD.wait().await;
        }

        Ok(TransferResult::TransferSuccess)
    }

    fn transfer_complete_reported(&self, result: McuResult<()>) {
        if result.is_err() && PLDM_STATE.lock(|state| *state.borrow() == State::ImageDownloadFailed)
        {
            IMAGE_LOADING_TASK_YIELD.signal(());
        }
    }

    fn cancel_update_reported(&self, _result: McuResult<()>) {
        if PLDM_STATE.lock(|state| *state.borrow() == State::ImageDownloadFailed) {
            IMAGE_LOADING_TASK_YIELD.signal(());
        }
    }

    fn is_download_complete(&self, _component: &FirmwareComponent) -> bool {
        DOWNLOAD_CTX.lock(|ctx| ctx.borrow().download_complete)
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
        // For streaming boot, the firmware images are verified during DOWNLOAD state.
        // This verify function is called when the device is in the VERIFY PLDM state (after DOWNLOAD state).
        // Therefore, since images have already been verified, at this stage, we return 100% progress.
        *progress_percent = ProgressPercent::new(100).unwrap();
        let verify_result = DOWNLOAD_CTX.lock(|ctx| ctx.borrow().verify_result);
        Ok(verify_result)
    }

    async fn apply(
        &self,
        _component: &FirmwareComponent,
        progress_percent: &mut ProgressPercent,
    ) -> McuResult<ApplyResult> {
        // For streaming boot, apply is not applicable, so we return 100% progress.
        *progress_percent = ProgressPercent::new(100).unwrap();
        Ok(ApplyResult::ApplySuccess)
    }

    fn cancel_update_component(&self, _component: &FirmwareComponent) -> McuResult<()> {
        // TODO: Implement cancel update component logic if needed
        Ok(())
    }

    fn activate(&self, _self_contained_activation: u8, estimated_time: &mut u16) -> McuResult<u8> {
        *estimated_time = 0;
        // Activate is not applicable for streaming boot, so we return success.
        Ok(0) // PLDM completion code for success
    }
}

fn copy_body(body: &[u8], buf: &mut [u8]) -> McuResult<usize> {
    buf.get_mut(..body.len())
        .ok_or(pldm_errors::BUFFER_TOO_SMALL)?
        .copy_from_slice(body);
    Ok(body.len())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use caliptra_mcu_libtock_platform::{ErrorCode, Syscalls};
    use caliptra_mcu_libtock_unittest::{command_return, fake, ExpectedSyscall};
    use caliptra_mcu_pldm_common::util::fw_component::ActiveComponent;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use std::rc::Rc;

    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct NoDma;

    impl DMAMapping for NoDma {
        fn mcu_sram_to_mcu_axi(&self, _addr: u32) -> Result<AXIAddr, ErrorCode> {
            panic!("This copy must not use DMA");
        }

        fn cptra_axi_to_mcu_axi(&self, _addr: AXIAddr) -> Result<AXIAddr, ErrorCode> {
            panic!("This copy must not use DMA");
        }

        fn validate_image_load_range(
            &self,
            _range: core::ops::Range<AXIAddr>,
        ) -> Result<(), ErrorCode> {
            panic!("This copy must not use DMA");
        }
    }

    struct TestDma;

    impl DMAMapping for TestDma {
        fn mcu_sram_to_mcu_axi(&self, addr: u32) -> Result<AXIAddr, ErrorCode> {
            Ok(u64::from(addr))
        }

        fn cptra_axi_to_mcu_axi(&self, addr: AXIAddr) -> Result<AXIAddr, ErrorCode> {
            Ok(addr)
        }

        fn validate_image_load_range(
            &self,
            _range: core::ops::Range<AXIAddr>,
        ) -> Result<(), ErrorCode> {
            Ok(())
        }
    }

    fn no_identity(component: &ActiveComponent) -> PldmFirmwareDeviceParams<'_> {
        PldmFirmwareDeviceParams {
            device_identifiers: &[],
            firmware_parameters: &[],
            component,
        }
    }

    fn run_ready<F: Future>(future: F) -> F::Output {
        let mut future = core::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("test future unexpectedly yielded"),
        }
    }

    #[test]
    fn header_and_toc_copies_update_progress_only_on_success() {
        let _guard = TEST_LOCK.lock().unwrap();
        let active = ActiveComponent::default();
        let ops = StreamingFdOps::new(no_identity(&active), &NoDma);
        let saved_ctx = DOWNLOAD_CTX.lock(|ctx| *ctx.borrow());
        let saved_state = PLDM_STATE.lock(|state| *state.borrow());
        let data = [0x11, 0x22, 0x33];

        for state in [State::DownloadingHeader, State::DownloadingToc] {
            PLDM_STATE.lock(|current| *current.borrow_mut() = state);
            let len = DOWNLOAD_CTX.lock(|ctx| {
                let mut ctx = ctx.borrow_mut();
                ctx.header.fill(0xa5);
                ctx.image_info.fill(0xa5);
                let len = if state == State::DownloadingHeader {
                    ctx.header.len()
                } else {
                    ctx.image_info.len()
                };
                ctx.initial_offset = 100;
                ctx.current_offset = ctx.initial_offset + len + 1;
                ctx.total_downloaded = 7;
                len
            });
            assert_eq!(
                run_ready(ops.copy_data_to_buffer(0, &data)),
                Err(pldm_errors::FW_DOWNLOAD_ERROR)
            );
            DOWNLOAD_CTX.lock(|ctx| {
                let mut ctx = ctx.borrow_mut();
                assert_eq!(ctx.total_downloaded, 7);
                assert!(ctx.header.iter().all(|byte| *byte == 0xa5));
                assert!(ctx.image_info.iter().all(|byte| *byte == 0xa5));
                ctx.current_offset = ctx.initial_offset + len - 2;
                ctx.total_downloaded = len - 2;
            });

            assert_eq!(run_ready(ops.copy_data_to_buffer(0, &data)), Ok(()));
            DOWNLOAD_CTX.lock(|ctx| {
                let ctx = ctx.borrow();
                assert_eq!(ctx.total_downloaded, len - 2 + data.len());
                let buffer = if state == State::DownloadingHeader {
                    ctx.header.as_slice()
                } else {
                    ctx.image_info.as_slice()
                };
                assert!(buffer[..len - 2].iter().all(|byte| *byte == 0xa5));
                assert_eq!(&buffer[len - 2..], &data[..2]);
            });
        }

        DOWNLOAD_CTX.lock(|ctx| *ctx.borrow_mut() = saved_ctx);
        PLDM_STATE.lock(|state| *state.borrow_mut() = saved_state);
    }

    #[test]
    fn failed_image_copy_does_not_advance_progress() {
        struct FailingDmaMapping;

        impl DMAMapping for FailingDmaMapping {
            fn mcu_sram_to_mcu_axi(&self, _addr: u32) -> Result<AXIAddr, ErrorCode> {
                Err(ErrorCode::Fail)
            }

            fn cptra_axi_to_mcu_axi(&self, addr: AXIAddr) -> Result<AXIAddr, ErrorCode> {
                Ok(addr)
            }

            fn validate_image_load_range(
                &self,
                _range: core::ops::Range<AXIAddr>,
            ) -> Result<(), ErrorCode> {
                Ok(())
            }
        }

        let _guard = TEST_LOCK.lock().unwrap();
        let active = ActiveComponent::default();
        let ops = StreamingFdOps::new(no_identity(&active), &FailingDmaMapping);
        let saved_ctx = DOWNLOAD_CTX.lock(|ctx| *ctx.borrow());
        let saved_state = PLDM_STATE.lock(|state| *state.borrow());
        PLDM_STATE.lock(|state| *state.borrow_mut() = State::DownloadingImage);
        DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            ctx.initial_offset = 100;
            ctx.current_offset = 132;
            ctx.total_downloaded = 32;
            ctx.total_length = 96;
        });

        let result = run_ready(ops.copy_data_to_buffer(132, &[0x5a; 32]));
        let progress = DOWNLOAD_CTX.lock(|ctx| {
            let ctx = ctx.borrow();
            (ctx.current_offset, ctx.total_downloaded)
        });
        DOWNLOAD_CTX.lock(|ctx| *ctx.borrow_mut() = saved_ctx);
        PLDM_STATE.lock(|state| *state.borrow_mut() = saved_state);

        assert_eq!(result, Err(pldm_errors::FW_DOWNLOAD_ERROR));
        assert_eq!(progress, (132, 32));
    }

    #[test]
    fn returned_dma_error_aborts_image_download() {
        use caliptra_mcu_libsyscall_caliptra::dma::DMA_DRIVER_NUM;
        use caliptra_mcu_libtock_platform::Syscalls;
        use caliptra_mcu_libtock_unittest::{command_return, fake, ExpectedSyscall};

        struct IdentityDmaMapping;

        impl DMAMapping for IdentityDmaMapping {
            fn mcu_sram_to_mcu_axi(&self, addr: u32) -> Result<AXIAddr, ErrorCode> {
                Ok(addr as AXIAddr)
            }

            fn cptra_axi_to_mcu_axi(&self, addr: AXIAddr) -> Result<AXIAddr, ErrorCode> {
                Ok(addr)
            }

            fn validate_image_load_range(
                &self,
                _range: core::ops::Range<AXIAddr>,
            ) -> Result<(), ErrorCode> {
                Ok(())
            }
        }

        let _guard = TEST_LOCK.lock().unwrap();
        let kernel = fake::Kernel::new();
        let dma = std::rc::Rc::new(fake::FakeDMADriver::new());
        kernel.add_driver(&dma);
        let active = ActiveComponent::default();
        let ops = StreamingFdOps::new(no_identity(&active), &IdentityDmaMapping);
        let saved_ctx = DOWNLOAD_CTX.lock(|ctx| *ctx.borrow());
        let saved_state = PLDM_STATE.lock(|state| *state.borrow());
        let component = FirmwareComponent::default();
        for (total_length, downloaded, expected_copy) in [(96, 0, 32), (96, 32, 32), (36, 32, 4)] {
            for report_result in [
                Some(Ok(())),
                Some(Err(pldm_errors::FW_DOWNLOAD_ERROR)),
                None,
            ] {
                IMAGE_LOADING_TASK_YIELD.reset();
                PLDM_TASK_YIELD.reset();
                let mut loader = core::pin::pin!(super::super::pldm_client::pldm_download_image(
                    0x1000,
                    100,
                    total_length
                ));
                let mut context = Context::from_waker(Waker::noop());
                assert!(loader.as_mut().poll(&mut context).is_pending());
                DOWNLOAD_CTX.lock(|ctx| {
                    let mut ctx = ctx.borrow_mut();
                    ctx.current_offset += downloaded;
                    ctx.total_downloaded = downloaded;
                });
                kernel.add_expected_syscall(ExpectedSyscall::Command {
                    driver_id: DMA_DRIVER_NUM,
                    command_id: 0,
                    argument0: expected_copy,
                    argument1: 0,
                    override_return: Some(command_return::failure(ErrorCode::Fail)),
                });

                assert_eq!(
                    run_ready(ops.download_fw_data(100 + downloaded, &[0x5a; 32], &component)),
                    Ok(TransferResult::FdAbortedTransfer)
                );
                DOWNLOAD_CTX.lock(|ctx| {
                    let ctx = ctx.borrow();
                    assert_eq!(ctx.current_offset, 100 + downloaded);
                    assert_eq!(ctx.total_downloaded, downloaded);
                });
                assert!(!IMAGE_LOADING_TASK_YIELD.signaled());
                assert!(loader.as_mut().poll(&mut context).is_pending());

                match report_result {
                    Some(Ok(())) => {
                        ops.transfer_complete_reported(Ok(()));
                        assert!(loader.as_mut().poll(&mut context).is_pending());
                        ops.cancel_update_component(&component).unwrap();
                        assert!(loader.as_mut().poll(&mut context).is_pending());
                        ops.cancel_update_reported(Ok(()));
                    }
                    Some(Err(error)) => ops.transfer_complete_reported(Err(error)),
                    None => {
                        ops.cancel_update_component(&component).unwrap();
                        assert!(loader.as_mut().poll(&mut context).is_pending());
                        ops.cancel_update_reported(Err(pldm_errors::FW_DOWNLOAD_ERROR));
                    }
                }
                assert_eq!(
                    loader.as_mut().poll(&mut context),
                    Poll::Ready(Err(ErrorCode::Fail))
                );
                PLDM_TASK_YIELD.reset();
                assert_eq!(
                    super::super::pldm_client::finalize(VerifyResult::VerifySuccess),
                    Err(ErrorCode::Fail)
                );
                assert!(!PLDM_TASK_YIELD.signaled());
                assert_eq!(
                    run_ready(ops.download_fw_data(100 + downloaded, &[0x5a; 32], &component)),
                    Ok(TransferResult::FdAbortedTransfer)
                );
            }
        }
        IMAGE_LOADING_TASK_YIELD.reset();
        PLDM_TASK_YIELD.reset();
        PLDM_STATE.lock(|state| *state.borrow_mut() = State::DownloadingImage);
        DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            ctx.initial_offset = 100;
            ctx.current_offset = 132;
            ctx.total_downloaded = 32;
            ctx.total_length = 96;
        });
        {
            let mut copy = core::pin::pin!(ops.copy_data_to_buffer(132, &[0x5a; 32]));
            let mut context = Context::from_waker(Waker::noop());
            assert!(copy.as_mut().poll(&mut context).is_pending());
            fake::Syscalls::yield_no_wait();
            assert_eq!(copy.as_mut().poll(&mut context), Poll::Ready(Ok(())));
        }
        DOWNLOAD_CTX.lock(|ctx| assert_eq!(ctx.borrow().total_downloaded, 64));
        ops.transfer_complete_reported(Ok(()));
        assert!(!IMAGE_LOADING_TASK_YIELD.signaled());
        DOWNLOAD_CTX.lock(|ctx| *ctx.borrow_mut() = saved_ctx);
        PLDM_STATE.lock(|state| *state.borrow_mut() = saved_state);
    }

    #[test]
    fn image_dma_clamps_padding_and_counts_only_completed_bytes() {
        let _guard = TEST_LOCK.lock().unwrap();
        let kernel = fake::Kernel::new();
        let dma = Rc::new(fake::FakeDMADriver::new());
        kernel.add_driver(&dma);
        let active = ActiveComponent::default();
        let ops = StreamingFdOps::new(no_identity(&active), &TestDma);
        let saved_ctx = DOWNLOAD_CTX.lock(|ctx| *ctx.borrow());
        let saved_state = PLDM_STATE.lock(|state| *state.borrow());
        let data = [0x5a; PLDM_FWUP_BASELINE_TRANSFER_SIZE];

        for (total_length, downloaded, expected_copy) in
            [(4, 0, 4), (36, 32, 4), (64, 32, 32), (64, 0, 32)]
        {
            let load_address = 0x8010_0000 - total_length as u64;
            PLDM_STATE.lock(|state| *state.borrow_mut() = State::DownloadingImage);
            DOWNLOAD_CTX.lock(|ctx| {
                let mut ctx = ctx.borrow_mut();
                ctx.initial_offset = 100;
                ctx.current_offset = 100 + downloaded;
                ctx.total_length = total_length;
                ctx.total_downloaded = downloaded;
                ctx.load_address = load_address;
            });
            if expected_copy < data.len() {
                assert_eq!(
                    run_ready(ops.query_download_offset_and_length(&FirmwareComponent::default())),
                    Ok((100 + downloaded, PLDM_FWUP_BASELINE_TRANSFER_SIZE))
                );
            }

            let mut copy = core::pin::pin!(ops.copy_data_to_buffer(100 + downloaded, &data));
            assert!(copy
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
            assert_eq!(dma.get_byte_count(), expected_copy);
            assert_eq!(dma.get_dest_addr(), Some(load_address + downloaded as u64));
            assert!(dma.get_dest_addr().unwrap() + dma.get_byte_count() as u64 <= 0x8010_0000);
            DOWNLOAD_CTX.lock(|ctx| assert_eq!(ctx.borrow().total_downloaded, downloaded));

            fake::Syscalls::yield_no_wait();
            assert_eq!(run_ready(copy.as_mut()), Ok(()));
            DOWNLOAD_CTX
                .lock(|ctx| assert_eq!(ctx.borrow().total_downloaded, downloaded + expected_copy));
        }

        DOWNLOAD_CTX.lock(|ctx| *ctx.borrow_mut() = saved_ctx);
        PLDM_STATE.lock(|state| *state.borrow_mut() = saved_state);
    }

    #[test]
    fn failed_image_dma_does_not_advance_progress() {
        let _guard = TEST_LOCK.lock().unwrap();
        let kernel = fake::Kernel::new();
        let dma = Rc::new(fake::FakeDMADriver::new());
        kernel.add_driver(&dma);
        let active = ActiveComponent::default();
        let ops = StreamingFdOps::new(no_identity(&active), &TestDma);
        let saved_ctx = DOWNLOAD_CTX.lock(|ctx| *ctx.borrow());
        let saved_state = PLDM_STATE.lock(|state| *state.borrow());
        PLDM_STATE.lock(|state| *state.borrow_mut() = State::DownloadingImage);
        DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            ctx.initial_offset = 100;
            ctx.current_offset = 132;
            ctx.total_length = 36;
            ctx.total_downloaded = 32;
        });
        kernel.add_expected_syscall(ExpectedSyscall::Command {
            driver_id: caliptra_mcu_libsyscall_caliptra::dma::DMA_DRIVER_NUM,
            command_id: 0, // SET_BYTE_XFER_COUNT
            argument0: 4,
            argument1: 0,
            override_return: Some(command_return::failure(ErrorCode::Fail)),
        });

        assert_eq!(
            run_ready(ops.copy_data_to_buffer(132, &[0; PLDM_FWUP_BASELINE_TRANSFER_SIZE])),
            Err(pldm_errors::FW_DOWNLOAD_ERROR)
        );
        DOWNLOAD_CTX.lock(|ctx| assert_eq!(ctx.borrow().total_downloaded, 32));

        DOWNLOAD_CTX.lock(|ctx| *ctx.borrow_mut() = saved_ctx);
        PLDM_STATE.lock(|state| *state.borrow_mut() = saved_state);
    }

    #[test]
    fn image_copy_at_or_past_the_end_does_not_start_dma() {
        let _guard = TEST_LOCK.lock().unwrap();
        let active = ActiveComponent::default();
        let ops = StreamingFdOps::new(no_identity(&active), &NoDma);
        let saved_ctx = DOWNLOAD_CTX.lock(|ctx| *ctx.borrow());
        let saved_state = PLDM_STATE.lock(|state| *state.borrow());
        PLDM_STATE.lock(|state| *state.borrow_mut() = State::DownloadingImage);

        for (downloaded, expected) in [(4, Ok(())), (8, Err(pldm_errors::FW_DOWNLOAD_ERROR))] {
            DOWNLOAD_CTX.lock(|ctx| {
                let mut ctx = ctx.borrow_mut();
                ctx.initial_offset = 100;
                ctx.current_offset = 100 + downloaded;
                ctx.total_length = 4;
                ctx.total_downloaded = downloaded;
            });
            assert_eq!(
                run_ready(ops.copy_data_to_buffer(100 + downloaded, &[0; 32])),
                expected
            );
            DOWNLOAD_CTX.lock(|ctx| assert_eq!(ctx.borrow().total_downloaded, downloaded));
        }

        DOWNLOAD_CTX.lock(|ctx| *ctx.borrow_mut() = saved_ctx);
        PLDM_STATE.lock(|state| *state.borrow_mut() = saved_state);
    }

    #[test]
    fn rejected_image_can_finish_the_pldm_transfer_without_downloading_it() {
        let _guard = TEST_LOCK.lock().unwrap();
        let active = ActiveComponent::default();
        let ops = StreamingFdOps::new(no_identity(&active), &NoDma);
        let saved_ctx = DOWNLOAD_CTX.lock(|ctx| *ctx.borrow());
        let saved_state = PLDM_STATE.lock(|state| *state.borrow());
        PLDM_STATE.lock(|state| *state.borrow_mut() = State::ImageDownloadReady);
        super::super::pldm_client::finalize(VerifyResult::VerifyFailedFdSecurityChecks).unwrap();
        // The last TOC download consumes this signal before the daemon queries again.
        run_ready(PLDM_TASK_YIELD.wait());

        assert!(
            run_ready(ops.query_download_offset_and_length(&FirmwareComponent::default())).is_ok()
        );

        DOWNLOAD_CTX.lock(|ctx| *ctx.borrow_mut() = saved_ctx);
        PLDM_STATE.lock(|state| *state.borrow_mut() = saved_state);
    }
}
