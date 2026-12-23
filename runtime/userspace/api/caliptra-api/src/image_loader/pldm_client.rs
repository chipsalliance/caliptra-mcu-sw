// Licensed under the Apache-2.0 license

extern crate alloc;
use super::pldm_context::State;
use super::pldm_fdops::StreamingFdOps;
use caliptra_mcu_flash_image::{FlashHeader, ImageHeader, MAX_FLASH_HEADER_SIZE};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;

use caliptra_mcu_libsyscall_caliptra::dma::{AXIAddr, DMAMapping};
use embassy_executor::Spawner;
use embassy_sync::once_lock::OnceLock;
use embassy_sync::signal::Signal;

use caliptra_mcu_libtock_platform::ErrorCode;

use caliptra_mcu_pldm_common::message::firmware_update::get_fw_params::FirmwareParameters;
use caliptra_mcu_pldm_common::message::firmware_update::verify_complete::VerifyResult;
use caliptra_mcu_pldm_common::protocol::firmware_update::Descriptor;
use caliptra_mcu_pldm_lib::daemon::PldmService;

use super::pldm_context::{DOWNLOAD_CTX, PLDM_STATE};

const MAX_IMAGE_COUNT: u32 = 127;

pub static PLDM_TASK_YIELD: Signal<CriticalSectionRawMutex, ()> = Signal::new();
pub static IMAGE_LOADING_TASK_YIELD: Signal<CriticalSectionRawMutex, ()> = Signal::new();

// The PLDM tasks keep using these after initialize_pldm returns. PldmService is not Sync,
// which is fine because the app runs all its tasks on one thread.
static FD_OPS: OnceLock<StreamingFdOps<'static>> = OnceLock::new();
static PLDM_SERVICE: OnceLock<PldmService<'static>> = OnceLock::new();

async fn pldm_download_header() -> Result<(), ErrorCode> {
    PLDM_STATE.lock(|state| {
        let mut state = state.borrow_mut();
        *state = State::DownloadingHeader;
    });
    DOWNLOAD_CTX.lock(|ctx| {
        let mut ctx = ctx.borrow_mut();
        ctx.total_length = MAX_FLASH_HEADER_SIZE;
        ctx.initial_offset = 0;
        ctx.current_offset = 0;
        ctx.total_downloaded = 0;
    });

    PLDM_TASK_YIELD.signal(());
    IMAGE_LOADING_TASK_YIELD.wait().await;
    let state = PLDM_STATE.lock(|state| *state.borrow());
    if state != State::HeaderDownloadComplete {
        return Err(ErrorCode::Fail);
    }

    let header = DOWNLOAD_CTX
        .lock(|ctx| FlashHeader::parse(&ctx.borrow().header))
        .map_err(|_| ErrorCode::Invalid)?;
    let num_images = header.image_count as usize;

    if num_images > MAX_IMAGE_COUNT as usize {
        return Err(ErrorCode::Fail);
    }
    Ok(())
}

pub async fn pldm_download_toc(component_id: u32) -> Result<(u32, u32), ErrorCode> {
    let header = DOWNLOAD_CTX
        .lock(|ctx| FlashHeader::parse(&ctx.borrow().header))
        .map_err(|_| ErrorCode::Invalid)?;
    let version = header.format().map_err(|_| ErrorCode::Invalid)?;
    let num_images = header.image_count as usize;

    // Set State to DownloadingToc
    PLDM_STATE.lock(|state| {
        let mut state = state.borrow_mut();
        *state = State::DownloadingToc;
    });

    let mut image_offset_and_size = None;
    for index in 0..num_images {
        let offset = header.image_header_offset(index).ok_or(ErrorCode::Size)?;
        DOWNLOAD_CTX.lock(|ctx| {
            let mut ctx = ctx.borrow_mut();
            ctx.total_length = version.image_header_size();
            ctx.initial_offset = offset;
            ctx.current_offset = ctx.initial_offset;
            ctx.total_downloaded = 0;
        });

        // Wait for TOC DownloadComplete to be ready
        loop {
            PLDM_TASK_YIELD.signal(());
            IMAGE_LOADING_TASK_YIELD.wait().await;
            let is_dowload_complete =
                PLDM_STATE.lock(|state| *state.borrow() == State::TocDownloadComplete);
            if is_dowload_complete {
                break;
            }
        }

        let info = DOWNLOAD_CTX
            .lock(|ctx| ImageHeader::parse(&ctx.borrow().image_info, version))
            .map_err(|_| ErrorCode::Invalid)?;
        PLDM_STATE.lock(|state| {
            *state.borrow_mut() = if info.identifier == component_id {
                image_offset_and_size = Some((info.offset, info.size));
                State::ImageDownloadReady
            } else {
                State::DownloadingToc
            };
        });

        if image_offset_and_size.is_some() {
            break;
        }
    }

    match image_offset_and_size {
        Some(offset_size) => Ok(offset_size),
        None => Err(ErrorCode::Fail),
    }
}

pub async fn pldm_download_image(
    load_address: AXIAddr,
    offset: u32,
    size: u32,
) -> Result<(), ErrorCode> {
    PLDM_STATE.lock(|state| {
        let mut state = state.borrow_mut();
        *state = State::DownloadingImage;
    });

    DOWNLOAD_CTX.lock(|ctx| {
        let mut ctx = ctx.borrow_mut();
        ctx.total_length = size as usize;
        ctx.initial_offset = offset as usize;
        ctx.current_offset = offset as usize;
        ctx.total_downloaded = 0;
        ctx.load_address = load_address;
    });

    PLDM_TASK_YIELD.signal(());
    IMAGE_LOADING_TASK_YIELD.wait().await;
    let state = PLDM_STATE.lock(|state| *state.borrow());
    if state != State::ImageDownloadComplete {
        return Err(ErrorCode::Fail);
    }
    Ok(())
}

pub async fn pldm_download_payload_chunk(
    offset: usize,
    buffer: &mut [u8],
) -> Result<(), ErrorCode> {
    if buffer.is_empty() || buffer.len() > super::pldm_context::PLDM_PAYLOAD_CHUNK_SIZE {
        return Err(ErrorCode::Size);
    }

    PLDM_STATE.lock(|state| {
        let mut state = state.borrow_mut();
        *state = State::DownloadingPayload;
    });
    DOWNLOAD_CTX.lock(|ctx| {
        let mut ctx = ctx.borrow_mut();
        ctx.total_length = buffer.len();
        ctx.initial_offset = offset;
        ctx.current_offset = offset;
        ctx.total_downloaded = 0;
        ctx.payload_dst = buffer.as_mut_ptr() as usize;
    });
    // The PLDM task writes the chunk straight into `buffer`, until this returns or is dropped.
    let _clear_dst = ClearPayloadDst;

    PLDM_TASK_YIELD.signal(());
    IMAGE_LOADING_TASK_YIELD.wait().await;
    let state = PLDM_STATE.lock(|state| *state.borrow());
    if state != State::PayloadDownloadComplete {
        return Err(ErrorCode::Fail);
    }
    Ok(())
}

struct ClearPayloadDst;

impl Drop for ClearPayloadDst {
    fn drop(&mut self) {
        DOWNLOAD_CTX.lock(|ctx| ctx.borrow_mut().payload_dst = 0);
    }
}

pub async fn initialize_pldm(
    spawner: Spawner,
    descriptors: &'static [Descriptor],
    fw_params: &'static FirmwareParameters,
    dma_mapping: &'static dyn DMAMapping,
) -> Result<(), ErrorCode> {
    let is_initialiazed = PLDM_STATE.lock(|state| {
        let mut state = state.borrow_mut();
        if *state == State::NotRunning {
            *state = State::Initializing;
            false
        } else {
            true
        }
    });
    if !is_initialiazed {
        if descriptors.is_empty() {
            panic!("PLDM descriptors cannot be empty");
        }
        let fd_ops =
            FD_OPS.get_or_init(|| StreamingFdOps::new(descriptors, fw_params, dma_mapping));
        PLDM_SERVICE
            .get_or_init(|| PldmService::init(fd_ops, spawner))
            .start()
            .map_err(|_| {
                // Let a later call try again instead of waiting on a service that never ran.
                PLDM_STATE.lock(|state| *state.borrow_mut() = State::NotRunning);
                ErrorCode::Fail
            })?;

        IMAGE_LOADING_TASK_YIELD.wait().await;
        let state = PLDM_STATE.lock(|state| *state.borrow());
        if state != State::Initialized {
            return Err(ErrorCode::Fail);
        }

        return pldm_download_header().await;
    }
    Ok(())
}

pub fn finalize(verify_result: VerifyResult) -> Result<(), ErrorCode> {
    if PLDM_STATE.lock(|state| *state.borrow() == State::ImageDownloadFailed) {
        return Err(ErrorCode::Fail);
    }
    DOWNLOAD_CTX.lock(|ctx| {
        let mut ctx = ctx.borrow_mut();
        ctx.download_complete = true;
        ctx.verify_result = verify_result;
    });
    PLDM_TASK_YIELD.signal(());
    Ok(())
}
