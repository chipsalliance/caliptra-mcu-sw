// Licensed under the Apache-2.0 license

extern crate alloc;
pub mod dma_transfer;
mod flash_client;
mod pldm_client;
mod pldm_context;
mod pldm_fdops;

use alloc::boxed::Box;
use async_trait::async_trait;
pub use caliptra_api::mailbox::GetImageInfoResp;
use caliptra_api::mailbox::{
    AuthManifestSource, CommandId, GetImageInfoReq, MailboxReqHeader, MailboxRespHeader, Request,
};
use caliptra_mcu_flash_image::{
    MAX_FLASH_HEADER_SIZE, OWNER_AUTH_MANIFEST_IDENTIFIER, OWNER_MEASUREMENT_POLICY_IDENTIFIER,
    SOC_MANIFEST_IDENTIFIER,
};
use caliptra_mcu_libsyscall_caliptra::dma::DMAMapping;
use caliptra_mcu_libsyscall_caliptra::flash::SpiFlash as FlashSyscall;
use caliptra_mcu_libsyscall_caliptra::mailbox::{MailboxError, PayloadStream};
use caliptra_mcu_libsyscall_caliptra::{dma::AXIAddr, mailbox::Mailbox};
use caliptra_mcu_libtock_platform::ErrorCode;

use caliptra_mcu_pldm_common::message::firmware_update::get_fw_params::FirmwareParameters;
use caliptra_mcu_pldm_common::message::firmware_update::verify_complete::VerifyResult;
use caliptra_mcu_pldm_common::protocol::firmware_update::Descriptor;
use dma_transfer::DmaTransfer;
use embassy_executor::Spawner;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::OWNER_AUTH_MANIFEST_MAX_SIZE;

pub const IMAGE_MEASUREMENT_DIGEST_SIZE: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedImage {
    pub image_size: u32,
    pub measurement: [u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
}

#[async_trait(?Send)]
pub trait ImageLoader {
    /// Loads the specified image to storage mapped to the AXI bus memory map.
    ///
    /// # Parameters
    /// image_id: The unsigned integer identifier of the image.
    /// source: Image Metadata Collection used to resolve `image_id` in Caliptra.
    ///
    /// # Returns
    /// - `Ok(LoadedImage)`: Image has been loaded and metadata preserved.
    /// - `Err(ErrorCode)`: Indication of the failure to load the image.
    async fn load(
        &self,
        image_id: u32,
        source: AuthManifestSource,
    ) -> Result<LoadedImage, ErrorCode>;

    /// Installs the Owner Authorization Manifest in Caliptra persistent memory,
    /// capturing up to `retained_preamble.len()` bytes of the accepted stream.
    async fn set_owner_auth_manifest(
        &self,
        retained_preamble: &mut [u8],
    ) -> Result<usize, ErrorCode>;

    /// Reads the Owner Measurement Policy component directly from storage into `dst`.
    ///
    /// Returns the number of bytes read on success. Fails if the component is empty,
    /// larger than `dst.len()`, or if storage read fails.
    async fn read_owner_measurement_policy(&self, dst: &mut [u8]) -> Result<usize, ErrorCode>;
}

pub struct FlashImageLoader<'a, T: DmaTransfer> {
    mailbox: Mailbox,
    flash: FlashSyscall,
    dma_transfer: &'a T,
}

pub struct PldmImageLoader<'a, D: DMAMapping + 'static> {
    mailbox: Mailbox,
    spawner: Spawner,
    params: &'a PldmFirmwareDeviceParams<'static>,
    dma_mapping: &'static D,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PldmFirmwareDeviceParams<'a> {
    pub descriptors: &'a [Descriptor],
    pub fw_params: &'a FirmwareParameters,
}

impl<'a, T: DmaTransfer> FlashImageLoader<'a, T> {
    pub fn new(flash_syscall: FlashSyscall, dma_transfer: &'a T) -> Self {
        Self {
            mailbox: Mailbox::new(),
            flash: flash_syscall,
            dma_transfer,
        }
    }
}

#[async_trait(?Send)]
impl<T: DmaTransfer> ImageLoader for FlashImageLoader<'_, T> {
    async fn load(
        &self,
        image_id: u32,
        source: AuthManifestSource,
    ) -> Result<LoadedImage, ErrorCode> {
        let (caliptra_load_address, component_id, measurement) = {
            let image_info = get_image_info(&self.mailbox, image_id, source).await?;
            let load_address = ((image_info.image_load_address_high as u64) << 32)
                | (image_info.image_load_address_low as u64);
            (load_address, image_info.component_id, image_info.digest)
        };

        let mut header = [0; MAX_FLASH_HEADER_SIZE];
        flash_client::flash_read_header(&self.flash, &mut header).await?;
        let (offset, size) =
            flash_client::flash_read_toc(&self.flash, &header, component_id).await?;
        let load_address =
            convert_dma_cptra_addr_to_mcu_addr(self.dma_transfer, caliptra_load_address, size)?;
        flash_client::flash_load_image(
            self.dma_transfer,
            load_address,
            offset as usize,
            size as usize,
        )
        .await?;
        Ok(LoadedImage {
            image_size: size,
            measurement,
        })
    }

    async fn set_owner_auth_manifest(
        &self,
        retained_preamble: &mut [u8],
    ) -> Result<usize, ErrorCode> {
        let mut header = [0u8; MAX_FLASH_HEADER_SIZE];
        flash_client::flash_read_header(&self.flash, &mut header).await?;
        let (offset, size) =
            flash_client::flash_read_toc(&self.flash, &header, OWNER_AUTH_MANIFEST_IDENTIFIER)
                .await?;
        if size == 0 || size as usize > OWNER_AUTH_MANIFEST_MAX_SIZE {
            return Err(ErrorCode::Fail);
        }

        let mut stream = FlashMailboxPayloadStream::with_capture(
            &self.flash,
            offset as usize,
            size as usize,
            retained_preamble,
        );
        execute_auth_manifest_command(
            &self.mailbox,
            CommandId::SET_OWNER_AUTH_MANIFEST,
            &mut stream,
            size,
        )
        .await?;
        Ok(stream.capture.map_or(0, |c| c.captured_len()))
    }

    async fn read_owner_measurement_policy(&self, dst: &mut [u8]) -> Result<usize, ErrorCode> {
        let mut header = [0u8; MAX_FLASH_HEADER_SIZE];
        flash_client::flash_read_header(&self.flash, &mut header).await?;
        let (offset, size) =
            flash_client::flash_read_toc(&self.flash, &header, OWNER_MEASUREMENT_POLICY_IDENTIFIER)
                .await?;
        let size = size as usize;
        if size == 0 || size > dst.len() {
            return Err(ErrorCode::Fail);
        }
        self.flash
            .read(offset as usize, size, &mut dst[..size])
            .await?;
        Ok(size)
    }
}

impl<T: DmaTransfer> FlashImageLoader<'_, T> {
    pub async fn set_auth_manifest(&self) -> Result<(), ErrorCode> {
        let mut header = [0; MAX_FLASH_HEADER_SIZE];
        flash_client::flash_read_header(&self.flash, &mut header).await?;
        let (offset, size) =
            flash_client::flash_read_toc(&self.flash, &header, SOC_MANIFEST_IDENTIFIER).await?;

        let mut stream =
            FlashMailboxPayloadStream::new(&self.flash, offset as usize, size as usize);
        execute_auth_manifest_command(
            &self.mailbox,
            CommandId::VERIFY_AUTH_MANIFEST,
            &mut stream,
            size,
        )
        .await
    }
}

impl<'a, D: DMAMapping + 'static> PldmImageLoader<'a, D> {
    pub fn new(
        params: &'a PldmFirmwareDeviceParams<'static>,
        spawner: Spawner,
        dma_mapping: &'static D,
    ) -> Self {
        Self {
            mailbox: Mailbox::new(),
            spawner,
            params,
            dma_mapping,
        }
    }
    pub fn finalize(&self, verify_result: VerifyResult) -> Result<(), ErrorCode> {
        pldm_client::finalize(verify_result)
    }

    /// Wait for the PLDM service to fully stop (protocol complete, tasks exited).
    pub async fn wait_for_service_stopped(&self) {
        caliptra_mcu_pldm_lib::daemon::wait_until_stopped().await;
    }
}

#[async_trait(?Send)]
impl<D: DMAMapping + 'static> ImageLoader for PldmImageLoader<'_, D> {
    async fn load(
        &self,
        image_id: u32,
        source: AuthManifestSource,
    ) -> Result<LoadedImage, ErrorCode> {
        let (caliptra_load_address, component_id, measurement) = {
            let image_info = get_image_info(&self.mailbox, image_id, source).await?;
            let load_address = ((image_info.image_load_address_high as u64) << 32)
                | (image_info.image_load_address_low as u64);
            (load_address, image_info.component_id, image_info.digest)
        };

        let result: Result<LoadedImage, ErrorCode> = {
            pldm_client::initialize_pldm(
                self.spawner,
                self.params.descriptors,
                self.params.fw_params,
                self.dma_mapping,
            )
            .await?;
            let (offset, size) = pldm_client::pldm_download_toc(component_id).await?;
            let load_address =
                convert_dma_cptra_addr_to_mcu_addr(self.dma_mapping, caliptra_load_address, size)?;
            pldm_client::pldm_download_image(load_address, offset, size).await?;
            Ok(LoadedImage {
                image_size: size,
                measurement,
            })
        };
        match result {
            Ok(loaded) => Ok(loaded),
            Err(_) => Err(ErrorCode::Fail),
        }
    }

    async fn set_owner_auth_manifest(
        &self,
        retained_preamble: &mut [u8],
    ) -> Result<usize, ErrorCode> {
        pldm_client::initialize_pldm(
            self.spawner,
            self.params.descriptors,
            self.params.fw_params,
            self.dma_mapping,
        )
        .await?;
        let (offset, size) = pldm_client::pldm_download_toc(OWNER_AUTH_MANIFEST_IDENTIFIER).await?;
        if size == 0 || size as usize > OWNER_AUTH_MANIFEST_MAX_SIZE {
            return Err(ErrorCode::Fail);
        }

        let mut stream =
            PldmMailboxPayloadStream::new(offset as usize, size as usize, retained_preamble);
        execute_auth_manifest_command(
            &self.mailbox,
            CommandId::SET_OWNER_AUTH_MANIFEST,
            &mut stream,
            size,
        )
        .await?;
        Ok(stream.capture.captured_len())
    }

    async fn read_owner_measurement_policy(&self, dst: &mut [u8]) -> Result<usize, ErrorCode> {
        pldm_client::initialize_pldm(
            self.spawner,
            self.params.descriptors,
            self.params.fw_params,
            self.dma_mapping,
        )
        .await?;
        let (offset, size) =
            pldm_client::pldm_download_toc(OWNER_MEASUREMENT_POLICY_IDENTIFIER).await?;
        let size = size as usize;
        if size == 0 || size > dst.len() {
            return Err(ErrorCode::Fail);
        }
        let mut bytes_read = 0;
        while bytes_read < size {
            let chunk_len = (size - bytes_read).min(pldm_context::PLDM_PAYLOAD_CHUNK_SIZE);
            pldm_client::pldm_download_payload_chunk(
                offset as usize + bytes_read,
                &mut dst[bytes_read..bytes_read + chunk_len],
            )
            .await?;
            bytes_read += chunk_len;
        }
        Ok(size)
    }
}

struct PldmMailboxPayloadStream<'a> {
    offset: usize,
    cursor: usize,
    len: usize,
    capture: StreamCapture<'a>,
}

impl<'a> PldmMailboxPayloadStream<'a> {
    fn new(offset: usize, len: usize, retained: &'a mut [u8]) -> Self {
        Self {
            offset,
            cursor: 0,
            len,
            capture: StreamCapture::new(retained),
        }
    }
}

#[async_trait(?Send)]
impl PayloadStream for PldmMailboxPayloadStream<'_> {
    fn size(&self) -> usize {
        self.len
    }

    fn reset(&mut self) {
        self.cursor = 0;
        self.capture.reset();
    }

    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, ErrorCode> {
        let bytes_to_read = (self.len - self.cursor).min(buffer.len());
        if bytes_to_read == 0 {
            return Ok(0);
        }
        let chunk = buffer.get_mut(..bytes_to_read).ok_or(ErrorCode::Size)?;
        pldm_client::pldm_download_payload_chunk(self.offset + self.cursor, chunk).await?;
        self.capture.record(chunk);
        self.cursor += bytes_to_read;
        Ok(bytes_to_read)
    }
}

/// Checks that `image_size` bytes at `caliptra_axi_addr` lie inside a range the platform allows,
/// then translates the address for the MCU DMA controller.
pub(crate) fn convert_dma_cptra_addr_to_mcu_addr(
    dma_mapping: &impl DMAMapping,
    caliptra_axi_addr: u64,
    image_size: u32,
) -> Result<AXIAddr, ErrorCode> {
    let end = caliptra_axi_addr
        .checked_add(u64::from(image_size))
        .filter(|end| *end > caliptra_axi_addr)
        .ok_or(ErrorCode::Invalid)?;
    dma_mapping.validate_image_load_range(caliptra_axi_addr..end)?;
    dma_mapping
        .cptra_axi_to_mcu_axi(caliptra_axi_addr)
        .map_err(|_| ErrorCode::Fail)
}

/// Queries `GET_IMAGE_INFO` for `image_id` in the base (vendor+owner) manifest.
pub async fn core_image_info(image_id: u32) -> Result<GetImageInfoResp, ErrorCode> {
    core_image_info_from(image_id, AuthManifestSource::VendorOwner).await
}

/// Queries `GET_IMAGE_INFO` for `image_id` in the selected Image Metadata Collection.
pub async fn core_image_info_from(
    image_id: u32,
    source: AuthManifestSource,
) -> Result<GetImageInfoResp, ErrorCode> {
    get_image_info(&Mailbox::new(), image_id, source).await
}

async fn get_image_info(
    mailbox: &Mailbox,
    image_id: u32,
    source: AuthManifestSource,
) -> Result<GetImageInfoResp, ErrorCode> {
    let mut req = GetImageInfoReq {
        hdr: MailboxReqHeader::default(),
        fw_id: image_id.to_le_bytes(),
        flags: source.flag_bits(),
    };
    let req_data = req.as_mut_bytes();
    mailbox
        .populate_checksum(GetImageInfoReq::ID.into(), req_data)
        .unwrap();

    let response_buffer = &mut [0u8; core::mem::size_of::<GetImageInfoResp>()];

    let response_len = loop {
        let result = mailbox
            .execute(GetImageInfoReq::ID.0, req_data, response_buffer)
            .await;
        match result {
            Ok(response_len) => break response_len,
            Err(MailboxError::ErrorCode(ErrorCode::Busy)) => continue,
            Err(_) => return Err(ErrorCode::Fail),
        }
    };

    parse_image_info_response(response_buffer.get(..response_len).ok_or(ErrorCode::Fail)?)
}

fn parse_image_info_response(response_buffer: &[u8]) -> Result<GetImageInfoResp, ErrorCode> {
    GetImageInfoResp::read_from_bytes(response_buffer).map_err(|_| ErrorCode::Fail)
}

pub struct FlashMailboxPayloadStream<'a> {
    pub flash: &'a FlashSyscall,
    pub offset: usize,
    pub cursor: usize,
    pub len: usize,
    pub capture: Option<StreamCapture<'a>>,
}

impl<'a> FlashMailboxPayloadStream<'a> {
    pub fn new(flash: &'a FlashSyscall, starting_offset: usize, len: usize) -> Self {
        Self {
            flash,
            offset: starting_offset,
            cursor: starting_offset,
            len,
            capture: None,
        }
    }

    pub fn with_capture(
        flash: &'a FlashSyscall,
        starting_offset: usize,
        len: usize,
        retained: &'a mut [u8],
    ) -> Self {
        Self {
            flash,
            offset: starting_offset,
            cursor: starting_offset,
            len,
            capture: Some(StreamCapture::new(retained)),
        }
    }
}

#[async_trait(?Send)]
impl PayloadStream for FlashMailboxPayloadStream<'_> {
    fn size(&self) -> usize {
        self.len
    }

    fn reset(&mut self) {
        self.cursor = self.offset;
        if let Some(capture) = &mut self.capture {
            capture.reset();
        }
    }

    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, ErrorCode> {
        if (self.cursor - self.offset) >= self.len {
            return Ok(0); // No more data to read
        }

        let bytes_to_read = (self.len - (self.cursor - self.offset)).min(buffer.len());
        let chunk = buffer.get_mut(..bytes_to_read).ok_or(ErrorCode::Size)?;
        self.flash.read(self.cursor, bytes_to_read, chunk).await?;
        if let Some(capture) = &mut self.capture {
            capture.record(chunk);
        }
        self.cursor += bytes_to_read;
        Ok(bytes_to_read)
    }
}

pub async fn execute_auth_manifest_command(
    mailbox: &Mailbox,
    cmd: CommandId,
    stream: &mut dyn PayloadStream,
    manifest_size: u32,
) -> Result<(), ErrorCode> {
    let mut req = AuthManifestReqHeader {
        chksum: 0,
        manifest_size,
    };

    let mut checksum = stream.get_bytesum().await?;
    for byte in cmd.0.to_le_bytes() {
        checksum = checksum.wrapping_add(u32::from(byte));
    }
    for byte in req.as_bytes() {
        checksum = checksum.wrapping_add(u32::from(*byte));
    }
    req.chksum = 0u32.wrapping_sub(checksum);

    let response_buffer = &mut [0u8; core::mem::size_of::<MailboxRespHeader>()];
    loop {
        stream.reset();
        match mailbox
            .execute_with_payload_stream(cmd.0, Some(req.as_bytes()), stream, response_buffer)
            .await
        {
            Ok(_) => return Ok(()),
            Err(MailboxError::ErrorCode(ErrorCode::Busy)) => continue,
            Err(_) => return Err(ErrorCode::Fail),
        }
    }
}

pub struct StreamCapture<'a> {
    buffer: &'a mut [u8],
    captured_len: usize,
}

impl<'a> StreamCapture<'a> {
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            captured_len: 0,
        }
    }

    pub fn reset(&mut self) {
        self.captured_len = 0;
    }

    pub fn record(&mut self, chunk: &[u8]) {
        if self.captured_len < self.buffer.len() {
            let to_copy = chunk.len().min(self.buffer.len() - self.captured_len);
            self.buffer[self.captured_len..self.captured_len + to_copy]
                .copy_from_slice(&chunk[..to_copy]);
            self.captured_len += to_copy;
        }
    }

    pub fn captured_len(&self) -> usize {
        self.captured_len
    }

    pub fn captured(&self) -> &[u8] {
        &self.buffer[..self.captured_len]
    }
}

#[repr(C)]
#[derive(Debug, FromBytes, IntoBytes, Clone, Copy, Immutable, KnownLayout)]
pub struct AuthManifestReqHeader {
    pub chksum: u32,
    pub manifest_size: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ImageDmaMapping;

    impl DMAMapping for ImageDmaMapping {
        fn mcu_sram_to_mcu_axi(&self, addr: u32) -> Result<AXIAddr, ErrorCode> {
            Ok(u64::from(addr))
        }

        fn cptra_axi_to_mcu_axi(&self, addr: AXIAddr) -> Result<AXIAddr, ErrorCode> {
            Ok(addr + 0x2000)
        }

        fn validate_image_load_range(
            &self,
            range: core::ops::Range<AXIAddr>,
        ) -> Result<(), ErrorCode> {
            if range.start >= 0x1000 && range.end <= 0x2000 {
                Ok(())
            } else {
                Err(ErrorCode::Invalid)
            }
        }
    }

    #[test]
    fn image_load_range_is_checked_before_address_translation() {
        assert_eq!(
            convert_dma_cptra_addr_to_mcu_addr(&ImageDmaMapping, 0x1000, 0x1000),
            Ok(0x3000)
        );
        for (address, size) in [(0xffff, 512), (0x10000, 512), (0x1ffc, 8)] {
            assert_eq!(
                convert_dma_cptra_addr_to_mcu_addr(&ImageDmaMapping, address, size),
                Err(ErrorCode::Invalid)
            );
        }
    }

    #[test]
    fn image_load_range_rejects_empty_and_overflowing_images() {
        for (address, size) in [(0x1000, 0), (u64::MAX - 3, 8)] {
            assert_eq!(
                convert_dma_cptra_addr_to_mcu_addr(&ImageDmaMapping, address, size),
                Err(ErrorCode::Invalid)
            );
        }
    }

    #[test]
    fn parse_image_info_response_preserves_digest() {
        let expected = GetImageInfoResp {
            component_id: 0x1000,
            flags: 0x2000,
            image_load_address_high: 0x3000,
            image_load_address_low: 0x4000,
            image_staging_address_high: 0x5000,
            image_staging_address_low: 0x6000,
            digest: [0xa5; 48],
            ..Default::default()
        };

        let parsed = parse_image_info_response(expected.as_bytes()).unwrap();

        assert_eq!(parsed, expected);
        assert_eq!(parsed.digest, [0xa5; 48]);
    }

    #[test]
    fn parse_image_info_response_rejects_truncated_response() {
        let response = GetImageInfoResp::default();
        let truncated = &response.as_bytes()[..size_of::<GetImageInfoResp>() - 1];

        assert_eq!(parse_image_info_response(truncated), Err(ErrorCode::Fail));
    }

    #[test]
    fn stream_capture_records_prefix_and_resets() {
        let mut retained = [0u8; 30];
        let mut capture = StreamCapture::new(&mut retained);

        capture.record(&[1u8; 16]);
        assert_eq!(capture.captured_len(), 16);
        capture.record(&[2u8; 16]);
        assert_eq!(capture.captured_len(), 30);
        assert_eq!(&capture.captured()[..16], &[1u8; 16]);
        assert_eq!(&capture.captured()[16..30], &[2u8; 14]);

        capture.reset();
        assert_eq!(capture.captured_len(), 0);
    }
}
