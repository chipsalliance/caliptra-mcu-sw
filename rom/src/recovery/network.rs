// Licensed under the Apache-2.0 license

//! Network-based image provider for i3c recovery.
//!
//! Downloads firmware images from the Network Coprocessor via the
//! boot-source protocol over the network mailbox.

use core::cell::Cell;

use caliptra_mcu_boot_source_protocol::messages::{
    ChunkAck, ChunkAckFlags, FinalizeRequest, ImageChunkHeader, ImageDownloadRequest,
    ImageMetadataRequest, ImageMetadataResponse, InitiateBootRequest, InitiateBootResponse, Status,
    CALIPTRA_FMC_RT_IDENTIFIER, MAX_IMAGE_CHUNK_SIZE, MCU_RT_IDENTIFIER, SOC_MANIFEST_IDENTIFIER,
};
use caliptra_mcu_network_hil::network_mbox::{
    NetworkMailbox, NetworkMailboxClient, NetworkMboxError, NetworkMboxStatus,
    NetworkMboxTargetStatus, Result,
};
use zerocopy::{FromBytes, IntoBytes};

use crate::recovery::ImageProvider;

/// MCU clock frequency in Hz (400 MHz).
const CLOCK_FREQ_HZ: u64 = 400_000_000;

/// Timeout in seconds for any single network operation.
const NETWORK_OP_TIMEOUT_SECS: u64 = 30;

/// Timeout in cycles for any single network operation.
const NETWORK_OP_TIMEOUT_CYCLES: u64 = CLOCK_FREQ_HZ * NETWORK_OP_TIMEOUT_SECS;

/// Maximum response size in dwords, sized for the largest response: a full ImageChunk.
const MAX_RESP_DW: usize = (ImageChunkHeader::SIZE + MAX_IMAGE_CHUNK_SIZE).div_ceil(4);

/// Internal state for tracking the current protocol phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    WaitInitiateBootResponse,
    WaitMetadataResponse,
    WaitImageChunk,
    Done,
    Error,
}

/// Network-based image provider that downloads firmware via the
/// boot-source protocol over the network mailbox.
pub struct NetworkImageProvider<'a, M: NetworkMailbox<'a>> {
    mbox: &'a M,
    source_specific: &'a [u8],
    phase: Cell<Phase>,
    /// Image size returned by ImageMetadataResponse.
    image_size: Cell<u32>,
    /// Bytes downloaded so far across all chunks.
    bytes_received: Cell<u32>,
    /// Sequence number of the last received chunk.
    last_seq: Cell<u16>,
    /// Whether InitiateBoot has already been performed.
    initiated: Cell<bool>,
    /// Whether the first ImageDownloadRequest has been sent for the current image.
    download_started: Cell<bool>,
    /// Identifier of the current download.
    identifier: Cell<u32>,
    /// Buffer for the latest received chunk payload.
    chunk_buf: core::cell::UnsafeCell<[u8; MAX_IMAGE_CHUNK_SIZE]>,
    /// Number of valid bytes in chunk_buf.
    chunk_len: Cell<usize>,
    /// Offset into chunk_buf that has been consumed by `next_bytes`.
    chunk_consumed: Cell<usize>,
    /// Set to true if an error occurs during a callback.
    had_error: Cell<bool>,
}

impl<'a, M: NetworkMailbox<'a>> NetworkImageProvider<'a, M> {
    /// `source_specific` contains platform-defined InitiateBoot parameters.
    /// Pass an empty slice when no source-specific initialization is needed.
    pub fn new(mbox: &'a M, source_specific: &'a [u8]) -> Self {
        Self {
            mbox,
            source_specific,
            phase: Cell::new(Phase::Idle),
            image_size: Cell::new(0),
            bytes_received: Cell::new(0),
            last_seq: Cell::new(0),
            initiated: Cell::new(false),
            download_started: Cell::new(false),
            identifier: Cell::new(0),
            chunk_buf: core::cell::UnsafeCell::new([0u8; MAX_IMAGE_CHUNK_SIZE]),
            chunk_len: Cell::new(0),
            chunk_consumed: Cell::new(0),
            had_error: Cell::new(false),
        }
    }

    /// Send a boot-source protocol packet via the network mailbox.
    fn send_packet<T: IntoBytes + zerocopy::Immutable>(
        &self,
        pkt: &T,
        payload: &[u8],
    ) -> Result<()> {
        let bytes = pkt.as_bytes();
        let dlen = bytes
            .len()
            .checked_add(payload.len())
            .ok_or(NetworkMboxError::DataTooLarge)?;
        if dlen.div_ceil(4) > self.mbox.max_sram_dw_size() {
            return Err(NetworkMboxError::DataTooLarge);
        }
        let mut bytes = bytes.iter().chain(payload).copied();
        let iter = core::iter::from_fn(move || {
            let mut dw = [0u8; 4];
            dw[0] = bytes.next()?;
            for byte in &mut dw[1..] {
                *byte = bytes.next().unwrap_or(0);
            }
            Some(u32::from_le_bytes(dw))
        });
        self.mbox.send_request(0, 0, iter, dlen)
    }

    /// Send a packet, retrying on `Locked` while polling the driver.
    fn send_with_retry<T: IntoBytes + zerocopy::Immutable>(
        &self,
        pkt: &T,
        payload: &[u8],
    ) -> Result<()> {
        let start = caliptra_mcu_romtime::mcycle();
        loop {
            match self.send_packet(pkt, payload) {
                Ok(()) => return Ok(()),
                Err(NetworkMboxError::Locked) => {
                    self.mbox.poll();
                    if caliptra_mcu_romtime::mcycle().wrapping_sub(start)
                        >= NETWORK_OP_TIMEOUT_CYCLES
                    {
                        return Err(NetworkMboxError::Timeout);
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Poll the driver until the phase transitions away from `wait_phase`.
    fn poll_until_phase_change(&self, wait_phase: Phase) -> Result<()> {
        let start = caliptra_mcu_romtime::mcycle();
        loop {
            self.mbox.poll();
            let p = self.phase.get();
            if p != wait_phase {
                if p == Phase::Error {
                    return Err(NetworkMboxError::Failed);
                }
                return Ok(());
            }
            if caliptra_mcu_romtime::mcycle().wrapping_sub(start) >= NETWORK_OP_TIMEOUT_CYCLES {
                return Err(NetworkMboxError::Timeout);
            }
        }
    }

    /// Perform the InitiateBoot handshake (only once per boot session).
    pub fn ensure_initiated(&self) -> Result<()> {
        if self.initiated.get() {
            return Ok(());
        }
        let pkt = InitiateBootRequest::new(1);
        self.phase.set(Phase::WaitInitiateBootResponse);
        match self.send_with_retry(&pkt, self.source_specific) {
            Ok(()) => {}
            Err(e) => {
                return Err(e);
            }
        }
        match self.poll_until_phase_change(Phase::WaitInitiateBootResponse) {
            Ok(()) => {}
            Err(e) => {
                return Err(e);
            }
        }
        self.initiated.set(true);
        Ok(())
    }

    /// Request metadata for the given identifier and return the image size.
    fn request_metadata(&self, identifier: u32) -> Result<u32> {
        let pkt = ImageMetadataRequest::new(identifier);
        self.phase.set(Phase::WaitMetadataResponse);
        self.send_with_retry(&pkt, &[])?;
        self.poll_until_phase_change(Phase::WaitMetadataResponse)?;
        Ok(self.image_size.get())
    }

    /// Start the image download for the current identifier.
    fn start_download(&self) -> Result<()> {
        let pkt = ImageDownloadRequest::new(self.identifier.get());
        self.phase.set(Phase::WaitImageChunk);
        self.send_with_retry(&pkt, &[])?;
        self.poll_until_phase_change(Phase::WaitImageChunk)?;
        self.download_started.set(true);
        Ok(())
    }

    /// Send a ChunkAck and wait for the next chunk.
    fn request_next_chunk(&self) -> Result<()> {
        let mut flags = ChunkAckFlags(0);
        flags.set_ready_for_next(true);
        let pkt = ChunkAck::new(self.identifier.get(), self.last_seq.get(), flags);
        self.phase.set(Phase::WaitImageChunk);
        self.send_with_retry(&pkt, &[])?;
        self.poll_until_phase_change(Phase::WaitImageChunk)?;
        Ok(())
    }

    /// Ensure there is unconsumed chunk data available. If the local buffer
    /// is exhausted and more image bytes remain, fetch the next chunk.
    fn ensure_chunk_data(&self) -> Result<()> {
        if self.chunk_consumed.get() < self.chunk_len.get() {
            return Ok(());
        }
        if self.bytes_received.get() >= self.image_size.get() {
            return Ok(());
        }
        if !self.download_started.get() {
            self.start_download()?;
        } else {
            self.request_next_chunk()?;
        }
        Ok(())
    }

    /// Send FinalizeRequest to clean up the network session.
    pub fn finalize(&self) -> Result<()> {
        let pkt = FinalizeRequest::success();
        self.send_with_retry(&pkt, &[])?;
        // We don't strictly need to wait for the ack in the provider.
        Ok(())
    }

    /// Get a mutable reference to the chunk buffer.
    ///
    /// # Safety
    /// Safe in bare-metal single-threaded context.
    #[allow(clippy::mut_from_ref)]
    fn chunk_buf_mut(&self) -> &mut [u8; MAX_IMAGE_CHUNK_SIZE] {
        unsafe { &mut *self.chunk_buf.get() }
    }

    fn chunk_buf_ref(&self) -> &[u8; MAX_IMAGE_CHUNK_SIZE] {
        unsafe { &*self.chunk_buf.get() }
    }
}

impl<'a, M: NetworkMailbox<'a>> NetworkMailboxClient for NetworkImageProvider<'a, M> {
    fn request_received(
        &self,
        _command: u32,
        _user: u32,
        rx_buf: &'static mut [u32],
        _dlen: usize,
    ) -> Result<()> {
        self.mbox.restore_rx_buffer(rx_buf);
        Ok(())
    }

    fn response_received(
        &self,
        status: NetworkMboxTargetStatus,
        rx_buf: &'static mut [u32],
        dlen: usize,
    ) {
        let copy_len = dlen.min(MAX_RESP_DW * 4).min(rx_buf.len() * 4);
        let dw_len = copy_len.div_ceil(4);
        let mut local_dw = [0u32; MAX_RESP_DW];
        for i in 0..dw_len {
            unsafe {
                local_dw
                    .as_mut_ptr()
                    .add(i)
                    .write(rx_buf.as_ptr().add(i).read_volatile());
            }
        }
        let bytes =
            unsafe { core::slice::from_raw_parts(local_dw.as_ptr().cast::<u8>(), copy_len) };

        if status.status != NetworkMboxStatus::CmdComplete {
            self.had_error.set(true);
            self.phase.set(Phase::Error);
            self.mbox.restore_rx_buffer(rx_buf);
            return;
        }

        match self.phase.get() {
            Phase::WaitInitiateBootResponse => {
                if let Ok((resp, _)) = InitiateBootResponse::ref_from_prefix(bytes) {
                    if resp.status == Status::Success.as_u8() {
                        self.phase.set(Phase::Idle);
                    } else {
                        self.phase.set(Phase::Error);
                    }
                } else {
                    self.phase.set(Phase::Error);
                }
            }
            Phase::WaitMetadataResponse => {
                if let Ok((resp, _)) = ImageMetadataResponse::ref_from_prefix(bytes) {
                    if resp.status == Status::Success.as_u8() {
                        self.image_size.set(resp.image_size);
                        self.phase.set(Phase::Idle);
                    } else {
                        self.phase.set(Phase::Error);
                    }
                } else {
                    self.phase.set(Phase::Error);
                }
            }
            Phase::WaitImageChunk => {
                if let Ok((hdr, _)) = ImageChunkHeader::ref_from_prefix(bytes) {
                    if hdr.status != Status::Success.as_u8() {
                        self.phase.set(Phase::Error);
                        self.mbox.restore_rx_buffer(rx_buf);
                        return;
                    }
                    let chunk_size = hdr.chunk_size as usize;
                    let payload_start = ImageChunkHeader::SIZE;
                    let payload_end = payload_start + chunk_size;

                    if chunk_size > self.chunk_buf_ref().len() || payload_end > copy_len {
                        caliptra_mcu_romtime::println!(
                            "[mcu-rom] Invalid network recovery chunk payload length"
                        );
                        self.phase.set(Phase::Error);
                        self.mbox.restore_rx_buffer(rx_buf);
                        return;
                    }
                    if chunk_size > 0 {
                        let buf = self.chunk_buf_mut();
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                bytes.as_ptr().add(payload_start),
                                buf.as_mut_ptr(),
                                chunk_size,
                            );
                        }
                    }
                    self.chunk_len.set(chunk_size);
                    self.chunk_consumed.set(0);
                    self.last_seq.set(hdr.sequence_number);
                    self.bytes_received
                        .set(self.bytes_received.get() + chunk_size as u32);
                    self.phase.set(Phase::Done);
                } else {
                    self.phase.set(Phase::Error);
                }
            }
            _ => {
                self.phase.set(Phase::Error);
            }
        }

        self.mbox.restore_rx_buffer(rx_buf);
    }

    fn send_done(&self, _result: Result<()>) {}
}

/// Convert a recovery image index to a boot-source protocol identifier.
fn recovery_img_index_to_identifier(recovery_image_index: u32) -> core::result::Result<u32, ()> {
    match recovery_image_index {
        0 => Ok(CALIPTRA_FMC_RT_IDENTIFIER),
        1 => Ok(SOC_MANIFEST_IDENTIFIER),
        2 => Ok(MCU_RT_IDENTIFIER),
        _ => Err(()),
    }
}

impl<'a, M: NetworkMailbox<'a>> ImageProvider for NetworkImageProvider<'a, M> {
    fn image_ready(&mut self, image_index: u32) -> core::result::Result<usize, ()> {
        let identifier = recovery_img_index_to_identifier(image_index)?;
        self.identifier.set(identifier);
        self.bytes_received.set(0);
        self.last_seq.set(0);
        self.download_started.set(false);
        self.chunk_len.set(0);
        self.chunk_consumed.set(0);
        self.had_error.set(false);

        self.ensure_initiated().map_err(|_| ())?;
        let size = self.request_metadata(identifier).map_err(|_| ())?;
        Ok(size as usize)
    }

    fn next_bytes(&mut self, data: &mut [u8]) -> core::result::Result<(), ()> {
        let mut written = 0;
        while written < data.len() {
            self.ensure_chunk_data().map_err(|_| ())?;

            let consumed = self.chunk_consumed.get();
            let chunk_len = self.chunk_len.get();
            if consumed > chunk_len || chunk_len > self.chunk_buf_ref().len() {
                return Err(());
            }
            let available = chunk_len - consumed;
            if available == 0 {
                if self.bytes_received.get() >= self.image_size.get() {
                    caliptra_mcu_romtime::println!(
                        "[mcu-rom] Network recovery ended before read was complete"
                    );
                    return Err(());
                }
                // Zero-length chunk (e.g. initial ack from ImageDownloadRequest).
                // Retry ensure_chunk_data which will request the next real chunk.
                continue;
            }

            let to_copy = available.min(data.len() - written);
            let buf = self.chunk_buf_ref();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    buf.as_ptr().add(consumed),
                    data.as_mut_ptr().add(written),
                    to_copy,
                );
            }
            self.chunk_consumed.set(consumed + to_copy);
            written += to_copy;
        }
        Ok(())
    }

    fn bytes_loaded(&self) -> usize {
        self.bytes_received.get() as usize
    }
}

/// Thin wrapper that holds a shared reference to a [`NetworkImageProvider`]
/// and implements [`ImageProvider`] via delegation. This allows the provider
/// to be simultaneously registered as a `NetworkMailboxClient` (which holds
/// `&self`) and used as an `ImageProvider` (which requires `&mut self`).
pub struct NetworkImageProviderRef<'a, 'b, M: NetworkMailbox<'a>>(
    pub &'b NetworkImageProvider<'a, M>,
);

impl<'a, M: NetworkMailbox<'a>> ImageProvider for NetworkImageProviderRef<'a, '_, M> {
    fn image_ready(&mut self, image_index: u32) -> core::result::Result<usize, ()> {
        let identifier = recovery_img_index_to_identifier(image_index)?;
        self.0.identifier.set(identifier);
        self.0.bytes_received.set(0);
        self.0.last_seq.set(0);
        self.0.download_started.set(false);
        self.0.chunk_len.set(0);
        self.0.chunk_consumed.set(0);
        self.0.had_error.set(false);

        self.0.ensure_initiated().map_err(|_| ())?;
        let size = self.0.request_metadata(identifier).map_err(|_| ())?;
        Ok(size as usize)
    }

    fn next_bytes(&mut self, data: &mut [u8]) -> core::result::Result<(), ()> {
        let mut written = 0;
        while written < data.len() {
            self.0.ensure_chunk_data().map_err(|_| ())?;

            let consumed = self.0.chunk_consumed.get();
            let chunk_len = self.0.chunk_len.get();
            if consumed > chunk_len || chunk_len > self.0.chunk_buf_ref().len() {
                return Err(());
            }
            let available = chunk_len - consumed;
            if available == 0 {
                if self.0.bytes_received.get() >= self.0.image_size.get() {
                    caliptra_mcu_romtime::println!(
                        "[mcu-rom] Network recovery ended before read was complete"
                    );
                    return Err(());
                }
                // Zero-length chunk (e.g. initial ack from ImageDownloadRequest).
                // Retry ensure_chunk_data which will request the next real chunk.
                continue;
            }

            let to_copy = available.min(data.len() - written);
            let buf = self.0.chunk_buf_ref();
            unsafe {
                core::ptr::copy_nonoverlapping(
                    buf.as_ptr().add(consumed),
                    data.as_mut_ptr().add(written),
                    to_copy,
                );
            }
            self.0.chunk_consumed.set(consumed + to_copy);
            written += to_copy;
        }
        Ok(())
    }

    fn bytes_loaded(&self) -> usize {
        self.0.bytes_received.get() as usize
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::cell::RefCell;
    use std::boxed::Box;
    use std::vec;

    #[derive(Default)]
    struct MockMailbox<'a> {
        client: Cell<Option<&'a dyn NetworkMailboxClient>>,
        request: RefCell<[u32; 4]>,
        dlen: Cell<usize>,
        sends: Cell<usize>,
        restores: Cell<usize>,
    }

    impl<'a> NetworkMailbox<'a> for MockMailbox<'a> {
        fn send_request(
            &self,
            command: u32,
            target_user: u32,
            request_data: impl Iterator<Item = u32>,
            dlen: usize,
        ) -> Result<()> {
            assert_eq!(command, 0);
            assert_eq!(target_user, 0);
            let mut request = self.request.borrow_mut();
            let mut count = 0;
            for (index, word) in request_data.enumerate() {
                request[index] = word;
                count += 1;
            }
            assert_eq!(count, dlen.div_ceil(4));
            self.dlen.set(dlen);
            self.sends.set(self.sends.get() + 1);
            let response = Box::leak(Box::new([0x81u32]));
            self.client.get().unwrap().response_received(
                NetworkMboxTargetStatus {
                    status: NetworkMboxStatus::CmdComplete,
                    done: true,
                },
                response,
                InitiateBootResponse::SIZE,
            );
            Ok(())
        }

        fn send_response(&self, _: impl Iterator<Item = u32>, _: usize) -> Result<()> {
            unimplemented!()
        }

        fn set_target_status(&self, _: NetworkMboxStatus) -> Result<()> {
            unimplemented!()
        }

        fn set_cmd_status(&self, _: NetworkMboxStatus) -> Result<()> {
            unimplemented!()
        }

        fn max_sram_dw_size(&self) -> usize {
            self.request.borrow().len()
        }

        fn restore_rx_buffer(&self, _: &'static mut [u32]) {
            self.restores.set(self.restores.get() + 1);
        }

        fn enable(&self) {
            unimplemented!()
        }

        fn disable(&self) {
            unimplemented!()
        }

        fn set_client(&self, client: &'a dyn NetworkMailboxClient) {
            self.client.set(Some(client));
        }

        fn poll(&self) {}
    }

    #[test]
    fn malformed_chunk_responses_fail_without_publishing_stale_data() {
        const MAX: usize = MAX_IMAGE_CHUNK_SIZE;
        // (advertised chunk_size, supplied payload bytes, rx buffer dwords)
        for (advertised, supplied, rx_dw) in [
            (4, 3, MAX_RESP_DW),
            (MAX + 1, 0, MAX_RESP_DW),
            (MAX, MAX - 1, MAX_RESP_DW),
            // dlen claims more than the mailbox buffer holds.
            (MAX, MAX, 4),
        ] {
            let mbox = MockMailbox::default();
            let provider = NetworkImageProvider::new(&mbox, &[]);
            provider.phase.set(Phase::WaitImageChunk);
            provider.chunk_buf_mut().fill(0xa5);
            provider.bytes_received.set(8);
            provider.last_seq.set(2);
            let header = ImageChunkHeader::new(3, 8, advertised as u32);
            let response = Box::leak(vec![0u32; rx_dw].into_boxed_slice());
            response.as_mut_bytes()[..ImageChunkHeader::SIZE].copy_from_slice(header.as_bytes());
            provider.response_received(
                NetworkMboxTargetStatus {
                    status: NetworkMboxStatus::CmdComplete,
                    done: true,
                },
                response,
                ImageChunkHeader::SIZE + supplied,
            );

            assert_eq!(
                provider.poll_until_phase_change(Phase::WaitImageChunk),
                Err(NetworkMboxError::Failed)
            );
            assert_eq!(provider.chunk_len.get(), 0);
            assert_eq!(provider.bytes_received.get(), 8);
            assert_eq!(provider.last_seq.get(), 2);
            assert!(provider.chunk_buf_ref().iter().all(|byte| *byte == 0xa5));
            assert_eq!(mbox.restores.get(), 1);
        }
    }

    #[test]
    fn valid_chunk_responses_and_empty_acknowledgments_are_accepted() {
        for payload in [&[][..], &[1, 2, 3][..]] {
            let mbox = MockMailbox::default();
            let mut provider = NetworkImageProvider::new(&mbox, &[]);
            provider.phase.set(Phase::WaitImageChunk);
            provider.image_size.set(payload.len() as u32);
            let header = ImageChunkHeader::new(1, 0, payload.len() as u32);
            let response = Box::leak(Box::new([0u32; 4]));
            let len = header
                .write_to_buf(payload, response.as_mut_bytes())
                .unwrap();
            provider.response_received(
                NetworkMboxTargetStatus {
                    status: NetworkMboxStatus::CmdComplete,
                    done: true,
                },
                response,
                len,
            );

            assert_eq!(
                provider.poll_until_phase_change(Phase::WaitImageChunk),
                Ok(())
            );
            assert_eq!(provider.chunk_len.get(), payload.len());
            assert_eq!(provider.bytes_loaded(), payload.len());
            assert_eq!(provider.last_seq.get(), 1);
            let mut data = [0u8; 3];
            assert_eq!(provider.next_bytes(&mut data[..payload.len()]), Ok(()));
            assert_eq!(&data[..payload.len()], payload);
            assert_eq!(mbox.restores.get(), 1);
        }
    }

    #[test]
    fn full_size_chunk_is_accepted_and_oversized_dlen_clamped() {
        let payload = [0x5a; MAX_IMAGE_CHUNK_SIZE];
        let exact_len = ImageChunkHeader::SIZE + MAX_IMAGE_CHUNK_SIZE;
        // (rx buffer dwords, dlen)
        for (rx_dw, dlen) in [
            (MAX_RESP_DW, exact_len),
            (MAX_RESP_DW + 4, (MAX_RESP_DW + 4) * 4),
        ] {
            let mbox = MockMailbox::default();
            let provider = NetworkImageProvider::new(&mbox, &[]);
            provider.phase.set(Phase::WaitImageChunk);
            let header = ImageChunkHeader::new(1, 0, MAX_IMAGE_CHUNK_SIZE as u32);
            let response = Box::leak(vec![0xffff_ffffu32; rx_dw].into_boxed_slice());
            let len = header
                .write_to_buf(&payload, response.as_mut_bytes())
                .unwrap();
            assert_eq!(len, exact_len);
            provider.response_received(
                NetworkMboxTargetStatus {
                    status: NetworkMboxStatus::CmdComplete,
                    done: true,
                },
                response,
                dlen,
            );

            assert_eq!(
                provider.poll_until_phase_change(Phase::WaitImageChunk),
                Ok(())
            );
            assert_eq!(provider.chunk_len.get(), MAX_IMAGE_CHUNK_SIZE);
            assert_eq!(provider.bytes_loaded(), MAX_IMAGE_CHUNK_SIZE);
            assert_eq!(provider.last_seq.get(), 1);
            assert_eq!(provider.chunk_buf_ref(), &payload);
            assert_eq!(mbox.restores.get(), 1);
        }
    }

    #[test]
    fn image_reads_fill_the_request_or_fail_at_eof() {
        for use_ref in [false, true] {
            for requested in [4, 5] {
                let mbox = MockMailbox::default();
                let mut provider = NetworkImageProvider::new(&mbox, &[]);
                provider.image_size.set(4);
                provider.bytes_received.set(4);
                provider.chunk_len.set(4);
                provider.chunk_buf_mut()[..4].copy_from_slice(&[1, 2, 3, 4]);

                let check = |provider: &mut dyn ImageProvider| {
                    let mut data = [0xff; 5];
                    let expected = if requested == 4 { Ok(()) } else { Err(()) };
                    assert_eq!(provider.next_bytes(&mut data[..requested]), expected);
                    assert_eq!(data, [1, 2, 3, 4, 0xff]);
                    assert_eq!(provider.next_bytes(&mut data[4..]), Err(()));
                    assert_eq!(provider.next_bytes(&mut []), Ok(()));
                    assert_eq!(provider.bytes_loaded(), 4);
                };
                if use_ref {
                    check(&mut NetworkImageProviderRef(&provider));
                } else {
                    check(&mut provider);
                }
                assert_eq!(mbox.sends.get(), 0);
            }
        }
    }

    #[test]
    fn initiate_boot_sends_source_specific_with_exact_length() {
        let payload = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        for len in 0..=payload.len() {
            let mbox = MockMailbox::default();
            let provider = NetworkImageProvider::new(&mbox, &payload[..len]);
            mbox.set_client(&provider);

            assert_eq!(provider.ensure_initiated(), Ok(()));
            assert_eq!(mbox.dlen.get(), 8 + len);
            let request = mbox.request.borrow();
            let bytes = request.as_bytes();
            assert_eq!(&bytes[..8], &[1, 0, 0, 0, 1, 0, 0, 0]);
            assert_eq!(&bytes[8..8 + len], &payload[..len]);
            assert!(bytes[8 + len..].iter().all(|&b| b == 0));

            assert_eq!(provider.ensure_initiated(), Ok(()));
            assert_eq!(mbox.sends.get(), 1);
        }
    }

    #[test]
    fn initiate_boot_rejects_payload_exceeding_mailbox_capacity() {
        let mbox = MockMailbox::default();
        let provider = NetworkImageProvider::new(&mbox, &[0; 9]);
        assert_eq!(
            provider.ensure_initiated(),
            Err(NetworkMboxError::DataTooLarge)
        );
        assert_eq!(mbox.sends.get(), 0);
    }
}
