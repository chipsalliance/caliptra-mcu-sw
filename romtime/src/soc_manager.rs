// Licensed under the Apache-2.0 license

use core::mem;

use caliptra_api::{
    calc_checksum,
    mailbox::{
        ExternalMailboxCmdReq, MailboxReqHeader, MailboxRespHeader, Request,
        SUBSYSTEM_MAILBOX_SIZE_LIMIT,
    },
    CaliptraApiError, SocManager,
};
use caliptra_mcu_registers_generated::{mbox, soc};
use caliptra_ureg::RealMmioMut;
use zerocopy::{transmute, FromBytes, IntoBytes};

pub struct CaliptraSoC {
    _private: (), // ensure that this struct cannot be instantiated directly except through new
    soc_ifc_addr: *mut u32,
    #[cfg(hw_rev = "2.1")]
    soc_ifc_trng_addr: *mut u32,
    soc_mbox_addr: *mut u32,
}

impl SocManager for CaliptraSoC {
    // we override the methods that use these
    const SOC_MBOX_ADDR: u32 = 0;
    const SOC_IFC_ADDR: u32 = 0;
    #[cfg(hw_rev = "2.1")]
    const SOC_IFC_TRNG_ADDR: u32 = 0;

    /// Maximum number of wait cycles.
    const MAX_WAIT_CYCLES: u32 = 400_000;

    /// Type alias for mutable memory-mapped I/O.
    type TMmio<'a> = RealMmioMut<'a>;

    /// Returns a mutable reference to the memory-mapped I/O.
    fn mmio_mut(&mut self) -> Self::TMmio<'_> {
        caliptra_ureg::RealMmioMut::default()
    }

    /// Provides a delay function to be invoked when polling mailbox status.
    fn delay(&mut self) {
        core::hint::spin_loop();
    }

    /// A register block that can be used to manipulate the soc_ifc peripheral
    /// over the simulated SoC->Caliptra APB bus.
    fn soc_ifc(&mut self) -> caliptra_registers::soc_ifc::RegisterBlock<Self::TMmio<'_>> {
        unsafe {
            caliptra_registers::soc_ifc::RegisterBlock::new_with_mmio(
                self.soc_ifc_addr,
                self.mmio_mut(),
            )
        }
    }

    /// A register block that can be used to manipulate the soc_ifc peripheral TRNG registers
    /// over the simulated SoC->Caliptra APB bus.
    #[cfg(hw_rev = "2.1")]
    fn soc_ifc_trng(&mut self) -> caliptra_registers::soc_ifc_trng::RegisterBlock<Self::TMmio<'_>> {
        unsafe {
            caliptra_registers::soc_ifc_trng::RegisterBlock::new_with_mmio(
                self.soc_ifc_trng_addr,
                self.mmio_mut(),
            )
        }
    }

    /// A register block that can be used to manipulate the mbox peripheral
    /// over the simulated SoC->Caliptra APB bus.
    fn soc_mbox(&mut self) -> caliptra_registers::mbox::RegisterBlock<Self::TMmio<'_>> {
        unsafe {
            caliptra_registers::mbox::RegisterBlock::new_with_mmio(
                self.soc_mbox_addr,
                self.mmio_mut(),
            )
        }
    }
}

impl CaliptraSoC {
    pub fn new(
        soc_ifc_addr: Option<u32>,
        _soc_ifc_trng_addr: Option<u32>,
        soc_mbox_addr: Option<u32>,
    ) -> Self {
        CaliptraSoC {
            _private: (),
            soc_ifc_addr: soc_ifc_addr.unwrap_or(soc::SOC_IFC_REG_ADDR) as *mut u32,
            #[cfg(hw_rev = "2.1")]
            soc_ifc_trng_addr: _soc_ifc_trng_addr.unwrap_or(soc::SOC_IFC_REG_ADDR) as *mut u32,
            soc_mbox_addr: soc_mbox_addr.unwrap_or(mbox::MBOX_CSR_ADDR) as *mut u32,
        }
    }

    pub fn is_mailbox_busy(&mut self) -> bool {
        self.soc_mbox().status().read().status().cmd_busy()
    }

    /// Send a command to the mailbox but don't wait for the response
    pub fn start_mailbox_req(
        &mut self,
        cmd: u32,
        len_bytes: usize,
        buf: impl Iterator<Item = u32>,
    ) -> core::result::Result<(), CaliptraApiError> {
        if len_bytes > SUBSYSTEM_MAILBOX_SIZE_LIMIT {
            return Err(CaliptraApiError::BufferTooLargeForMailbox);
        }

        self.lock_mailbox()?;

        self.set_command(cmd, len_bytes)?;

        for word in buf {
            self.soc_mbox().datain().write(|_| word);
        }

        // Ask Caliptra to execute this command
        self.soc_mbox().execute().write(|w| w.execute(true));

        Ok(())
    }

    /// Send a command to the mailbox from a byte buffer. The bytes are written
    /// as native-endian dwords; a partial trailing chunk is zero-padded.
    pub fn start_mailbox_req_bytes(
        &mut self,
        cmd: u32,
        req: &[u8],
    ) -> core::result::Result<(), CaliptraApiError> {
        let len = req.len();
        let dword_count = len.div_ceil(4);
        self.start_mailbox_req(
            cmd,
            len,
            (0..dword_count).map(|i| {
                let offset = i * 4;
                let remaining = len - offset;
                let mut word_bytes = [0u8; 4];
                let valid = remaining.min(4);
                // Safety: offset and valid are bounded by len (the slice length),
                // so this is always in-bounds.  We use get() + copy_nonoverlapping
                // instead of direct indexing + copy_from_slice to avoid the
                // compiler emitting a panic path that pulls in panic_is_possible.
                if let Some(src) = req.get(offset..offset + valid) {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src.as_ptr(),
                            word_bytes.as_mut_ptr(),
                            src.len(),
                        );
                    }
                }
                u32::from_ne_bytes(word_bytes)
            }),
        )
    }

    pub fn execute_ext_mailbox_req(
        &mut self,
        cmd: u32,
        len_bytes: usize,
        staging_axi_addr: u64,
    ) -> core::result::Result<(), CaliptraApiError> {
        self.lock_mailbox()?;
        self.set_command(
            ExternalMailboxCmdReq::ID.into(),
            core::mem::size_of::<ExternalMailboxCmdReq>(),
        )?;

        let mut req = ExternalMailboxCmdReq {
            command_id: cmd,
            command_size: len_bytes as u32,
            axi_address_start_low: staging_axi_addr as u32,
            axi_address_start_high: (staging_axi_addr >> 32) as u32,
            ..Default::default()
        };
        let chksum = caliptra_api::calc_checksum(ExternalMailboxCmdReq::ID.into(), req.as_bytes());
        req.hdr.chksum = chksum;
        let words: [u32; core::mem::size_of::<ExternalMailboxCmdReq>() / 4] = transmute!(req);
        for word in words {
            self.write_data(word)?;
        }
        self.execute_command()
    }

    pub fn initiate_request(
        &mut self,
        cmd: u32,
        len_bytes: usize,
    ) -> core::result::Result<(), CaliptraApiError> {
        if len_bytes > SUBSYSTEM_MAILBOX_SIZE_LIMIT {
            return Err(CaliptraApiError::BufferTooLargeForMailbox);
        }

        self.lock_mailbox()?;

        self.set_command(cmd, len_bytes)?;

        Ok(())
    }

    pub fn lock_mailbox(&mut self) -> core::result::Result<(), CaliptraApiError> {
        // Read a 0 to get the lock
        if self.soc_mbox().lock().read().lock() {
            Err(CaliptraApiError::UnableToLockMailbox)
        } else {
            Ok(())
        }
    }

    pub fn set_command(
        &mut self,
        cmd: u32,
        payload_len_bytes: usize,
    ) -> core::result::Result<(), CaliptraApiError> {
        // Mailbox lock value should read 1 now
        // If not, the reads are likely being blocked by the PAUSER check or some other issue
        if !(self.soc_mbox().lock().read().lock()) {
            return Err(CaliptraApiError::UnableToLockMailbox);
        }

        self.soc_mbox().cmd().write(|_| cmd);

        self.soc_mbox().dlen().write(|_| payload_len_bytes as u32);
        Ok(())
    }

    pub fn write_data(&mut self, data: u32) -> core::result::Result<(), CaliptraApiError> {
        if !(self.soc_mbox().lock().read().lock()) {
            return Err(CaliptraApiError::UnableToLockMailbox);
        }
        self.soc_mbox().datain().write(|_| data);
        Ok(())
    }

    pub fn execute_command(&mut self) -> core::result::Result<(), CaliptraApiError> {
        if !(self.soc_mbox().lock().read().lock()) {
            return Err(CaliptraApiError::UnableToLockMailbox);
        }
        self.soc_mbox().execute().write(|w| w.execute(true));
        Ok(())
    }

    /// Aborts a mailbox request by clearing the execute bit, releasing the HW lock.
    pub fn abort_request(&mut self) {
        self.soc_mbox().execute().write(|w| w.execute(false));
    }

    /// Wait for the mailbox response status. Returns `Ok(Some(dlen))` if
    /// data is ready, `Ok(None)` if the command completed with no data,
    /// or an error on failure/timeout.
    fn wait_for_resp_status(&mut self) -> core::result::Result<Option<usize>, CaliptraApiError> {
        let mut timeout_cycles = Self::MAX_WAIT_CYCLES; // 100ms @400MHz
        while self.soc_mbox().status().read().status().cmd_busy() {
            self.delay();
            timeout_cycles -= 1;
            if timeout_cycles == 0 {
                return Err(CaliptraApiError::MailboxTimeout);
            }
        }
        let status = self.soc_mbox().status().read().status();
        if status.cmd_failure() {
            self.soc_mbox().execute().write(|w| w.execute(false));
            let soc_ifc = self.soc_ifc();
            return Err(CaliptraApiError::MailboxCmdFailed(
                if soc_ifc.cptra_fw_error_fatal().read() != 0 {
                    soc_ifc.cptra_fw_error_fatal().read()
                } else {
                    soc_ifc.cptra_fw_error_non_fatal().read()
                },
            ));
        }
        if status.cmd_complete() {
            self.soc_mbox().execute().write(|w| w.execute(false));
            return Ok(None);
        }
        if !status.data_ready() {
            return Err(CaliptraApiError::UnknownCommandStatus(status as u32));
        }
        Ok(Some(self.soc_mbox().dlen().read() as usize))
    }

    /// Finished a mailbox request, validating the checksum of the response.
    pub fn finish_mailbox_resp(
        &mut self,
        resp_min_size: usize,
        resp_size: usize,
    ) -> core::result::Result<Option<CaliptraMailboxResponse<'_>>, CaliptraApiError> {
        if resp_size < mem::size_of::<MailboxRespHeader>() {
            return Err(CaliptraApiError::MailboxRespTypeTooSmall);
        }
        if resp_min_size < mem::size_of::<MailboxRespHeader>() {
            return Err(CaliptraApiError::MailboxRespTypeTooSmall);
        }

        let dlen_bytes = match self.wait_for_resp_status()? {
            Some(dlen) => dlen,
            None => return Ok(None),
        };

        if dlen_bytes < resp_min_size || dlen_bytes > resp_size {
            self.abort_request();
            return Err(CaliptraApiError::MailboxUnexpectedResponseLen {
                expected_min: resp_min_size as u32,
                expected_max: resp_size as u32,
                actual: dlen_bytes as u32,
            });
        }

        let expected_checksum = self.soc_mbox().dataout().read();

        Ok(Some(CaliptraMailboxResponse {
            soc_mbox: self.soc_mbox(),
            idx: 0,
            dlen_bytes,
            checksum: 0,
            expected_checksum,
        }))
    }

    /// Executes a mailbox request assembled from a mutable header and
    /// read-only `&[u32]` payload parts. The header's first word (the
    /// [`MailboxReqHeader`] checksum) is computed automatically. The payload
    /// parts are concatenated after the header in order.
    ///
    /// This avoids copying large buffers (e.g. MLDSA keys/signatures) onto the
    /// stack — the caller can pass references to wherever the data already
    /// lives (SRAM, flash, etc.).  All slices are `&[u32]` because the MCI
    /// mailbox SRAM may not be byte-addressable.
    pub fn exec_mailbox_req_u32_parts(
        &mut self,
        cmd: u32,
        hdr: &mut [u32],
        data_parts: &[&[u32]],
        resp: &mut [u32],
    ) -> core::result::Result<(), CaliptraApiError> {
        if hdr.is_empty() {
            return Err(CaliptraApiError::MailboxReqTypeTooSmall);
        }

        // Compute total length in bytes.
        let mut total_words: usize = hdr.len();
        let mut pi = 0;
        while pi < data_parts.len() {
            total_words += data_parts[pi].len();
            pi += 1;
        }
        let total_bytes = total_words * 4;

        // Compute checksum: sum every byte of cmd and all payload bytes
        // (everything after the 4-byte MailboxReqHeader checksum field).
        // We sum by decomposing u32 words into their LE bytes.
        fn sum_word_bytes(word: u32) -> u32 {
            let b = word.to_le_bytes();
            (b[0] as u32)
                .wrapping_add(b[1] as u32)
                .wrapping_add(b[2] as u32)
                .wrapping_add(b[3] as u32)
        }
        let mut chksum = sum_word_bytes(cmd);
        // Header: skip word 0 (the checksum slot)
        let mut wi = 1;
        while wi < hdr.len() {
            chksum = chksum.wrapping_add(sum_word_bytes(hdr[wi]));
            wi += 1;
        }
        // Data parts: sum all words
        pi = 0;
        while pi < data_parts.len() {
            wi = 0;
            while wi < data_parts[pi].len() {
                chksum = chksum.wrapping_add(sum_word_bytes(data_parts[pi][wi]));
                wi += 1;
            }
            pi += 1;
        }
        let chksum = 0u32.wrapping_sub(chksum);

        // Write checksum into the header (first u32).
        hdr[0] = chksum;

        // Stream header + all data parts to the mailbox.
        let iter = hdr
            .iter()
            .copied()
            .chain(data_parts.iter().flat_map(|p| p.iter().copied()));
        self.start_mailbox_req(cmd, total_bytes, iter)?;
        let resp_len_bytes = resp.len() * 4;
        match self.finish_mailbox_resp(resp_len_bytes, resp_len_bytes) {
            Ok(Some(mut resp_iter)) => {
                for (i, r) in resp_iter.by_ref().enumerate() {
                    if i < resp.len() {
                        resp[i] = r;
                    }
                }
                resp_iter.verify_checksum()?;
                Ok(())
            }
            Err(err) => Err(err),
            _ => Err(CaliptraApiError::MailboxNoResponseData),
        }
    }

    /// Executes a mailbox request that is represented as a u32 slice and
    /// writing the response to a u32 slice.
    /// This is useful for code size to avoid unaligned and byte-level access,
    /// when possible.
    pub fn exec_mailbox_req_u32(
        &mut self,
        cmd: u32,
        req: &mut [u32],
        resp: &mut [u32],
    ) -> core::result::Result<(), CaliptraApiError> {
        if req.len() * 4 < core::mem::size_of::<MailboxReqHeader>() {
            return Err(CaliptraApiError::MailboxReqTypeTooSmall);
        }

        let (header_bytes, payload_bytes) = req
            .as_mut_bytes()
            .split_at_mut(core::mem::size_of::<MailboxReqHeader>());

        let header = MailboxReqHeader::mut_from_bytes(header_bytes as &mut [u8]).unwrap();
        header.chksum = calc_checksum(cmd, payload_bytes);

        self.start_mailbox_req(cmd, req.len() * 4, req.iter().copied())?;
        let resp_len_bytes = resp.len() * 4;
        match self.finish_mailbox_resp(resp_len_bytes, resp_len_bytes) {
            Ok(Some(mut resp_iter)) => {
                for (i, r) in resp_iter.by_ref().enumerate() {
                    if i < resp.len() {
                        resp[i] = r;
                    }
                }
                resp_iter.verify_checksum()?;
                Ok(())
            }
            Err(err) => Err(err),
            _ => Err(CaliptraApiError::MailboxNoResponseData),
        }
    }

    /// Read the full mailbox response into a byte buffer, verifying the checksum.
    ///
    /// Returns the number of bytes in the response, or 0 if the command completed
    /// with no response data (`cmd_complete` status).
    ///
    /// The response (including `MailboxRespHeader`) is written to `resp`.
    /// The caller should use `zerocopy::FromBytes::read_from_bytes` to parse the
    /// response into a typed struct.
    pub fn finish_mailbox_resp_bytes(
        &mut self,
        resp: &mut [u8],
    ) -> core::result::Result<usize, CaliptraApiError> {
        let dlen_bytes = match self.wait_for_resp_status()? {
            Some(dlen) => dlen,
            None => return Ok(0),
        };

        if dlen_bytes < mem::size_of::<MailboxRespHeader>() {
            self.abort_request();
            return Err(CaliptraApiError::MailboxUnexpectedResponseLen {
                expected_min: mem::size_of::<MailboxRespHeader>() as u32,
                expected_max: resp.len() as u32,
                actual: dlen_bytes as u32,
            });
        }
        if dlen_bytes > resp.len() {
            self.soc_mbox().execute().write(|w| w.execute(false));
            return Err(CaliptraApiError::MailboxRespTypeTooSmall);
        }

        // Read all dwords from the dataout FIFO into the response buffer.
        // Note: the `dlen_bytes <= resp.len()` check above guarantees all
        // get_mut calls below will succeed.
        let dword_count = dlen_bytes.div_ceil(4);
        for i in 0..dword_count {
            let word = self.soc_mbox().dataout().read();
            let offset = i * 4;
            let remaining = dlen_bytes - offset;
            let valid = remaining.min(4);
            let bytes = word.to_ne_bytes();
            let dst = resp.get_mut(offset..offset + valid).ok_or_else(|| {
                self.soc_mbox().execute().write(|w| w.execute(false));
                CaliptraApiError::MailboxRespTypeTooSmall
            })?;
            // Use copy_nonoverlapping to avoid copy_from_slice panic path.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.as_mut_ptr(), dst.len());
            }
        }

        // Verify the response checksum.
        // Layout: [chksum: u32] [fips_status: u32] [payload ...]
        // The checksum satisfies: chksum + sum_of_individual_bytes(rest) == 0
        {
            let chksum_bytes: [u8; 4] = match resp.get(..4) {
                Some(b) => [b[0], b[1], b[2], b[3]],
                None => {
                    self.soc_mbox().execute().write(|w| w.execute(false));
                    return Err(CaliptraApiError::MailboxRespTypeTooSmall);
                }
            };
            let expected_checksum = u32::from_ne_bytes(chksum_bytes);
            let mut data_sum = 0u32;
            if let Some(payload) = resp.get(4..dlen_bytes) {
                for &b in payload.iter() {
                    data_sum = data_sum.wrapping_add(b as u32);
                }
            }
            let computed = 0u32.wrapping_sub(data_sum);
            if computed != expected_checksum {
                self.soc_mbox().execute().write(|w| w.execute(false));
                return Err(CaliptraApiError::MailboxRespInvalidChecksum {
                    expected: expected_checksum,
                    actual: computed,
                });
            }
        }

        // Release the lock
        self.soc_mbox().execute().write(|w| w.execute(false));
        Ok(dlen_bytes)
    }

    /// Finish a command requiring an exact-sized data response, not a no-data completion.
    pub fn finish_mailbox_resp_bytes_exact(
        &mut self,
        resp: &mut [u8],
    ) -> core::result::Result<(), CaliptraApiError> {
        let actual = self.finish_mailbox_resp_bytes(resp)?;
        if actual == 0 || actual != resp.len() {
            return Err(CaliptraApiError::MailboxUnexpectedResponseLen {
                expected_min: resp.len() as u32,
                expected_max: resp.len() as u32,
                actual: actual as u32,
            });
        }
        Ok(())
    }

    /// Execute a complete mailbox request/response cycle using byte buffers.
    ///
    /// Fills in the checksum in the request header, sends the request, waits for
    /// the response, reads it into `resp`, and verifies the checksum.
    ///
    /// Returns the number of response bytes written to `resp`.
    pub fn exec_mailbox_req(
        &mut self,
        cmd: u32,
        req: &mut [u8],
        resp: &mut [u8],
    ) -> core::result::Result<usize, CaliptraApiError> {
        if req.len() < mem::size_of::<MailboxReqHeader>() {
            return Err(CaliptraApiError::MailboxReqTypeTooSmall);
        }

        // Fill in the checksum header.
        let hdr_size = mem::size_of::<MailboxReqHeader>();
        let payload = req.get(hdr_size..).unwrap_or(&[]);
        let chksum = calc_checksum(cmd, payload);
        if let Some(dst) = req.get_mut(..hdr_size) {
            let chksum_bytes = chksum.to_ne_bytes();
            if let Some(src) = chksum_bytes.get(..dst.len()) {
                dst.copy_from_slice(src);
            }
        }

        self.start_mailbox_req_bytes(cmd, req)?;
        self.finish_mailbox_resp_bytes(resp)
    }

    pub fn read_vendor_pk_hash(&mut self) -> [u32; 12] {
        self.soc_ifc().fuse_vendor_pk_hash().read()
    }
}

pub struct CaliptraMailboxResponse<'a> {
    soc_mbox: caliptra_registers::mbox::RegisterBlock<RealMmioMut<'a>>,
    idx: usize,
    dlen_bytes: usize,
    checksum: u32,
    expected_checksum: u32,
}

impl CaliptraMailboxResponse<'_> {
    pub fn verify_checksum(&self) -> Result<(), CaliptraApiError> {
        let checksum = 0u32.wrapping_sub(self.checksum);
        if checksum == self.expected_checksum {
            Ok(())
        } else {
            Err(CaliptraApiError::MailboxRespInvalidChecksum {
                expected: self.expected_checksum,
                actual: checksum,
            })
        }
    }

    pub fn len(&self) -> usize {
        self.dlen_bytes
    }

    pub fn is_empty(&self) -> bool {
        self.dlen_bytes == 0
    }
}

impl Iterator for CaliptraMailboxResponse<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<Self::Item> {
        if self.idx >= self.dlen_bytes.div_ceil(4) {
            None
        } else if self.idx == 0 {
            self.idx += 1;
            Some(self.expected_checksum)
        } else {
            self.idx += 1;
            let data = self.soc_mbox.dataout().read();

            // Calculate the remaining bytes to process
            let remaining_bytes = self.dlen_bytes.saturating_sub((self.idx - 1) * 4);

            // Mask invalid bytes if this is the last chunk and not a full 4 bytes
            let valid_data = if remaining_bytes < 4 {
                data & ((1 << (remaining_bytes * 8)) - 1) // Mask only the valid bytes
            } else {
                data
            };

            // Update the checksum with only the valid bytes
            for x in valid_data.to_le_bytes().iter().take(remaining_bytes) {
                self.checksum = self.checksum.wrapping_add(*x as u32);
            }

            Some(valid_data)
        }
    }
}

impl Drop for CaliptraMailboxResponse<'_> {
    fn drop(&mut self) {
        // Release the lock
        self.soc_mbox.execute().write(|w| w.execute(false));
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::boxed::Box;

    fn soc(registers: &mut [u32]) -> CaliptraSoC {
        CaliptraSoC {
            _private: (),
            soc_ifc_addr: core::ptr::null_mut(),
            #[cfg(hw_rev = "2.1")]
            soc_ifc_trng_addr: core::ptr::null_mut(),
            soc_mbox_addr: registers.as_mut_ptr(),
        }
    }

    fn prepare_response(soc: &mut CaliptraSoC, len: usize) {
        // Model a Core response using ordinary backing registers, not host mailbox access.
        soc.soc_mbox().dlen().write(|_| len as u32);
        soc.soc_mbox()
            .status()
            .write(|w| w.status(|s| s.data_ready()));
        soc.soc_mbox().execute().write(|w| w.execute(true));
    }

    #[test]
    fn response_length_bounds_release_rejected_transactions() {
        let mut registers = Box::new([0u32; 64]);
        let mut soc = soc(registers.as_mut_slice());
        let min = mem::size_of::<MailboxRespHeader>();
        let max = min + 8;

        for len in [0, min - 1, min, min + 1, max - 1, max, max + 1] {
            prepare_response(&mut soc, len);
            match soc.finish_mailbox_resp(min, max) {
                Err(CaliptraApiError::MailboxUnexpectedResponseLen {
                    expected_min,
                    expected_max,
                    actual,
                }) => {
                    assert!(len < min || len > max);
                    assert_eq!(expected_min as usize, min);
                    assert_eq!(expected_max as usize, max);
                    assert_eq!(actual as usize, len);
                }
                Ok(Some(mut response)) => {
                    assert!((min..=max).contains(&len));
                    assert_eq!(response.len(), len);
                    assert_eq!(response.by_ref().count(), len.div_ceil(4));
                    response.verify_checksum().unwrap();
                }
                _ => panic!("unexpected response result for length {len}"),
            }
            assert!(!soc.soc_mbox().execute().read().execute());

            prepare_response(&mut soc, min);
            {
                let mut response = soc.finish_mailbox_resp(min, max).unwrap().unwrap();
                assert_eq!(response.by_ref().count(), min.div_ceil(4));
                response.verify_checksum().unwrap();
            }
            assert!(!soc.soc_mbox().execute().read().execute());
        }
    }

    #[test]
    fn byte_responses_reject_every_subheader_length() {
        let mut registers = Box::new([0u32; 64]);
        let mut soc = soc(registers.as_mut_slice());
        let header_size = mem::size_of::<MailboxRespHeader>();
        for len in 0..header_size {
            let mut response = [0xa5; mem::size_of::<MailboxRespHeader>()];
            prepare_response(&mut soc, len);
            assert!(matches!(
                soc.finish_mailbox_resp_bytes(&mut response),
                Err(CaliptraApiError::MailboxUnexpectedResponseLen { actual, .. })
                    if actual as usize == len
            ));
            assert_eq!(response, [0xa5; mem::size_of::<MailboxRespHeader>()]);
            assert!(!soc.soc_mbox().execute().read().execute());

            prepare_response(&mut soc, header_size);
            soc.finish_mailbox_resp_bytes_exact(&mut response).unwrap();
            assert!(!soc.soc_mbox().execute().read().execute());
        }
    }

    #[test]
    fn byte_responses_verify_checksum_and_release_on_failure() {
        let mut registers = Box::new([0u32; 64]);
        let mut soc = soc(registers.as_mut_slice());
        let mut response = [0; mem::size_of::<MailboxRespHeader>()];
        // DATAOUT supplies an invalid checksum followed by nonzero header data.
        registers[0x14 / 4] = 1;
        prepare_response(&mut soc, response.len());
        assert!(matches!(
            soc.finish_mailbox_resp_bytes(&mut response),
            Err(CaliptraApiError::MailboxRespInvalidChecksum { .. })
        ));
        assert!(!soc.soc_mbox().execute().read().execute());

        registers[0x14 / 4] = 0;
        prepare_response(&mut soc, response.len());
        soc.finish_mailbox_resp_bytes_exact(&mut response).unwrap();
        assert!(!soc.soc_mbox().execute().read().execute());
    }

    #[test]
    fn fixed_responses_reject_truncated_fw_info() {
        let mut registers = Box::new([0u32; 64]);
        let mut soc = soc(registers.as_mut_slice());
        let size = mem::size_of::<caliptra_api::mailbox::FwInfoResp>();
        let mut response = [0; mem::size_of::<caliptra_api::mailbox::FwInfoResp>()];
        for len in [mem::size_of::<MailboxRespHeader>(), size - 1] {
            prepare_response(&mut soc, len);
            assert!(matches!(
                soc.finish_mailbox_resp_bytes_exact(&mut response),
                Err(CaliptraApiError::MailboxUnexpectedResponseLen { actual, .. })
                    if actual as usize == len
            ));
            assert!(!soc.soc_mbox().execute().read().execute());

            // FW_INFO's existing word-based path must also reject truncation.
            prepare_response(&mut soc, len);
            assert!(matches!(
                soc.finish_mailbox_resp(size, size),
                Err(CaliptraApiError::MailboxUnexpectedResponseLen { .. })
            ));
            assert!(!soc.soc_mbox().execute().read().execute());
        }
        prepare_response(&mut soc, size);
        soc.finish_mailbox_resp_bytes_exact(&mut response).unwrap();
        assert!(!soc.soc_mbox().execute().read().execute());
    }

    #[test]
    fn no_data_completion_is_rejected_only_when_data_is_required() {
        let mut registers = Box::new([0u32; 64]);
        let mut soc = soc(registers.as_mut_slice());
        let mut response = [0; mem::size_of::<MailboxRespHeader>()];
        soc.soc_mbox()
            .status()
            .write(|w| w.status(|s| s.cmd_complete()));
        soc.soc_mbox().execute().write(|w| w.execute(true));
        assert_eq!(soc.finish_mailbox_resp_bytes(&mut response).unwrap(), 0);
        assert!(!soc.soc_mbox().execute().read().execute());

        soc.soc_mbox().execute().write(|w| w.execute(true));
        assert!(matches!(
            soc.finish_mailbox_resp_bytes_exact(&mut response),
            Err(CaliptraApiError::MailboxUnexpectedResponseLen { actual: 0, .. })
        ));
        assert!(!soc.soc_mbox().execute().read().execute());

        soc.soc_mbox().execute().write(|w| w.execute(true));
        assert!(matches!(
            soc.finish_mailbox_resp_bytes_exact(&mut []),
            Err(CaliptraApiError::MailboxUnexpectedResponseLen { actual: 0, .. })
        ));
        assert!(!soc.soc_mbox().execute().read().execute());
    }
}
