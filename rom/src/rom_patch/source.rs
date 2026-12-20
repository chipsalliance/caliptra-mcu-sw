// Licensed under the Apache-2.0 license

//! Word readers for the reference platforms. A platform with locked memory
//! can implement `RomPatchSource` directly without either reader or a copy.

use caliptra_mcu_error::McuError;
use caliptra_mcu_registers_generated::otp_ctrl;
use caliptra_mcu_rom_patch::RomPatchWords;
use caliptra_mcu_romtime::StaticRef;
use tock_registers::interfaces::{Readable, Writeable};

pub struct SramPatchSource {
    base: *const u32,
    words: usize,
}

impl SramPatchSource {
    /// # Safety
    /// `base` must be word-aligned and readable for `words` words without address
    /// overflow. The ROM reads each word once before validation.
    #[inline(always)]
    pub const unsafe fn new(base: *const u32, words: usize) -> Self {
        Self { base, words }
    }
}

impl RomPatchWords for SramPatchSource {
    #[inline(always)]
    fn capacity_words(&self) -> usize {
        self.words
    }

    #[inline(always)]
    fn read_word(&mut self, word_index: usize) -> Result<u32, McuError> {
        if word_index >= self.words {
            return Err(McuError::ROM_PATCH_INVALID_SIZE);
        }
        // SAFETY: the constructor guarantees a readable, aligned range.
        Ok(unsafe { self.base.wrapping_add(word_index).read_volatile() })
    }
}

pub struct OtpPatchSource {
    registers: StaticRef<otp_ctrl::regs::OtpCtrl>,
    first_word: usize,
    words: usize,
    range_checked: bool,
}

impl OtpPatchSource {
    /// The integrator assigns this range and ensures it remains unchanged while
    /// loading, for example by locking the OTP partition after provisioning.
    /// The range must use 32-bit DAI granules. Reads that would touch a secret
    /// partition, digest or zeroization marker fail before any DAI command.
    #[inline(always)]
    pub const fn new(
        registers: StaticRef<otp_ctrl::regs::OtpCtrl>,
        first_word: usize,
        words: usize,
    ) -> Self {
        Self {
            registers,
            first_word,
            words,
            range_checked: false,
        }
    }

    #[link_section = ".text.nonpatchable"]
    #[inline(never)]
    fn validate_range(&self) -> Result<(), McuError> {
        let mut word_index = 0;
        while word_index < self.words {
            let address = self
                .first_word
                .checked_add(word_index)
                .and_then(|word| word.checked_mul(4))
                .filter(|&byte| byte <= otp_ctrl::bits::DirectAccessAddress::Address.mask as usize)
                .ok_or(McuError::ROM_PATCH_INVALID_SIZE)?;
            if caliptra_mcu_romtime::otp::is_64bit_granule(address) {
                return Err(McuError::ROM_PATCH_OTP_64BIT_GRANULE);
            }
            word_index += 1;
        }
        Ok(())
    }

    #[inline(always)]
    fn wait_for_idle(&self) -> Result<(), McuError> {
        for _ in 0..1_000_000 {
            let status = self.registers.otp_status.extract();
            if status.is_set(otp_ctrl::bits::OtpStatus::DaiIdle)
                && !status.is_set(otp_ctrl::bits::OtpStatus::CheckPending)
            {
                return Ok(());
            }
        }
        Err(McuError::ROM_OTP_PENDING_TIMEOUT)
    }
}

impl RomPatchWords for OtpPatchSource {
    #[inline(always)]
    fn capacity_words(&self) -> usize {
        self.words
    }

    #[inline(always)]
    fn read_word(&mut self, word_index: usize) -> Result<u32, McuError> {
        if word_index >= self.words {
            return Err(McuError::ROM_PATCH_INVALID_SIZE);
        }
        if !self.range_checked {
            self.validate_range()?;
            self.range_checked = true;
        }
        let address = self
            .first_word
            .checked_add(word_index)
            .and_then(|word| word.checked_mul(4))
            .filter(|&byte| byte <= otp_ctrl::bits::DirectAccessAddress::Address.mask as usize)
            .ok_or(McuError::ROM_PATCH_INVALID_SIZE)?;
        // Early patch loading cannot call the ordinary, patchable OTP driver.
        self.wait_for_idle()?;
        self.registers
            .direct_access_address
            .write(otp_ctrl::bits::DirectAccessAddress::Address.val(address as u32));
        self.registers
            .direct_access_cmd
            .write(otp_ctrl::bits::DirectAccessCmd::Rd::SET);
        self.wait_for_idle()?;
        // All bits below DAI_IDLE (30) and CHECK_PENDING (31) report errors.
        if self.registers.otp_status.get() & ((1 << 30) - 1) != 0 {
            return Err(McuError::ROM_OTP_READ_ERROR);
        }
        Ok(self.registers.dai_rdata_rf_direct_access_rdata_0.get())
    }
}
