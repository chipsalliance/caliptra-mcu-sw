// Licensed under the Apache-2.0 license

//! Reference storage adapters. The platform selects the storage and its bounds.

use super::RomPatchSource;
use caliptra_mcu_error::McuError;
use caliptra_mcu_registers_generated::otp_ctrl;
use caliptra_mcu_romtime::StaticRef;
use tock_registers::interfaces::{Readable, Writeable};

pub struct SramPatchSource {
    base: *const u32,
    words: usize,
}

impl SramPatchSource {
    /// # Safety
    /// `base` must be word-aligned and readable for `words` words without address
    /// overflow. The integrator must keep the bytes stable through loading.
    #[inline(always)]
    pub const unsafe fn new(base: *const u32, words: usize) -> Self {
        Self { base, words }
    }
}

impl RomPatchSource for SramPatchSource {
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
        Ok(unsafe { self.base.add(word_index).read_volatile() })
    }
}

pub struct OtpPatchSource {
    registers: StaticRef<otp_ctrl::regs::OtpCtrl>,
    first_word: usize,
    words: usize,
}

impl OtpPatchSource {
    /// The integrator assigns this range and ensures it remains unchanged while
    /// loading, for example by locking the OTP partition after provisioning.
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
        }
    }

    #[inline(always)]
    fn wait_for_idle(&self) -> Result<(), McuError> {
        for _ in 0..1_000_000 {
            if self
                .registers
                .otp_status
                .is_set(otp_ctrl::bits::OtpStatus::DaiIdle)
            {
                return Ok(());
            }
        }
        Err(McuError::ROM_OTP_PENDING_TIMEOUT)
    }
}

impl RomPatchSource for OtpPatchSource {
    #[inline(always)]
    fn capacity_words(&self) -> usize {
        self.words
    }

    #[inline(always)]
    fn read_word(&mut self, word_index: usize) -> Result<u32, McuError> {
        if word_index >= self.words {
            return Err(McuError::ROM_PATCH_INVALID_SIZE);
        }
        let address = self
            .first_word
            .checked_add(word_index)
            .and_then(|word| word.checked_mul(4))
            .filter(|&byte| byte <= u32::MAX as usize)
            .ok_or(McuError::ROM_PATCH_INVALID_SIZE)?;
        // Early patch loading cannot call the ordinary, patchable OTP driver.
        self.wait_for_idle()?;
        self.registers.direct_access_address.set(address as u32);
        self.registers.direct_access_cmd.set(1);
        self.wait_for_idle()?;
        // All bits below DAI_IDLE (30) and CHECK_PENDING (31) report errors.
        if self.registers.otp_status.get() & ((1 << 30) - 1) != 0 {
            return Err(McuError::ROM_OTP_READ_ERROR);
        }
        Ok(self.registers.dai_rdata_rf_direct_access_rdata_0.get())
    }
}
