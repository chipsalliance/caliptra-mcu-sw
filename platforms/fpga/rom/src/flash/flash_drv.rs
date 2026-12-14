// Licensed under the Apache-2.0 license

// FPGA flash controller driver for MCU ROM.
// This is a simplified version of the emulator's flash driver, but contains
// only the parts that the FPGA model implements.

use caliptra_mcu_registers_generated::primary_flash_ctrl::{
    bits::{FlControl, OpStatus},
    regs::PrimaryFlashCtrl,
};
use caliptra_mcu_rom_common::flash::hil::{FlashDrvError, FlashStorage};
use caliptra_mcu_romtime::StaticRef;
use core::ops::{Index, IndexMut};
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};

/// FPGA wrapper primary flash controller address
pub const FPGA_PRIMARY_FLASH_CTRL_ADDR: u32 = 0xA401_2000;

/// FPGA wrapper secondary flash controller address
pub const FPGA_SECONDARY_FLASH_CTRL_ADDR: u32 = 0xA401_3000;

const FLASH_PAGE_BUFFER_OFFSET: u32 = 0x100;

pub enum FlashController {
    Primary,
    Secondary,
}

#[allow(dead_code)]
pub const PRIMARY_FLASH_CTRL_BASE: StaticRef<PrimaryFlashCtrl> =
    unsafe { StaticRef::new(FPGA_PRIMARY_FLASH_CTRL_ADDR as *const PrimaryFlashCtrl) };

#[allow(dead_code)]
pub const SECONDARY_FLASH_CTRL_BASE: StaticRef<PrimaryFlashCtrl> =
    unsafe { StaticRef::new(FPGA_SECONDARY_FLASH_CTRL_ADDR as *const PrimaryFlashCtrl) };

// FPGA uses a fixed page size of 256 bytes
const PAGE_SIZE: usize = 256;
const FLASH_MAX_PAGES: usize = 16 * 1024 * 1024 / PAGE_SIZE;

#[derive(Debug, PartialEq)]
#[allow(clippy::enum_variant_names)]
pub enum FlashOperation {
    ReadPage = 1,
    WritePage = 2,
    ErasePage = 3,
}

impl TryInto<FlashOperation> for u32 {
    type Error = ();

    fn try_into(self) -> Result<FlashOperation, Self::Error> {
        match self {
            1 => Ok(FlashOperation::ReadPage),
            2 => Ok(FlashOperation::WritePage),
            3 => Ok(FlashOperation::ErasePage),
            _ => Err(()),
        }
    }
}

#[derive(Debug)]
pub struct FpgaFlashPage(pub [u8; PAGE_SIZE]);

impl Default for FpgaFlashPage {
    fn default() -> Self {
        Self([0; PAGE_SIZE])
    }
}

impl Index<usize> for FpgaFlashPage {
    type Output = u8;

    fn index(&self, idx: usize) -> &u8 {
        &self.0[idx]
    }
}

impl IndexMut<usize> for FpgaFlashPage {
    fn index_mut(&mut self, idx: usize) -> &mut u8 {
        &mut self.0[idx]
    }
}

impl AsMut<[u8]> for FpgaFlashPage {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

pub struct FpgaFlashCtrl {
    registers: StaticRef<PrimaryFlashCtrl>,
    page_buffer_addr: usize,
}

impl FlashStorage for FpgaFlashCtrl {
    // Read arbitrary length of data from flash, starting at `offset`, into `buf`.
    // Returns Ok(()) on success, or Err(FlashDrvError) on failure.
    fn read(&self, buf: &mut [u8], offset: usize) -> Result<(), FlashDrvError> {
        let mut remaining = buf.len();
        let mut buf_offset = 0;
        let mut flash_offset = offset;
        let mut page_buf = FpgaFlashPage::default();

        while remaining > 0 {
            let page_number = flash_offset / PAGE_SIZE;
            let page_offset = flash_offset % PAGE_SIZE;
            let to_read = core::cmp::min(PAGE_SIZE - page_offset, remaining);

            let dest = buf
                .get_mut(buf_offset..buf_offset + to_read)
                .ok_or(FlashDrvError::INVAL)?;

            if page_offset == 0 && to_read == PAGE_SIZE {
                self.read_page_bytes(page_number, dest)?;
            } else {
                // Read the page into page_buf
                self.read_page(page_number, &mut page_buf)?;

                let src = page_buf
                    .0
                    .get(page_offset..page_offset + to_read)
                    .ok_or(FlashDrvError::INVAL)?;
                for (d, s) in dest.iter_mut().zip(src.iter()) {
                    *d = *s;
                }
            }

            remaining -= to_read;
            buf_offset += to_read;
            flash_offset += to_read;
        }

        Ok(())
    }

    // Write arbitrary length of data to flash, starting at `offset`, from `buf`.
    // Returns Ok(()) on success, or Err(FlashDrvError) on failure.
    fn write(&self, buf: &[u8], offset: usize) -> Result<(), FlashDrvError> {
        let mut remaining = buf.len();
        let mut buf_offset = 0;
        let mut flash_offset = offset;

        while remaining > 0 {
            let page_number = flash_offset / PAGE_SIZE;
            let page_offset = flash_offset % PAGE_SIZE;
            let to_write = core::cmp::min(PAGE_SIZE - page_offset, remaining);

            // Read the page first if not writing the whole page
            let mut page_buf = if to_write != PAGE_SIZE {
                let mut tmp = FpgaFlashPage::default();
                self.read_page(page_number, &mut tmp)?;
                tmp
            } else {
                FpgaFlashPage::default()
            };

            let dest = page_buf
                .0
                .get_mut(page_offset..page_offset + to_write)
                .ok_or(FlashDrvError::INVAL)?;
            let src = buf
                .get(buf_offset..buf_offset + to_write)
                .ok_or(FlashDrvError::INVAL)?;
            for (d, s) in dest.iter_mut().zip(src.iter()) {
                *d = *s;
            }

            self.write_page(page_number, &mut page_buf)?;

            remaining -= to_write;
            buf_offset += to_write;
            flash_offset += to_write;
        }

        Ok(())
    }

    // Erase arbitrary length of data in flash, starting at `offset`, for `len` bytes.
    // Returns Ok(()) on success, or Err(FlashDrvError) on failure.
    fn erase(&self, offset: usize, len: usize) -> Result<(), FlashDrvError> {
        if len == 0 {
            return Ok(());
        }
        let start_page = offset / PAGE_SIZE;
        let end_page = (offset + len - 1) / PAGE_SIZE;

        for page in start_page..=end_page {
            self.erase_page(page)?;
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        FLASH_MAX_PAGES * PAGE_SIZE
    }
}

#[allow(dead_code)]
impl FpgaFlashCtrl {
    pub fn initialize_flash_ctrl(controller: FlashController) -> FpgaFlashCtrl {
        let (registers, base_addr) = match controller {
            FlashController::Primary => (PRIMARY_FLASH_CTRL_BASE, FPGA_PRIMARY_FLASH_CTRL_ADDR),
            FlashController::Secondary => {
                (SECONDARY_FLASH_CTRL_BASE, FPGA_SECONDARY_FLASH_CTRL_ADDR)
            }
        };
        let ctrl = FpgaFlashCtrl {
            registers,
            page_buffer_addr: (base_addr + FLASH_PAGE_BUFFER_OFFSET) as usize,
        };
        ctrl.init();
        ctrl
    }

    /// Returns the total capacity of the flash in bytes.
    pub fn capacity(&self) -> usize {
        FLASH_MAX_PAGES * PAGE_SIZE
    }

    fn init(&self) {
        self.registers
            .op_status
            .modify(OpStatus::Err::CLEAR + OpStatus::Done::CLEAR);
    }

    fn read_page(&self, page_number: usize, buf: &mut FpgaFlashPage) -> Result<(), FlashDrvError> {
        self.read_page_bytes(page_number, &mut buf.0)
    }

    fn read_page_bytes(&self, page_number: usize, buf: &mut [u8]) -> Result<(), FlashDrvError> {
        // Check if the page number is valid
        if page_number >= FLASH_MAX_PAGES || buf.len() < PAGE_SIZE {
            return Err(FlashDrvError::INVAL);
        }

        // Program page_num, page_addr registers (page_size is fixed on FPGA)
        self.registers.page_num.set(page_number as u32);

        // Start the read operation
        self.registers
            .fl_control
            .write(FlControl::Op.val(FlashOperation::ReadPage as u32) + FlControl::Start::SET);

        // Polling for the operation to complete. This is a blocking call.
        self.poll_for_completion()?;

        // Copy data from SRAM buffer to the provided buffer using 32-bit word reads
        let sram_ptr = self.page_buffer_addr as *const u32;
        let dst_ptr = buf.as_mut_ptr() as *mut u32;
        // SAFETY: We have checked buf length.
        // The controller's page buffer is word aligned.
        // Flash MUST hold a PAGE_SIZE of data.
        unsafe {
            for i in 0..(PAGE_SIZE / 4) {
                let word = core::ptr::read_volatile(sram_ptr.add(i));
                core::ptr::write_unaligned(dst_ptr.add(i), word);
            }
        }

        Ok(())
    }

    fn write_page(&self, page_number: usize, buf: &mut FpgaFlashPage) -> Result<(), FlashDrvError> {
        // Check if the page number is valid
        if page_number >= FLASH_MAX_PAGES {
            return Err(FlashDrvError::INVAL);
        }

        // Clear the control register
        self.registers
            .fl_control
            .modify(FlControl::Op::CLEAR + FlControl::Start::CLEAR);

        let page_buf_addr = self.page_buffer_addr;

        // Copy data from the provided buffer to SRAM buffer
        let sram_ptr = page_buf_addr as *mut u8;
        unsafe {
            for i in 0..PAGE_SIZE {
                core::ptr::write_volatile(sram_ptr.add(i), buf.0[i]);
            }
        }

        // Program page_num, page_addr registers (page_size is fixed on FPGA)
        self.registers.page_num.set(page_number as u32);

        // Start the write operation
        self.registers
            .fl_control
            .modify(FlControl::Op.val(FlashOperation::WritePage as u32) + FlControl::Start::SET);

        // Polling for the operation to complete. This is a blocking call.
        self.poll_for_completion()
    }

    fn erase_page(&self, page_number: usize) -> Result<(), FlashDrvError> {
        if page_number >= FLASH_MAX_PAGES {
            return Err(FlashDrvError::INVAL);
        }

        // Clear the control register
        self.registers
            .fl_control
            .modify(FlControl::Op::CLEAR + FlControl::Start::CLEAR);

        // Program page_num register
        self.registers.page_num.set(page_number as u32);

        // Start the erase operation
        self.registers
            .fl_control
            .modify(FlControl::Op.val(FlashOperation::ErasePage as u32) + FlControl::Start::SET);

        // Polling for the operation to complete. This is a blocking call.
        self.poll_for_completion()
    }

    fn poll_for_completion(&self) -> Result<(), FlashDrvError> {
        while self.registers.op_status.read(OpStatus::Done) == 0 {}
        let status = self.registers.op_status.extract();
        self.registers
            .op_status
            .modify(OpStatus::Done::CLEAR + OpStatus::Err::CLEAR);
        if status.read(OpStatus::Err) != 0 {
            Err(FlashDrvError::FAIL)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller(pattern: u32) -> FpgaFlashCtrl {
        let registers = Box::leak(Box::new(
            [0u32; core::mem::size_of::<PrimaryFlashCtrl>() / 4],
        ));
        let buffer = Box::leak(Box::new([pattern; PAGE_SIZE / 4]));
        FpgaFlashCtrl {
            // Both aligned allocations remain valid for the duration of the test.
            registers: unsafe { StaticRef::new(registers.as_ptr().cast()) },
            page_buffer_addr: buffer.as_mut_ptr() as usize,
        }
    }

    fn complete_next_operation(ctrl: &FpgaFlashCtrl) {
        // Fake registers do not execute operations; make polling complete immediately.
        ctrl.registers.op_status.write(OpStatus::Done::SET);
    }

    fn buffer_bytes(ctrl: &FpgaFlashCtrl) -> [u8; PAGE_SIZE] {
        let mut bytes = [0; PAGE_SIZE];
        for (i, byte) in bytes.iter_mut().enumerate() {
            // The test owns a leaked, PAGE_SIZE-byte buffer for this controller.
            *byte =
                unsafe { core::ptr::read_volatile((ctrl.page_buffer_addr as *const u8).add(i)) };
        }
        bytes
    }

    #[test]
    fn failed_completion_is_acknowledged_before_next_success() {
        for error in 1..=7 {
            let ctrl = controller(0);
            ctrl.registers
                .op_status
                .write(OpStatus::Done::SET + OpStatus::Err.val(error));

            assert!(matches!(
                ctrl.poll_for_completion(),
                Err(FlashDrvError::FAIL)
            ));
            assert_eq!(ctrl.registers.op_status.read(OpStatus::Done), 0);
            assert_eq!(ctrl.registers.op_status.read(OpStatus::Err), 0);

            complete_next_operation(&ctrl);
            assert!(ctrl.poll_for_completion().is_ok());
            assert_eq!(ctrl.registers.op_status.read(OpStatus::Done), 0);
            assert_eq!(ctrl.registers.op_status.read(OpStatus::Err), 0);
        }
    }

    #[test]
    fn controller_page_reads_and_writes_use_separate_buffers() {
        let primary = controller(0x3535_3535);
        let secondary = controller(0xcaca_caca);
        let mut page = FpgaFlashPage::default();

        complete_next_operation(&primary);
        primary.read_page(2, &mut page).unwrap();
        assert_eq!(page.0, [0x35; PAGE_SIZE]);
        complete_next_operation(&secondary);
        secondary.read_page(3, &mut page).unwrap();
        assert_eq!(page.0, [0xca; PAGE_SIZE]);

        page.0 = core::array::from_fn(|i| i as u8);
        complete_next_operation(&secondary);
        secondary.write_page(3, &mut page).unwrap();
        assert_eq!(buffer_bytes(&secondary), page.0);
        assert_eq!(buffer_bytes(&primary), [0x35; PAGE_SIZE]);
        assert_eq!(primary.registers.page_num.get(), 2);

        let secondary_pattern = page.0;
        page.0 = core::array::from_fn(|i| !(i as u8));
        complete_next_operation(&primary);
        primary.write_page(2, &mut page).unwrap();
        assert_eq!(buffer_bytes(&primary), page.0);
        assert_eq!(buffer_bytes(&secondary), secondary_pattern);
        assert_eq!(secondary.registers.page_num.get(), 3);
    }
}
