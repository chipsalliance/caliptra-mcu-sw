// Licensed under the Apache-2.0 license

//! Persistent SRAM Store capsule: provides bounds-checked byte-range access to a
//! reserved SRAM subregion (`_sstorage.._estorage`) preserved across hitless
//! firmware updates.
//!
//! The capsule takes exclusive ownership of a `&'static mut [u8]` slice and
//! exposes synchronous `SIZE`, `READ`, `WRITE`, and `CLEAR` commands. It does
//! not interpret the stored bytes; record layout and cryptographic integrity
//! validation belong to userspace.
//!
//! ## Default SPDM driver number
//!
//! `0x8000_0022`
//!
//! ## Commands
//!
//! | # | Name  | Arg0   | Arg1 | Allow         |
//! |---|-------|--------|------|---------------|
//! | 0 | SIZE  | 0      | 0    | —             |
//! | 1 | READ  | offset | len  | RW 0 (output) |
//! | 2 | WRITE | offset | len  | RO 0 (input)  |
//! | 3 | CLEAR | offset | len  | —             |

use core::cell::RefCell;
use kernel::grant::{AllowRoCount, AllowRwCount, Grant, UpcallCount};
use kernel::processbuffer::{ReadableProcessBuffer, WriteableProcessBuffer};
use kernel::syscall::{CommandReturn, SyscallDriver};
use kernel::{ErrorCode, ProcessId};

/// Driver number for the SPDM Persistent SRAM Store instance.
pub const SPDM_STATE_STORE_DRIVER_NUM: usize = 0x8000_0022;
/// Default driver number alias matching sibling storage capsules.
pub const DRIVER_NUM: usize = SPDM_STATE_STORE_DRIVER_NUM;

mod ro_allow {
    pub const INPUT: usize = 0;
    pub const COUNT: u8 = 1;
}

mod rw_allow {
    pub const OUTPUT: usize = 0;
    pub const COUNT: u8 = 1;
}

mod cmd {
    pub const SIZE: usize = 0;
    pub const READ: usize = 1;
    pub const WRITE: usize = 2;
    pub const CLEAR: usize = 3;
}

#[derive(Default)]
pub struct App {}

pub struct PersistentSramStore {
    driver_num: usize,
    mem: RefCell<&'static mut [u8]>,
    apps: Grant<
        App,
        UpcallCount<0>,
        AllowRoCount<{ ro_allow::COUNT }>,
        AllowRwCount<{ rw_allow::COUNT }>,
    >,
}

impl PersistentSramStore {
    pub fn new(
        driver_num: usize,
        mem: &'static mut [u8],
        grant: Grant<
            App,
            UpcallCount<0>,
            AllowRoCount<{ ro_allow::COUNT }>,
            AllowRwCount<{ rw_allow::COUNT }>,
        >,
    ) -> Self {
        Self {
            driver_num,
            mem: RefCell::new(mem),
            apps: grant,
        }
    }

    pub fn get_driver_num(&self) -> usize {
        self.driver_num
    }

    fn validated_range(
        mem_len: usize,
        offset: usize,
        len: usize,
    ) -> Result<core::ops::Range<usize>, ErrorCode> {
        let end = offset.checked_add(len).ok_or(ErrorCode::SIZE)?;
        if end > mem_len {
            return Err(ErrorCode::SIZE);
        }
        Ok(offset..end)
    }

    fn clear_range(mem: &mut [u8], offset: usize, len: usize) -> Result<(), ErrorCode> {
        if offset > mem.len() {
            return Err(ErrorCode::SIZE);
        }
        let end = if len == 0 {
            mem.len()
        } else {
            offset.checked_add(len).ok_or(ErrorCode::SIZE)?
        };
        let region = mem.get_mut(offset..end).ok_or(ErrorCode::SIZE)?;
        region.fill(0);
        Ok(())
    }

    fn do_read(
        &self,
        offset: usize,
        len: usize,
        slice: &kernel::processbuffer::WriteableProcessSlice,
    ) -> Result<(), ErrorCode> {
        let dst = slice.get(0..len).ok_or(ErrorCode::SIZE)?;
        let mem = self.mem.borrow();
        let range = Self::validated_range(mem.len(), offset, len)?;
        let src = mem.get(range).ok_or(ErrorCode::SIZE)?;
        dst.copy_from_slice(src);
        Ok(())
    }

    fn do_write(
        &self,
        offset: usize,
        len: usize,
        slice: &kernel::processbuffer::ReadableProcessSlice,
    ) -> Result<(), ErrorCode> {
        let src = slice.get(0..len).ok_or(ErrorCode::SIZE)?;
        let mut mem = self.mem.borrow_mut();
        let range = Self::validated_range(mem.len(), offset, len)?;
        let dst = mem.get_mut(range).ok_or(ErrorCode::SIZE)?;
        src.copy_to_slice(dst);
        Ok(())
    }

    fn do_clear(&self, offset: usize, len: usize) -> Result<(), ErrorCode> {
        let mut mem = self.mem.borrow_mut();
        Self::clear_range(&mut mem, offset, len)
    }
}

impl SyscallDriver for PersistentSramStore {
    fn command(
        &self,
        command_num: usize,
        arg0: usize,
        arg1: usize,
        processid: ProcessId,
    ) -> CommandReturn {
        match command_num {
            cmd::SIZE => {
                if arg0 != 0 || arg1 != 0 {
                    return CommandReturn::failure(ErrorCode::INVAL);
                }
                match self
                    .apps
                    .enter(processid, |_, _| self.mem.borrow().len() as u32)
                {
                    Ok(size) => CommandReturn::success_u32(size),
                    Err(_) => CommandReturn::failure(ErrorCode::FAIL),
                }
            }

            cmd::READ => {
                let res = self.apps.enter(processid, |_, kernel_data| {
                    kernel_data
                        .get_readwrite_processbuffer(rw_allow::OUTPUT)
                        .map_err(|_| ErrorCode::INVAL)
                        .and_then(|buf| {
                            buf.mut_enter(|slice| self.do_read(arg0, arg1, slice))
                                .map_err(|_| ErrorCode::FAIL)?
                        })
                });
                match res {
                    Ok(Ok(())) => CommandReturn::success(),
                    Ok(Err(e)) => CommandReturn::failure(e),
                    Err(_) => CommandReturn::failure(ErrorCode::FAIL),
                }
            }

            cmd::WRITE => {
                let res = self.apps.enter(processid, |_, kernel_data| {
                    kernel_data
                        .get_readonly_processbuffer(ro_allow::INPUT)
                        .map_err(|_| ErrorCode::INVAL)
                        .and_then(|buf| {
                            buf.enter(|slice| self.do_write(arg0, arg1, slice))
                                .map_err(|_| ErrorCode::FAIL)?
                        })
                });
                match res {
                    Ok(Ok(())) => CommandReturn::success(),
                    Ok(Err(e)) => CommandReturn::failure(e),
                    Err(_) => CommandReturn::failure(ErrorCode::FAIL),
                }
            }

            cmd::CLEAR => match self.apps.enter(processid, |_, _| self.do_clear(arg0, arg1)) {
                Ok(Ok(())) => CommandReturn::success(),
                Ok(Err(e)) => CommandReturn::failure(e),
                Err(_) => CommandReturn::failure(ErrorCode::FAIL),
            },

            _ => CommandReturn::failure(ErrorCode::NOSUPPORT),
        }
    }

    fn allocate_grant(&self, processid: ProcessId) -> Result<(), kernel::process::Error> {
        self.apps.enter(processid, |_, _| {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validated_range_checks_bounds_and_overflow() {
        assert_eq!(PersistentSramStore::validated_range(16, 0, 16), Ok(0..16));
        assert_eq!(PersistentSramStore::validated_range(16, 16, 0), Ok(16..16));
        assert_eq!(
            PersistentSramStore::validated_range(16, 12, 5),
            Err(ErrorCode::SIZE)
        );
        assert_eq!(
            PersistentSramStore::validated_range(16, 17, 0),
            Err(ErrorCode::SIZE)
        );
        assert_eq!(
            PersistentSramStore::validated_range(16, usize::MAX, 1),
            Err(ErrorCode::SIZE)
        );
    }

    #[test]
    fn clear_range_zeroizes_subrange_or_remainder() {
        let mut mem = [0xa5u8; 8];
        PersistentSramStore::clear_range(&mut mem, 2, 3).unwrap();
        assert_eq!(mem, [0xa5, 0xa5, 0, 0, 0, 0xa5, 0xa5, 0xa5]);

        // len == 0 clears from offset to end of slice
        PersistentSramStore::clear_range(&mut mem, 5, 0).unwrap();
        assert_eq!(mem, [0xa5, 0xa5, 0, 0, 0, 0, 0, 0]);

        // Out-of-bounds clear fails without mutating
        assert_eq!(
            PersistentSramStore::clear_range(&mut mem, 6, 4),
            Err(ErrorCode::SIZE)
        );
        assert_eq!(
            PersistentSramStore::clear_range(&mut mem, 9, 0),
            Err(ErrorCode::SIZE)
        );
        assert_eq!(mem, [0xa5, 0xa5, 0, 0, 0, 0, 0, 0]);
    }
}
