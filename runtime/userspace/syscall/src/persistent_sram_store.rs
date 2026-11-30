// Licensed under the Apache-2.0 license

//! Userspace API for the generic Persistent SRAM Store capsule.
//!
//! ## Command contract
//!
//! | # | Name  | Arg0   | Arg1 | Allow         |
//! |---|-------|--------|------|---------------|
//! | 0 | SIZE  | 0      | 0    | —             |
//! | 1 | READ  | offset | len  | RW 0 (output) |
//! | 2 | WRITE | offset | len  | RO 0 (input)  |
//! | 3 | CLEAR | offset | len  | —             |

use caliptra_mcu_libtock_platform::{return_variant, syscall_class, ErrorCode, Syscalls};

use crate::DefaultSyscalls;

/// Driver number for the SPDM Persistent SRAM Store kernel capsule.
pub const SPDM_STATE_STORE_DRIVER_NUM: u32 = 0x8000_0022;

mod cmd {
    pub const SIZE: u32 = 0;
    pub const READ: u32 = 1;
    pub const WRITE: u32 = 2;
    pub const CLEAR: u32 = 3;
}

mod rw_allow {
    pub const OUTPUT: u32 = 0;
}

mod ro_allow {
    pub const INPUT: u32 = 0;
}

/// Synchronous userspace interface to a `PersistentSramStore` capsule instance.
pub struct PersistentSramStore<S: Syscalls = DefaultSyscalls> {
    _syscalls: core::marker::PhantomData<S>,
    driver_num: u32,
}

impl<S: Syscalls> PersistentSramStore<S> {
    pub const fn new(driver_num: u32) -> Self {
        Self {
            _syscalls: core::marker::PhantomData,
            driver_num,
        }
    }

    /// Return the byte length of the assigned SRAM slice.
    pub fn size(&self) -> Result<usize, ErrorCode> {
        let len = S::command(self.driver_num, cmd::SIZE, 0, 0).to_result::<u32, ErrorCode>()?;
        Ok(len as usize)
    }

    /// Read `buf.len()` bytes starting at `offset` from the persistent SRAM slice.
    pub fn read(&self, offset: usize, buf: &mut [u8]) -> Result<(), ErrorCode> {
        let off = u32::try_from(offset).map_err(|_| ErrorCode::Size)?;
        let len = u32::try_from(buf.len()).map_err(|_| ErrorCode::Size)?;
        allow_rw_command_unallow::<S>(self.driver_num, cmd::READ, off, len, buf)
    }

    /// Write `buf.len()` bytes starting at `offset` into the persistent SRAM slice.
    pub fn write(&self, offset: usize, buf: &[u8]) -> Result<(), ErrorCode> {
        let off = u32::try_from(offset).map_err(|_| ErrorCode::Size)?;
        let len = u32::try_from(buf.len()).map_err(|_| ErrorCode::Size)?;
        allow_ro_command_unallow::<S>(self.driver_num, cmd::WRITE, off, len, buf)
    }

    /// Zeroize `len` bytes starting at `offset` (`len == 0` clears from `offset`
    /// through the end of the slice).
    pub fn clear(&self, offset: usize, len: usize) -> Result<(), ErrorCode> {
        let off = u32::try_from(offset).map_err(|_| ErrorCode::Size)?;
        let len = u32::try_from(len).map_err(|_| ErrorCode::Size)?;
        S::command(self.driver_num, cmd::CLEAR, off, len).to_result()
    }
}

fn allow_rw_command_unallow<S: Syscalls>(
    driver_num: u32,
    cmd_num: u32,
    arg0: u32,
    arg1: u32,
    buf: &mut [u8],
) -> Result<(), ErrorCode> {
    let allow_result = unsafe {
        S::syscall4::<{ syscall_class::ALLOW_RW }>([
            driver_num.into(),
            rw_allow::OUTPUT.into(),
            buf.as_mut_ptr().into(),
            buf.len().into(),
        ])
    };
    let rv: return_variant::ReturnVariant = allow_result[0].as_u32().into();
    if rv == return_variant::FAILURE_2_U32 {
        return Err(allow_result[1]
            .as_u32()
            .try_into()
            .unwrap_or(ErrorCode::Fail));
    }
    let result = S::command(driver_num, cmd_num, arg0, arg1).to_result::<(), ErrorCode>();
    S::unallow_rw(driver_num, rw_allow::OUTPUT);
    result
}

fn allow_ro_command_unallow<S: Syscalls>(
    driver_num: u32,
    cmd_num: u32,
    arg0: u32,
    arg1: u32,
    buf: &[u8],
) -> Result<(), ErrorCode> {
    let allow_result = unsafe {
        S::syscall4::<{ syscall_class::ALLOW_RO }>([
            driver_num.into(),
            ro_allow::INPUT.into(),
            buf.as_ptr().into(),
            buf.len().into(),
        ])
    };
    let rv: return_variant::ReturnVariant = allow_result[0].as_u32().into();
    if rv == return_variant::FAILURE_2_U32 {
        return Err(allow_result[1]
            .as_u32()
            .try_into()
            .unwrap_or(ErrorCode::Fail));
    }
    let result = S::command(driver_num, cmd_num, arg0, arg1).to_result::<(), ErrorCode>();
    S::unallow_ro(driver_num, ro_allow::INPUT);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use caliptra_mcu_libtock_platform::CommandReturn;
    use caliptra_mcu_libtock_unittest::fake::{self, SyscallDriver};
    use caliptra_mcu_libtock_unittest::{command_return, DriverInfo, RoAllowBuffer, RwAllowBuffer};
    use core::cell::RefCell;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    struct FakePersistentSramDriver {
        mem: RefCell<Vec<u8>>,
        ro_buf: RefCell<RoAllowBuffer>,
        rw_buf: RefCell<RwAllowBuffer>,
    }

    impl FakePersistentSramDriver {
        fn new(size: usize) -> Self {
            Self {
                mem: RefCell::new(vec![0u8; size]),
                ro_buf: Default::default(),
                rw_buf: Default::default(),
            }
        }
    }

    impl SyscallDriver for FakePersistentSramDriver {
        fn info(&self) -> DriverInfo {
            DriverInfo::new(SPDM_STATE_STORE_DRIVER_NUM)
        }

        fn allow_readonly(
            &self,
            buffer_num: u32,
            buffer: RoAllowBuffer,
        ) -> Result<RoAllowBuffer, (RoAllowBuffer, ErrorCode)> {
            if buffer_num == ro_allow::INPUT {
                Ok(self.ro_buf.replace(buffer))
            } else {
                Err((buffer, ErrorCode::Invalid))
            }
        }

        fn allow_readwrite(
            &self,
            buffer_num: u32,
            buffer: RwAllowBuffer,
        ) -> Result<RwAllowBuffer, (RwAllowBuffer, ErrorCode)> {
            if buffer_num == rw_allow::OUTPUT {
                Ok(self.rw_buf.replace(buffer))
            } else {
                Err((buffer, ErrorCode::Invalid))
            }
        }

        fn command(&self, command_id: u32, arg0: u32, arg1: u32) -> CommandReturn {
            let offset = arg0 as usize;
            let len = arg1 as usize;
            match command_id {
                cmd::SIZE => command_return::success_u32(self.mem.borrow().len() as u32),
                cmd::READ => {
                    let mem = self.mem.borrow();
                    let mut rw = self.rw_buf.borrow_mut();
                    let Some(end) = offset.checked_add(len) else {
                        return command_return::failure(ErrorCode::Size);
                    };
                    if end > mem.len() || rw.len() < len {
                        return command_return::failure(ErrorCode::Size);
                    }
                    rw[..len].copy_from_slice(&mem[offset..end]);
                    command_return::success()
                }
                cmd::WRITE => {
                    let mut mem = self.mem.borrow_mut();
                    let ro = self.ro_buf.borrow();
                    let Some(end) = offset.checked_add(len) else {
                        return command_return::failure(ErrorCode::Size);
                    };
                    if end > mem.len() || ro.len() < len {
                        return command_return::failure(ErrorCode::Size);
                    }
                    mem[offset..end].copy_from_slice(&ro[..len]);
                    command_return::success()
                }
                cmd::CLEAR => {
                    let mut mem = self.mem.borrow_mut();
                    if offset > mem.len() {
                        return command_return::failure(ErrorCode::Size);
                    }
                    let end = if len == 0 {
                        mem.len()
                    } else {
                        let Some(e) = offset.checked_add(len) else {
                            return command_return::failure(ErrorCode::Size);
                        };
                        e
                    };
                    if end > mem.len() {
                        return command_return::failure(ErrorCode::Size);
                    }
                    mem[offset..end].fill(0);
                    command_return::success()
                }
                _ => command_return::failure(ErrorCode::NoSupport),
            }
        }
    }

    #[test]
    fn persistent_sram_store_roundtrip_and_bounds() {
        let kernel = fake::Kernel::new();
        let driver = Rc::new(FakePersistentSramDriver::new(64));
        kernel.add_driver(&driver);

        let store = PersistentSramStore::<crate::DefaultSyscalls>::new(SPDM_STATE_STORE_DRIVER_NUM);
        assert_eq!(store.size(), Ok(64));

        let payload = [0x11, 0x22, 0x33, 0x44];
        store.write(8, &payload).unwrap();

        let mut out = [0u8; 4];
        store.read(8, &mut out).unwrap();
        assert_eq!(out, payload);

        // Out-of-bounds read and write fail with ErrorCode::Size
        assert_eq!(store.read(62, &mut out), Err(ErrorCode::Size));
        assert_eq!(store.write(62, &payload), Err(ErrorCode::Size));

        // Clear subrange and verify
        store.clear(9, 2).unwrap();
        store.read(8, &mut out).unwrap();
        assert_eq!(out, [0x11, 0x00, 0x00, 0x44]);

        // Clear to end (len == 0)
        store.clear(8, 0).unwrap();
        store.read(8, &mut out).unwrap();
        assert_eq!(out, [0u8; 4]);
    }
}
