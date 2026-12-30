// Licensed under the Apache-2.0 license

#![allow(dead_code)]

extern crate alloc;

use alloc::boxed::Box;
use arrayvec::ArrayVec;
use async_trait::async_trait;
use caliptra_api::mailbox::{EcdsaVerifyReq, MailboxReqHeader, MailboxRespHeader};
#[cfg(feature = "pcr-quote")]
use caliptra_mcu_attestation_evidence::pcr_quote::{encode_pcr_quote, PcrQuoteAlgorithm};
use caliptra_mcu_attestation_evidence::{encode_signed_ocp_eat, OcpEatAlgorithm};
use caliptra_mcu_common_commands::{
    AsymAlgo, CaliptraCmdResult, CaliptraCompletionCode, CertChainInfo, EvidenceFormat,
    GetLogResult, LogType, PkiEntitySlot, ProvisionIdevCertMode, ATTESTATION_NONCE_LEN,
    DEBUG_UNLOCK_CHALLENGE_SIZE, DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE,
};
use caliptra_mcu_libsyscall_caliptra::flash::SpiFlash;
use caliptra_mcu_libsyscall_caliptra::mailbox::{Mailbox, MailboxError, PayloadStream};
use caliptra_mcu_libsyscall_caliptra::otp::{Otp, RevokeVendorPubKeyType};
use caliptra_mcu_libsyscall_caliptra::{caliptra, otp, DefaultSyscalls};
use caliptra_mcu_libtock_platform::ErrorCode;
// The AK label lives with the cert store because that is what mints the leaf
// certificate; attestation evidence must be signed under the same label so the
// leaf cert in the device's chain is the one that verifies it.
use caliptra_mcu_cert_store::DPE_LEAF_LABEL;
use caliptra_mcu_mbox_common::authorization::{ecc_public_key_core_bytes, AuthorizationMetadata};
use caliptra_mcu_mbox_common::messages::{
    CommandId, DotDisablePayload, DotLockPayload, DotOverrideChallengePayload, DotOverridePayload,
    DotRotatePayload, DotStatus, DotUnlockPayload, HybridSignature, SvnTarget, AUTH_CMD_NONCE_LEN,
    DOT_BLOB_SIZE, DOT_KEY_HASH_SIZE, DOT_MLDSA_PUBLIC_KEY_SIZE,
};
use caliptra_mcu_registers_generated::fuses;
use core::cell::RefCell;
use embassy_sync::blocking_mutex::{raw::CriticalSectionRawMutex, Mutex as BlockingMutex};
use mcu_caliptra_api::{
    cm_hmac_sha512, derive_stable_key, fe_prog, fw_info, get_idev_csr_ecc384, hash_all,
    request_debug_unlock_challenge, rng_generate, sha_finish, sha_init, sha_update, HashAlgo,
    McuErrorCode, ScratchAlloc, StableKeyType, PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN_CMD,
    PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN_RSP_LEN, SHA_CONTEXT_SIZE,
};
#[cfg(feature = "attested-csr")]
use mcu_caliptra_api::{get_attested_csr_ecc384, get_attested_csr_mldsa87};
use portable_atomic::{AtomicBool, Ordering};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

const ALGO_ECC_P384: u32 = 0x0001;
const ALGO_MLDSA87: u32 = 0x0002;
const DOT_LABEL: &[u8; 23] = b"Caliptra DOT stable key";
const DOT_BLOB_VERSION: u32 = 1;
const DOT_UNLOCK_METHOD_CHALLENGE_RESPONSE: u8 = 1;
const DOT_BLOB_FIELDS_SIZE: usize = 104;
const DOT_HMAC_SIZE: usize = DOT_BLOB_SIZE - DOT_BLOB_FIELDS_SIZE;
const _: [(); 64] = [(); DOT_HMAC_SIZE];

#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout, PartialEq, Eq)]
struct RuntimeDotBlobFields {
    version: u32,
    cak: [u8; DOT_KEY_HASH_SIZE],
    lak_pub: [u8; DOT_KEY_HASH_SIZE],
    unlock_method: u8,
    reserved: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout, PartialEq, Eq)]
struct RuntimeDotBlob {
    fields: RuntimeDotBlobFields,
    hmac: [u8; DOT_HMAC_SIZE],
}

const _: [(); DOT_BLOB_FIELDS_SIZE] = [(); core::mem::size_of::<RuntimeDotBlobFields>()];
const _: [(); DOT_BLOB_SIZE] = [(); core::mem::size_of::<RuntimeDotBlob>()];

#[derive(Clone, Copy)]
struct UnlockContext {
    challenge: [u8; AUTH_CMD_NONCE_LEN],
    lak_hash: [u8; DOT_KEY_HASH_SIZE],
    fuse_count: u32,
}

#[derive(Clone, Copy)]
struct OverrideContext {
    challenge: [u8; AUTH_CMD_NONCE_LEN],
    recovery_hash: [u8; DOT_KEY_HASH_SIZE],
    fuse_count: u32,
}

// Each native challenge flow permits one outstanding context. Binding the
// accepted key hash and fuse count prevents a response from being replayed
// after another command changes the DOT epoch; reset discards both contexts.
static UNLOCK_CONTEXT: BlockingMutex<CriticalSectionRawMutex, RefCell<Option<UnlockContext>>> =
    BlockingMutex::new(RefCell::new(None));
static OVERRIDE_CONTEXT: BlockingMutex<CriticalSectionRawMutex, RefCell<Option<OverrideContext>>> =
    BlockingMutex::new(RefCell::new(None));

static DOT_TRANSACTION_BUSY: AtomicBool = AtomicBool::new(false);

/// Serializes blob and OTP operations across both transports.
///
/// Callers keep the returned guard in scope across every `await`; otherwise a
/// second command could observe a partially committed DOT transition.
struct DotTransactionGuard;

impl DotTransactionGuard {
    fn acquire() -> CaliptraCmdResult<Self> {
        DOT_TRANSACTION_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| CaliptraCompletionCode::ResourceUnavailable)
    }
}

impl Drop for DotTransactionGuard {
    fn drop(&mut self) {
        DOT_TRANSACTION_BUSY.store(false, Ordering::Release);
    }
}

struct SegmentedPayloadStream<'a, const N: usize> {
    segments: [&'a [u8]; N],
    segment: usize,
    offset: usize,
}

impl<'a, const N: usize> SegmentedPayloadStream<'a, N> {
    fn new(segments: [&'a [u8]; N]) -> Self {
        Self {
            segments,
            segment: 0,
            offset: 0,
        }
    }
    fn read_into(&mut self, buffer: &mut [u8]) -> usize {
        let mut written = 0;
        while written < buffer.len() && self.segment < N {
            let remaining = &self.segments[self.segment][self.offset..];
            let count = remaining.len().min(buffer.len() - written);
            buffer[written..written + count].copy_from_slice(&remaining[..count]);
            written += count;
            self.offset += count;

            if self.offset == self.segments[self.segment].len() {
                self.segment += 1;
                self.offset = 0;
            }
        }
        written
    }
}

#[async_trait(?Send)]
impl<const N: usize> PayloadStream for SegmentedPayloadStream<'_, N> {
    fn size(&self) -> usize {
        self.segments.iter().map(|segment| segment.len()).sum()
    }

    fn reset(&mut self) {
        self.segment = 0;
        self.offset = 0;
    }

    async fn read(&mut self, buffer: &mut [u8]) -> Result<usize, ErrorCode> {
        Ok(self.read_into(buffer))
    }
}

fn mailbox_checksum_segments<const N: usize>(command: u32, segments: [&[u8]; N]) -> u32 {
    let sum = command
        .to_le_bytes()
        .iter()
        .chain(segments.iter().flat_map(|segment| segment.iter()))
        .fold(0u32, |sum, byte| sum.wrapping_add(*byte as u32));
    0u32.wrapping_sub(sum)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::super::CaliptraCmdBackend;
    use super::*;
    use caliptra_api::mailbox::FwInfoResp;
    use caliptra_mcu_common_commands::CaliptraCmdHandler;
    use caliptra_mcu_libsyscall_caliptra::mailbox::MAILBOX_DRIVER_NUM;
    use caliptra_mcu_libtock_platform::{CommandReturn, Syscalls};
    use caliptra_mcu_libtock_unittest::{command_return, fake, DriverInfo};
    use caliptra_mcu_scratch_alloc::BitmapAllocator;
    use core::cell::Cell;
    use core::future::Future;
    use core::ptr::NonNull;
    use core::task::{Context, Waker};
    use std::rc::Rc;
    use std::vec::Vec;
    use zerocopy::FromZeros;

    static SVN_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn field_entropy_status_queries_live_core_metadata() {
        let _guard = SVN_TEST_LOCK.lock().unwrap();
        let kernel = crate::kernel();
        let mailbox = Rc::new(fake::FakeMailboxDriver::new());
        kernel.add_driver(&mailbox);

        #[repr(align(64))]
        struct Scratch([u8; 1024]);
        let mut scratch = Scratch([0; 1024]);
        // SAFETY: The aligned storage is exclusive to the pool and outlives every request.
        let pool = unsafe {
            BitmapAllocator::new(
                NonNull::new(scratch.0.as_mut_ptr()).unwrap(),
                scratch.0.len(),
            )
        };
        let query = |fe_status, response_len| {
            let mut response = FwInfoResp {
                fe_status,
                ..FwInfoResp::new_zeroed()
            };
            response.hdr.chksum =
                caliptra_api::calc_checksum(0, &response.as_bytes()[4..response_len]);
            mailbox.add_ready_response(
                caliptra_api::mailbox::CommandId::FW_INFO.into(),
                &response.as_bytes()[..response_len],
            );
            let result = fake::wait_for_future_ready(Box::pin(field_entropy_status(&pool)));
            DefaultSyscalls::unallow_ro(MAILBOX_DRIVER_NUM, 0);
            DefaultSyscalls::unallow_rw(MAILBOX_DRIVER_NUM, 0);
            result
        };

        let response_len = core::mem::size_of::<FwInfoResp>();
        for status in [0x00, 0x55, 0xe4, 0xff] {
            assert_eq!(
                query(status, response_len),
                Ok(status),
                "status {status:#x}"
            );
        }
        assert_eq!(
            query(0x55, core::mem::offset_of!(FwInfoResp, fe_status)),
            Err(CaliptraCompletionCode::OperationFailed)
        );
        assert_eq!(
            mailbox.get_last_command(),
            Some(caliptra_api::mailbox::CommandId::FW_INFO.into())
        );
        assert_eq!(pool.live_slots(), 0);
    }

    struct TestAlloc;

    impl ScratchAlloc for TestAlloc {
        type Buf<'a> = Vec<u8>;

        fn alloc(&self, len: usize) -> mcu_error::McuResult<Self::Buf<'_>> {
            Ok(std::vec![0; len])
        }
    }

    #[test]
    fn svn_transaction_blocks_typed_floor_writers_before_any_io() {
        let _test_guard = SVN_TEST_LOCK.lock().unwrap();
        for target in [
            SvnTarget::CaliptraRuntime,
            SvnTarget::SocManifest,
            SvnTarget::OwnerSocManifest,
        ] {
            let kernel = crate::kernel();
            let svn_guard = otp::SVN_UPDATE_LOCK.try_lock().unwrap();
            let mut writer = Box::pin(increase_min_svn(&TestAlloc, target, 1));
            let mut context = Context::from_waker(Waker::noop());
            assert!(writer.as_mut().poll(&mut context).is_pending());
            assert!(kernel.take_syscall_log().is_empty());
            drop(svn_guard);
            assert_eq!(
                fake::wait_for_future_ready(writer),
                Err(CaliptraCompletionCode::OperationFailed)
            );
            assert!(otp::SVN_UPDATE_LOCK.try_lock().is_ok());
        }
    }

    #[test]
    fn svn_transaction_blocks_the_raw_fuse_writer_before_any_io() {
        let _test_guard = SVN_TEST_LOCK.lock().unwrap();
        let kernel = crate::kernel();
        let backend = CaliptraCmdBackend;
        let svn_guard = otp::SVN_UPDATE_LOCK.try_lock().unwrap();
        let word_addr = (fuses::OTP_CPTRA_CORE_RUNTIME_SVN.byte_offset / 4) as u32;
        let mut writer = Box::pin(backend.fuse_write(word_addr, 0x1f, u32::MAX));
        let mut context = Context::from_waker(Waker::noop());
        assert!(writer.as_mut().poll(&mut context).is_pending());
        assert!(kernel.take_syscall_log().is_empty());
        drop(svn_guard);
        assert_eq!(
            fake::wait_for_future_ready(writer),
            Err(CaliptraCompletionCode::OperationFailed)
        );
        assert!(otp::SVN_UPDATE_LOCK.try_lock().is_ok());
    }

    #[derive(Default)]
    struct OwnerSvnOtp {
        words: Cell<[u32; 2]>,
        index: Cell<usize>,
        reads: Cell<usize>,
        writes: RefCell<Vec<(usize, u32)>>,
        fail_read: Cell<Option<usize>>,
        fail_write: Cell<Option<usize>>,
        readback_xor: Cell<u32>,
    }

    impl fake::SyscallDriver for OwnerSvnOtp {
        fn info(&self) -> DriverInfo {
            DriverInfo::new(otp::OTP_DRIVER_NUM)
        }

        fn command(&self, command: u32, arg0: u32, arg1: u32) -> CommandReturn {
            match command {
                otp::cmd::OTP_SET_REGISTER => {
                    assert_eq!(arg0, otp::reg::OWNER_SOC_MANIFEST_MIN_SVN);
                    assert!(arg1 < 2, "Access outside the Owner SoC Manifest counter");
                    self.index.set(arg1 as usize);
                    command_return::success()
                }
                otp::cmd::OTP_READ => {
                    assert_eq!(arg0, otp::reg::OWNER_SOC_MANIFEST_MIN_SVN);
                    assert_eq!(arg1 as usize, self.index.get());
                    let read = self.reads.get();
                    self.reads.set(read + 1);
                    if self.fail_read.get() == Some(read) {
                        return command_return::failure(ErrorCode::Fail);
                    }
                    let mut value = self.words.get()[self.index.get()];
                    if read >= 2 && self.index.get() == 0 {
                        value ^= self.readback_xor.get();
                    }
                    command_return::success_u32(value)
                }
                otp::cmd::OTP_WRITE => {
                    let index = self.index.get();
                    self.writes.borrow_mut().push((index, arg0));
                    if self.fail_write.get() == Some(index) {
                        return command_return::failure(ErrorCode::Fail);
                    }
                    let mut words = self.words.get();
                    assert_eq!(arg0 & words[index], words[index]);
                    words[index] = arg0;
                    self.words.set(words);
                    command_return::success()
                }
                _ => panic!("Unexpected OTP command {command}"),
            }
        }
    }

    #[test]
    fn owner_svn_runtime_word_updates() {
        let _test_guard = SVN_TEST_LOCK.lock().unwrap();
        let kernel = crate::kernel();
        let mailbox = Rc::new(fake::FakeMailboxDriver::new());
        let otp = Rc::new(OwnerSvnOtp::default());
        kernel.add_driver(&mailbox);
        kernel.add_driver(&otp);

        #[repr(align(64))]
        struct Scratch([u8; 1024]);
        let mut scratch = Scratch([0; 1024]);
        // SAFETY: The aligned storage is exclusive to the pool and outlives every request.
        let pool = unsafe {
            BitmapAllocator::new(
                NonNull::new(scratch.0.as_mut_ptr()).unwrap(),
                scratch.0.len(),
            )
        };
        let advance = |svn, accepted_svn| {
            let mut response = FwInfoResp {
                owner_auth_manifest_current_svn: accepted_svn,
                ..FwInfoResp::new_zeroed()
            };
            response.hdr.chksum = caliptra_api::calc_checksum(0, &response.as_bytes()[4..]);
            mailbox.add_ready_response(
                caliptra_api::mailbox::CommandId::FW_INFO.into(),
                response.as_bytes(),
            );
            otp.reads.set(0);
            let mut writer = Box::pin(increase_min_svn(&pool, SvnTarget::OwnerSocManifest, svn));
            let mut context = Context::from_waker(Waker::noop());
            assert!(writer.as_mut().poll(&mut context).is_pending());
            let guarded_while_waiting = otp::SVN_UPDATE_LOCK.try_lock().is_err();
            let result = fake::wait_for_future_ready(writer);
            // The fake mailbox retains its allowed buffers after completion.
            DefaultSyscalls::unallow_ro(MAILBOX_DRIVER_NUM, 0);
            DefaultSyscalls::unallow_rw(MAILBOX_DRIVER_NUM, 0);
            assert!(guarded_while_waiting);
            result
        };

        for svn in [0, 65, u32::MAX] {
            assert_eq!(
                fake::wait_for_future_ready(Box::pin(increase_min_svn(
                    &pool,
                    SvnTarget::OwnerSocManifest,
                    svn,
                ))),
                Err(CaliptraCompletionCode::InvalidParameter)
            );
        }
        assert_eq!(mailbox.get_last_command(), None);
        assert_eq!(advance(1, 0), Err(CaliptraCompletionCode::InvalidParameter));
        assert_eq!(advance(8, 7), Err(CaliptraCompletionCode::InvalidParameter));
        assert_eq!(otp.reads.get(), 0);
        assert!(otp.writes.borrow().is_empty());

        for svn in 1..=64 {
            assert_eq!(advance(svn, 64), Ok(()), "SVN {svn}");
            let words = otp.words.get();
            assert_eq!(words[0].count_ones() + words[1].count_ones(), svn);
            let writes = otp.writes.borrow().len();
            assert_eq!(advance(svn, 64), Ok(()));
            if svn > 1 {
                assert_eq!(
                    advance(svn - 1, 64),
                    Err(CaliptraCompletionCode::InvalidParameter)
                );
            }
            assert_eq!(otp.writes.borrow().len(), writes);
            assert_eq!(otp.words.get(), words);
        }
        assert_eq!(otp.words.get(), [u32::MAX; 2]);

        let partial = [0b1010, 1 << 31];
        otp.words.set(partial);
        assert_eq!(advance(7, 64), Ok(()));
        let words = otp.words.get();
        assert_eq!(words[0].count_ones() + words[1].count_ones(), 7);
        assert_eq!(words[0] & partial[0], partial[0]);
        assert_eq!(words[1] & partial[1], partial[1]);

        otp.words.set([0; 2]);
        otp.writes.borrow_mut().clear();
        otp.fail_write.set(Some(1));
        assert_eq!(
            advance(64, 64),
            Err(CaliptraCompletionCode::OperationFailed)
        );
        assert_eq!(otp.words.get(), [u32::MAX, 0]);
        assert_eq!(*otp.writes.borrow(), [(0, u32::MAX), (1, u32::MAX)]);
        otp.fail_write.set(None);
        otp.writes.borrow_mut().clear();
        assert_eq!(advance(64, 64), Ok(()));
        assert_eq!(otp.words.get(), [u32::MAX; 2]);
        assert_eq!(*otp.writes.borrow(), [(1, u32::MAX)]);

        otp.words.set([0; 2]);
        otp.fail_write.set(Some(0));
        assert_eq!(
            advance(33, 64),
            Err(CaliptraCompletionCode::OperationFailed)
        );
        assert_eq!(otp.words.get(), [0; 2]);
        otp.fail_write.set(None);

        for read in 0..4 {
            otp.words.set([0; 2]);
            otp.writes.borrow_mut().clear();
            otp.fail_read.set(Some(read));
            assert_eq!(
                advance(33, 64),
                Err(CaliptraCompletionCode::OperationFailed),
                "read {read}"
            );
            if read < 2 {
                assert!(otp.writes.borrow().is_empty());
                assert_eq!(otp.words.get(), [0; 2]);
            } else {
                assert_eq!(otp.words.get(), [u32::MAX, 1]);
            }
        }
        otp.fail_read.set(None);

        // The readback has the right bit count but not the intended bit pattern.
        otp.words.set([0; 2]);
        otp.readback_xor.set(0b11);
        assert_eq!(advance(1, 64), Err(CaliptraCompletionCode::OperationFailed));
        assert_eq!(otp.words.get(), [1, 0]);
        otp.readback_xor.set(0);
        assert_eq!(advance(1, 64), Ok(()));
        assert_eq!(pool.live_slots(), 0);
    }

    #[derive(Default)]
    struct SocManifestSvnOtp {
        words: Cell<[u32; 4]>,
        max_svn: Cell<u32>,
        register: Cell<u32>,
        index: Cell<usize>,
        accesses: Cell<usize>,
        writes: RefCell<Vec<(usize, u32)>>,
    }

    impl fake::SyscallDriver for SocManifestSvnOtp {
        fn info(&self) -> DriverInfo {
            DriverInfo::new(otp::OTP_DRIVER_NUM)
        }

        fn command(&self, command: u32, arg0: u32, arg1: u32) -> CommandReturn {
            self.accesses.set(self.accesses.get() + 1);
            match command {
                otp::cmd::OTP_SET_REGISTER => {
                    match arg0 {
                        otp::reg::SOC_MANIFEST_SVN => assert!(arg1 < 4),
                        otp::reg::SOC_MANIFEST_MAX_SVN => assert_eq!(arg1, 0),
                        _ => panic!("Unexpected OTP register {arg0}"),
                    }
                    self.register.set(arg0);
                    self.index.set(arg1 as usize);
                    command_return::success()
                }
                otp::cmd::OTP_READ => {
                    assert_eq!(arg0, self.register.get());
                    assert_eq!(arg1 as usize, self.index.get());
                    let value = match arg0 {
                        otp::reg::SOC_MANIFEST_SVN => self.words.get()[self.index.get()],
                        _ => self.max_svn.get(),
                    };
                    command_return::success_u32(value)
                }
                otp::cmd::OTP_WRITE => {
                    assert_eq!(self.register.get(), otp::reg::SOC_MANIFEST_SVN);
                    let index = self.index.get();
                    self.writes.borrow_mut().push((index, arg0));
                    let mut words = self.words.get();
                    assert_eq!(arg0 & words[index], words[index]);
                    words[index] = arg0;
                    self.words.set(words);
                    command_return::success()
                }
                _ => panic!("Unexpected OTP command {command}"),
            }
        }
    }

    #[test]
    fn soc_manifest_svn_floor_is_bounded_by_the_running_manifest_svn() {
        let _test_guard = SVN_TEST_LOCK.lock().unwrap();
        let kernel = crate::kernel();
        let mailbox = Rc::new(fake::FakeMailboxDriver::new());
        let otp = Rc::new(SocManifestSvnOtp::default());
        otp.max_svn.set(6);
        kernel.add_driver(&mailbox);
        kernel.add_driver(&otp);

        #[repr(align(64))]
        struct Scratch([u8; 1024]);
        let mut scratch = Scratch([0; 1024]);
        // SAFETY: The aligned storage is exclusive to the pool and outlives every request.
        let pool = unsafe {
            BitmapAllocator::new(
                NonNull::new(scratch.0.as_mut_ptr()).unwrap(),
                scratch.0.len(),
            )
        };
        let advance_with_response_len = |svn, running_svn, response_len| {
            let mut response = FwInfoResp {
                soc_manifest_current_svn: running_svn,
                ..FwInfoResp::new_zeroed()
            };
            response.hdr.chksum =
                caliptra_api::calc_checksum(0, &response.as_bytes()[4..response_len]);
            mailbox.add_ready_response(
                caliptra_api::mailbox::CommandId::FW_INFO.into(),
                &response.as_bytes()[..response_len],
            );
            let result = fake::wait_for_future_ready(Box::pin(increase_min_svn(
                &pool,
                SvnTarget::SocManifest,
                svn,
            )));
            DefaultSyscalls::unallow_ro(MAILBOX_DRIVER_NUM, 0);
            DefaultSyscalls::unallow_rw(MAILBOX_DRIVER_NUM, 0);
            result
        };
        let advance = |svn, running_svn| {
            advance_with_response_len(svn, running_svn, core::mem::size_of::<FwInfoResp>())
        };
        let floor = || {
            let words = otp.words.get();
            128 - u128::from_le_bytes(words.as_bytes().try_into().unwrap()).leading_zeros()
        };

        // A floor above the running SoC manifest SVN would brick the next cold
        // boot, so it is rejected before any OTP access.
        for (svn, running_svn) in [(5, 0), (1, 0), (5, 4), (6, 5)] {
            assert_eq!(
                advance(svn, running_svn),
                Err(CaliptraCompletionCode::InvalidParameter),
                "SVN {svn}, running SVN {running_svn}"
            );
        }
        assert_eq!(otp.accesses.get(), 0);

        // A truncated FW_INFO response cannot prove the running SVN.
        assert_eq!(
            advance_with_response_len(
                1,
                6,
                core::mem::offset_of!(FwInfoResp, soc_manifest_current_svn)
            ),
            Err(CaliptraCompletionCode::OperationFailed)
        );
        assert_eq!(otp.accesses.get(), 0);

        // Floors below or equal to the running SVN are accepted.
        assert_eq!(advance(3, 5), Ok(()));
        assert_eq!(floor(), 3);
        assert_eq!(advance(5, 5), Ok(()));
        assert_eq!(floor(), 5);

        // The existing bounds still apply: no decrease below the current floor
        // and no floor above `CPTRA_CORE_SOC_MANIFEST_MAX_SVN`.
        let writes = otp.writes.borrow().len();
        assert_eq!(advance(4, 6), Err(CaliptraCompletionCode::InvalidParameter));
        assert_eq!(advance(7, 7), Err(CaliptraCompletionCode::InvalidParameter));
        assert_eq!(otp.writes.borrow().len(), writes);
        assert_eq!(floor(), 5);

        assert_eq!(advance(6, 6), Ok(()));
        assert_eq!(floor(), 6);
        assert_eq!(otp.words.get(), [0b11_1111, 0, 0, 0]);

        for svn in [0, 129, u32::MAX] {
            assert_eq!(
                fake::wait_for_future_ready(Box::pin(increase_min_svn(
                    &pool,
                    SvnTarget::SocManifest,
                    svn,
                ))),
                Err(CaliptraCompletionCode::InvalidParameter)
            );
        }
        assert_eq!(floor(), 6);
        assert_eq!(pool.live_slots(), 0);
    }

    #[test]
    fn segmented_payload_preserves_wire_order_and_checksum() {
        let command = 0x4d4c_4453;
        let segments: [&[u8]; 4] = [&[1, 2, 3], &[], &[4, 5], &[6]];
        let mut stream = SegmentedPayloadStream::new(segments);
        let mut actual = Vec::new();
        let mut chunk = [0u8; 2];

        loop {
            let len = stream.read_into(&mut chunk);
            if len == 0 {
                break;
            }
            actual.extend_from_slice(&chunk[..len]);
        }

        assert_eq!(actual, [1, 2, 3, 4, 5, 6]);
        let mut request = Vec::from([0u8; 4]);
        request.extend_from_slice(&actual);
        assert_eq!(
            mailbox_checksum_segments(command, segments),
            caliptra_api::calc_checksum(command, &request)
        );
    }
}

pub async fn get_debug_log(log_type: u32, data: &mut [u8]) -> CaliptraCmdResult<GetLogResult> {
    LogType::try_from(log_type)?;
    super::debug_log::drain(data).await
}

pub async fn clear_debug_log(log_type: u32) -> CaliptraCmdResult<()> {
    LogType::try_from(log_type)?;
    super::debug_log::clear().await
}

pub async fn request_debug_unlock<A: ScratchAlloc>(
    alloc: &A,
    unlock_level: u8,
    out: &mut [u8],
) -> CaliptraCmdResult<usize> {
    let needed = DEBUG_UNLOCK_UNIQUE_DEVICE_ID_SIZE + DEBUG_UNLOCK_CHALLENGE_SIZE;
    if out.len() < needed {
        return Err(CaliptraCompletionCode::InsufficientResources);
    }

    request_debug_unlock_challenge(alloc, unlock_level, out)
        .await
        .map_err(map_mcu_err)
}

/// Relay a debug-unlock token to Caliptra.
///
/// The debug-unlock token is (potentially) delivered in streamed chunks, so
/// firmware cannot recompute a `MailboxReqHeader` checksum over data it never
/// fully buffers. The requester therefore supplies the checksum as part of a
/// complete Caliptra RT mailbox request, and both transports (MCU mailbox and
/// SPDM VDM) relay it as a pure pass-through — firmware never synthesizes a
/// header. This differs from other Caliptra commands, whose checksum the lite
/// API builds from in-firmware parameters.
pub async fn authorize_debug_unlock_token<A: ScratchAlloc>(
    _alloc: &A,
    token_request: &[u8],
) -> CaliptraCmdResult<()> {
    // 8-byte response header is a write-only throwaway, so use a stack buffer.
    // `_alloc` is kept for a uniform device-op signature but ignored at this size.
    let mut resp_buf = [0u8; PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN_RSP_LEN];

    Mailbox::<DefaultSyscalls>::new()
        .execute_with_payload_slice(
            PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN_CMD,
            None,
            token_request,
            &mut resp_buf,
        )
        .await
        .map_err(map_mailbox_error)?;
    Ok(())
}

#[cfg(feature = "attested-csr")]
pub async fn export_attested_csr(
    device_key_id: u32,
    algorithm: u32,
    nonce: &[u8; 32],
    out: &mut [u8],
) -> CaliptraCmdResult<usize> {
    let result = match algorithm {
        ALGO_ECC_P384 => get_attested_csr_ecc384(device_key_id, nonce, out).await,
        ALGO_MLDSA87 => get_attested_csr_mldsa87(device_key_id, nonce, out).await,
        _ => return Err(CaliptraCompletionCode::InvalidParameter),
    };
    result.map_err(map_mcu_err)
}

/// Generate signed attestation evidence for `GET_ATTESTATION`.
///
/// Unsupported `(format, algorithm)` pairs are rejected by the transports via
/// `CaliptraCmdHandler::attestation_evidence_len` before they reach here; the
/// arms below are the same set, so the two stay consistent.
///
/// Every entity signs with the same DPE leaf key; whether an entity can be
/// served follows the provisioning state of its `(entity, algorithm)`
/// certificate chain in the common certificate store.
pub async fn get_attestation<A: ScratchAlloc>(
    alloc: &A,
    format: EvidenceFormat,
    algorithm: AsymAlgo,
    entity: PkiEntitySlot,
    nonce: &[u8; ATTESTATION_NONCE_LEN],
    out: &mut [u8],
) -> CaliptraCmdResult<usize> {
    #[cfg(any(feature = "spdm", feature = "mcu-mbox-service"))]
    if !crate::cert_store::shared().is_provisioned(entity.into(), algorithm.into()) {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    #[cfg(not(any(feature = "spdm", feature = "mcu-mbox-service")))]
    if entity != PkiEntitySlot::Vendor {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    match (format, algorithm) {
        (EvidenceFormat::OcpEat, algo) => {
            let eat_algo = match algo {
                AsymAlgo::EccP384 => OcpEatAlgorithm::Esp384,
                AsymAlgo::Mldsa87 => OcpEatAlgorithm::Mldsa87,
            };
            encode_signed_ocp_eat(alloc, eat_algo, &DPE_LEAF_LABEL, entity as u8, nonce, out)
                .await
                .map_err(map_mcu_err)
        }
        #[cfg(feature = "pcr-quote")]
        (EvidenceFormat::PcrQuote, algo) => {
            let algo = match algo {
                AsymAlgo::EccP384 => PcrQuoteAlgorithm::Ecc384,
                AsymAlgo::Mldsa87 => PcrQuoteAlgorithm::Mldsa87,
            };
            encode_pcr_quote(alloc, algo, Some(nonce), out)
                .await
                .map_err(map_mcu_err)
        }
        _ => Err(CaliptraCompletionCode::UnsupportedOperation),
    }
}

pub async fn get_cert_chain_info<A: ScratchAlloc>(
    alloc: &A,
    entity: PkiEntitySlot,
    algorithm: AsymAlgo,
    info: &mut CertChainInfo,
) -> CaliptraCmdResult<()> {
    #[cfg(feature = "mcu-mbox-service")]
    {
        let store = crate::cert_store::mci_store();
        let role = entity.into();
        let algo = algorithm.into();
        if !store.cert_slot(role).is_provisioned(algo) {
            return Err(CaliptraCompletionCode::InvalidState);
        }
        store
            .cert_chain_info(alloc, role, algo, info)
            .await
            .map_err(map_cert_store_err)
    }
    #[cfg(not(feature = "mcu-mbox-service"))]
    {
        let _ = (alloc, entity, algorithm, info);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }
}

pub async fn get_cert_chain<A: ScratchAlloc>(
    alloc: &A,
    entity: PkiEntitySlot,
    algorithm: AsymAlgo,
    offset: u32,
    out: &mut [u8],
) -> CaliptraCmdResult<usize> {
    #[cfg(feature = "mcu-mbox-service")]
    {
        if out.is_empty() {
            return Err(CaliptraCompletionCode::InvalidParameter);
        }
        let store = crate::cert_store::mci_store();
        let role = entity.into();
        let algo = algorithm.into();
        if !store.cert_slot(role).is_provisioned(algo) {
            return Err(CaliptraCompletionCode::InvalidState);
        }
        let n = store
            .read_cert_chain(alloc, role, algo, offset as usize, out)
            .await
            .map_err(map_cert_store_err)?;
        if n == 0 {
            return Err(CaliptraCompletionCode::InvalidParameter);
        }
        Ok(n)
    }
    #[cfg(not(feature = "mcu-mbox-service"))]
    {
        let _ = (alloc, entity, algorithm, offset, out);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }
}

pub async fn set_cert_chain<A: ScratchAlloc>(
    alloc: &A,
    entity: PkiEntitySlot,
    algorithm: AsymAlgo,
    device_key_id: u32,
    offset: u32,
    total_size: u32,
    data: &[u8],
) -> CaliptraCmdResult<()> {
    #[cfg(all(feature = "mcu-mbox-service", feature = "cert-provisioning"))]
    {
        let key_pair_id =
            u8::try_from(device_key_id).map_err(|_| CaliptraCompletionCode::InvalidParameter)?;
        crate::cert_store::mci_store()
            .set_raw_endorsement_chain(
                alloc,
                entity.into(),
                algorithm.into(),
                key_pair_id,
                offset as usize,
                total_size as usize,
                data,
            )
            .await
            .map_err(map_cert_store_err)
    }
    #[cfg(not(all(feature = "mcu-mbox-service", feature = "cert-provisioning")))]
    {
        let _ = (
            alloc,
            entity,
            algorithm,
            device_key_id,
            offset,
            total_size,
            data,
        );
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }
}

pub async fn provision_idevid_cert<A: ScratchAlloc>(
    alloc: &A,
    algorithm: AsymAlgo,
    mode: ProvisionIdevCertMode,
    data: &[u8],
) -> CaliptraCmdResult<()> {
    #[cfg(all(feature = "cert-provisioning", not(feature = "vendor-certs-oob")))]
    {
        crate::cert_store::provision_idevid_cert(
            alloc,
            algorithm.into(),
            mode == ProvisionIdevCertMode::WriteOtp,
            data,
        )
        .await
    }
    #[cfg(not(all(feature = "cert-provisioning", not(feature = "vendor-certs-oob"))))]
    {
        let _ = (alloc, algorithm, mode, data);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }
}

pub async fn auth_set_cert_chain(
    entity: PkiEntitySlot,
    algorithm: AsymAlgo,
    total_size: u32,
    expected_sha384: &[u8; 48],
) -> CaliptraCmdResult<()> {
    #[cfg(all(
        feature = "cert-provisioning",
        any(feature = "spdm", feature = "mcu-mbox-service")
    ))]
    {
        crate::cert_store::shared()
            .arm_endorsement_write(
                entity.into(),
                algorithm.into(),
                total_size as usize,
                expected_sha384,
            )
            .map_err(map_cert_store_err)
    }
    #[cfg(not(all(
        feature = "cert-provisioning",
        any(feature = "spdm", feature = "mcu-mbox-service")
    )))]
    {
        let _ = (entity, algorithm, total_size, expected_sha384);
        Err(CaliptraCompletionCode::UnsupportedOperation)
    }
}

#[cfg(any(feature = "spdm", feature = "mcu-mbox-service"))]
fn map_cert_store_err(err: McuErrorCode) -> CaliptraCompletionCode {
    use caliptra_mcu_cert_store::errors as cert_errors;
    match err {
        cert_errors::PROVISIONING_DISABLED => CaliptraCompletionCode::UnsupportedOperation,
        cert_errors::UNAUTHORIZED => CaliptraCompletionCode::AccessDenied,
        cert_errors::KEY_MISMATCH
        | cert_errors::UNSUPPORTED_KEY
        | cert_errors::INVALID_ENDORSEMENT => CaliptraCompletionCode::InvalidParameter,
        cert_errors::STORAGE_BUSY => CaliptraCompletionCode::InvalidState,
        cert_errors::STORAGE_ERROR => CaliptraCompletionCode::OperationFailed,
        _ => map_mcu_err(err),
    }
}

pub async fn export_idevid_csr(algorithm: u32, out: &mut [u8]) -> CaliptraCmdResult<usize> {
    match algorithm {
        ALGO_ECC_P384 => get_idev_csr_ecc384(out)
            .await
            .map_err(map_mcu_err)?
            .ok_or(CaliptraCompletionCode::InvalidState),
        ALGO_MLDSA87 => Err(CaliptraCompletionCode::UnsupportedOperation),
        _ => Err(CaliptraCompletionCode::InvalidParameter),
    }
}

// Only the SPDM/VDM authorization path issues challenges from here; the mailbox
// path generates its own in `mcu-mbox-lib`. Gate to the caller's feature so the
// non-SPDM (mailbox-test) build does not see it as dead code.
#[cfg(feature = "spdm")]
pub async fn generate_auth_challenge<A: ScratchAlloc>(
    alloc: &A,
) -> CaliptraCmdResult<[u8; AUTH_CMD_NONCE_LEN]> {
    let mut challenge = [0u8; AUTH_CMD_NONCE_LEN];
    rng_generate(alloc, &mut challenge)
        .await
        .map_err(map_mcu_err)?;
    Ok(challenge)
}

/// Verify command signatures against the selected manifest's key digest.
///
/// Both legs cover cmd_id(BE) || payload || metadata || nonce. ECDSA verifies
/// SHA-384(pre-image); the 2.0 ML-DSA path verifies SHA-512(pre-image).
#[allow(clippy::too_many_arguments)]
pub async fn verify_authorized_signatures<A: ScratchAlloc>(
    alloc: &A,
    cmd_id: u32,
    payload: &[u8],
    metadata: &AuthorizationMetadata,
    challenge: &[u8; AUTH_CMD_NONCE_LEN],
    ecc_pub_x: &[u8; 48],
    ecc_pub_y: &[u8; 48],
    mldsa_pub: &[u8; 2592],
    sig: &HybridSignature,
) -> CaliptraCmdResult<()> {
    let authority = metadata
        .validate()
        .map_err(|_| CaliptraCompletionCode::AccessDenied)?;
    let expected =
        mcu_caliptra_api::core_image_info_from(authority.key_fw_id(), authority.manifest_source())
            .await
            .map_err(|_| CaliptraCompletionCode::AccessDenied)?;
    let pk_hash = dot_lak_hash(alloc, ecc_pub_x, ecc_pub_y, mldsa_pub).await?;
    if pk_hash != expected.digest {
        return Err(CaliptraCompletionCode::AccessDenied);
    }

    let mut pre_image =
        ArrayVec::<u8, { caliptra_mcu_common_commands::command::MAX_AUTHORIZED_MESSAGE_LEN }>::new(
        );
    pre_image
        .try_extend_from_slice(&cmd_id.to_be_bytes())
        .map_err(|_| CaliptraCompletionCode::InsufficientResources)?;
    pre_image
        .try_extend_from_slice(payload)
        .map_err(|_| CaliptraCompletionCode::InsufficientResources)?;
    pre_image
        .try_extend_from_slice(metadata.as_bytes())
        .map_err(|_| CaliptraCompletionCode::InsufficientResources)?;
    pre_image
        .try_extend_from_slice(challenge)
        .map_err(|_| CaliptraCompletionCode::InsufficientResources)?;

    let mut mldsa_digest = [0u8; 64];
    hash_all(
        alloc,
        HashAlgo::Sha512,
        pre_image.as_slice(),
        &mut mldsa_digest,
    )
    .await
    .map_err(|_| CaliptraCompletionCode::OperationFailed)?;

    verify_hybrid_message_parts(
        alloc,
        pre_image.as_slice(),
        &mldsa_digest,
        ecc_pub_x,
        ecc_pub_y,
        mldsa_pub,
        sig,
    )
    .await
}

async fn verify_hybrid_message_parts<A: ScratchAlloc>(
    alloc: &A,
    ecc_message: &[u8],
    mldsa_message: &[u8],
    ecc_pub_x: &[u8; 48],
    ecc_pub_y: &[u8; 48],
    mldsa_pub: &[u8; DOT_MLDSA_PUBLIC_KEY_SIZE],
    sig: &HybridSignature,
) -> CaliptraCmdResult<()> {
    let mut hash = [0u8; 48];
    hash_all(alloc, HashAlgo::Sha384, ecc_message, &mut hash)
        .await
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;

    let mut ecc_req = EcdsaVerifyReq {
        hdr: MailboxReqHeader::default(),
        pub_key_x: *ecc_pub_x,
        pub_key_y: *ecc_pub_y,
        signature_r: sig.ecc_sig_r,
        signature_s: sig.ecc_sig_s,
        hash,
    };

    let mut ecc_resp = MailboxRespHeader::default();

    let ecc_req_bytes = ecc_req.as_mut_bytes();
    let ecc_resp_bytes = ecc_resp.as_mut_bytes();

    let cmd_ecdsa_verify: u32 = caliptra_api::mailbox::CommandId::ECDSA384_SIGNATURE_VERIFY.into();

    mcu_caliptra_api::raw::raw_mailbox_execute(cmd_ecdsa_verify, ecc_req_bytes, ecc_resp_bytes)
        .await
        .map_err(|_| CaliptraCompletionCode::AccessDenied)?;

    let mut mldsa_resp = MailboxRespHeader::default();
    let mldsa_resp_bytes = mldsa_resp.as_mut_bytes();
    let cmd_mldsa_verify: u32 = caliptra_api::mailbox::CommandId::MLDSA87_SIGNATURE_VERIFY.into();
    let message_size = (mldsa_message.len() as u32).to_le_bytes();
    let segments = [
        mldsa_pub.as_slice(),
        sig.mldsa_sig.as_slice(),
        message_size.as_slice(),
        mldsa_message,
    ];
    let checksum = mailbox_checksum_segments(cmd_mldsa_verify, segments);
    let mut payload = SegmentedPayloadStream::new(segments);

    Mailbox::<DefaultSyscalls>::new()
        .execute_with_payload_stream(
            cmd_mldsa_verify,
            Some(&checksum.to_le_bytes()),
            &mut payload,
            mldsa_resp_bytes,
        )
        .await
        .map_err(|_| CaliptraCompletionCode::AccessDenied)?;

    Ok(())
}

async fn verify_hybrid_message<A: ScratchAlloc>(
    alloc: &A,
    message: &[u8],
    ecc_pub_x: &[u8; 48],
    ecc_pub_y: &[u8; 48],
    mldsa_pub: &[u8; DOT_MLDSA_PUBLIC_KEY_SIZE],
    sig: &HybridSignature,
) -> CaliptraCmdResult<()> {
    verify_hybrid_message_parts(
        alloc, message, message, ecc_pub_x, ecc_pub_y, mldsa_pub, sig,
    )
    .await
}

async fn dot_lak_hash<A: ScratchAlloc>(
    alloc: &A,
    ecc_pub_x: &[u8; 48],
    ecc_pub_y: &[u8; 48],
    mldsa_pub: &[u8; DOT_MLDSA_PUBLIC_KEY_SIZE],
) -> CaliptraCmdResult<[u8; DOT_KEY_HASH_SIZE]> {
    let ecc_key = ecc_public_key_core_bytes(ecc_pub_x, ecc_pub_y);
    let context = alloc
        .alloc(SHA_CONTEXT_SIZE)
        .map_err(|_| CaliptraCompletionCode::InsufficientResources)?;
    let mut state = sha_init(alloc, context, HashAlgo::Sha384, &ecc_key)
        .await
        .map_err(map_mcu_err)?;
    sha_update(alloc, &mut state, mldsa_pub)
        .await
        .map_err(map_mcu_err)?;
    let mut hash = [0u8; DOT_KEY_HASH_SIZE];
    sha_finish(alloc, &mut state, &mut hash)
        .await
        .map_err(map_mcu_err)?;
    Ok(hash)
}

fn read_dot_fuse_count() -> CaliptraCmdResult<u32> {
    let status = dot_status()?;
    if status.enabled == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    Ok(status.burned as u32)
}

pub fn dot_status() -> CaliptraCmdResult<DotStatus> {
    let otp = Otp::<DefaultSyscalls>::new();
    let initialized = otp
        .read_raw((fuses::DOT_INITIALIZED.byte_offset / 4) as u32, 0)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;

    let mut burned = 0u32;
    for index in 0..(fuses::DOT_FUSE_ARRAY.byte_size / 4) {
        burned += otp
            .read_raw((fuses::DOT_FUSE_ARRAY.byte_offset / 4) as u32, index as u32)
            .map_err(|_| CaliptraCompletionCode::OperationFailed)?
            .count_ones();
    }
    Ok(DotStatus {
        enabled: u8::from(initialized & 0x7 != 0),
        locked: (burned & 1) as u8,
        burned: u16::try_from(burned).map_err(|_| CaliptraCompletionCode::InvalidState)?,
    })
}

pub fn dot_enable() -> CaliptraCmdResult<()> {
    const DOT_INITIALIZED_MASK: u32 = 0x7;

    let _guard = DotTransactionGuard::acquire()?;
    let status = dot_status()?;
    if status.enabled != 0 || status.burned != 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }

    let otp = Otp::<DefaultSyscalls>::new();
    let word_addr = (fuses::DOT_INITIALIZED.byte_offset / 4) as u32;
    otp.write_raw(word_addr, DOT_INITIALIZED_MASK, DOT_INITIALIZED_MASK)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    let initialized = otp
        .read_raw(word_addr, 0)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    if initialized & DOT_INITIALIZED_MASK != DOT_INITIALIZED_MASK {
        return Err(CaliptraCompletionCode::OperationFailed);
    }
    Ok(())
}

pub async fn dot_recovery<A: ScratchAlloc>(
    alloc: &A,
    blob: &[u8; DOT_BLOB_SIZE],
) -> CaliptraCmdResult<()> {
    let _guard = DotTransactionGuard::acquire()?;
    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count & 1 == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    let blob = RuntimeDotBlob::read_from_bytes(blob)
        .map_err(|_| CaliptraCompletionCode::InvalidParameter)?;
    verify_dot_blob(alloc, current_fuse_count, &blob).await?;
    write_and_verify_dot_blob(&blob).await
}

fn read_recovery_pk_hash() -> CaliptraCmdResult<[u8; DOT_KEY_HASH_SIZE]> {
    let otp = Otp::<DefaultSyscalls>::new();
    let base = (fuses::VENDOR_RECOVERY_PK_HASH.byte_offset / 4) as u32;
    let mut hash = [0u8; DOT_KEY_HASH_SIZE];
    // Reconstruct the canonical digest bytes from the provisioned big-endian
    // dwords so comparison uses the same representation as dot_lak_hash().
    for (index, chunk) in hash.chunks_exact_mut(4).enumerate() {
        let word = otp
            .read_raw(base, index as u32)
            .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    if hash.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    Ok(hash)
}

pub async fn dot_override_challenge<A: ScratchAlloc>(
    alloc: &A,
    request: &DotOverrideChallengePayload,
) -> CaliptraCmdResult<[u8; AUTH_CMD_NONCE_LEN]> {
    let _guard = DotTransactionGuard::acquire()?;
    if OVERRIDE_CONTEXT.lock(|state| state.borrow().is_some()) {
        return Err(CaliptraCompletionCode::ResourceUnavailable);
    }
    let fuse_count = read_dot_fuse_count()?;
    if fuse_count & 1 == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    let recovery_hash = read_recovery_pk_hash()?;
    let supplied_hash = dot_lak_hash(
        alloc,
        &request.recovery_ecc_pub_x,
        &request.recovery_ecc_pub_y,
        &request.recovery_mldsa_pub,
    )
    .await?;
    if !constant_time_eq::constant_time_eq(&recovery_hash, &supplied_hash) {
        return Err(CaliptraCompletionCode::AccessDenied);
    }

    let mut challenge = [0u8; AUTH_CMD_NONCE_LEN];
    rng_generate(alloc, &mut challenge)
        .await
        .map_err(map_mcu_err)?;
    OVERRIDE_CONTEXT.lock(|state| {
        *state.borrow_mut() = Some(OverrideContext {
            challenge,
            recovery_hash,
            fuse_count,
        });
    });
    Ok(challenge)
}

pub async fn dot_override<A: ScratchAlloc>(
    alloc: &A,
    request: &DotOverridePayload,
) -> CaliptraCmdResult<()> {
    let _guard = DotTransactionGuard::acquire()?;
    let context = OVERRIDE_CONTEXT
        .lock(|state| *state.borrow())
        .ok_or(CaliptraCompletionCode::InvalidState)?;
    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count != context.fuse_count || current_fuse_count & 1 == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    let recovery_hash = read_recovery_pk_hash()?;
    if !constant_time_eq::constant_time_eq(&recovery_hash, &context.recovery_hash) {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    let supplied_hash = dot_lak_hash(
        alloc,
        &request.recovery_ecc_pub_x,
        &request.recovery_ecc_pub_y,
        &request.recovery_mldsa_pub,
    )
    .await?;
    if !constant_time_eq::constant_time_eq(&recovery_hash, &supplied_hash) {
        return Err(CaliptraCompletionCode::AccessDenied);
    }
    verify_hybrid_message(
        alloc,
        &context.challenge,
        &request.recovery_ecc_pub_x,
        &request.recovery_ecc_pub_y,
        &request.recovery_mldsa_pub,
        &request.signature,
    )
    .await?;

    burn_next_dot_fuse(current_fuse_count)?;
    let blob = seal_dot_blob(
        alloc,
        current_fuse_count + 1,
        [0; DOT_KEY_HASH_SIZE],
        [0; DOT_KEY_HASH_SIZE],
    )
    .await?;
    write_and_verify_dot_blob(&blob).await?;
    OVERRIDE_CONTEXT.lock(|state| *state.borrow_mut() = None);
    Ok(())
}

fn dot_derivation_info(derivation_value: u32) -> CaliptraCmdResult<[u8; 32]> {
    let derivation_value =
        u16::try_from(derivation_value).map_err(|_| CaliptraCompletionCode::InvalidState)?;
    let mut info = [0u8; 32];
    info[..DOT_LABEL.len()].copy_from_slice(DOT_LABEL);
    info[DOT_LABEL.len()..DOT_LABEL.len() + 2].copy_from_slice(&derivation_value.to_le_bytes());
    Ok(info)
}

/// Select the effective-key epoch for a persisted fuse state.
///
/// ODD states authenticate their current blob with `n`; EVEN states reserve
/// `n + 1` for the next blob. Keeping this rule here prevents transition
/// callers from confusing a raw fuse count with a derivation value.
fn dot_effective_key_derivation_value(fuse_count: u32) -> CaliptraCmdResult<u32> {
    if fuse_count & 1 == 0 {
        fuse_count
            .checked_add(1)
            .ok_or(CaliptraCompletionCode::InvalidState)
    } else {
        Ok(fuse_count)
    }
}

async fn seal_dot_blob<A: ScratchAlloc>(
    alloc: &A,
    fuse_count: u32,
    cak: [u8; DOT_KEY_HASH_SIZE],
    lak_hash: [u8; DOT_KEY_HASH_SIZE],
) -> CaliptraCmdResult<RuntimeDotBlob> {
    let derivation_value = dot_effective_key_derivation_value(fuse_count)?;
    let info = dot_derivation_info(derivation_value)?;
    let key = derive_stable_key(StableKeyType::IDevId, &info)
        .await
        .map_err(map_mcu_err)?;
    let fields = RuntimeDotBlobFields {
        version: DOT_BLOB_VERSION,
        cak,
        lak_pub: lak_hash,
        unlock_method: DOT_UNLOCK_METHOD_CHALLENGE_RESPONSE,
        reserved: [0; 3],
    };
    let mut hmac = [0u8; DOT_HMAC_SIZE];
    cm_hmac_sha512(alloc, &key, fields.as_bytes(), &mut hmac)
        .await
        .map_err(map_mcu_err)?;
    Ok(RuntimeDotBlob { fields, hmac })
}

async fn write_and_verify_dot_blob(blob: &RuntimeDotBlob) -> CaliptraCmdResult<()> {
    let flash = SpiFlash::<DefaultSyscalls>::new(caliptra_mcu_config::DOT_BLOB_STORE_DRIVER_NUM);
    flash
        .exists()
        .map_err(|_| CaliptraCompletionCode::UnsupportedOperation)?;
    if (flash
        .get_capacity()
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?
        .0 as usize)
        < DOT_BLOB_SIZE
    {
        return Err(CaliptraCompletionCode::InsufficientResources);
    }
    flash
        .write(0, DOT_BLOB_SIZE, blob.as_bytes())
        .await
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    let mut readback = [0u8; DOT_BLOB_SIZE];
    flash
        .read(0, DOT_BLOB_SIZE, &mut readback)
        .await
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    if !constant_time_eq::constant_time_eq(&readback, blob.as_bytes()) {
        return Err(CaliptraCompletionCode::OperationFailed);
    }
    Ok(())
}

pub fn provision_vendor_pk_hash(slot: u32, hash: &[u8; 48]) -> CaliptraCmdResult<()> {
    Otp::<DefaultSyscalls>::new()
        .provision_vendor_pk_hash(slot, hash)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)
}

pub fn provision_owner_pk_hash(hash: &[u8; 48]) -> CaliptraCmdResult<()> {
    Otp::<DefaultSyscalls>::new()
        .provision_owner_pk_hash(hash)
        .map_err(|error| match error {
            ErrorCode::Invalid => CaliptraCompletionCode::InvalidParameter,
            _ => CaliptraCompletionCode::OperationFailed,
        })
}

pub fn fuse_lock_partition(partition: u32) -> CaliptraCmdResult<()> {
    Otp::<DefaultSyscalls>::new()
        .lock_partition(partition)
        .map_err(|error| match error {
            ErrorCode::Invalid => CaliptraCompletionCode::InvalidParameter,
            _ => CaliptraCompletionCode::OperationFailed,
        })
}

pub async fn increase_min_svn<A: ScratchAlloc>(
    alloc: &A,
    target: SvnTarget,
    svn: u32,
) -> CaliptraCmdResult<()> {
    let is_owner_soc_manifest = target == SvnTarget::OwnerSocManifest;
    let max_svn = if is_owner_soc_manifest {
        u64::BITS
    } else {
        u128::BITS
    };
    if svn == 0 || svn > max_svn {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    let _svn_guard = otp::SVN_UPDATE_LOCK.lock().await;
    let otp_reg = match target {
        SvnTarget::CaliptraRuntime => {
            let caliptra_fw_info = fw_info(alloc)
                .await
                .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
            if svn > caliptra_fw_info.fw_svn {
                return Err(CaliptraCompletionCode::InvalidParameter);
            }
            otp::reg::CALIPTRA_FW_SVN
        }
        SvnTarget::SocManifest => {
            let caliptra_fw_info = fw_info(alloc)
                .await
                .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
            if svn > caliptra_fw_info.soc_manifest_current_svn {
                return Err(CaliptraCompletionCode::InvalidParameter);
            }
            let max_svn = Otp::<DefaultSyscalls>::new()
                .read(otp::reg::SOC_MANIFEST_MAX_SVN, 0)
                .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
            if svn > max_svn {
                return Err(CaliptraCompletionCode::InvalidParameter);
            }
            otp::reg::SOC_MANIFEST_SVN
        }
        SvnTarget::OwnerSocManifest => {
            let caliptra_fw_info = fw_info(alloc)
                .await
                .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
            if svn > caliptra_fw_info.owner_auth_manifest_current_svn {
                return Err(CaliptraCompletionCode::InvalidParameter);
            }
            otp::reg::OWNER_SOC_MANIFEST_MIN_SVN
        }
    };

    let otp = Otp::<DefaultSyscalls>::new();
    let svn_num_words = (max_svn / u32::BITS) as usize;
    let mut current_fuses = [0u32; 4];
    for (i, fuse) in current_fuses.iter_mut().take(svn_num_words).enumerate() {
        *fuse = otp
            .read(otp_reg, i as u32)
            .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    }

    let fuse = u128::from_le_bytes(current_fuses.as_bytes().try_into().unwrap());
    let fused_min_svn = if is_owner_soc_manifest {
        fuse.count_ones()
    } else {
        128 - fuse.leading_zeros()
    };
    if svn < fused_min_svn {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }
    if svn == fused_min_svn {
        return Ok(());
    }

    let new_fuse_svn = if is_owner_soc_manifest {
        let mut updated = fuse;
        for _ in fused_min_svn..svn {
            updated |= 1u128 << updated.trailing_ones();
        }
        updated
    } else if svn == 128 {
        u128::MAX
    } else {
        !(u128::MAX << svn)
    };
    for (i, (current, new_bytes)) in current_fuses
        .iter()
        .zip(new_fuse_svn.as_bytes().chunks_exact(4))
        .take(svn_num_words)
        .enumerate()
    {
        let new_svn_word = u32::from_le_bytes(new_bytes.try_into().unwrap());
        if *current != new_svn_word {
            otp.write(otp_reg, i as u32, new_svn_word).map_err(|_| {
                if is_owner_soc_manifest {
                    CaliptraCompletionCode::OperationFailed
                } else {
                    CaliptraCompletionCode::InvalidParameter
                }
            })?;
        }
    }
    for (i, fuse) in current_fuses.iter_mut().take(svn_num_words).enumerate() {
        *fuse = otp
            .read(otp_reg, i as u32)
            .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    }
    if current_fuses.as_bytes() != new_fuse_svn.to_le_bytes().as_slice() {
        return Err(CaliptraCompletionCode::OperationFailed);
    }
    Ok(())
}

async fn read_and_verify_dot_blob<A: ScratchAlloc>(
    alloc: &A,
    derivation_value: u32,
) -> CaliptraCmdResult<RuntimeDotBlob> {
    if derivation_value & 1 == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    let flash = SpiFlash::<DefaultSyscalls>::new(caliptra_mcu_config::DOT_BLOB_STORE_DRIVER_NUM);
    let mut bytes = [0u8; DOT_BLOB_SIZE];
    flash
        .read(0, DOT_BLOB_SIZE, &mut bytes)
        .await
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    let blob = RuntimeDotBlob::read_from_bytes(&bytes)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    verify_dot_blob(alloc, derivation_value, &blob).await?;
    Ok(blob)
}

async fn verify_dot_blob<A: ScratchAlloc>(
    alloc: &A,
    derivation_value: u32,
    blob: &RuntimeDotBlob,
) -> CaliptraCmdResult<()> {
    if blob.fields.version != DOT_BLOB_VERSION {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    let info = dot_derivation_info(derivation_value)?;
    let key = derive_stable_key(StableKeyType::IDevId, &info)
        .await
        .map_err(map_mcu_err)?;
    let mut expected = [0u8; DOT_HMAC_SIZE];
    cm_hmac_sha512(alloc, &key, blob.fields.as_bytes(), &mut expected)
        .await
        .map_err(map_mcu_err)?;
    if !constant_time_eq::constant_time_eq(&expected, &blob.hmac) {
        return Err(CaliptraCompletionCode::AccessDenied);
    }
    Ok(())
}

fn burn_next_dot_fuse(current_fuse_count: u32) -> CaliptraCmdResult<()> {
    // DOT_FUSE_ARRAY is a monotonic bit-count counter: burn the next LSB-first
    // bit, then re-read the full field to prove exactly one transition landed.
    let word_addr = (fuses::DOT_FUSE_ARRAY.byte_offset / 4) as u32 + current_fuse_count / 32;
    let bit_mask = 1u32 << (current_fuse_count % 32);
    let otp = Otp::<DefaultSyscalls>::new();
    let current_word = otp
        .read_raw(word_addr, 0)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    if current_word & bit_mask != 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    otp.write_raw(word_addr, bit_mask, bit_mask)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    if read_dot_fuse_count()? != current_fuse_count + 1 {
        return Err(CaliptraCompletionCode::OperationFailed);
    }
    caliptra_mcu_romtime::println!("[mcu-rt-dot] DOT fuse committed");
    Ok(())
}

async fn commit_dot_transition<A: ScratchAlloc>(
    alloc: &A,
    current_fuse_count: u32,
    target_fuse_count: u32,
    cak: [u8; DOT_KEY_HASH_SIZE],
    lak_hash: [u8; DOT_KEY_HASH_SIZE],
) -> CaliptraCmdResult<()> {
    // Publish and verify the target-state blob before the one-time fuse write.
    // In particular, LOCK/DISABLE must not expose a new ODD state before ROM
    // has a complete blob it can authenticate on the next boot.
    let blob = seal_dot_blob(alloc, target_fuse_count, cak, lak_hash)
        .await
        .inspect_err(|&error| {
            caliptra_mcu_romtime::println!("[mcu-rt-dot] Blob sealing failed: {}", error as u8);
        })?;
    write_and_verify_dot_blob(&blob)
        .await
        .inspect_err(|&error| {
            caliptra_mcu_romtime::println!("[mcu-rt-dot] Blob write failed: {}", error as u8);
        })?;
    burn_next_dot_fuse(current_fuse_count).inspect_err(|&error| {
        caliptra_mcu_romtime::println!("[mcu-rt-dot] Fuse burn failed: {}", error as u8);
    })
}

pub async fn dot_lock<A: ScratchAlloc>(
    alloc: &A,
    request: &DotLockPayload,
) -> CaliptraCmdResult<()> {
    let _guard = DotTransactionGuard::acquire()?;
    dot_lock_impl(alloc, request).await
}

async fn dot_lock_impl<A: ScratchAlloc>(
    alloc: &A,
    request: &DotLockPayload,
) -> CaliptraCmdResult<()> {
    if request.cak.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    if request.lak_hash.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count & 1 != 0 || current_fuse_count >= 256 {
        return Err(CaliptraCompletionCode::InvalidState);
    }

    commit_dot_transition(
        alloc,
        current_fuse_count,
        current_fuse_count + 1,
        request.cak,
        request.lak_hash,
    )
    .await
}

pub async fn dot_disable<A: ScratchAlloc>(
    alloc: &A,
    request: &DotDisablePayload,
) -> CaliptraCmdResult<()> {
    let _guard = DotTransactionGuard::acquire()?;
    if request.lak_hash.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count & 1 != 0 || current_fuse_count >= 256 {
        return Err(CaliptraCompletionCode::InvalidState);
    }

    commit_dot_transition(
        alloc,
        current_fuse_count,
        current_fuse_count + 1,
        [0; DOT_KEY_HASH_SIZE],
        request.lak_hash,
    )
    .await
}

pub async fn dot_rotate<A: ScratchAlloc>(
    alloc: &A,
    request: &DotRotatePayload,
) -> CaliptraCmdResult<()> {
    let _guard = DotTransactionGuard::acquire()?;
    if request.cak.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    if request.lak_hash.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count >= request.min_fuse_count {
        return Ok(());
    }
    if current_fuse_count > 254 {
        return Err(CaliptraCompletionCode::InvalidState);
    }

    let post_burn_fuse_count = current_fuse_count + 2;
    // Match firmware-manifest ROTATE ordering: advance both fuse bits first,
    // then seal for the resulting epoch. The blob must never be keyed to the
    // intermediate parity after only one of the two burns.
    burn_next_dot_fuse(current_fuse_count)?;
    burn_next_dot_fuse(current_fuse_count + 1)?;
    let blob = seal_dot_blob(alloc, post_burn_fuse_count, request.cak, request.lak_hash).await?;
    write_and_verify_dot_blob(&blob).await
}

pub async fn dot_unlock_challenge<A: ScratchAlloc>(
    alloc: &A,
) -> CaliptraCmdResult<[u8; AUTH_CMD_NONCE_LEN]> {
    let _guard = DotTransactionGuard::acquire()?;
    if UNLOCK_CONTEXT.lock(|state| state.borrow().is_some()) {
        return Err(CaliptraCompletionCode::ResourceUnavailable);
    }
    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count & 1 == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }
    let blob = read_and_verify_dot_blob(alloc, current_fuse_count).await?;
    if blob.fields.lak_pub.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidState);
    }

    let mut challenge = [0u8; AUTH_CMD_NONCE_LEN];
    rng_generate(alloc, &mut challenge)
        .await
        .map_err(map_mcu_err)?;
    UNLOCK_CONTEXT.lock(|state| {
        *state.borrow_mut() = Some(UnlockContext {
            challenge,
            lak_hash: blob.fields.lak_pub,
            fuse_count: current_fuse_count,
        });
    });
    Ok(challenge)
}

pub async fn dot_unlock<A: ScratchAlloc>(
    alloc: &A,
    request: &DotUnlockPayload,
) -> CaliptraCmdResult<()> {
    let _guard = DotTransactionGuard::acquire()?;
    let context = UNLOCK_CONTEXT
        .lock(|state| *state.borrow())
        .ok_or(CaliptraCompletionCode::InvalidState)?;
    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count != context.fuse_count || current_fuse_count & 1 == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }

    let lak_hash = dot_lak_hash(
        alloc,
        &request.lak_ecc_pub_x,
        &request.lak_ecc_pub_y,
        &request.lak_mldsa_pub,
    )
    .await?;
    if !constant_time_eq::constant_time_eq(&lak_hash, &context.lak_hash) {
        return Err(CaliptraCompletionCode::AccessDenied);
    }

    // The HMAC-authenticated blob binds the submitted public keys through
    // `context.lak_hash`; the native signature then proves possession over the
    // command-specific, one-time challenge transcript.
    let mut transcript = [0u8; 4 + AUTH_CMD_NONCE_LEN];
    transcript[..4].copy_from_slice(&CommandId::MC_DOT_UNLOCK.0.to_be_bytes());
    transcript[4..].copy_from_slice(&context.challenge);
    verify_hybrid_message(
        alloc,
        &transcript,
        &request.lak_ecc_pub_x,
        &request.lak_ecc_pub_y,
        &request.lak_mldsa_pub,
        &request.signature,
    )
    .await?;
    commit_dot_transition(
        alloc,
        current_fuse_count,
        current_fuse_count + 1,
        [0; DOT_KEY_HASH_SIZE],
        context.lak_hash,
    )
    .await?;
    UNLOCK_CONTEXT.lock(|state| *state.borrow_mut() = None);
    Ok(())
}

pub async fn dot_get_backup_blob<A: ScratchAlloc>(
    alloc: &A,
    output: &mut [u8; DOT_BLOB_SIZE],
) -> CaliptraCmdResult<()> {
    let _guard = DotTransactionGuard::acquire()?;
    let current_fuse_count = read_dot_fuse_count()?;
    if current_fuse_count & 1 == 0 {
        return Err(CaliptraCompletionCode::InvalidState);
    }

    let blob = read_and_verify_dot_blob(alloc, current_fuse_count).await?;
    output.copy_from_slice(blob.as_bytes());
    Ok(())
}

pub async fn revoke_vendor_pub_key<A: ScratchAlloc>(
    alloc: &A,
    vendor_pk_hash_slot: u32,
    key_type: u32,
    key_index: u32,
) -> CaliptraCmdResult<()> {
    let key_type = RevokeVendorPubKeyType::try_from(key_type)
        .map_err(|_| CaliptraCompletionCode::InvalidParameter)?;
    let otp = Otp::<DefaultSyscalls>::new();
    if !otp.valid_vendor_pk_hash_slot(vendor_pk_hash_slot) {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }
    let pk_hash_from_slot = otp
        .read_vendor_pk_hash(vendor_pk_hash_slot)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    if pk_hash_from_slot.iter().all(|byte| *byte == 0) {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    let caliptra_info = fw_info(alloc)
        .await
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    let booted_pk_hash = caliptra::Caliptra::<DefaultSyscalls>::new()
        .read_vendor_pk_hash()
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    if booted_pk_hash == pk_hash_from_slot {
        const FW_VERIFICATION_PQC_TYPE_MLDSA: u32 = 1;
        const FW_VERIFICATION_PQC_TYPE_LMS: u32 = 3;
        let same_key = match (key_type, caliptra_info.image_manifest_pqc_type) {
            (RevokeVendorPubKeyType::Ecdsa384, _) => {
                key_index == caliptra_info.vendor_ecc384_pub_key_index
            }
            (RevokeVendorPubKeyType::Lms, FW_VERIFICATION_PQC_TYPE_LMS)
            | (RevokeVendorPubKeyType::Mldsa87, FW_VERIFICATION_PQC_TYPE_MLDSA) => {
                key_index == caliptra_info.vendor_pqc_pub_key_index
            }
            _ => false,
        };
        if same_key {
            return Err(CaliptraCompletionCode::InvalidParameter);
        }
    }

    otp.revoke_vendor_pub_key(vendor_pk_hash_slot, key_type, key_index)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)
}

pub fn revoke_vendor_pk_hash(vendor_pk_hash_slot: u32) -> CaliptraCmdResult<()> {
    const MAX_VENDOR_PK_HASH_SLOTS: u32 = 16;
    if vendor_pk_hash_slot >= MAX_VENDOR_PK_HASH_SLOTS {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    let otp = Otp::<DefaultSyscalls>::new();
    // A cleared validity bit is the persistent indication that this slot was
    // already revoked. Preserve the mailbox policy's idempotent behavior
    // without attempting to read a now-invalid slot.
    if !otp.valid_vendor_pk_hash_slot(vendor_pk_hash_slot) {
        return Ok(());
    }

    let booted_pk_hash = caliptra::Caliptra::<DefaultSyscalls>::new()
        .read_vendor_pk_hash()
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    let pk_hash_from_slot = otp
        .read_vendor_pk_hash(vendor_pk_hash_slot)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    if booted_pk_hash == pk_hash_from_slot {
        return Err(CaliptraCompletionCode::InvalidParameter);
    }

    otp.revoke_vendor_pk_hash(vendor_pk_hash_slot)
        .map_err(|_| CaliptraCompletionCode::OperationFailed)
}

pub async fn program_field_entropy<A: ScratchAlloc>(
    alloc: &A,
    partition: u32,
) -> CaliptraCmdResult<()> {
    fe_prog(alloc, partition).await.map_err(map_mcu_err)
}

pub async fn field_entropy_status<A: ScratchAlloc>(alloc: &A) -> CaliptraCmdResult<u32> {
    let info = fw_info(alloc)
        .await
        .map_err(|_| CaliptraCompletionCode::OperationFailed)?;
    Ok(info.fe_status)
}

pub fn vendor_pk_hash_status() -> CaliptraCmdResult<(u32, [u8; 16])> {
    Otp::<DefaultSyscalls>::new()
        .vendor_pk_hash_status()
        .map_err(|_| CaliptraCompletionCode::OperationFailed)
}

pub(crate) fn map_mcu_err(e: McuErrorCode) -> CaliptraCompletionCode {
    use mcu_error::codes;
    if e == codes::MAILBOX_BUSY {
        CaliptraCompletionCode::CaliptraMailboxBusy
    } else if e == codes::INVARIANT || e == codes::INTERNAL_BUG {
        CaliptraCompletionCode::OperationFailed
    } else if e.domain() == mcu_error::domain::MEMORY {
        CaliptraCompletionCode::InsufficientResources
    } else {
        CaliptraCompletionCode::GeneralError
    }
}

pub(crate) fn map_mailbox_error(e: MailboxError) -> CaliptraCompletionCode {
    match e {
        MailboxError::ErrorCode(ErrorCode::Busy) => CaliptraCompletionCode::CaliptraMailboxBusy,
        MailboxError::ErrorCode(_) | MailboxError::MailboxError(_) => {
            CaliptraCompletionCode::OperationFailed
        }
    }
}
