// Licensed under the Apache-2.0 license

//! Persistent SPDM session store backed by [`PersistentSramStore`].
//!
//! Stores only the minimal state required to resume established SPDM sessions
//! (`TerminationPolicy == 1`) across a Hitless Firmware Update (HFU):
//! 40 bytes of session metadata plus the two 128-byte Caliptra CMK traffic
//! secret handles (`RequestDataSecret` and `ResponseDataSecret`), totaling
//! 296 bytes per session slot plus a 16-byte store header.

use core::cell::Cell;
use core::mem::{offset_of, size_of};

use caliptra_mcu_libsyscall_caliptra::persistent_sram_store::PersistentSramStore;
use caliptra_mcu_libsyscall_caliptra::DefaultSyscalls;
use caliptra_mcu_libtock_platform::Syscalls;
use caliptra_mcu_measurement_api::BootKind;
use caliptra_mcu_spdm_codec::SpdmVersion;
use caliptra_mcu_spdm_traits::{McuResult, PersistedSession, SpdmPalAsymAlgo};
use mcu_caliptra_api::{Cmk, CMK_SIZE};
use mcu_error::codes::INVARIANT;
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

const MIN_DATA_TRANSFER_SIZE: u32 = 42;

/// Magic value `"SPSS"` (`0x5350_5353`) identifying an initialized SPDM session store.
pub const SESSION_STORE_MAGIC: u32 = 0x5350_5353;

/// Format version of [`SessionStoreHeader`] and [`SessionRecord`].
pub const SESSION_STORE_VERSION: u8 = 1;

/// Byte size of [`SessionStoreHeader`].
pub const SESSION_STORE_HEADER_SIZE: usize = 16;

/// Byte size of [`SessionRecordMeta`].
pub const SESSION_RECORD_META_SIZE: usize = 40;

/// Byte size of [`SessionRecord`].
pub const SESSION_RECORD_SIZE: usize = 296;

/// Bit 0 of [`SessionRecordMeta::flags`]: slot holds an active session record.
pub const RECORD_FLAG_VALID: u8 = 1 << 0;

const ASYM_ALGO_ECC_P384: u8 = 1;
const ASYM_ALGO_MLDSA_87: u8 = 2;

/// 16-byte header at offset `0` of the SPDM session subregion.
#[repr(C)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
pub struct SessionStoreHeader {
    pub magic: U32,
    pub version: u8,
    pub flags: u8,
    pub header_size: U16,
    pub record_size: U16,
    pub record_capacity: U16,
    pub session_count: U16,
    pub reserved: U16,
}

const _: () = assert!(size_of::<SessionStoreHeader>() == SESSION_STORE_HEADER_SIZE);

/// 40-byte metadata prefix at offset `0` of each [`SessionRecord`].
#[repr(C)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
pub struct SessionRecordMeta {
    pub request_seq: U64,
    pub response_seq: U64,
    pub session_id: U32,
    pub peer_data_transfer_size: U32,
    pub peer_max_spdm_msg_size: U32,
    pub peer_cap_flags: U32,
    pub version: u8,
    pub asym_algo: u8,
    pub flags: u8,
    pub other_param_sel: u8,
    pub reserved: [u8; 4],
}

const _: () = assert!(size_of::<SessionRecordMeta>() == SESSION_RECORD_META_SIZE);
const _: () = assert!(offset_of!(SessionRecordMeta, request_seq) == 0);
const _: () = assert!(offset_of!(SessionRecordMeta, response_seq) == 8);
const _: () = assert!(offset_of!(SessionRecordMeta, session_id) == 16);

/// 296-byte per-session record stored at `16 + slot * 296`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct SessionRecord {
    pub meta: SessionRecordMeta,
    pub request_data_secret: [u8; CMK_SIZE],
    pub response_data_secret: [u8; CMK_SIZE],
}

const _: () = assert!(size_of::<SessionRecord>() == SESSION_RECORD_SIZE);
const _: () = assert!(offset_of!(SessionRecord, meta) == 0);
const _: () = assert!(offset_of!(SessionRecord, request_data_secret) == 40);
const _: () = assert!(offset_of!(SessionRecord, response_data_secret) == 168);

/// 16-byte sequence number pair at offset `0` of [`SessionRecord`].
#[repr(C)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
struct SeqPair {
    request_seq: U64,
    response_seq: U64,
}

const _: () = assert!(size_of::<SeqPair>() == 16);

fn encode_asym_algo(algo: SpdmPalAsymAlgo) -> u8 {
    match algo {
        SpdmPalAsymAlgo::EccP384 => ASYM_ALGO_ECC_P384,
        SpdmPalAsymAlgo::MlDsa87 => ASYM_ALGO_MLDSA_87,
    }
}

fn decode_asym_algo(raw: u8) -> Option<SpdmPalAsymAlgo> {
    match raw {
        ASYM_ALGO_ECC_P384 => Some(SpdmPalAsymAlgo::EccP384),
        ASYM_ALGO_MLDSA_87 => Some(SpdmPalAsymAlgo::MlDsa87),
        _ => None,
    }
}

/// Persistent SPDM session store client backed by [`PersistentSramStore`].
pub struct McuSpdmSessionStore<Sys: Syscalls = DefaultSyscalls> {
    store: PersistentSramStore<Sys>,
    record_capacity: u16,
    retain_session: Cell<bool>,
}

impl<Sys: Syscalls> McuSpdmSessionStore<Sys> {
    /// Initializes the persistent session store for `boot_kind` with the
    /// Responder's configured `retain_session` policy.
    ///
    /// * On [`BootKind::ColdBoot`], zeroizes the entire subregion and writes a
    ///   fresh [`SessionStoreHeader`].
    /// * On [`BootKind::HitlessUpdate`], validates the existing header in
    ///   SRAM; if the header is uninitialized or invalid, reinitializes the
    ///   subregion to an empty store so the responder starts cleanly.
    pub fn init(
        store: PersistentSramStore<Sys>,
        boot_kind: BootKind,
        retain_session: bool,
    ) -> McuResult<Self> {
        let total_size = store.size().map_err(|_| INVARIANT)?;
        if total_size < SESSION_STORE_HEADER_SIZE + SESSION_RECORD_SIZE {
            return Err(INVARIANT);
        }
        let cap_usize = (total_size - SESSION_STORE_HEADER_SIZE) / SESSION_RECORD_SIZE;
        let record_capacity = u16::try_from(cap_usize).unwrap_or(u16::MAX);

        let this = Self {
            store,
            record_capacity,
            retain_session: Cell::new(retain_session),
        };

        match boot_kind {
            BootKind::ColdBoot => {
                this.reset_store()?;
            }
            BootKind::HitlessUpdate => {
                let hdr = this.read_header()?;
                if !this.is_header_valid(&hdr) {
                    this.reset_store()?;
                }
            }
        }

        Ok(this)
    }

    /// Sets the Responder policy decision returned by
    /// [`SpdmPalSessionStore::retain_session`].
    pub fn set_retain_session(&self, retain: bool) {
        self.retain_session.set(retain);
    }

    /// Returns the number of session slots available in the subregion.
    pub fn record_capacity(&self) -> u16 {
        self.record_capacity
    }

    #[inline]
    fn slot_offset(slot: usize) -> usize {
        SESSION_STORE_HEADER_SIZE + slot * SESSION_RECORD_SIZE
    }

    fn fresh_header(&self, session_count: u16) -> SessionStoreHeader {
        SessionStoreHeader {
            magic: U32::new(SESSION_STORE_MAGIC),
            version: SESSION_STORE_VERSION,
            flags: 0,
            header_size: U16::new(SESSION_STORE_HEADER_SIZE as u16),
            record_size: U16::new(SESSION_RECORD_SIZE as u16),
            record_capacity: U16::new(self.record_capacity),
            session_count: U16::new(session_count),
            reserved: U16::new(0),
        }
    }

    fn is_header_valid(&self, hdr: &SessionStoreHeader) -> bool {
        hdr.magic.get() == SESSION_STORE_MAGIC
            && hdr.version == SESSION_STORE_VERSION
            && hdr.flags == 0
            && hdr.header_size.get() as usize == SESSION_STORE_HEADER_SIZE
            && hdr.record_size.get() as usize == SESSION_RECORD_SIZE
            && hdr.record_capacity.get() == self.record_capacity
            && hdr.session_count.get() <= self.record_capacity
    }

    fn read_header(&self) -> McuResult<SessionStoreHeader> {
        let mut hdr = SessionStoreHeader::default();
        self.store
            .read(0, hdr.as_mut_bytes())
            .map_err(|_| INVARIANT)?;
        Ok(hdr)
    }

    fn write_header(&self, hdr: &SessionStoreHeader) -> McuResult<()> {
        self.store.write(0, hdr.as_bytes()).map_err(|_| INVARIANT)
    }

    fn reset_store(&self) -> McuResult<()> {
        self.store.clear(0, 0).map_err(|_| INVARIANT)?;
        let hdr = self.fresh_header(0);
        self.write_header(&hdr)
    }

    fn read_meta(&self, slot: usize) -> McuResult<SessionRecordMeta> {
        let mut meta = SessionRecordMeta::default();
        self.store
            .read(Self::slot_offset(slot), meta.as_mut_bytes())
            .map_err(|_| INVARIANT)?;
        Ok(meta)
    }
}

impl<Sys: Syscalls> McuSpdmSessionStore<Sys> {
    /// Returns whether Responder policy retains sessions with `TerminationPolicy == 1`.
    pub fn retain_session(&self, _session_id: u32) -> bool {
        self.retain_session.get()
    }

    /// Persists an established session record into `PersistentSramStore`.
    pub fn save_session(&self, session: &PersistedSession<Cmk>) -> McuResult<()> {
        let mut hdr = self.read_header()?;
        if !self.is_header_valid(&hdr) {
            self.reset_store()?;
            hdr = self.fresh_header(0);
        }

        let mut target_slot = None;
        let mut existing_slot = false;
        for slot in 0..self.record_capacity as usize {
            let meta = self.read_meta(slot)?;
            if meta.flags & RECORD_FLAG_VALID != 0 {
                if meta.session_id.get() == session.session_id {
                    target_slot = Some(slot);
                    existing_slot = true;
                    break;
                }
            } else if target_slot.is_none() {
                target_slot = Some(slot);
            }
        }

        let slot = target_slot.ok_or(INVARIANT)?;
        let record = SessionRecord {
            meta: SessionRecordMeta {
                request_seq: U64::new(session.request_seq),
                response_seq: U64::new(session.response_seq),
                session_id: U32::new(session.session_id),
                peer_data_transfer_size: U32::new(session.peer_data_transfer_size),
                peer_max_spdm_msg_size: U32::new(session.peer_max_spdm_msg_size),
                peer_cap_flags: U32::new(session.peer_cap_flags),
                version: session.version,
                asym_algo: encode_asym_algo(session.asym_algo),
                flags: RECORD_FLAG_VALID,
                other_param_sel: session.other_param_sel,
                reserved: [0; 4],
            },
            request_data_secret: session.request_data_secret.0,
            response_data_secret: session.response_data_secret.0,
        };

        self.store
            .write(Self::slot_offset(slot), record.as_bytes())
            .map_err(|_| INVARIANT)?;

        if !existing_slot {
            let new_count = hdr.session_count.get().checked_add(1).ok_or(INVARIANT)?;
            hdr.session_count = U16::new(new_count);
            self.write_header(&hdr)?;
        }
        Ok(())
    }

    /// Updates the inbound and outbound sequence numbers for an active retained session.
    pub fn update_seq_numbers(
        &self,
        session_id: u32,
        request_seq: u64,
        response_seq: u64,
    ) -> McuResult<()> {
        for slot in 0..self.record_capacity as usize {
            let meta = self.read_meta(slot)?;
            if (meta.flags & RECORD_FLAG_VALID != 0) && meta.session_id.get() == session_id {
                let seqs = SeqPair {
                    request_seq: U64::new(request_seq),
                    response_seq: U64::new(response_seq),
                };
                return self
                    .store
                    .write(Self::slot_offset(slot), seqs.as_bytes())
                    .map_err(|_| INVARIANT);
            }
        }
        Err(INVARIANT)
    }

    /// Removes and zeroizes a retained session slot by `session_id`.
    pub fn remove_session(&self, session_id: u32) -> McuResult<()> {
        let mut hdr = self.read_header()?;
        if !self.is_header_valid(&hdr) {
            return Ok(());
        }

        let mut removed = 0u16;
        for slot in 0..self.record_capacity as usize {
            let meta = self.read_meta(slot)?;
            if (meta.flags & RECORD_FLAG_VALID != 0) && meta.session_id.get() == session_id {
                self.store
                    .clear(Self::slot_offset(slot), SESSION_RECORD_SIZE)
                    .map_err(|_| INVARIANT)?;
                removed = removed.saturating_add(1);
            }
        }

        if removed > 0 {
            hdr.session_count = U16::new(hdr.session_count.get().saturating_sub(removed));
            self.write_header(&hdr)?;
        }
        Ok(())
    }

    /// Clears all retained session records and resets `session_count` to `0`.
    pub fn clear_sessions(&self) -> McuResult<()> {
        self.store
            .clear(SESSION_STORE_HEADER_SIZE, 0)
            .map_err(|_| INVARIANT)?;
        let hdr = self.fresh_header(0);
        self.write_header(&hdr)
    }

    /// Restores valid retained sessions into `out` and clears any invalid slots.
    pub fn restore_sessions(&self, out: &mut [Option<PersistedSession<Cmk>>]) -> McuResult<usize> {
        let mut hdr = self.read_header()?;
        if !self.is_header_valid(&hdr) {
            return Ok(0);
        }

        let mut restored_count = 0usize;
        for slot in 0..self.record_capacity as usize {
            let mut rec = SessionRecord {
                meta: SessionRecordMeta::default(),
                request_data_secret: [0; CMK_SIZE],
                response_data_secret: [0; CMK_SIZE],
            };
            self.store
                .read(Self::slot_offset(slot), rec.as_mut_bytes())
                .map_err(|_| INVARIANT)?;

            if rec.meta.flags & RECORD_FLAG_VALID == 0 {
                continue;
            }

            let session_id = rec.meta.session_id.get();
            let rsp_session_id = (session_id >> 16) as u16;
            let req_seq = rec.meta.request_seq.get();
            let rsp_seq = rec.meta.response_seq.get();
            let dts = rec.meta.peer_data_transfer_size.get();
            let max_msg = rec.meta.peer_max_spdm_msg_size.get();

            let duplicate = out[..restored_count].iter().flatten().any(|existing| {
                existing.session_id == session_id
                    || ((existing.session_id >> 16) as u16) == rsp_session_id
            });

            let valid_record = !duplicate
                && restored_count < out.len()
                && req_seq < u64::MAX
                && rsp_seq < u64::MAX
                && SpdmVersion::from_u8(rec.meta.version).is_some()
                && dts >= MIN_DATA_TRANSFER_SIZE
                && max_msg >= dts
                && rec.request_data_secret != [0u8; CMK_SIZE]
                && rec.response_data_secret != [0u8; CMK_SIZE];

            if let (true, Some(asym_algo)) = (valid_record, decode_asym_algo(rec.meta.asym_algo)) {
                out[restored_count] = Some(PersistedSession {
                    session_id,
                    version: rec.meta.version,
                    asym_algo,
                    other_param_sel: rec.meta.other_param_sel,
                    peer_cap_flags: rec.meta.peer_cap_flags.get(),
                    peer_data_transfer_size: dts,
                    peer_max_spdm_msg_size: max_msg,
                    request_data_secret: Cmk(rec.request_data_secret),
                    response_data_secret: Cmk(rec.response_data_secret),
                    request_seq: req_seq,
                    response_seq: rsp_seq,
                });
                restored_count += 1;
            } else {
                self.store
                    .clear(Self::slot_offset(slot), SESSION_RECORD_SIZE)
                    .map_err(|_| INVARIANT)?;
            }
        }

        if hdr.session_count.get() as usize != restored_count {
            hdr.session_count = U16::new(restored_count as u16);
            self.write_header(&hdr)?;
        }

        Ok(restored_count)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use caliptra_mcu_libsyscall_caliptra::persistent_sram_store::SPDM_STATE_STORE_DRIVER_NUM;
    use caliptra_mcu_libtock_platform::{CommandReturn, ErrorCode};
    use caliptra_mcu_libtock_unittest::fake::{self, SyscallDriver};
    use caliptra_mcu_libtock_unittest::{command_return, DriverInfo, RoAllowBuffer, RwAllowBuffer};
    use core::cell::RefCell;
    use std::rc::Rc;
    use std::vec;
    use std::vec::Vec;

    struct FakeSramDriver {
        mem: RefCell<Vec<u8>>,
        ro: RefCell<RoAllowBuffer>,
        rw: RefCell<RwAllowBuffer>,
    }

    impl FakeSramDriver {
        fn new(size: usize) -> Rc<Self> {
            Rc::new(Self {
                mem: RefCell::new(vec![0xAA; size]),
                ro: RefCell::new(Default::default()),
                rw: RefCell::new(Default::default()),
            })
        }
    }

    impl SyscallDriver for FakeSramDriver {
        fn info(&self) -> DriverInfo {
            DriverInfo::new(SPDM_STATE_STORE_DRIVER_NUM)
        }

        fn allow_readonly(
            &self,
            allow_num: u32,
            buffer: RoAllowBuffer,
        ) -> Result<RoAllowBuffer, (RoAllowBuffer, ErrorCode)> {
            if allow_num == 0 {
                Ok(self.ro.replace(buffer))
            } else {
                Err((buffer, ErrorCode::Invalid))
            }
        }

        fn allow_readwrite(
            &self,
            allow_num: u32,
            buffer: RwAllowBuffer,
        ) -> Result<RwAllowBuffer, (RwAllowBuffer, ErrorCode)> {
            if allow_num == 0 {
                Ok(self.rw.replace(buffer))
            } else {
                Err((buffer, ErrorCode::Invalid))
            }
        }

        fn command(&self, command_num: u32, arg0: u32, arg1: u32) -> CommandReturn {
            let mut mem = self.mem.borrow_mut();
            match command_num {
                0 => command_return::success_u32(mem.len() as u32),
                1 => {
                    let offset = arg0 as usize;
                    let len = arg1 as usize;
                    let mut rw = self.rw.borrow_mut();
                    rw[..len].copy_from_slice(&mem[offset..offset + len]);
                    command_return::success()
                }
                2 => {
                    let offset = arg0 as usize;
                    let len = arg1 as usize;
                    let ro = self.ro.borrow();
                    mem[offset..offset + len].copy_from_slice(&ro[..len]);
                    command_return::success()
                }
                3 => {
                    let offset = arg0 as usize;
                    let len = if arg1 == 0 {
                        mem.len() - offset
                    } else {
                        arg1 as usize
                    };
                    mem[offset..offset + len].fill(0);
                    command_return::success()
                }
                _ => command_return::failure(ErrorCode::NoSupport),
            }
        }
    }

    fn sample_session(session_id: u32) -> PersistedSession<Cmk> {
        PersistedSession {
            session_id,
            version: SpdmVersion::V13.to_u8(),
            asym_algo: SpdmPalAsymAlgo::EccP384,
            other_param_sel: 0x02,
            peer_cap_flags: 0x06,
            peer_data_transfer_size: 1024,
            peer_max_spdm_msg_size: 4096,
            request_data_secret: Cmk([0x11; CMK_SIZE]),
            response_data_secret: Cmk([0x22; CMK_SIZE]),
            request_seq: 3,
            response_seq: 4,
        }
    }

    #[test]
    fn cold_boot_save_seq_update_and_hitless_restore() {
        let kernel = fake::Kernel::new();
        let driver = FakeSramDriver::new(512);
        kernel.add_driver(&driver);

        // 1. ColdBoot clears stale bytes and initializes header.
        let sram = PersistentSramStore::<fake::Syscalls>::new(SPDM_STATE_STORE_DRIVER_NUM);
        let store = McuSpdmSessionStore::init(sram, BootKind::ColdBoot, true).unwrap();
        assert_eq!(store.record_capacity(), 1);
        assert!(store.retain_session(0x0001_AAAA));

        // 2. Save a session and update sequence numbers.
        let sess = sample_session(0x0001_AAAA);
        store.save_session(&sess).unwrap();
        store.update_seq_numbers(0x0001_AAAA, 9, 10).unwrap();

        // 3. Simulate HitlessUpdate and restore session.
        let sram_hfu = PersistentSramStore::<fake::Syscalls>::new(SPDM_STATE_STORE_DRIVER_NUM);
        let store_hfu = McuSpdmSessionStore::init(sram_hfu, BootKind::HitlessUpdate, true).unwrap();
        let mut out = [None];
        let count = store_hfu.restore_sessions(&mut out).unwrap();
        assert_eq!(count, 1);
        let restored = out[0].as_ref().unwrap();
        assert_eq!(restored.session_id, 0x0001_AAAA);
        assert_eq!(restored.other_param_sel, 0x02);
        assert_eq!(restored.request_seq, 9);
        assert_eq!(restored.response_seq, 10);
        assert_eq!(restored.request_data_secret.0, [0x11; CMK_SIZE]);
        assert_eq!(restored.response_data_secret.0, [0x22; CMK_SIZE]);

        // 4. Remove session zeroizes the record slot.
        store_hfu.remove_session(0x0001_AAAA).unwrap();
        let mut out_after = [None];
        assert_eq!(store_hfu.restore_sessions(&mut out_after).unwrap(), 0);
        assert!(driver.mem.borrow()
            [SESSION_STORE_HEADER_SIZE..SESSION_STORE_HEADER_SIZE + SESSION_RECORD_SIZE]
            .iter()
            .all(|&b| b == 0));
    }

    #[test]
    fn hitless_boot_with_uninitialized_sram_reinitializes_cleanly() {
        let kernel = fake::Kernel::new();
        let driver = FakeSramDriver::new(512);
        kernel.add_driver(&driver);

        let sram = PersistentSramStore::<fake::Syscalls>::new(SPDM_STATE_STORE_DRIVER_NUM);
        let store = McuSpdmSessionStore::init(sram, BootKind::HitlessUpdate, false).unwrap();
        assert!(!store.retain_session(0x0001_AAAA));
        let mut out = [None];
        assert_eq!(store.restore_sessions(&mut out).unwrap(), 0);
    }

    #[test]
    fn corrupted_record_is_cleared_on_restore() {
        let kernel = fake::Kernel::new();
        let driver = FakeSramDriver::new(512);
        kernel.add_driver(&driver);

        let sram = PersistentSramStore::<fake::Syscalls>::new(SPDM_STATE_STORE_DRIVER_NUM);
        let store = McuSpdmSessionStore::init(sram, BootKind::ColdBoot, true).unwrap();
        store.save_session(&sample_session(0x0002_BBBB)).unwrap();

        // Corrupt version byte in slot 0.
        driver.mem.borrow_mut()
            [SESSION_STORE_HEADER_SIZE + offset_of!(SessionRecordMeta, version)] = 0xFF;

        let mut out = [None];
        assert_eq!(store.restore_sessions(&mut out).unwrap(), 0);
        assert!(out[0].is_none());
        assert!(driver.mem.borrow()
            [SESSION_STORE_HEADER_SIZE..SESSION_STORE_HEADER_SIZE + SESSION_RECORD_SIZE]
            .iter()
            .all(|&b| b == 0));
    }
}
