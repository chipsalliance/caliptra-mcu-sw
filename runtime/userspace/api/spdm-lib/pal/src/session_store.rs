// Licensed under the Apache-2.0 license

//! Persistent SPDM session store backed by [`PersistentSramStore`].
//!
//! Stores the connection-level handshake state (`16` bytes of negotiated
//! parameters + `200` bytes of running `VCA` SHA-384 context in the `232`-byte
//! store header) and per-session state (`24` bytes of session metadata + two
//! `128`-byte Caliptra CMK traffic secret handles = `280` bytes per session
//! slot). One connection and one retained session fit in `232 + 280 = 512`
//! bytes of reserved SRAM.

use core::marker::PhantomData;
use core::mem::{offset_of, size_of};
use core::num::NonZeroU8;

use caliptra_mcu_libsyscall_caliptra::persistent_sram_store::{
    PersistentSramStore, SPDM_STATE_STORE_DRIVER_NUM,
};
use caliptra_mcu_libsyscall_caliptra::DefaultSyscalls;
use caliptra_mcu_libtock_platform::Syscalls;
use caliptra_mcu_measurement_api::BootKind;
use caliptra_mcu_spdm_codec::SpdmVersion;
use caliptra_mcu_spdm_traits::{McuResult, PersistedSession, SpdmPalAsymAlgo, SpdmPalKeyExAlgo};
use mcu_caliptra_api::{Cmk, CMK_SIZE, SHA_CONTEXT_SIZE};
use mcu_error::codes::INVARIANT;
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

const MIN_DATA_TRANSFER_SIZE: u32 = 42;

/// Magic value `"SPSS"` (`0x5350_5353`) identifying an initialized SPDM session store.
pub const SESSION_STORE_MAGIC: u32 = 0x5350_5353;

/// Format version of [`SessionStoreHeader`] and [`SessionRecord`].
pub const SESSION_STORE_VERSION: u8 = 1;

/// Byte size of the fixed prefix [`SessionStoreHeader`] at offset `0`.
pub const SESSION_STORE_HEADER_PREFIX_SIZE: usize = 16;

/// Byte offset of [`ConnectionRecordMeta`] within the store header region.
pub const CONNECTION_META_OFFSET: usize = SESSION_STORE_HEADER_PREFIX_SIZE;

/// Byte offset of the 200-byte `VCA` running SHA-384 context within the store header region.
pub const VCA_CONTEXT_OFFSET: usize = CONNECTION_META_OFFSET + size_of::<ConnectionRecordMeta>();

/// Total byte size of the store header region (`16 + 16 + 200 = 232` bytes).
pub const SESSION_STORE_HEADER_SIZE: usize = VCA_CONTEXT_OFFSET + SHA_CONTEXT_SIZE;

/// Byte size of [`SessionRecordMeta`].
pub const SESSION_RECORD_META_SIZE: usize = 24;

/// Byte size of [`SessionRecord`] (`24 + 256 = 280` bytes).
pub const SESSION_RECORD_SIZE: usize = 280;

/// Bit 0 of [`SessionStoreHeader::flags`]: [`ConnectionRecordMeta`] holds valid connection state.
pub const HEADER_FLAG_CONN_VALID: u8 = 1 << 0;

/// Bit 1 of [`SessionStoreHeader::flags`]: `vca_context` holds a valid 200-byte SHA-384 context.
pub const HEADER_FLAG_VCA_VALID: u8 = 1 << 1;

const HEADER_FLAGS_MASK: u8 = HEADER_FLAG_CONN_VALID | HEADER_FLAG_VCA_VALID;

/// Bit 0 of [`SessionRecordMeta::flags`]: slot holds an active session record.
pub const RECORD_FLAG_VALID: u8 = 1 << 0;

const ASYM_ALGO_ECC_P384: u8 = 1;
const ASYM_ALGO_MLDSA_87: u8 = 2;

const KEY_EX_ALGO_NONE: u8 = 0;
const KEY_EX_ALGO_DHE: u8 = 1;
const KEY_EX_ALGO_KEM: u8 = 2;

/// 16-byte header prefix at offset `0` of the SPDM session subregion.
///
/// Followed by [`ConnectionRecordMeta`] at offset `16` and the 200-byte `VCA`
/// running hash context at offset `32` (`header_size == 232` bytes total).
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

const _: () = assert!(size_of::<SessionStoreHeader>() == SESSION_STORE_HEADER_PREFIX_SIZE);

/// 16-byte connection-level negotiated parameters stored once at offset `16`
/// of the store header region.
#[repr(C)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
pub struct ConnectionRecordMeta {
    pub peer_data_transfer_size: U32,
    pub peer_max_spdm_msg_size: U32,
    pub peer_cap_flags: U32,
    pub version: u8,
    pub asym_algo: u8,
    pub other_param_sel: u8,
    pub key_ex_algo: u8,
}

const _: () = assert!(size_of::<ConnectionRecordMeta>() == 16);
const _: () = assert!(SESSION_STORE_HEADER_SIZE == 232);

/// 24-byte metadata prefix at offset `0` of each [`SessionRecord`].
#[repr(C)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
pub struct SessionRecordMeta {
    pub request_seq: U64,
    pub response_seq: U64,
    pub session_id: U32,
    pub flags: u8,
    pub reserved: [u8; 3],
}

const _: () = assert!(size_of::<SessionRecordMeta>() == SESSION_RECORD_META_SIZE);
const _: () = assert!(offset_of!(SessionRecordMeta, request_seq) == 0);
const _: () = assert!(offset_of!(SessionRecordMeta, response_seq) == 8);
const _: () = assert!(offset_of!(SessionRecordMeta, session_id) == 16);
const _: () = assert!(offset_of!(SessionRecordMeta, flags) == 20);

/// 280-byte per-session record stored at `232 + slot * 280`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct SessionRecord {
    pub meta: SessionRecordMeta,
    pub request_data_secret: [u8; CMK_SIZE],
    pub response_data_secret: [u8; CMK_SIZE],
}

const _: () = assert!(size_of::<SessionRecord>() == SESSION_RECORD_SIZE);
const _: () = assert!(offset_of!(SessionRecord, meta) == 0);
const _: () = assert!(offset_of!(SessionRecord, request_data_secret) == 24);
const _: () = assert!(offset_of!(SessionRecord, response_data_secret) == 152);
const _: () = assert!(SESSION_STORE_HEADER_SIZE + SESSION_RECORD_SIZE == 512);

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

fn encode_key_ex_algo(algo: SpdmPalKeyExAlgo) -> u8 {
    match algo {
        SpdmPalKeyExAlgo::None => KEY_EX_ALGO_NONE,
        SpdmPalKeyExAlgo::Dhe => KEY_EX_ALGO_DHE,
        SpdmPalKeyExAlgo::Kem => KEY_EX_ALGO_KEM,
    }
}

fn decode_key_ex_algo(raw: u8) -> Option<SpdmPalKeyExAlgo> {
    match raw {
        KEY_EX_ALGO_NONE => Some(SpdmPalKeyExAlgo::None),
        KEY_EX_ALGO_DHE => Some(SpdmPalKeyExAlgo::Dhe),
        KEY_EX_ALGO_KEM => Some(SpdmPalKeyExAlgo::Kem),
        _ => None,
    }
}

/// Persistent SPDM session store client backed by [`PersistentSramStore`].
pub struct McuSpdmSessionStore<S: Syscalls = DefaultSyscalls> {
    record_capacity: NonZeroU8,
    _syscalls: PhantomData<S>,
}

const _: () = assert!(size_of::<Option<McuSpdmSessionStore>>() == 1);

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

impl<S: Syscalls> McuSpdmSessionStore<S> {
    #[inline]
    fn store() -> PersistentSramStore<S> {
        PersistentSramStore::<S>::new(SPDM_STATE_STORE_DRIVER_NUM)
    }

    /// Initializes the persistent session store for `boot_kind`, requiring space
    /// for at least `min_sessions` session records.
    ///
    /// * Returns an error without modifying SRAM if `min_sessions` is `0` or
    ///   exceeds `u8::MAX`, if the persistent SRAM driver is unavailable, or if
    ///   the assigned subregion is smaller than
    ///   `SESSION_STORE_HEADER_SIZE + min_sessions * SESSION_RECORD_SIZE`.
    /// * On [`BootKind::ColdBoot`], zeroizes the entire subregion and writes a
    ///   fresh [`SessionStoreHeader`].
    /// * On [`BootKind::HitlessUpdate`], validates the existing header in
    ///   SRAM; if the header is missing, corrupt, or has a mismatched
    ///   `record_capacity`, reinitializes the subregion to an empty store.
    #[inline(never)]
    pub fn init(boot_kind: BootKind, min_sessions: usize) -> McuResult<Self> {
        if min_sessions == 0 || min_sessions > u8::MAX as usize {
            return Err(INVARIANT);
        }
        let min_required = SESSION_STORE_HEADER_SIZE + min_sessions * SESSION_RECORD_SIZE;
        let total_size = Self::store().size().map_err(|_| INVARIANT)?;
        if total_size < min_required {
            return Err(INVARIANT);
        }
        let cap_usize = (total_size - SESSION_STORE_HEADER_SIZE) / SESSION_RECORD_SIZE;
        let record_capacity =
            NonZeroU8::new(cap_usize.min(u8::MAX as usize) as u8).ok_or(INVARIANT)?;

        let this = Self {
            record_capacity,
            _syscalls: PhantomData,
        };

        let mut hdr = SessionStoreHeader::default();
        if matches!(boot_kind, BootKind::ColdBoot) || this.read_valid_header(&mut hdr).is_err() {
            this.reset_store()?;
        }

        Ok(this)
    }

    /// Returns the number of session slots available in the subregion.
    pub fn record_capacity(&self) -> u16 {
        self.record_capacity.get() as u16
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
            record_capacity: U16::new(self.record_capacity()),
            session_count: U16::new(session_count),
            reserved: U16::new(0),
        }
    }

    fn is_header_valid(&self, hdr: &SessionStoreHeader) -> bool {
        let cap = self.record_capacity();
        hdr.magic.get() == SESSION_STORE_MAGIC
            && hdr.version == SESSION_STORE_VERSION
            && (hdr.flags & !HEADER_FLAGS_MASK) == 0
            && hdr.header_size.get() as usize == SESSION_STORE_HEADER_SIZE
            && hdr.record_size.get() as usize == SESSION_RECORD_SIZE
            && hdr.record_capacity.get() == cap
            && hdr.session_count.get() <= cap
            && hdr.reserved.get() == 0
    }

    fn read_at(&self, offset: usize, buf: &mut [u8]) -> McuResult<()> {
        Self::store().read(offset, buf).map_err(|_| INVARIANT)
    }

    fn write_at(&self, offset: usize, buf: &[u8]) -> McuResult<()> {
        Self::store().write(offset, buf).map_err(|_| INVARIANT)
    }

    fn clear_at(&self, offset: usize, len: usize) -> McuResult<()> {
        Self::store().clear(offset, len).map_err(|_| INVARIANT)
    }

    #[inline(never)]
    fn read_valid_header(&self, hdr: &mut SessionStoreHeader) -> McuResult<()> {
        self.read_at(0, hdr.as_mut_bytes())?;
        if !self.is_header_valid(hdr) {
            return Err(INVARIANT);
        }
        Ok(())
    }

    fn write_header(&self, hdr: &SessionStoreHeader) -> McuResult<()> {
        self.write_at(0, hdr.as_bytes())
    }

    #[inline(never)]
    fn reset_store(&self) -> McuResult<()> {
        self.clear_at(0, 0)?;
        let hdr = self.fresh_header(0);
        self.write_header(&hdr)
    }

    fn read_meta(&self, slot: usize, meta: &mut SessionRecordMeta) -> McuResult<()> {
        self.read_at(Self::slot_offset(slot), meta.as_mut_bytes())
    }
}

impl<S: Syscalls> McuSpdmSessionStore<S> {
    /// Returns whether Responder policy retains sessions with `TerminationPolicy == 1`.
    pub fn retain_session(&self, _session_id: u32) -> bool {
        true
    }

    /// Persists an established session record and its connection negotiation metadata,
    /// returning the assigned persistent slot index.
    #[inline(never)]
    pub fn save_session(&self, session: &PersistedSession<Cmk>) -> McuResult<u16> {
        let mut hdr = SessionStoreHeader::default();
        self.read_valid_header(&mut hdr)?;

        let mut target_slot = None;
        let mut existing_slot = false;
        let mut meta = SessionRecordMeta::default();
        for slot in 0..self.record_capacity() as usize {
            self.read_meta(slot, &mut meta)?;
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
        if !existing_slot && hdr.session_count.get() >= self.record_capacity() {
            return Err(INVARIANT);
        }

        let conn = ConnectionRecordMeta {
            peer_data_transfer_size: U32::new(session.peer_data_transfer_size),
            peer_max_spdm_msg_size: U32::new(session.peer_max_spdm_msg_size),
            peer_cap_flags: U32::new(session.peer_cap_flags),
            version: session.version,
            asym_algo: encode_asym_algo(session.asym_algo),
            other_param_sel: session.other_param_sel,
            key_ex_algo: encode_key_ex_algo(session.key_ex_algo),
        };
        self.write_at(CONNECTION_META_OFFSET, conn.as_bytes())?;

        let base = Self::slot_offset(slot);
        let new_meta = SessionRecordMeta {
            request_seq: U64::new(session.request_seq),
            response_seq: U64::new(session.response_seq),
            session_id: U32::new(session.session_id),
            flags: RECORD_FLAG_VALID,
            reserved: [0; 3],
        };
        self.write_at(
            base + offset_of!(SessionRecord, request_data_secret),
            &session.request_data_secret.0,
        )?;
        self.write_at(
            base + offset_of!(SessionRecord, response_data_secret),
            &session.response_data_secret.0,
        )?;
        self.write_at(base, new_meta.as_bytes())?;

        hdr.flags |= HEADER_FLAG_CONN_VALID;
        if !existing_slot {
            hdr.session_count = U16::new(hdr.session_count.get() + 1);
        }
        if let Err(e) = self.write_header(&hdr) {
            if !existing_slot {
                let _ = self.clear_at(base, SESSION_RECORD_SIZE);
            }
            return Err(e);
        }
        Ok(slot as u16)
    }

    /// Persists the connection's 200-byte running `VCA` SHA-384 context in the store header.
    #[inline(never)]
    pub fn save_vca(&self, vca_context: &[u8]) -> McuResult<()> {
        if vca_context.len() != SHA_CONTEXT_SIZE {
            return Err(INVARIANT);
        }
        let mut hdr = SessionStoreHeader::default();
        self.read_valid_header(&mut hdr)?;
        self.write_at(VCA_CONTEXT_OFFSET, vca_context)?;
        hdr.flags |= HEADER_FLAG_VCA_VALID;
        self.write_header(&hdr)
    }

    /// Returns `true` if a valid `VCA` hash context is marked present in the store header.
    pub fn has_valid_vca(&self) -> McuResult<bool> {
        let mut hdr = SessionStoreHeader::default();
        Ok(self
            .read_valid_header(&mut hdr)
            .is_ok_and(|()| hdr.flags & HEADER_FLAG_VCA_VALID != 0))
    }

    /// Reads the persisted 200-byte `VCA` SHA-384 context into `out` if present and non-zero.
    #[inline(never)]
    pub fn restore_vca(&self, out: &mut [u8]) -> McuResult<bool> {
        if out.len() != SHA_CONTEXT_SIZE {
            return Err(INVARIANT);
        }
        let mut hdr = SessionStoreHeader::default();
        if self.read_valid_header(&mut hdr).is_err() || (hdr.flags & HEADER_FLAG_VCA_VALID == 0) {
            return Ok(false);
        }
        self.read_at(VCA_CONTEXT_OFFSET, out)?;
        if is_all_zero(out) {
            hdr.flags &= !HEADER_FLAG_VCA_VALID;
            self.write_header(&hdr)?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Updates the inbound and outbound sequence numbers for an active retained session at `slot`.
    pub fn update_seq_numbers(
        &self,
        slot: u16,
        request_seq: u64,
        response_seq: u64,
    ) -> McuResult<()> {
        if slot >= self.record_capacity() {
            return Err(INVARIANT);
        }
        let seqs = SeqPair {
            request_seq: U64::new(request_seq),
            response_seq: U64::new(response_seq),
        };
        self.write_at(Self::slot_offset(slot as usize), seqs.as_bytes())
    }

    /// Removes and zeroizes a retained session slot at `slot` after verifying `session_id`.
    #[inline(never)]
    pub fn remove_session(&self, slot: u16, session_id: u32) -> McuResult<()> {
        if slot >= self.record_capacity() {
            return Err(INVARIANT);
        }
        let mut hdr = SessionStoreHeader::default();
        if self.read_valid_header(&mut hdr).is_err() {
            return Ok(());
        }

        let mut meta = SessionRecordMeta::default();
        self.read_meta(slot as usize, &mut meta)?;
        if (meta.flags & RECORD_FLAG_VALID == 0) || meta.session_id.get() != session_id {
            return Err(INVARIANT);
        }

        self.clear_at(Self::slot_offset(slot as usize), SESSION_RECORD_SIZE)?;
        hdr.session_count = U16::new(hdr.session_count.get().saturating_sub(1));
        self.write_header(&hdr)
    }

    /// Clears all retained session records and connection state (`VCA` and negotiation).
    pub fn clear_sessions(&self) -> McuResult<()> {
        self.reset_store()
    }

    /// Restores valid retained sessions into `out` and clears any invalid slots.
    #[inline(never)]
    pub fn restore_sessions(&self, out: &mut [Option<PersistedSession<Cmk>>]) -> McuResult<usize> {
        let mut hdr = SessionStoreHeader::default();
        if self.read_valid_header(&mut hdr).is_err() || (hdr.flags & HEADER_FLAG_CONN_VALID == 0) {
            return Ok(0);
        }

        let mut conn = ConnectionRecordMeta::default();
        self.read_at(CONNECTION_META_OFFSET, conn.as_mut_bytes())?;
        let dts = conn.peer_data_transfer_size.get();
        let max_msg = conn.peer_max_spdm_msg_size.get();
        let valid_conn = SpdmVersion::from_u8(conn.version).is_some()
            && dts >= MIN_DATA_TRANSFER_SIZE
            && max_msg >= dts;
        let (Some(asym_algo), Some(key_ex_algo), true) = (
            decode_asym_algo(conn.asym_algo),
            decode_key_ex_algo(conn.key_ex_algo),
            valid_conn,
        ) else {
            self.reset_store()?;
            return Ok(0);
        };

        let mut restored_count = 0usize;
        let mut meta = SessionRecordMeta::default();
        for slot in 0..self.record_capacity() as usize {
            let base = Self::slot_offset(slot);
            self.read_meta(slot, &mut meta)?;

            if meta.flags & RECORD_FLAG_VALID == 0 {
                continue;
            }

            let session_id = meta.session_id.get();
            let rsp_session_id = (session_id >> 16) as u16;
            let req_seq = meta.request_seq.get();
            let rsp_seq = meta.response_seq.get();

            let duplicate = out[..restored_count]
                .iter()
                .flatten()
                .any(|existing| ((existing.session_id >> 16) as u16) == rsp_session_id);

            if !duplicate
                && restored_count < out.len()
                && req_seq < u64::MAX
                && rsp_seq < u64::MAX
                && meta.reserved == [0; 3]
            {
                let slot_out = &mut out[restored_count];
                let entry = slot_out.insert(PersistedSession {
                    slot: slot as u16,
                    session_id,
                    version: conn.version,
                    asym_algo,
                    other_param_sel: conn.other_param_sel,
                    key_ex_algo,
                    peer_cap_flags: conn.peer_cap_flags.get(),
                    peer_data_transfer_size: dts,
                    peer_max_spdm_msg_size: max_msg,
                    request_data_secret: Cmk([0; CMK_SIZE]),
                    response_data_secret: Cmk([0; CMK_SIZE]),
                    request_seq: req_seq,
                    response_seq: rsp_seq,
                });
                self.read_at(
                    base + offset_of!(SessionRecord, request_data_secret),
                    &mut entry.request_data_secret.0,
                )?;
                self.read_at(
                    base + offset_of!(SessionRecord, response_data_secret),
                    &mut entry.response_data_secret.0,
                )?;
                if !is_all_zero(&entry.request_data_secret.0)
                    && !is_all_zero(&entry.response_data_secret.0)
                {
                    restored_count += 1;
                    continue;
                }
                *slot_out = None;
            }

            self.clear_at(base, SESSION_RECORD_SIZE)?;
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
            slot: 0,
            session_id,
            version: SpdmVersion::V13.to_u8(),
            asym_algo: SpdmPalAsymAlgo::EccP384,
            other_param_sel: 0x02,
            key_ex_algo: SpdmPalKeyExAlgo::Dhe,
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
        let store = McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::ColdBoot, 1).unwrap();
        assert_eq!(store.record_capacity(), 1);
        assert!(store.retain_session(0x0001_AAAA));

        // 2. Save a session, save VCA context, and update sequence numbers.
        let sess = sample_session(0x0001_AAAA);
        let slot = store.save_session(&sess).unwrap();
        assert_eq!(slot, 0);
        let vca_in = [0x5Au8; SHA_CONTEXT_SIZE];
        store.save_vca(&vca_in).unwrap();
        store.update_seq_numbers(slot, 9, 10).unwrap();

        // 3. Simulate HitlessUpdate and restore session + VCA.
        let store_hfu =
            McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::HitlessUpdate, 1).unwrap();
        let mut out = [None];
        let count = store_hfu.restore_sessions(&mut out).unwrap();
        assert_eq!(count, 1);
        let restored = out[0].as_ref().unwrap();
        assert_eq!(restored.slot, 0);
        assert_eq!(restored.session_id, 0x0001_AAAA);
        assert_eq!(restored.other_param_sel, 0x02);
        assert_eq!(restored.key_ex_algo, SpdmPalKeyExAlgo::Dhe);
        assert_eq!(restored.request_seq, 9);
        assert_eq!(restored.response_seq, 10);
        assert_eq!(restored.request_data_secret.0, [0x11; CMK_SIZE]);
        assert_eq!(restored.response_data_secret.0, [0x22; CMK_SIZE]);
        assert!(store_hfu.has_valid_vca().unwrap());
        let mut vca_out = [0u8; SHA_CONTEXT_SIZE];
        assert!(store_hfu.restore_vca(&mut vca_out).unwrap());
        assert_eq!(vca_out, vca_in);

        // 4. Mismatched session_id on remove_session is rejected without clearing the slot.
        assert!(store_hfu
            .remove_session(restored.slot, 0x0001_BBBB)
            .is_err());

        // 5. Remove session with matching (slot, session_id) zeroizes the record slot.
        store_hfu
            .remove_session(restored.slot, 0x0001_AAAA)
            .unwrap();
        let mut out_after = [None];
        assert_eq!(store_hfu.restore_sessions(&mut out_after).unwrap(), 0);
        assert!(driver.mem.borrow()
            [SESSION_STORE_HEADER_SIZE..SESSION_STORE_HEADER_SIZE + SESSION_RECORD_SIZE]
            .iter()
            .all(|&b| b == 0));

        // 5. clear_sessions resets VCA and connection state as well.
        store_hfu.clear_sessions().unwrap();
        assert!(!store_hfu.has_valid_vca().unwrap());
    }

    #[test]
    fn hitless_boot_with_uninitialized_sram_reinitializes_cleanly() {
        let kernel = fake::Kernel::new();
        let driver = FakeSramDriver::new(512);
        kernel.add_driver(&driver);

        let store =
            McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::HitlessUpdate, 1).unwrap();
        assert!(store.retain_session(0x0001_AAAA));
        let mut out = [None];
        assert_eq!(store.restore_sessions(&mut out).unwrap(), 0);
    }

    #[test]
    fn corrupted_record_is_cleared_on_restore() {
        let kernel = fake::Kernel::new();
        let driver = FakeSramDriver::new(512);
        kernel.add_driver(&driver);

        let store = McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::ColdBoot, 1).unwrap();
        store.save_session(&sample_session(0x0002_BBBB)).unwrap();

        // Corrupt reserved byte in slot 0.
        driver.mem.borrow_mut()
            [SESSION_STORE_HEADER_SIZE + offset_of!(SessionRecordMeta, reserved)] = 0xFF;

        let mut out = [None];
        assert_eq!(store.restore_sessions(&mut out).unwrap(), 0);
        assert!(out[0].is_none());
        assert!(driver.mem.borrow()
            [SESSION_STORE_HEADER_SIZE..SESSION_STORE_HEADER_SIZE + SESSION_RECORD_SIZE]
            .iter()
            .all(|&b| b == 0));
    }

    #[test]
    fn init_fails_without_touching_sram_when_subregion_below_min_sessions() {
        // 512 B fits 1 session, not 2; SRAM must remain untouched on error.
        {
            let kernel = fake::Kernel::new();
            let driver = FakeSramDriver::new(512);
            kernel.add_driver(&driver);

            assert!(McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::ColdBoot, 0).is_err());
            assert!(McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::ColdBoot, 2).is_err());
            assert!(
                McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::HitlessUpdate, 2).is_err()
            );
            assert!(driver.mem.borrow().iter().all(|&b| b == 0xAA));
        }

        // 0-byte subregion (e.g. cold boot reserved no space) fails cleanly.
        {
            let kernel = fake::Kernel::new();
            let driver = FakeSramDriver::new(0);
            kernel.add_driver(&driver);
            assert!(
                McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::HitlessUpdate, 1).is_err()
            );
        }

        // Missing capsule (NoDevice) fails cleanly.
        {
            let _kernel = fake::Kernel::new();
            assert!(
                McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::HitlessUpdate, 1).is_err()
            );
        }
    }

    #[test]
    fn hitless_reinitializes_on_capacity_mismatch() {
        let kernel = fake::Kernel::new();
        let size_2_sessions = SESSION_STORE_HEADER_SIZE + 2 * SESSION_RECORD_SIZE;
        let driver = FakeSramDriver::new(size_2_sessions);
        kernel.add_driver(&driver);

        let store = McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::ColdBoot, 2).unwrap();
        assert_eq!(store.record_capacity(), 2);
        store.save_session(&sample_session(0x0001_AAAA)).unwrap();

        // Simulate a prior boot with a different record_capacity (1 vs 2).
        let cap_offset = offset_of!(SessionStoreHeader, record_capacity);
        driver.mem.borrow_mut()[cap_offset..cap_offset + 2].copy_from_slice(&1u16.to_le_bytes());

        let store_hfu =
            McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::HitlessUpdate, 2).unwrap();
        assert_eq!(store_hfu.record_capacity(), 2);
        let mut out = [None, None];
        assert_eq!(store_hfu.restore_sessions(&mut out).unwrap(), 0);
        assert!(driver.mem.borrow()[SESSION_STORE_HEADER_SIZE..]
            .iter()
            .all(|&b| b == 0));

        // Reinitialized store accepts new sessions cleanly.
        let slot = store_hfu
            .save_session(&sample_session(0x0002_BBBB))
            .unwrap();
        assert_eq!(slot, 0);
        let mut out_after = [None, None];
        assert_eq!(store_hfu.restore_sessions(&mut out_after).unwrap(), 1);
    }

    #[test]
    fn hitless_reinitializes_after_disabled_scrub() {
        let kernel = fake::Kernel::new();
        let driver = FakeSramDriver::new(512);
        kernel.add_driver(&driver);

        // Cold boot with retention enabled: persist session + VCA.
        let store = McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::ColdBoot, 1).unwrap();
        store.save_session(&sample_session(0x0001_AAAA)).unwrap();
        store.save_vca(&[0x5Au8; SHA_CONTEXT_SIZE]).unwrap();

        // HFU 1 with retention disabled: scrub the entire SPDM SRAM slice.
        PersistentSramStore::<fake::Syscalls>::new(SPDM_STATE_STORE_DRIVER_NUM)
            .clear(0, 0)
            .unwrap();
        assert!(driver.mem.borrow().iter().all(|&b| b == 0));

        // HFU 2 with retention re-enabled: reinitializes cleanly without resurrecting stale keys.
        let store_hfu2 =
            McuSpdmSessionStore::<fake::Syscalls>::init(BootKind::HitlessUpdate, 1).unwrap();
        let mut out = [None];
        assert_eq!(store_hfu2.restore_sessions(&mut out).unwrap(), 0);
        assert!(!store_hfu2.has_valid_vca().unwrap());

        // New sessions can now be retained across subsequent hitless updates.
        store_hfu2
            .save_session(&sample_session(0x0003_CCCC))
            .unwrap();
        let mut out_after = [None];
        assert_eq!(store_hfu2.restore_sessions(&mut out_after).unwrap(), 1);
        assert_eq!(out_after[0].as_ref().unwrap().session_id, 0x0003_CCCC);
    }
}
