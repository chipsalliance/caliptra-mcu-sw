// Licensed under the Apache-2.0 license

//! Running SHA hashes via Caliptra `CM_SHA_*` mailbox commands.
//!
//! All request/response buffers come from the caller's [`ScratchAlloc`]
//! — never the stack — so calling these from inside an async loop
//! never inflates the task future with multi-kilobyte mailbox-request
//! structs.
//! The crate-private `hash_all_staged` (OCP LOCK) stages them in a caller
//! buffer instead.
//!
//! The 200-byte SHA running-context is held in a caller-supplied buffer
//! (`B: DerefMut<Target = [u8]>`) so [`HashState`] stays pointer-sized
//! in async futures. The buffer is typically allocated from a per-task
//! bitmap pool (spdm-lib) or a heap `Vec` (test environments).

use core::mem::size_of;
use core::ops::{Deref, DerefMut};
use mcu_error::codes::{INTERNAL_BUG, INVARIANT};
use mcu_error::McuResult;
use zerocopy::{little_endian::U32, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::slice::{checked_slice, checked_slice_mut, copy_bytes};
use crate::wire::{
    pad4, populate_checksum, CMB_SHA_CONTEXT_SIZE, CMD_CM_SHA_FINAL, CMD_CM_SHA_INIT,
    CMD_CM_SHA_UPDATE, CM_HASH_ALGO_SHA384, CM_HASH_ALGO_SHA512, MAX_CMB_DATA_SIZE,
};
use crate::ScratchAlloc;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Maximum input bytes per single `CM_SHA_*` mailbox call. Smaller
/// than Caliptra's `MAX_CMB_DATA_SIZE = 4096` so each request fits
/// in a small number of bitmap slots.
pub const SHA_CHUNK_SIZE: usize = 512;
const _: () = assert!(SHA_CHUNK_SIZE <= MAX_CMB_DATA_SIZE);

/// Size (in bytes) of the opaque SHA running-context buffer that
/// callers must allocate for each [`HashState`].
pub const SHA_CONTEXT_SIZE: usize = CMB_SHA_CONTEXT_SIZE;

/// Caliptra-mailbox SHA running-context.
///
/// The 200-byte opaque context blob is stored in a caller-supplied
/// buffer `B`, so `HashState` stays small inline. This is critical
/// for SPDM transcript-tracking where multiple [`HashState`]s live
/// across many async `.await` points — keeping each holder slim
/// avoids ballooning the task future.
///
/// `B` is typically a bitmap-pool guard (`BitmapBytes<'static>` in
/// production) or a `Vec<u8>` in tests.
pub struct HashState<B> {
    inner: B,
}

impl<B: Deref<Target = [u8]> + DerefMut> HashState<B> {
    /// Wrap an existing zeroed buffer as a HashState.
    ///
    /// Buffer must be at least [`CMB_SHA_CONTEXT_SIZE`] bytes.
    /// Caller is responsible for zeroing before first use with
    /// [`sha_init`].
    #[inline]
    pub fn from_buf(buf: B) -> Self {
        Self { inner: buf }
    }

    /// Deep-copy this running hash state into a new buffer.
    pub fn clone_into<B2: Deref<Target = [u8]> + DerefMut>(
        &self,
        mut buf: B2,
    ) -> McuResult<HashState<B2>> {
        let src = checked_slice(&self.inner, 0, CMB_SHA_CONTEXT_SIZE)?;
        let dst = checked_slice_mut(&mut buf, 0, CMB_SHA_CONTEXT_SIZE)?;
        copy_bytes(dst, src)?;
        Ok(HashState { inner: buf })
    }

    /// Borrow the raw 200-byte Caliptra SHA running-context slice.
    #[inline]
    pub fn context_bytes(&self) -> McuResult<&[u8]> {
        self.ctx()
    }

    #[inline]
    fn ctx(&self) -> McuResult<&[u8]> {
        checked_slice(&self.inner, 0, CMB_SHA_CONTEXT_SIZE)
    }

    #[inline]
    fn ctx_mut(&mut self) -> McuResult<&mut [u8]> {
        checked_slice_mut(&mut self.inner, 0, CMB_SHA_CONTEXT_SIZE)
    }
}

/// Hash algorithms supported by Caliptra's `CM_SHA_*` and `CM_SHA_DMA` commands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HashAlgo {
    /// SHA-384 (48-byte digest).
    Sha384,
    /// SHA-512 (64-byte digest).
    Sha512,
}

impl HashAlgo {
    /// Digest size in bytes produced by [`sha_finish`] for this
    /// algorithm.
    #[inline]
    pub const fn hash_size(self) -> usize {
        match self {
            HashAlgo::Sha384 => 48,
            HashAlgo::Sha512 => 64,
        }
    }
}

// ---------------------------------------------------------------------------
// Slim wire types (Caliptra `Cm*` request/response prefixes minus
// the inline 4 KB payload).
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
struct ShaInitPrefix {
    chksum: U32,
    hash_algorithm: U32,
    input_size: U32,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
struct ShaUpdatePrefix {
    chksum: U32,
    context: [u8; CMB_SHA_CONTEXT_SIZE],
    input_size: U32,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
struct ShaCtxResp {
    _chksum: U32,
    _fips_status: U32,
    context: [u8; CMB_SHA_CONTEXT_SIZE],
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
struct ShaFinalRespPrefix {
    _chksum: U32,
    _fips_status: U32,
    data_len: U32,
}

const _: () = assert!(size_of::<ShaInitPrefix>() == 12);
const _: () = assert!(size_of::<ShaUpdatePrefix>() == 4 + CMB_SHA_CONTEXT_SIZE + 4);
const _: () = assert!(size_of::<ShaCtxResp>() == 4 + 4 + CMB_SHA_CONTEXT_SIZE);
const _: () = assert!(size_of::<ShaFinalRespPrefix>() == 12);

const FINAL_RSP_MAX_LEN: usize = size_of::<ShaFinalRespPrefix>() + 64;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Begin a new running hash over a caller-supplied buffer.
///
/// `buf` must be at least [`CMB_SHA_CONTEXT_SIZE`] bytes. The caller
/// allocates the buffer (from bitmap pool, heap, or stack) and passes
/// ownership here.
///
/// `seed` may be any length; data beyond [`SHA_CHUNK_SIZE`] is fed through
/// chunked [`sha_update`] calls after the initial `CM_SHA_INIT`, mirroring
/// how `sha_update` chunks internally.
#[inline(never)]
pub async fn sha_init<A: ScratchAlloc, B: Deref<Target = [u8]> + DerefMut>(
    alloc: &A,
    mut buf: B,
    algo: HashAlgo,
    seed: &[u8],
) -> McuResult<HashState<B>> {
    // Zero the context region before first use.
    checked_slice_mut(&mut buf, 0, CMB_SHA_CONTEXT_SIZE)?.fill(0);
    let mut state = HashState::from_buf(buf);
    let first_len = seed.len().min(SHA_CHUNK_SIZE);
    let first = checked_slice(seed, 0, first_len)?;
    let rest = checked_slice(seed, first_len, seed.len() - first_len)?;
    sha_call(
        alloc,
        CMD_CM_SHA_INIT,
        Some(algo_code(algo)),
        first,
        &mut state,
        None,
    )
    .await?;
    if !rest.is_empty() {
        sha_update(alloc, &mut state, rest).await?;
    }
    Ok(state)
}

/// Append `data` to a running hash. `data` may be any length; this
/// function chunks internally as needed.
#[inline(never)]
pub async fn sha_update<A: ScratchAlloc, B: Deref<Target = [u8]> + DerefMut>(
    alloc: &A,
    state: &mut HashState<B>,
    data: &[u8],
) -> McuResult<()> {
    if data.is_empty() {
        return Ok(());
    }
    for chunk in data.chunks(SHA_CHUNK_SIZE) {
        sha_call(alloc, CMD_CM_SHA_UPDATE, None, chunk, state, None).await?;
    }
    Ok(())
}

/// Finalise the running hash, writing the digest into the prefix of
/// `out`. After this call, `state` is no longer a valid running
/// hash.
#[inline(never)]
pub async fn sha_finish<A: ScratchAlloc, B: Deref<Target = [u8]> + DerefMut>(
    alloc: &A,
    state: &mut HashState<B>,
    out: &mut [u8],
) -> McuResult<()> {
    sha_call(alloc, CMD_CM_SHA_FINAL, None, &[], state, Some(out)).await
}

/// Hash all of `data` and write the digest to `out`.
///
/// `out` must match the selected algorithm's digest size exactly.
#[inline(never)]
pub async fn hash_all<A: ScratchAlloc>(
    alloc: &A,
    algo: HashAlgo,
    data: &[u8],
    out: &mut [u8],
) -> McuResult<()> {
    if out.len() != algo.hash_size() {
        return Err(INVARIANT);
    }
    let context = alloc.alloc(SHA_CONTEXT_SIZE)?;
    let mut state = sha_init(alloc, context, algo, data).await?;
    sha_finish(alloc, &mut state, out).await
}

#[cfg(feature = "ocp-lock")]
pub(crate) use staged::{hash_all_staged, HASH_ALL_STAGED_WORK_SIZE};

/// [`hash_all`] without scratch, for OCP LOCK commands whose large response
/// already fills the MCU mailbox pool.
#[cfg(feature = "ocp-lock")]
mod staged {
    use super::*;

    /// Bytes of caller buffer that [`hash_all_staged`] stages its mailbox I/O in.
    pub(crate) const HASH_ALL_STAGED_WORK_SIZE: usize = size_of::<StagedWork>();

    #[repr(C)]
    #[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
    struct StagedWork {
        req: ShaUpdatePrefix,
        rsp: ShaCtxResp,
    }

    impl StagedWork {
        /// Build the next `chksum | context | input_size` prefix from the last response.
        fn stage_ctx(&mut self, input_size: usize) {
            self.req.chksum = U32::new(0);
            self.req.context = self.rsp.context;
            self.req.input_size = U32::new(input_size as u32);
        }
    }

    /// Like [`hash_all`], but stages each request prefix and response in `work`
    /// instead of scratch, and sends `data` to the mailbox without copying it.
    #[inline(never)]
    pub(crate) async fn hash_all_staged(
        algo: HashAlgo,
        data: &[u8],
        work: &mut [u8; HASH_ALL_STAGED_WORK_SIZE],
        out: &mut [u8],
    ) -> McuResult<()> {
        if out.len() != algo.hash_size() {
            return Err(INVARIANT);
        }
        let work: &mut StagedWork = zerocopy::transmute_mut!(work);
        let mut chunks = data.chunks(MAX_CMB_DATA_SIZE);
        let first = chunks.next().unwrap_or_default();
        let mut init = ShaInitPrefix {
            chksum: U32::new(0),
            hash_algorithm: U32::new(algo_code(algo)),
            input_size: U32::new(first.len() as u32),
        };
        let rsp = work.rsp.as_mut_bytes();
        staged_call(CMD_CM_SHA_INIT, init.as_mut_bytes(), first, rsp).await?;
        for chunk in chunks {
            work.stage_ctx(chunk.len());
            let (req, rsp) = (work.req.as_mut_bytes(), work.rsp.as_mut_bytes());
            staged_call(CMD_CM_SHA_UPDATE, req, chunk, rsp).await?;
        }
        work.stage_ctx(0);
        let (req, rsp) = (work.req.as_mut_bytes(), work.rsp.as_mut_bytes());
        let rsp_len = staged_call(CMD_CM_SHA_FINAL, req, &[], rsp).await?;
        parse_final_rsp(work.rsp.as_bytes(), rsp_len, out)
    }

    /// Send `prefix` then `payload` as one request; the checksum covers both.
    async fn staged_call(
        cmd: u32,
        prefix: &mut [u8],
        payload: &[u8],
        rsp: &mut [u8],
    ) -> McuResult<usize> {
        let chksum = staged_checksum(cmd, prefix, payload);
        *prefix.first_chunk_mut::<4>().ok_or(INVARIANT)? = chksum.to_le_bytes();
        crate::wire::mbox_execute_slice(cmd, Some(&*prefix), payload, rsp).await
    }

    /// Mailbox checksum over `prefix` (checksum field still zero) then `payload`.
    fn staged_checksum(cmd: u32, prefix: &[u8], payload: &[u8]) -> u32 {
        let payload_sum = payload
            .iter()
            .fold(0u32, |sum, b| sum.wrapping_add(u32::from(*b)));
        crate::wire::calc_checksum(cmd, prefix).wrapping_sub(payload_sum)
    }

    #[cfg(test)]
    mod tests {
        extern crate std;
        use super::*;
        use std::vec::Vec;

        #[test]
        fn staged_checksum_matches_contiguous_request() {
            let prefix = [0u8, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0];
            let payload = [0xA5u8, 0x5A, 0xFF];
            let wire: Vec<u8> = prefix.iter().chain(payload.iter()).copied().collect();
            assert_eq!(
                staged_checksum(CMD_CM_SHA_INIT, &prefix, &payload),
                crate::wire::calc_checksum(CMD_CM_SHA_INIT, &wire)
            );
        }
    }
}

/// Copy the digest of a `CM_SHA_FINAL` response of `rsp_len` bytes into `out`.
fn parse_final_rsp(rsp: &[u8], rsp_len: usize, out: &mut [u8]) -> McuResult<()> {
    let prefix_len = size_of::<ShaFinalRespPrefix>();
    if rsp_len < prefix_len {
        return Err(INTERNAL_BUG);
    }
    let prefix = ShaFinalRespPrefix::ref_from_bytes(checked_slice(rsp, 0, prefix_len)?)
        .map_err(|_| INTERNAL_BUG)?;
    let data_len = prefix.data_len.get() as usize;
    let hash_end = prefix_len.checked_add(data_len).ok_or(INVARIANT)?;
    if hash_end > rsp_len || data_len > out.len() {
        return Err(INVARIANT);
    }
    let digest = checked_slice(rsp, prefix_len, data_len)?;
    copy_bytes(checked_slice_mut(out, 0, data_len)?, digest)
}

// ---------------------------------------------------------------------------
// Shared private workhorse — one async state machine for all 3 ops.
// ---------------------------------------------------------------------------

async fn sha_call<A: ScratchAlloc, B: Deref<Target = [u8]> + DerefMut>(
    alloc: &A,
    cmd: u32,
    algo: Option<u32>,
    data: &[u8],
    state: &mut HashState<B>,
    out: Option<&mut [u8]>,
) -> McuResult<()> {
    let chunk_len = data.len();
    let is_init = algo.is_some();
    let is_final = out.is_some();

    let prefix_len = if is_init {
        size_of::<ShaInitPrefix>()
    } else {
        size_of::<ShaUpdatePrefix>()
    };
    let wire_len = pad4(prefix_len + chunk_len);

    let mut req = alloc.alloc(wire_len)?;
    req.fill(0);
    if is_init {
        let prefix = ShaInitPrefix::mut_from_bytes(checked_slice_mut(&mut req, 0, prefix_len)?)
            .map_err(|_| INVARIANT)?;
        prefix.hash_algorithm = U32::new(algo.unwrap_or(0));
        prefix.input_size = U32::new(chunk_len as u32);
    } else {
        let prefix = ShaUpdatePrefix::mut_from_bytes(checked_slice_mut(&mut req, 0, prefix_len)?)
            .map_err(|_| INVARIANT)?;
        copy_bytes(&mut prefix.context, state.ctx()?)?;
        prefix.input_size = U32::new(chunk_len as u32);
    }
    copy_bytes(checked_slice_mut(&mut req, prefix_len, chunk_len)?, data)?;
    populate_checksum(cmd, &mut req)?;

    let rsp_alloc_len = if is_final {
        FINAL_RSP_MAX_LEN
    } else {
        size_of::<ShaCtxResp>()
    };
    let mut rsp = alloc.alloc(rsp_alloc_len)?;
    let rsp_len = execute(cmd, &req, &mut rsp).await?;

    if let Some(out) = out {
        parse_final_rsp(&rsp, rsp_len, out)?;
    } else {
        let parsed = ShaCtxResp::ref_from_bytes(checked_slice(&rsp, 0, size_of::<ShaCtxResp>())?)
            .map_err(|_| INTERNAL_BUG)?;
        copy_bytes(state.ctx_mut()?, &parsed.context)?;
    }
    Ok(())
}

#[inline(never)]
async fn execute(cmd: u32, req: &[u8], rsp: &mut [u8]) -> McuResult<usize> {
    crate::wire::mbox_execute(cmd, req, rsp).await
}

#[inline]
pub(crate) fn algo_code(algo: HashAlgo) -> u32 {
    match algo {
        HashAlgo::Sha384 => CM_HASH_ALGO_SHA384,
        HashAlgo::Sha512 => CM_HASH_ALGO_SHA512,
    }
}
