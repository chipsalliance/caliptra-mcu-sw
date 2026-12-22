/*++

Licensed under the Apache-2.0 license.

File Name:

    mailbox.rs

Abstract:

    Caliptra mailbox commands.

--*/

use crate::{err_code, fatal_error};
use caliptra_api::mailbox::{
    CmShaFinalResp, CmShaInitResp, CommandId, CMB_SHA_CONTEXT_SIZE, MAX_CMB_DATA_SIZE,
};
use caliptra_mcu_error::McuError;
use caliptra_mcu_romtime::{CaliptraSoC, HexWord};

/// Read mailbox response words into a u8 buffer.
fn read_resp(soc_manager: &mut CaliptraSoC, resp_buf: &mut [u8], label: &str) {
    let resp_size = resp_buf.len();
    match soc_manager.finish_mailbox_resp(resp_size, resp_size) {
        Err(err) => {
            caliptra_mcu_romtime::println!(
                "[mcu-rom] {} finish error: {}",
                label,
                HexWord(err_code(&err))
            );
            fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH);
        }
        Ok(Some(resp_iter)) => {
            let mut offset = 0;
            for word in resp_iter {
                for &b in &word.to_le_bytes() {
                    if offset < resp_buf.len() {
                        resp_buf[offset] = b;
                        offset += 1;
                    }
                }
            }
        }
        Ok(None) => {
            caliptra_mcu_romtime::println!("[mcu-rom] {} no response", label);
            fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH);
        }
    }
}

/// CmHashAlgorithm::Sha384 value (matches caliptra-api enum).
const CM_HASH_ALGORITHM_SHA384: u32 = 1;

/// Maximum number of u32 data words per CM_SHA chunk.
const CHUNK_DWORDS: usize = MAX_CMB_DATA_SIZE / 4;

/// Number of u32 words in a SHA context.
const CTX_DWORDS: usize = CMB_SHA_CONTEXT_SIZE / 4;

/// Wrapping byte-sum of a u32 word (sums its 4 LE bytes).
fn word_byte_sum(w: u32) -> u32 {
    let b = w.to_le_bytes();
    (b[0] as u32)
        .wrapping_add(b[1] as u32)
        .wrapping_add(b[2] as u32)
        .wrapping_add(b[3] as u32)
}

/// Wrapping byte-sum over an iterator of u32 words.
fn u32_byte_sum(data: impl Iterator<Item = u32>) -> u32 {
    data.fold(0u32, |acc, w| acc.wrapping_add(word_byte_sum(w)))
}

/// Interpret a `[u8; CMB_SHA_CONTEXT_SIZE]` as `&[u32; CTX_DWORDS]`.
fn ctx_as_u32(ctx: &[u8; CMB_SHA_CONTEXT_SIZE]) -> &[u32; CTX_DWORDS] {
    // Safety: CMB_SHA_CONTEXT_SIZE is a multiple of 4 and the array is
    // stack-allocated with natural alignment.
    unsafe { &*(ctx.as_ptr() as *const [u32; CTX_DWORDS]) }
}

/// Compute SHA-384 of `data` using
/// CM_SHA_INIT / UPDATE / FINAL streaming mailbox commands. Returns the
/// 48-byte digest.
///
/// Data words are passed directly to the mailbox via u32 iterators, avoiding
/// the ~4 KiB stack allocations that the request structs would otherwise
/// require. Cloned iterators must yield the same words for the checksum and
/// mailbox payload.
pub fn cm_sha384(
    soc_manager: &mut CaliptraSoC,
    mut data: impl ExactSizeIterator<Item = u32> + Clone,
) -> [u8; 48] {
    let mut sha_context = cm_sha_init(soc_manager, data.clone().take(CHUNK_DWORDS));

    while data.len() > CHUNK_DWORDS {
        // Drop the chunk just sent. `data` may read a word for each one it
        // skips, so skipping from the start every time would be quadratic.
        data.nth(CHUNK_DWORDS - 1);
        let chunk = data.clone().take(CHUNK_DWORDS);
        cm_sha_update(soc_manager, chunk, &mut sha_context);
    }

    cm_sha_final(soc_manager, &[], sha_context)
}

/// Send CM_SHA_INIT with the first data chunk and return the SHA context.
#[inline(never)]
fn cm_sha_init(
    soc_manager: &mut CaliptraSoC,
    chunk: impl ExactSizeIterator<Item = u32> + Clone,
) -> [u8; CMB_SHA_CONTEXT_SIZE] {
    let cmd: u32 = CommandId::CM_SHA_INIT.into();
    let hash_algorithm = CM_HASH_ALGORITHM_SHA384;
    let input_size = (chunk.len() * 4) as u32;

    let mut sum = word_byte_sum(cmd);
    sum = sum.wrapping_add(word_byte_sum(hash_algorithm));
    sum = sum.wrapping_add(word_byte_sum(input_size));
    sum = sum.wrapping_add(u32_byte_sum(chunk.clone()));
    let checksum = 0u32.wrapping_sub(sum);

    // CmShaInitReq: chksum(4) + hash_algorithm(4) + input_size(4) + input(MAX_CMB_DATA_SIZE)
    let total_bytes = 4 + 4 + 4 + MAX_CMB_DATA_SIZE;
    let padding = CHUNK_DWORDS - chunk.len();

    let iter = core::iter::once(checksum)
        .chain(core::iter::once(hash_algorithm))
        .chain(core::iter::once(input_size))
        .chain(chunk)
        .chain(core::iter::repeat_n(0u32, padding));

    if let Err(err) = soc_manager.start_mailbox_req(cmd, total_bytes, iter) {
        caliptra_mcu_romtime::println!(
            "[mcu-rom] CM_SHA_INIT start error: {}",
            HexWord(err_code(&err))
        );
        fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH);
    }

    let mut resp_buf = [0u8; core::mem::size_of::<CmShaInitResp>()];
    read_resp(soc_manager, &mut resp_buf, "CM_SHA_INIT");

    let mut sha_context = [0u8; CMB_SHA_CONTEXT_SIZE];
    match resp_buf.get(8..8 + CMB_SHA_CONTEXT_SIZE) {
        Some(src) => unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                sha_context.as_mut_ptr(),
                CMB_SHA_CONTEXT_SIZE,
            )
        },
        None => fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH),
    }
    sha_context
}

/// Send CM_SHA_UPDATE for one middle chunk, updating the SHA context in place.
#[inline(never)]
fn cm_sha_update(
    soc_manager: &mut CaliptraSoC,
    chunk: impl ExactSizeIterator<Item = u32> + Clone,
    sha_context: &mut [u8; CMB_SHA_CONTEXT_SIZE],
) {
    let cmd: u32 = CommandId::CM_SHA_UPDATE.into();
    let input_size = (chunk.len() * 4) as u32;
    let ctx = ctx_as_u32(sha_context);

    let mut sum = word_byte_sum(cmd);
    sum = sum.wrapping_add(u32_byte_sum(ctx.iter().copied()));
    sum = sum.wrapping_add(word_byte_sum(input_size));
    sum = sum.wrapping_add(u32_byte_sum(chunk.clone()));
    let checksum = 0u32.wrapping_sub(sum);

    let total_bytes = 4 + CMB_SHA_CONTEXT_SIZE + 4 + MAX_CMB_DATA_SIZE;
    let padding = CHUNK_DWORDS - chunk.len();

    let iter = core::iter::once(checksum)
        .chain(ctx.iter().copied())
        .chain(core::iter::once(input_size))
        .chain(chunk)
        .chain(core::iter::repeat_n(0u32, padding));

    if let Err(err) = soc_manager.start_mailbox_req(cmd, total_bytes, iter) {
        caliptra_mcu_romtime::println!(
            "[mcu-rom] CM_SHA_UPDATE start error: {}",
            HexWord(err_code(&err))
        );
        fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH);
    }

    let mut resp_buf = [0u8; core::mem::size_of::<CmShaInitResp>()];
    read_resp(soc_manager, &mut resp_buf, "CM_SHA_UPDATE");

    match resp_buf.get(8..8 + CMB_SHA_CONTEXT_SIZE) {
        Some(src) => unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr(),
                sha_context.as_mut_ptr(),
                CMB_SHA_CONTEXT_SIZE,
            )
        },
        None => fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH),
    }
}

/// Send CM_SHA_FINAL with any remaining data and return the 48-byte digest.
#[inline(never)]
fn cm_sha_final(
    soc_manager: &mut CaliptraSoC,
    remaining: &[u32],
    sha_context: [u8; CMB_SHA_CONTEXT_SIZE],
) -> [u8; 48] {
    let cmd: u32 = CommandId::CM_SHA_FINAL.into();
    let input_size = (remaining.len() * 4) as u32;
    let ctx = ctx_as_u32(&sha_context);

    let mut sum = word_byte_sum(cmd);
    sum = sum.wrapping_add(u32_byte_sum(ctx.iter().copied()));
    sum = sum.wrapping_add(word_byte_sum(input_size));
    sum = sum.wrapping_add(u32_byte_sum(remaining.iter().copied()));
    let checksum = 0u32.wrapping_sub(sum);

    let total_bytes = 4 + CMB_SHA_CONTEXT_SIZE + 4 + MAX_CMB_DATA_SIZE;
    let padding = CHUNK_DWORDS - remaining.len();

    let iter = core::iter::once(checksum)
        .chain(ctx.iter().copied())
        .chain(core::iter::once(input_size))
        .chain(remaining.iter().copied())
        .chain(core::iter::repeat_n(0u32, padding));

    if let Err(err) = soc_manager.start_mailbox_req(cmd, total_bytes, iter) {
        caliptra_mcu_romtime::println!(
            "[mcu-rom] CM_SHA_FINAL start error: {}",
            HexWord(err_code(&err))
        );
        fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH);
    }

    let mut resp_buf = [0u8; core::mem::size_of::<CmShaFinalResp>()];
    read_resp(soc_manager, &mut resp_buf, "CM_SHA_FINAL");

    // CmShaFinalResp: hdr(8) + data_len(4) + hash(64)
    let mut digest = [0u8; 48];
    match resp_buf.get(12..12 + 48) {
        Some(src) => unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), digest.as_mut_ptr(), 48)
        },
        None => fatal_error(McuError::ROM_COLD_BOOT_ROM_DIGEST_MISMATCH),
    }
    digest
}
