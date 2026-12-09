/*++

Licensed under the Apache-2.0 license.

File Name:

    lib.rs

Abstract:

    MCU ROM patch blob format, the patch SRAM layout, and the `apply` routine
    shared by the ROM and the host-side patch builder.

--*/

//! A patch is a Start Header, a sequence of operations, and an End Header.
//!
//! - All headers are 4 bytes. Multi-byte fields are little-endian.
//! - The Start Header marks the start of the patch and gives its total size
//!   and the number of Redirect operations.
//! - The End Header marks the end of the patch.
//! - Each operation is an Operation Header, optionally followed by data. There
//!   are two operations:
//!   - Redirect sends calls to a ROM function to a replacement function in
//!     `.patch_funcs`.
//!   - Write Patch Function copies replacement code and constants into
//!     `.patch_funcs`.
//!
//! | Header               | Byte 0 | Byte 1             | Bytes 3:2                            | Followed by                             |
//! |----------------------|--------|--------------------|--------------------------------------|-----------------------------------------|
//! | Start Header         | `0xA1` | redirect count     | patch size in words                  | nothing                                 |
//! | Redirect             | `0xB1` | reserved           | reserved                             | 1 word: Redirect data                   |
//! | Write Patch Function | `0xB2` | data size in words | offset into `.patch_funcs` in words  | data size × 4 bytes: code and constants |
//! | End Header           | `0xA2` | reserved           | reserved                             | nothing                                 |
//!
//! Writers set reserved bytes to zero. The patch size counts every word from
//! the Start Header through the End Header.
//!
//! The Start Header is followed by exactly `redirect count` (1 to
//! [`MAX_REDIRECTS`]) Redirect operations, then only Write Patch Function
//! operations up to the End Header. Write offsets are contiguous: the first
//! Write is at offset 0 and each next one starts where the previous one ended.
//! A Write must not be empty.
//!
//! The Redirect data word holds the ROM target in bits 15:0 and the replacement
//! in bits 31:16. The target is a word offset from the ROM base and the
//! replacement is a word offset into `.patch_funcs`, so a target is always
//! 4-byte aligned. Each target must lie in the patchable ROM range and differ
//! from every other target; each replacement must lie inside the bytes the
//! Writes fill.
//!
//! # Patch SRAM layout
//!
//! `apply` emits the patch SRAM image as one sequential stream of words through
//! [`PatchSram`], starting at the patch SRAM base:
//!
//! | Byte offset  | Contents                                                                                |
//! |--------------|-----------------------------------------------------------------------------------------|
//! | `0x00`       | `total_words`: words pushed, [`PATCH_FUNCS_OFFSET_WORDS`] plus the `.patch_funcs` words |
//! | `0x04`       | redirect count                                                                          |
//! | `0x08..0x48` | [`MAX_REDIRECTS`] [`Redirect`] entries, absolute addresses; unused entries are 0        |
//! | `0x48..`     | `.patch_funcs`: the Write data, in order                                                |
//!
//! `apply` runs from non-patchable ROM before PMP redirects are armed, so it
//! must not reach any patchable code or data: no panic paths, no `memcpy` or
//! `memset`, and no jump tables. That is why it uses checked slice access,
//! arithmetic whose bounds are stated in comments, no array copies, and no
//! `match` over opcode values; keep it that way when editing.
//!
//! The format is hardware-revision independent; the MCU ROM uses it only when
//! built with the `rom-patching` hardware capability.

#![no_std]

use caliptra_mcu_error::McuError;

/// Start Header opcode.
pub const OP_START: u8 = 0xA1;
/// End Header opcode.
pub const OP_END: u8 = 0xA2;
/// Redirect a ROM word to a replacement in `.patch_funcs`.
pub const OP_REDIRECT: u8 = 0xB1;
/// Copy a replacement function into `.patch_funcs`.
pub const OP_WRITE_PATCH_FUNCTION: u8 = 0xB2;

/// Size of one format word, and of every header, in bytes.
pub const WORD_BYTES: usize = 4;
/// Most redirects one patch can hold; each takes one PMP entry.
pub const MAX_REDIRECTS: usize = 8;

/// Patch SRAM byte offset of the `total_words` word. It is pushed first, so it
/// is written whenever the hardware patch-active flag is set.
pub const TOTAL_WORDS_OFFSET: usize = 0x00;
/// Patch SRAM byte offset of the redirect count word.
pub const REDIRECT_COUNT_OFFSET: usize = 0x04;
/// Patch SRAM byte offset of the first [`Redirect`] entry.
pub const REDIRECT_TABLE_OFFSET: usize = 0x08;
/// Size in bytes of one [`Redirect`] entry.
pub const REDIRECT_ENTRY_SIZE: usize = 8;
/// Patch SRAM byte offset of `.patch_funcs`.
pub const PATCH_FUNCS_OFFSET: usize = REDIRECT_TABLE_OFFSET + MAX_REDIRECTS * REDIRECT_ENTRY_SIZE;
/// Word offset of `.patch_funcs`: the words pushed before it.
pub const PATCH_FUNCS_OFFSET_WORDS: usize = PATCH_FUNCS_OFFSET / WORD_BYTES;

const _: () = assert!(PATCH_FUNCS_OFFSET == 0x48);
const _: () = assert!(core::mem::size_of::<Redirect>() == REDIRECT_ENTRY_SIZE);

/// One redirect table entry in patch SRAM, as absolute device addresses.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Redirect {
    /// ROM address execution is redirected from.
    pub target: u32,
    /// `.patch_funcs` address execution is redirected to.
    pub replacement: u32,
}

/// Device addresses and sizes `apply` resolves word offsets against.
pub struct Regions {
    /// ROM start address; Redirect targets are word offsets from it.
    pub rom_base: u32,
    /// First patchable ROM byte, provided by the ROM's linker script.
    pub patchable_start: u32,
    /// One past the last patchable ROM byte, provided by the ROM's linker script.
    pub patchable_end: u32,
    /// Patch SRAM base address; `.patch_funcs` is at [`PATCH_FUNCS_OFFSET`] from it.
    pub patch_sram_base: u32,
    /// Size of `.patch_funcs` in bytes; the Writes must fit in it.
    pub patch_funcs_capacity: u32,
}

/// Sequential word sink for the patch SRAM.
///
/// The first `push` writes the word at the patch SRAM base, and each next one
/// the following word. `apply` never seeks or reads back.
///
/// `apply` calls `push` from non-patchable code, so a ROM implementation must
/// not panic and must be `#[inline(always)]` or placed in `.text.nonpatchable`.
pub trait PatchSram {
    /// Writes `word` to the next patch SRAM word.
    fn push(&mut self, word: u32);
}

/// Encodes a Start Header for a patch that begins with `redirect_count`
/// Redirect operations and is `patch_size_words` words in total.
pub const fn start_header(redirect_count: u8, patch_size_words: u16) -> [u8; 4] {
    let size = patch_size_words.to_le_bytes();
    [OP_START, redirect_count, size[0], size[1]]
}

/// Encodes an End Header.
pub const fn end_header() -> [u8; 4] {
    [OP_END, 0, 0, 0]
}

/// Encodes a Redirect operation: its header and data word.
pub const fn redirect_op(target_words: u16, replacement_words: u16) -> [u8; 8] {
    let t = target_words.to_le_bytes();
    let r = replacement_words.to_le_bytes();
    [OP_REDIRECT, 0, 0, 0, t[0], t[1], r[0], r[1]]
}

/// Encodes a Write Patch Function header. `data_size_words` words must follow.
pub const fn write_op_header(data_size_words: u8, offset_words: u16) -> [u8; 4] {
    let o = offset_words.to_le_bytes();
    [OP_WRITE_PATCH_FUNCTION, data_size_words, o[0], o[1]]
}

// TODO: reject blobs whose reserved bytes are not zero (the encoders write
// zeros, but `apply` does not check them); finer-grained error codes. Unit
// tests still to add: 0 redirects, empty Write ops, duplicate targets,
// non-contiguous Write offsets, range edges, replacement past the written
// bytes, and `total_words` at full capacity.

/// Applies the patch in `blob`: pushes the patch SRAM image (`total_words`, the
/// redirect count, the redirect table, then `.patch_funcs`) into `sram` in order.
///
/// Returns the number of redirects. A blob that is empty or does not start
/// with [`OP_START`] holds no patch, returns `Ok(0)` and pushes nothing. A
/// patch has at least one redirect, so `Ok(0)` always means "no patch".
///
/// The first push turns on the hardware patch-active flag for the rest of the
/// power cycle, so a malformed blob must push nothing: the whole patch is
/// validated in a read-only pass first, then walked again to push. `blob` must
/// not change during the call.
#[cfg_attr(feature = "rom", link_section = ".text.nonpatchable")]
#[inline(never)]
pub fn apply<S: PatchSram>(
    blob: &[u8],
    regions: &Regions,
    sram: &mut S,
) -> Result<usize, McuError> {
    match blob.first() {
        Some(&OP_START) => {}
        _ => return Ok(0),
    }
    let (_, total_words) = validate_and_push::<S>(blob, regions, None, 0)?;
    let (redirect_count, _) = validate_and_push(blob, regions, Some(sram), total_words)?;
    Ok(redirect_count)
}

/// Checks every rule of the patch in `blob`. When `sram` is `Some`, also
/// pushes the patch SRAM image, with `total_words` as the word at
/// [`TOTAL_WORDS_OFFSET`]. Returns the redirect count and the computed
/// `total_words`.
#[cfg_attr(feature = "rom", link_section = ".text.nonpatchable")]
#[inline(never)]
fn validate_and_push<S: PatchSram>(
    blob: &[u8],
    regions: &Regions,
    mut sram: Option<&mut S>,
    total_words: u32,
) -> Result<(usize, u32), McuError> {
    let start_header = match read_word(blob, 0) {
        Some(word) => word.to_le_bytes(),
        None => return Err(McuError::ROM_PATCH_INVALID_FORMAT),
    };
    let redirect_count = start_header[1] as usize;
    if redirect_count > MAX_REDIRECTS {
        return Err(McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
    }
    if redirect_count == 0 {
        return Err(McuError::ROM_PATCH_INVALID_FORMAT);
    }
    // At most 0xFFFF words, so the byte count below cannot overflow.
    let patch_size_words = u16::from_le_bytes([start_header[2], start_header[3]]) as usize;
    if patch_size_words < 2 || patch_size_words * WORD_BYTES > blob.len() {
        return Err(McuError::ROM_PATCH_INVALID_FORMAT);
    }
    let end_idx = patch_size_words - 1;
    match read_word(blob, end_idx) {
        Some(end_header) if end_header.to_le_bytes()[0] == OP_END => {}
        _ => return Err(McuError::ROM_PATCH_INVALID_FORMAT),
    }
    let capacity = regions.patch_funcs_capacity as usize;

    push(&mut sram, total_words);
    push(&mut sram, redirect_count as u32);
    let (header_idx, replacement_end) =
        push_redirects(blob, regions, &mut sram, redirect_count, end_idx)?;
    let write_end = push_patch_funcs(blob, capacity, &mut sram, header_idx, end_idx)?;

    if replacement_end > write_end {
        return Err(McuError::ROM_PATCH_OUT_OF_RANGE);
    }
    // Implied by `write_end <= capacity`, but the ROM's patch SRAM probe
    // relies on this bound, so keep it explicit.
    let computed_total_words = PATCH_FUNCS_OFFSET_WORDS + write_end / WORD_BYTES;
    if computed_total_words > PATCH_FUNCS_OFFSET_WORDS + capacity / WORD_BYTES {
        return Err(McuError::ROM_PATCH_OUT_OF_RANGE);
    }
    Ok((redirect_count, computed_total_words as u32))
}

/// Checks the `redirect_count` Redirects that follow the Start Header and
/// pushes them as the redirect table, zero-filled to [`MAX_REDIRECTS`]
/// entries. Returns the word index of the next operation header and the end,
/// in bytes from the `.patch_funcs` base, of the furthest replacement.
#[cfg_attr(feature = "rom", link_section = ".text.nonpatchable")]
#[inline(always)]
fn push_redirects<S: PatchSram>(
    blob: &[u8],
    regions: &Regions,
    sram: &mut Option<&mut S>,
    redirect_count: usize,
    end_idx: usize,
) -> Result<(usize, usize), McuError> {
    let patch_funcs_base = regions
        .patch_sram_base
        .wrapping_add(PATCH_FUNCS_OFFSET as u32);
    // `header_idx` is the word index in `blob` of the next operation header;
    // it is at most `end_idx`, so the index arithmetic cannot overflow.
    let mut header_idx = 1;
    let mut replacement_end = 0;
    let mut redirect_idx = 0;
    while redirect_idx < redirect_count {
        let data_idx = header_idx + 1;
        if data_idx >= end_idx {
            return Err(McuError::ROM_PATCH_INVALID_FORMAT);
        }
        match read_word(blob, header_idx) {
            Some(op_header) if op_header.to_le_bytes()[0] == OP_REDIRECT => {}
            _ => return Err(McuError::ROM_PATCH_INVALID_FORMAT),
        }
        let redirect_word = match read_word(blob, data_idx) {
            Some(word) => word,
            None => return Err(McuError::ROM_PATCH_INVALID_FORMAT),
        };
        let target_words = redirect_word & 0xFFFF;
        let target = match regions
            .rom_base
            .checked_add(target_words * WORD_BYTES as u32)
        {
            Some(target) => target,
            None => return Err(McuError::ROM_PATCH_OUT_OF_RANGE),
        };
        match target.checked_add(WORD_BYTES as u32) {
            Some(target_end)
                if regions.patchable_start <= target && target_end <= regions.patchable_end => {}
            _ => return Err(McuError::ROM_PATCH_OUT_OF_RANGE),
        }
        // Redirects are contiguous from word 1, so redirect `earlier_idx`'s
        // data word is at word `2 + 2 * earlier_idx`.
        let mut earlier_idx = 0;
        while earlier_idx < redirect_idx {
            match read_word(blob, 2 + 2 * earlier_idx) {
                Some(earlier_word) if earlier_word & 0xFFFF != target_words => {}
                _ => return Err(McuError::ROM_PATCH_INVALID_FORMAT),
            }
            earlier_idx += 1;
        }
        // At most 0xFFFF * 4; the caller checks it against the written bytes.
        let replacement_offset = (redirect_word >> 16) as usize * WORD_BYTES;
        if replacement_offset + WORD_BYTES > replacement_end {
            replacement_end = replacement_offset + WORD_BYTES;
        }
        push(sram, target);
        push(
            sram,
            patch_funcs_base.wrapping_add(replacement_offset as u32),
        );
        header_idx = data_idx + 1;
        redirect_idx += 1;
    }
    while redirect_idx < MAX_REDIRECTS {
        push(sram, 0);
        push(sram, 0);
        redirect_idx += 1;
    }
    Ok((header_idx, replacement_end))
}

/// Checks the Write Patch Function operations from word `header_idx` up to the
/// End Header and pushes their data as `.patch_funcs`. Returns `write_end`, the
/// bytes written: the last Write's offset plus its size, at most
/// 0xFFFF * 4 + 0xFF * 4. `header_idx` is at most `end_idx`, so the index
/// arithmetic cannot overflow.
#[cfg_attr(feature = "rom", link_section = ".text.nonpatchable")]
#[inline(always)]
fn push_patch_funcs<S: PatchSram>(
    blob: &[u8],
    capacity: usize,
    sram: &mut Option<&mut S>,
    mut header_idx: usize,
    end_idx: usize,
) -> Result<usize, McuError> {
    let mut write_end = 0;
    while header_idx < end_idx {
        let op_header = match read_word(blob, header_idx) {
            Some(word) => word.to_le_bytes(),
            None => return Err(McuError::ROM_PATCH_INVALID_FORMAT),
        };
        let data_words = op_header[1] as usize;
        let write_start = u16::from_le_bytes([op_header[2], op_header[3]]) as usize * WORD_BYTES;
        if op_header[0] != OP_WRITE_PATCH_FUNCTION || data_words == 0 || write_start != write_end {
            return Err(McuError::ROM_PATCH_INVALID_FORMAT);
        }
        let data_idx = header_idx + 1;
        let next_header_idx = data_idx + data_words;
        if next_header_idx > end_idx {
            return Err(McuError::ROM_PATCH_INVALID_FORMAT);
        }
        write_end = write_start + data_words * WORD_BYTES;
        if write_end > capacity {
            return Err(McuError::ROM_PATCH_OUT_OF_RANGE);
        }
        let mut word_idx = data_idx;
        while word_idx < next_header_idx {
            match read_word(blob, word_idx) {
                Some(word) => push(sram, word),
                None => return Err(McuError::ROM_PATCH_INVALID_FORMAT),
            }
            word_idx += 1;
        }
        header_idx = next_header_idx;
    }
    Ok(write_end)
}

/// Pushes `word` into `sram` if there is one.
#[inline(always)]
fn push<S: PatchSram>(sram: &mut Option<&mut S>, word: u32) {
    if let Some(sram) = sram {
        sram.push(word);
    }
}

/// Reads the little-endian word at word index `idx`, if it lies inside `blob`.
#[cfg_attr(feature = "rom", link_section = ".text.nonpatchable")]
fn read_word(blob: &[u8], idx: usize) -> Option<u32> {
    let byte_start = idx.wrapping_mul(WORD_BYTES);
    match blob.get(byte_start..byte_start.wrapping_add(WORD_BYTES)) {
        Some(bytes) => match bytes.try_into() {
            Ok(bytes) => Some(u32::from_le_bytes(bytes)),
            Err(_) => None,
        },
        None => None,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    const SRAM_BASE: u32 = 0x2120_0000;
    const FUNCS_BASE: u32 = SRAM_BASE + PATCH_FUNCS_OFFSET as u32;
    /// Patchable ROM is words 0x40..0x80 from `rom_base`.
    const REGIONS: Regions = Regions {
        rom_base: 0x8000_0000,
        patchable_start: 0x8000_0100,
        patchable_end: 0x8000_0200,
        patch_sram_base: SRAM_BASE,
        patch_funcs_capacity: 32,
    };

    impl PatchSram for Vec<u32> {
        fn push(&mut self, word: u32) {
            Vec::push(self, word);
        }
    }

    /// Wraps `ops` in a Start Header with `redirect_count` and an End Header.
    fn patch(redirect_count: u8, ops: &[&[u8]]) -> Vec<u8> {
        let body = ops.concat();
        let words = (body.len() / WORD_BYTES + 2) as u16;
        [
            &start_header(redirect_count, words)[..],
            &body,
            &end_header(),
        ]
        .concat()
    }

    fn write(offset_words: u16, data: &[u8]) -> Vec<u8> {
        let words = (data.len() / WORD_BYTES) as u8;
        [&write_op_header(words, offset_words)[..], data].concat()
    }

    /// Runs `apply` and returns its result and the pushed words.
    fn run(blob: &[u8]) -> (Result<usize, McuError>, Vec<u32>) {
        let mut sram = Vec::new();
        let result = apply(blob, &REGIONS, &mut sram);
        (result, sram)
    }

    #[test]
    fn redirect_and_write() {
        let blob = patch(
            1,
            &[
                &redirect_op(0x41, 1),
                &write(0, &[1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12]),
            ],
        );
        let mut expected = std::vec![20, 1, 0x8000_0104, FUNCS_BASE + 4];
        expected.extend([0; 14]);
        expected.extend([1, 0x1234_5678]);
        let (result, words) = run(&blob);
        assert_eq!((result, &words), (Ok(1), &expected));
        assert_eq!(words.len(), words[TOTAL_WORDS_OFFSET / WORD_BYTES] as usize);
    }

    #[test]
    fn no_patch() {
        assert_eq!(run(&[]), (Ok(0), Vec::new()));
        assert_eq!(run(&[0; 64]), (Ok(0), Vec::new()));
    }

    #[test]
    fn errors_push_nothing() {
        let redirect: &[u8] = &redirect_op(0x40, 0);
        let ok_write = write(0, &[9; 4]);
        let cases = [
            (
                patch(9, &[redirect, &ok_write]),
                McuError::ROM_PATCH_TOO_MANY_REDIRECTS,
            ),
            (
                patch(1, &[&ok_write, redirect]),
                McuError::ROM_PATCH_INVALID_FORMAT,
            ),
            // Raised only after the whole patch is walked (the replacement at
            // word 1 is past the 1-word Write), so it also shows that a late
            // error pushes nothing.
            (
                patch(1, &[&redirect_op(0x40, 1), &ok_write]),
                McuError::ROM_PATCH_OUT_OF_RANGE,
            ),
        ];
        for (i, (blob, error)) in cases.iter().enumerate() {
            assert_eq!(run(blob), (Err(*error), Vec::new()), "case {i}");
        }
    }
}
