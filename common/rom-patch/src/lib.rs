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
//! Reserved bytes must be zero. The patch size counts every word from the
//! Start Header through the End Header.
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
//! [`apply`] rejects a patch that breaks any of these rules, and a patch given
//! inconsistent or misaligned [`Regions`], before pushing anything.
//!
//! # Patch SRAM layout
//!
//! [`apply`] emits the patch SRAM image as one sequential stream of words
//! through [`PatchSram`], starting at the patch SRAM base:
//!
//! | Byte offset  | Contents                                                                                |
//! |--------------|-----------------------------------------------------------------------------------------|
//! | `0x00`       | `total_words`: words pushed, [`PATCH_FUNCS_OFFSET_WORDS`] plus the `.patch_funcs` words |
//! | `0x04`       | redirect count                                                                          |
//! | `0x08..0x48` | [`MAX_REDIRECTS`] [`Redirect`] entries, absolute addresses; unused entries are 0        |
//! | `0x48..`     | `.patch_funcs`: the Write data, in order                                                |
//!
//! [`apply`] runs from non-patchable ROM before PMP redirects are armed, so it
//! must not reach any patchable code or data: no panic paths, no `memcpy` or
//! `memset`, and no jump tables. Keep `parse` and `load` inlined into `apply`
//! and verify the linked RV32 `.text.nonpatchable` disassembly when editing.
//!
//! The format is hardware-revision independent; the MCU ROM uses it only when
//! built with the `rom-patching` hardware capability.

#![no_std]

use core::num::NonZeroUsize;

use caliptra_mcu_error::McuError;
use zerocopy::little_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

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
/// Size in bytes of the reference staging SRAM source. Other integrator sources
/// advertise their own capacity; the ROM reads only the declared patch size.
pub const BLOB_AREA_SIZE: usize = 4096;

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
const _: () = assert!(core::mem::size_of::<StartHeader>() == WORD_BYTES);
const _: () = assert!(core::mem::size_of::<EndHeader>() == WORD_BYTES);
const _: () = assert!(core::mem::size_of::<RedirectOp>() == 2 * WORD_BYTES);
const _: () = assert!(core::mem::size_of::<WriteOpHeader>() == WORD_BYTES);
const _: () = assert!(core::mem::size_of::<Redirect>() == REDIRECT_ENTRY_SIZE);

/// Wire-format Start Header (4 bytes, little-endian).
#[repr(C)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
pub struct StartHeader {
    opcode: u8,
    redirect_count: u8,
    patch_size_words: U16,
}

impl StartHeader {
    /// Creates a Start Header for a patch with `redirect_count` Redirect ops
    /// and `patch_size_words` total words (Start Header through End Header).
    pub const fn new(redirect_count: u8, patch_size_words: u16) -> Self {
        Self {
            opcode: OP_START,
            redirect_count,
            patch_size_words: U16::new(patch_size_words),
        }
    }
}

/// Wire-format End Header (4 bytes, little-endian).
#[repr(C)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
pub struct EndHeader {
    opcode: u8,
    reserved: [u8; 3],
}

impl EndHeader {
    /// Creates an End Header with zeroed reserved bytes.
    pub const fn new() -> Self {
        Self {
            opcode: OP_END,
            reserved: [0; 3],
        }
    }
}

impl Default for EndHeader {
    fn default() -> Self {
        Self::new()
    }
}

/// Wire-format Redirect operation: 4-byte header followed by 4-byte data word.
#[repr(C)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
pub struct RedirectOp {
    opcode: u8,
    reserved: [u8; 3],
    target_words: U16,
    replacement_words: U16,
}

impl RedirectOp {
    /// Creates a Redirect operation from word offsets into ROM and `.patch_funcs`.
    pub const fn new(target_words: u16, replacement_words: u16) -> Self {
        Self {
            opcode: OP_REDIRECT,
            reserved: [0; 3],
            target_words: U16::new(target_words),
            replacement_words: U16::new(replacement_words),
        }
    }
}

/// Wire-format Write Patch Function header (4 bytes, little-endian).
/// `data_words` 32-bit words must immediately follow.
#[repr(C)]
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
pub struct WriteOpHeader {
    opcode: u8,
    data_words: u8,
    offset_words: U16,
}

impl WriteOpHeader {
    /// Creates a Write Patch Function header for `data_words` words at `offset_words`.
    pub const fn new(data_words: u8, offset_words: u16) -> Self {
        Self {
            opcode: OP_WRITE_PATCH_FUNCTION,
            data_words,
            offset_words: U16::new(offset_words),
        }
    }
}

/// One redirect table entry in patch SRAM, as absolute device addresses.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Redirect {
    /// ROM address execution is redirected from.
    pub target: u32,
    /// `.patch_funcs` address execution is redirected to.
    pub replacement: u32,
}

/// Device addresses and sizes [`apply`] resolves word offsets against.
///
/// Validation requires 4-byte aligned `rom_base` and `patch_sram_base`,
/// `patchable_start <= patchable_end`, and
/// `patch_sram_base + PATCH_FUNCS_OFFSET + patch_funcs_capacity` to fit in a
/// `u32`; otherwise, for a blob that holds a patch, validation returns
/// [`McuError::ROM_PATCH_INVALID_REGIONS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

impl Regions {
    #[inline(always)]
    fn validate(&self) -> Result<ValidatedRegions, McuError> {
        let word_mask = (WORD_BYTES as u32) - 1;
        if (self.rom_base & word_mask) != 0
            || (self.patch_sram_base & word_mask) != 0
            || self.patchable_start > self.patchable_end
        {
            return Err(McuError::ROM_PATCH_INVALID_REGIONS);
        }
        let patch_funcs_base = self
            .patch_sram_base
            .checked_add(PATCH_FUNCS_OFFSET as u32)
            .ok_or(McuError::ROM_PATCH_INVALID_REGIONS)?;
        patch_funcs_base
            .checked_add(self.patch_funcs_capacity)
            .ok_or(McuError::ROM_PATCH_INVALID_REGIONS)?;
        Ok(ValidatedRegions {
            rom_base: self.rom_base,
            patchable_start: self.patchable_start,
            patchable_end: self.patchable_end,
            patch_funcs_base,
            patch_funcs_capacity_words: (self.patch_funcs_capacity as usize) / WORD_BYTES,
        })
    }
}

/// Regions whose alignment, ordering, and SRAM end address have been checked.
#[derive(Clone, Copy)]
struct ValidatedRegions {
    rom_base: u32,
    patchable_start: u32,
    patchable_end: u32,
    patch_funcs_base: u32,
    patch_funcs_capacity_words: usize,
}

/// Sequential word sink for the patch SRAM.
///
/// The first `push` writes the word at the patch SRAM base, and each next one
/// the following word. [`apply`] never seeks or reads back.
///
/// [`apply`] calls `push` from non-patchable code, so a ROM implementation must
/// not panic and must be `#[inline(always)]` or placed in `.text.nonpatchable`.
pub trait PatchSram {
    /// Writes `word` to the next patch SRAM word.
    fn push(&mut self, word: u32);
}

/// Integrator-selected patch storage, addressed in little-endian 32-bit words.
///
/// ROM implementations must not panic or call patchable code. Implement methods
/// with `#[inline(always)]` or place them in `.text.nonpatchable`.
/// Storage must remain unchanged from validation through loading. An integrator
/// may snapshot mutable storage in `validate`, provided subsequent reads use
/// that snapshot. Neither the default validator nor the loader makes a copy.
pub trait RomPatchSource {
    fn capacity_words(&self) -> usize;
    fn read_word(&mut self, word_index: usize) -> Result<u32, McuError>;

    /// Validate the source using the shared format and region checks.
    /// Overrides can prepare a stable view before calling [`validate_source`].
    #[inline(always)]
    fn validate(
        &mut self,
        regions: &Regions,
    ) -> Result<Option<ValidatedPatch<'_, Self>>, McuError> {
        validate_source(self, regions)
    }
}

/// Validated metadata borrowing the source that will be loaded.
///
/// Fields are private so source implementations must use [`validate_source`]
/// to obtain this proof of the common format, bounds, and region checks.
pub struct ValidatedPatch<'a, R: RomPatchSource + ?Sized> {
    source: &'a mut R,
    patch_words: usize,
    rom_base: u32,
    patch_funcs_base: u32,
    total_words: u32,
    redirect_count: NonZeroUsize,
}

impl<'a, R: RomPatchSource + ?Sized> ValidatedPatch<'a, R> {
    /// Parses and validates a patch blob without writing to patch SRAM.
    ///
    /// Returns `Ok(None)` if `blob` is empty or does not start with [`OP_START`].
    /// Returns `Err(McuError::ROM_PATCH_*)` if the blob or `regions` is invalid.
    #[inline(always)]
    fn parse(source: &'a mut R, regions: &Regions) -> Result<Option<Self>, McuError> {
        if source.capacity_words() == 0 {
            return Ok(None);
        }
        let start = source.read_word(0)?;
        if start as u8 != OP_START {
            return Ok(None);
        }
        let regions = regions.validate()?;

        let redirect_count = ((start >> 8) & 0xff) as usize;
        if redirect_count > MAX_REDIRECTS {
            return Err(McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
        }
        let redirect_count =
            NonZeroUsize::new(redirect_count).ok_or(McuError::ROM_PATCH_NO_REDIRECTS)?;

        let patch_size_words = (start >> 16) as usize;
        if patch_size_words < 2 || patch_size_words > source.capacity_words() {
            return Err(McuError::ROM_PATCH_INVALID_SIZE);
        }
        let end = source.read_word(patch_size_words - 1)?;
        if end as u8 != OP_END {
            return Err(McuError::ROM_PATCH_MISSING_END_HEADER);
        }
        if end >> 8 != 0 {
            return Err(McuError::ROM_PATCH_RESERVED_NOT_ZERO);
        }

        let writes_start = 1 + redirect_count.get() * 2;
        if writes_start > patch_size_words - 1 {
            return Err(McuError::ROM_PATCH_OP_OVERRUN);
        }

        let mut replacement_end_words: usize = 0;
        for idx in 0..redirect_count.get() {
            let op = source.read_word(1 + idx * 2)?;
            if op as u8 != OP_REDIRECT {
                return Err(McuError::ROM_PATCH_UNEXPECTED_OPCODE);
            }
            if op >> 8 != 0 {
                return Err(McuError::ROM_PATCH_RESERVED_NOT_ZERO);
            }
            let data = source.read_word(2 + idx * 2)?;
            let target_words = data & 0xffff;
            let target_offset = target_words.wrapping_mul(WORD_BYTES as u32);
            let target = regions
                .rom_base
                .checked_add(target_offset)
                .ok_or(McuError::ROM_PATCH_TARGET_OUT_OF_RANGE)?;
            let target_end = target
                .checked_add(WORD_BYTES as u32)
                .ok_or(McuError::ROM_PATCH_TARGET_OUT_OF_RANGE)?;
            if target < regions.patchable_start || target_end > regions.patchable_end {
                return Err(McuError::ROM_PATCH_TARGET_OUT_OF_RANGE);
            }
            for prev in 0..idx {
                if source.read_word(2 + prev * 2)? & 0xffff == target_words {
                    return Err(McuError::ROM_PATCH_DUPLICATE_TARGET);
                }
            }
            let rep_end_words = ((data >> 16) as usize).wrapping_add(1);
            if rep_end_words > replacement_end_words {
                replacement_end_words = rep_end_words;
            }
        }

        let mut cursor = writes_start;
        let mut write_end_words: usize = 0;
        while cursor < patch_size_words - 1 {
            let hdr = source.read_word(cursor)?;
            if hdr as u8 != OP_WRITE_PATCH_FUNCTION {
                return Err(McuError::ROM_PATCH_UNEXPECTED_OPCODE);
            }
            let data_words = ((hdr >> 8) & 0xff) as usize;
            if data_words == 0 {
                return Err(McuError::ROM_PATCH_EMPTY_WRITE);
            }
            if (hdr >> 16) as usize != write_end_words {
                return Err(McuError::ROM_PATCH_WRITE_NOT_CONTIGUOUS);
            }
            if data_words > patch_size_words - 2 - cursor {
                return Err(McuError::ROM_PATCH_OP_OVERRUN);
            }
            write_end_words = write_end_words
                .checked_add(data_words)
                .filter(|&w| w <= regions.patch_funcs_capacity_words)
                .ok_or(McuError::ROM_PATCH_PATCH_FUNCS_OVERFLOW)?;
            for word in cursor + 1..cursor + 1 + data_words {
                source.read_word(word)?;
            }
            cursor += 1 + data_words;
        }

        if replacement_end_words > write_end_words {
            return Err(McuError::ROM_PATCH_REPLACEMENT_OUT_OF_RANGE);
        }

        let total_words = PATCH_FUNCS_OFFSET_WORDS.wrapping_add(write_end_words) as u32;
        Ok(Some(Self {
            source,
            patch_words: patch_size_words,
            rom_base: regions.rom_base,
            patch_funcs_base: regions.patch_funcs_base,
            total_words,
            redirect_count,
        }))
    }

    /// Pushes the validated patch SRAM image into `sram` in sequential order.
    ///
    /// Source I/O failures remain fatal even after successful validation.
    #[inline(always)]
    fn load<S: PatchSram>(self, sram: &mut S) -> Result<NonZeroUsize, McuError> {
        sram.push(self.total_words);
        sram.push(self.redirect_count.get() as u32);

        for idx in 0..self.redirect_count.get() {
            let data = self.source.read_word(2 + idx * 2)?;
            let target = self
                .rom_base
                .wrapping_add((data & 0xffff).wrapping_mul(WORD_BYTES as u32));
            let replacement = self
                .patch_funcs_base
                .wrapping_add((data >> 16).wrapping_mul(WORD_BYTES as u32));
            sram.push(target);
            sram.push(replacement);
        }
        for _ in self.redirect_count.get()..MAX_REDIRECTS {
            sram.push(0);
            sram.push(0);
        }

        let mut cursor = 1 + self.redirect_count.get() * 2;
        while cursor < self.patch_words - 1 {
            let hdr = self.source.read_word(cursor)?;
            let data_words = ((hdr >> 8) & 0xff) as usize;
            if data_words == 0 || data_words > self.patch_words - 2 - cursor {
                return Err(McuError::ROM_PATCH_OP_OVERRUN);
            }
            for word in cursor + 1..cursor + 1 + data_words {
                sram.push(self.source.read_word(word)?);
            }
            cursor += 1 + data_words;
        }

        Ok(self.redirect_count)
    }
}

/// Shared validator used by source implementations, including custom overrides.
#[inline(always)]
pub fn validate_source<'a, R: RomPatchSource + ?Sized>(
    source: &'a mut R,
    regions: &Regions,
) -> Result<Option<ValidatedPatch<'a, R>>, McuError> {
    ValidatedPatch::parse(source, regions)
}

/// Validate and load the integrator's single source, without copying its blob.
#[cfg_attr(feature = "rom", link_section = ".text.nonpatchable")]
#[inline(never)]
pub fn apply_source<R: RomPatchSource, S: PatchSram>(
    source: &mut R,
    regions: &Regions,
    sram: &mut S,
) -> Result<Option<NonZeroUsize>, McuError> {
    match source.validate(regions)? {
        Some(patch) => Ok(Some(patch.load(sram)?)),
        None => Ok(None),
    }
}

struct SliceSource<'a>(&'a [u8]);

impl RomPatchSource for SliceSource<'_> {
    #[inline(always)]
    fn capacity_words(&self) -> usize {
        self.0.len() / WORD_BYTES
    }

    #[inline(always)]
    fn read_word(&mut self, word_index: usize) -> Result<u32, McuError> {
        let offset = word_index
            .checked_mul(WORD_BYTES)
            .ok_or(McuError::ROM_PATCH_INVALID_SIZE)?;
        let bytes = self
            .0
            .get(offset..)
            .and_then(|b| b.first_chunk::<WORD_BYTES>())
            .ok_or(McuError::ROM_PATCH_INVALID_SIZE)?;
        Ok(u32::from_le_bytes(*bytes))
    }
}

/// Applies the patch in `blob`: validates the entire blob and `regions`, then
/// pushes the patch SRAM image (`total_words`, the redirect count, the redirect
/// table, then `.patch_funcs`) into `sram` in order.
///
/// Returns `Ok(None)` when `blob` is empty or does not start with [`OP_START`],
/// pushing nothing. Returns `Ok(Some(count))` with the non-zero redirect count
/// on success, or a `ROM_PATCH_*` error naming the defect without pushing
/// anything.
///
/// The first push turns on the hardware patch-active flag for the rest of the
/// power cycle, so validation completes before anything touches `sram`. `blob`
/// must not change during the call.
#[cfg_attr(feature = "rom", link_section = ".text.nonpatchable")]
#[inline(never)]
pub fn apply<S: PatchSram>(
    blob: &[u8],
    regions: &Regions,
    sram: &mut S,
) -> Result<Option<NonZeroUsize>, McuError> {
    if !matches!(blob.first(), Some(&OP_START)) {
        return Ok(None);
    }
    if blob.len() < WORD_BYTES {
        return Err(McuError::ROM_PATCH_INVALID_SIZE);
    }
    apply_source(&mut SliceSource(blob), regions, sram)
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

    fn nz(n: usize) -> NonZeroUsize {
        NonZeroUsize::new(n).unwrap()
    }

    /// Wraps `ops` in a Start Header with `redirect_count` and an End Header.
    fn patch(redirect_count: u8, ops: &[&[u8]]) -> Vec<u8> {
        let body = ops.concat();
        let words = (body.len() / WORD_BYTES + 2) as u16;
        [
            StartHeader::new(redirect_count, words).as_bytes(),
            &body,
            EndHeader::new().as_bytes(),
        ]
        .concat()
    }

    fn write(offset_words: u16, data: &[u8]) -> Vec<u8> {
        let words = (data.len() / WORD_BYTES) as u8;
        [WriteOpHeader::new(words, offset_words).as_bytes(), data].concat()
    }

    /// Runs `apply` with [`REGIONS`] and returns its result and the pushed words.
    fn run(blob: &[u8]) -> (Result<Option<NonZeroUsize>, McuError>, Vec<u32>) {
        run_in(&REGIONS, blob)
    }

    fn run_in(
        regions: &Regions,
        blob: &[u8],
    ) -> (Result<Option<NonZeroUsize>, McuError>, Vec<u32>) {
        let mut sram = Vec::new();
        let result = apply(blob, regions, &mut sram);
        (result, sram)
    }

    #[test]
    fn source_validation_and_read_failures() {
        struct Source {
            words: Vec<u32>,
            validated: bool,
            fail_at: Option<usize>,
        }
        impl RomPatchSource for Source {
            fn capacity_words(&self) -> usize {
                self.words.len()
            }
            fn read_word(&mut self, index: usize) -> Result<u32, McuError> {
                if self.fail_at == Some(index) {
                    return Err(McuError::ROM_OTP_READ_ERROR);
                }
                self.words
                    .get(index)
                    .copied()
                    .ok_or(McuError::ROM_PATCH_INVALID_SIZE)
            }
            fn validate(
                &mut self,
                regions: &Regions,
            ) -> Result<Option<ValidatedPatch<'_, Self>>, McuError> {
                self.validated = true;
                validate_source(self, regions)
            }
        }
        let blob = patch(
            1,
            &[RedirectOp::new(0x40, 0).as_bytes(), &write(0, &[9; 4])],
        );
        for fail_at in [None, Some(4)] {
            let mut source = Source {
                words: blob
                    .chunks_exact(4)
                    .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                    .collect(),
                validated: false,
                fail_at,
            };
            let mut sram = Vec::new();
            let result = apply_source(&mut source, &REGIONS, &mut sram);
            assert!(source.validated);
            if fail_at.is_some() {
                assert_eq!(result, Err(McuError::ROM_OTP_READ_ERROR));
                assert!(sram.is_empty());
            } else {
                assert_eq!((result, sram), run(&blob));
            }
        }
    }

    #[test]
    fn redirect_and_write() {
        let blob = patch(
            1,
            &[
                RedirectOp::new(0x41, 1).as_bytes(),
                &write(0, &[1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12]),
            ],
        );
        let mut expected = std::vec![20, 1, 0x8000_0104, FUNCS_BASE + 4];
        expected.extend([0; 14]);
        expected.extend([1, 0x1234_5678]);
        let (result, words) = run(&blob);
        assert_eq!((result, &words), (Ok(Some(nz(1))), &expected));
        assert_eq!(words.len(), words[TOTAL_WORDS_OFFSET / WORD_BYTES] as usize);
    }

    #[test]
    fn no_patch() {
        assert_eq!(run(&[]), (Ok(None), Vec::new()));
        assert_eq!(run(&[0; 64]), (Ok(None), Vec::new()));
    }

    #[test]
    fn regions_boundary() {
        // Largest 4-byte-aligned `.patch_funcs` (capacity 8) ending at 0xFFFF_FFFC.
        let mut regions = Regions {
            patch_sram_base: 0xFFFF_FFFC - PATCH_FUNCS_OFFSET as u32 - 8,
            patch_funcs_capacity: 8,
            ..REGIONS
        };
        let blob = patch(
            1,
            &[RedirectOp::new(0x40, 1).as_bytes(), &write(0, &[9; 8])],
        );
        let (result, words) = run_in(&regions, &blob);
        assert_eq!(result, Ok(Some(nz(1))));
        // `.patch_funcs` starts at `0xFFFF_FFF4`; replacement word 1 is 4 bytes in.
        assert_eq!(words[3], 0xFFFF_FFF8);
        // Next aligned base pushes `.patch_funcs` past `u32::MAX`.
        regions.patch_sram_base += WORD_BYTES as u32;
        assert_eq!(
            run_in(&regions, &blob),
            (Err(McuError::ROM_PATCH_INVALID_REGIONS), Vec::new())
        );
    }

    #[test]
    fn limits() {
        // First and last patchable words, distinct targets, every replacement
        // word of a full `.patch_funcs`.
        let targets = [0x40, 0x7F, 0x41, 0x42, 0x43, 0x44, 0x45, 0x7E];
        let mut ops: Vec<Vec<u8>> = targets
            .iter()
            .zip(0..)
            .map(|(&target, replacement)| RedirectOp::new(target, replacement).as_bytes().to_vec())
            .collect();
        ops.push(write(0, &[1; 16]));
        ops.push(write(4, &[2; 16]));
        let ops: Vec<&[u8]> = ops.iter().map(Vec::as_slice).collect();
        let total = PATCH_FUNCS_OFFSET_WORDS + REGIONS.patch_funcs_capacity as usize / WORD_BYTES;
        let (result, words) = run(&patch(8, &ops));
        assert_eq!((result, words.len()), (Ok(Some(nz(8))), total));
        assert_eq!(words[TOTAL_WORDS_OFFSET / WORD_BYTES] as usize, total);
    }

    #[test]
    fn errors_push_nothing() {
        let redirect = RedirectOp::new(0x40, 0);
        let redirect_bytes = redirect.as_bytes();
        let ok_write = write(0, &[9; 4]);
        let valid = patch(1, &[redirect_bytes, &ok_write]);

        let mut bad_redirect_reserved = valid.clone();
        bad_redirect_reserved[6] = 1; // byte 2 of first RedirectOp

        let mut bad_end_reserved = valid.clone();
        *bad_end_reserved.last_mut().unwrap() = 1; // byte 3 of EndHeader

        let cases = [
            // `.patch_funcs` would end past 4 GiB: replacement word 1 would
            // otherwise be pushed as address 0.
            (
                Regions {
                    patch_sram_base: 0xFFFF_FFB4,
                    patch_funcs_capacity: 8,
                    ..REGIONS
                },
                patch(
                    1,
                    &[RedirectOp::new(0x40, 1).as_bytes(), &write(0, &[9; 8])],
                ),
                McuError::ROM_PATCH_INVALID_REGIONS,
            ),
            // Misaligned `rom_base`.
            (
                Regions {
                    rom_base: 0x8000_0002,
                    ..REGIONS
                },
                valid.clone(),
                McuError::ROM_PATCH_INVALID_REGIONS,
            ),
            // Misaligned `patch_sram_base`.
            (
                Regions {
                    patch_sram_base: SRAM_BASE + 1,
                    ..REGIONS
                },
                valid.clone(),
                McuError::ROM_PATCH_INVALID_REGIONS,
            ),
            (
                Regions {
                    patchable_start: 0x8000_0200,
                    patchable_end: 0x8000_0100,
                    ..REGIONS
                },
                valid.clone(),
                McuError::ROM_PATCH_INVALID_REGIONS,
            ),
            (
                REGIONS,
                std::vec![OP_START, 1],
                McuError::ROM_PATCH_INVALID_SIZE,
            ),
            (
                REGIONS,
                valid[..valid.len() - 1].to_vec(),
                McuError::ROM_PATCH_INVALID_SIZE,
            ),
            (
                REGIONS,
                [StartHeader::new(1, 0).as_bytes(), &valid[4..]].concat(),
                McuError::ROM_PATCH_INVALID_SIZE,
            ),
            (
                REGIONS,
                [StartHeader::new(1, 1).as_bytes(), &valid[4..]].concat(),
                McuError::ROM_PATCH_INVALID_SIZE,
            ),
            (
                REGIONS,
                patch(0, &[&ok_write]),
                McuError::ROM_PATCH_NO_REDIRECTS,
            ),
            (
                REGIONS,
                patch(9, &[redirect_bytes, &ok_write]),
                McuError::ROM_PATCH_TOO_MANY_REDIRECTS,
            ),
            (
                REGIONS,
                [
                    StartHeader::new(1, 6).as_bytes(),
                    redirect_bytes,
                    &ok_write,
                    &[0; 4],
                ]
                .concat(),
                McuError::ROM_PATCH_MISSING_END_HEADER,
            ),
            (
                REGIONS,
                bad_redirect_reserved,
                McuError::ROM_PATCH_RESERVED_NOT_ZERO,
            ),
            (
                REGIONS,
                bad_end_reserved,
                McuError::ROM_PATCH_RESERVED_NOT_ZERO,
            ),
            (
                REGIONS,
                patch(1, &[&ok_write, redirect_bytes]),
                McuError::ROM_PATCH_UNEXPECTED_OPCODE,
            ),
            (
                REGIONS,
                patch(1, &[redirect_bytes, &ok_write, redirect_bytes]),
                McuError::ROM_PATCH_UNEXPECTED_OPCODE,
            ),
            (
                REGIONS,
                patch(
                    1,
                    &[redirect_bytes, WriteOpHeader::new(2, 0).as_bytes(), &[9; 4]],
                ),
                McuError::ROM_PATCH_OP_OVERRUN,
            ),
            // The count promises a second Redirect that would start at the End
            // Header.
            (
                REGIONS,
                patch(2, &[redirect_bytes]),
                McuError::ROM_PATCH_OP_OVERRUN,
            ),
            // `rom_base` + target overflows.
            (
                Regions {
                    rom_base: 0xFFFF_0000,
                    // The wrapped address would be inside this range.
                    patchable_start: 0x0002_FFFC,
                    patchable_end: 0x0003_0000,
                    ..REGIONS
                },
                patch(1, &[RedirectOp::new(0xFFFF, 0).as_bytes(), &ok_write]),
                McuError::ROM_PATCH_TARGET_OUT_OF_RANGE,
            ),
            // The target fits, but its end (`target + 4`) overflows.
            (
                Regions {
                    rom_base: 0xFFFC_0000,
                    patchable_start: 0xFFFF_FFFC,
                    patchable_end: u32::MAX,
                    ..REGIONS
                },
                patch(1, &[RedirectOp::new(0xFFFF, 0).as_bytes(), &ok_write]),
                McuError::ROM_PATCH_TARGET_OUT_OF_RANGE,
            ),
            (
                REGIONS,
                patch(1, &[RedirectOp::new(0x3F, 0).as_bytes(), &ok_write]),
                McuError::ROM_PATCH_TARGET_OUT_OF_RANGE,
            ),
            (
                REGIONS,
                patch(1, &[RedirectOp::new(0x80, 0).as_bytes(), &ok_write]),
                McuError::ROM_PATCH_TARGET_OUT_OF_RANGE,
            ),
            (
                REGIONS,
                patch(
                    2,
                    &[
                        redirect_bytes,
                        RedirectOp::new(0x40, 0).as_bytes(),
                        &ok_write,
                    ],
                ),
                McuError::ROM_PATCH_DUPLICATE_TARGET,
            ),
            (
                REGIONS,
                patch(1, &[redirect_bytes, &ok_write, &write(1, &[])]),
                McuError::ROM_PATCH_EMPTY_WRITE,
            ),
            (
                REGIONS,
                patch(1, &[redirect_bytes, &ok_write, &write(2, &[9; 4])]),
                McuError::ROM_PATCH_WRITE_NOT_CONTIGUOUS,
            ),
            (
                REGIONS,
                patch(1, &[redirect_bytes, &write(0, &[9; 36])]),
                McuError::ROM_PATCH_PATCH_FUNCS_OVERFLOW,
            ),
            // Raised only after the whole patch is walked (the replacement at
            // word 1 is past the 1-word Write), so it also shows that a late
            // error pushes nothing.
            (
                REGIONS,
                patch(1, &[RedirectOp::new(0x40, 1).as_bytes(), &ok_write]),
                McuError::ROM_PATCH_REPLACEMENT_OUT_OF_RANGE,
            ),
        ];
        for (i, (regions, blob, error)) in cases.iter().enumerate() {
            assert_eq!(run_in(regions, blob), (Err(*error), Vec::new()), "case {i}");
        }
    }
}
