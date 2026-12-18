// Licensed under the Apache-2.0 license

//! Builds the demo ROM patch blob from the ROM ELF, for the emulator and FPGA ROM patch tests.

use caliptra_builder::{elf_symbols, Symbol, SymbolType};
use caliptra_mcu_rom_patch::{
    EndHeader, RedirectOp, StartHeader, WriteOpHeader, BLOB_WORDS, PATCH_FUNCS_OFFSET, WORD_BYTES,
};
use elf::{abi, endian::LittleEndian, ElfBytes};
use zerocopy::IntoBytes;

/// Size of the blob area: the 4 KiB right after the configured staging SRAM window, which the
/// platform ROMs read the blob from. It stands in for the OTP read on silicon.
pub(super) const BLOB_SIZE: usize = BLOB_WORDS * WORD_BYTES;

fn unique_addr(symbols: &[Symbol<'_>], name: &str, matches: impl Fn(&Symbol<'_>) -> bool) -> u32 {
    let mut found = symbols.iter().filter(|sym| matches(sym));
    let sym = found.next().unwrap_or_else(|| panic!("missing {name}"));
    assert!(found.next().is_none(), "multiple symbols for {name}");
    u32::try_from(sym.value).expect("ROM symbol address exceeds 32 bits")
}

/// Returns the address of the only symbol called `name` in the ELF.
#[cfg(not(feature = "fpga_realtime"))]
pub(super) fn symbol_addr(elf_bytes: &[u8], name: &str) -> u32 {
    let symbols = elf_symbols(elf_bytes).expect("reading the ROM ELF symbols");
    unique_addr(&symbols, name, |sym| sym.name == name)
}

/// Test glue: builds the patch blob that replaces `print_banner` with `print_banner__rom_patch`,
/// from the ELF of the ROM that will run it. A patch builder would normally produce it.
///
/// The blob is a Start Header, one Redirect, the Write operations for the `.patch_funcs` bytes
/// and an End Header, padded to whole words.
pub(super) fn demo_blob(elf_bytes: &[u8], rom_offset: u32, patch_sram: u32) -> Vec<u8> {
    let symbols = elf_symbols(elf_bytes).expect("reading the ROM ELF symbols");
    let label = |name: &str| unique_addr(&symbols, name, |s| s.name == name);
    let patchable_start = label("PATCHABLE_TEXT_START");
    let patchable_end = label("PATCHABLE_TEXT_END");

    // Rust mangling wraps the function names. The replacement also contains the target name.
    const TARGET: &str = "print_banner";
    const REPLACEMENT: &str = "print_banner__rom_patch";
    let target = unique_addr(&symbols, TARGET, |s| {
        s.ty == SymbolType::Func && s.name.contains(TARGET) && !s.name.contains(REPLACEMENT)
    });
    let replacement = unique_addr(&symbols, REPLACEMENT, |s| {
        s.ty == SymbolType::Func && s.name.contains(REPLACEMENT)
    });
    assert_eq!(target % 4, 0, "print_banner is not 4-byte aligned");
    assert!(
        (patchable_start..patchable_end).contains(&target),
        "print_banner {target:#x} is not in the patchable text [{patchable_start:#x}, {patchable_end:#x})"
    );

    let elf = ElfBytes::<LittleEndian>::minimal_parse(elf_bytes).expect("parsing the ROM ELF");
    let section = elf
        .section_header_by_name(".patch_funcs")
        .expect("reading the ELF sections")
        .expect("the ELF has no .patch_funcs section");
    assert_eq!(section.sh_type, abi::SHT_PROGBITS, ".patch_funcs type");
    let patch_funcs_addr = patch_sram + PATCH_FUNCS_OFFSET as u32;
    assert_eq!(
        section.sh_addr,
        u64::from(patch_funcs_addr),
        ".patch_funcs address"
    );
    let (funcs, _) = elf.section_data(&section).expect("reading .patch_funcs");
    assert!(!funcs.is_empty(), ".patch_funcs is empty");
    let funcs_len = u32::try_from(funcs.len()).expect(".patch_funcs size");
    assert!(
        (patch_funcs_addr..patch_funcs_addr + funcs_len).contains(&replacement),
        "replacement {replacement:#x} is not in .patch_funcs"
    );

    let target_words = (target - rom_offset) / 4;
    let replacement_words = (replacement - patch_funcs_addr) / 4;
    let redirect = RedirectOp::new(
        u16::try_from(target_words).expect("redirect target offset"),
        u16::try_from(replacement_words).expect("redirect replacement offset"),
    );

    // Start, one two-word redirect, one header per write, the padded code and End.
    const MAX_WRITE_WORDS: usize = u8::MAX as usize;
    let chunks = funcs.chunks(MAX_WRITE_WORDS * WORD_BYTES);
    let size_words = 1 + 2 + chunks.len() + funcs.len().div_ceil(WORD_BYTES) + 1;
    let start = StartHeader::new(1, u16::try_from(size_words).expect("patch size"));
    let mut blob = Vec::with_capacity(size_words * WORD_BYTES);
    blob.extend_from_slice(start.as_bytes());
    blob.extend_from_slice(redirect.as_bytes());
    for (i, chunk) in chunks.enumerate() {
        let write = WriteOpHeader::new(
            u8::try_from(chunk.len().div_ceil(WORD_BYTES)).expect("write length"),
            u16::try_from(i * MAX_WRITE_WORDS).expect("write offset"),
        );
        blob.extend_from_slice(write.as_bytes());
        blob.extend_from_slice(chunk);
    }
    blob.resize(blob.len().next_multiple_of(WORD_BYTES), 0);
    blob.extend_from_slice(EndHeader::new().as_bytes());
    assert_eq!(blob.len(), size_words * WORD_BYTES);
    assert!(
        blob.len() <= BLOB_SIZE,
        "the blob does not fit the blob area"
    );
    blob
}
