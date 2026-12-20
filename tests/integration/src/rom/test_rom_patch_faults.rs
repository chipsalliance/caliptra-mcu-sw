// Licensed under the Apache-2.0 license

//! Faults while the ROM populates, probes or arms the patch SRAM, and inside the redirect
//! handler. Each must halt the ROM silently with `_nonpatchable_fault_handler`, which records
//! mcause, mepc and mtval in `FW_EXTENDED_ERROR_INFO[1..=3]`.
//!
//! The emulator reports bus errors and PMP faults as precise exceptions, so the recorded mcause
//! is the exception code and mtval the faulting address.

use super::rom_patch_harness::baseline_rom;
use super::test_rom_patch::{
    demo_patch, lock, patch_sram, read_word, run_to_fatal, run_until_fatal, start, BLOB_ADDR,
    FATAL_CYCLES, HW_FLOW_STATUS, ROM_PATCH_ACTIVE,
};
use crate::test::write_words;
use caliptra_mcu_error::McuError;
use caliptra_mcu_firmware_bundler::rom_patching::elf::{RomElf, SymbolKind};
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel};
use caliptra_mcu_rom_patch::{
    PATCH_FUNCS_OFFSET, PATCH_FUNCS_OFFSET_WORDS, REDIRECT_COUNT_OFFSET, REDIRECT_ENTRY_SIZE,
    REDIRECT_TABLE_OFFSET, WORD_BYTES,
};
use std::ops::Range;
use zerocopy::IntoBytes;

/// RISC-V exception codes, as recorded in mcause.
const INSTRUCTION_ACCESS_FAULT: u32 = 1;
const LOAD_ACCESS_FAULT: u32 = 5;
const STORE_ACCESS_FAULT: u32 = 7;

/// `mret`.
const MRET: u32 = 0x3020_0073;
/// `ret` (`jalr x0, 0(ra)`).
const RET: u32 = 0x0000_8067;

/// The baseline ROM image and its ELF.
fn baseline() -> (Vec<u8>, RomElf) {
    let rom = baseline_rom("");
    (
        std::fs::read(&rom).expect("reading the baseline ROM"),
        RomElf::read(&rom.with_extension("elf")).expect("reading the baseline ROM ELF"),
    )
}

/// `[start, end)` of the two symbols.
fn symbol_range(elf: &RomElf, start: &str, end: &str) -> Range<u32> {
    let addr = |name| elf.address_of(name).expect(name);
    addr(start)..addr(end)
}

/// The addresses of the one function whose definition path starts with `path`.
fn function_range(elf: &RomElf, path: &str) -> Range<u32> {
    let found: Vec<Range<u32>> = (elf.symbols.iter())
        .filter(|s| s.kind == SymbolKind::Func && s.display_name().starts_with(path))
        .map(|s| s.value..s.value + s.size)
        .collect();
    match &found[..] {
        [range] => range.clone(),
        _ => panic!("expected one function {path}, found {found:x?}"),
    }
}

/// Checks the mcause, mepc and mtval that `_nonpatchable_fault_handler` recorded.
fn assert_fault(hw: &mut DefaultHwModel, mcause: u32, mepc_in: Range<u32>, mtval: u32) {
    let recorded: [u32; 3] = std::array::from_fn(|i| hw.mci_fw_extended_error_info(i + 1));
    let [cause, epc, tval] = recorded;
    assert!(
        cause == mcause && mepc_in.contains(&epc) && tval == mtval,
        "mcause, mepc, mtval: {recorded:#x?}; expected {mcause:#x}, mepc in {mepc_in:#x?}, \
         {mtval:#x}"
    );
}

/// A patch SRAM write interrupted after `written` of its `total_words` words is rejected on the
/// probe: its read of the last word faults inside the probe window.
#[test]
fn rom_patch_probe_partial_patch() {
    let _lock = lock();
    let (rom, elf) = baseline();
    let probe = symbol_range(&elf, "rom_patch_probe_start", "rom_patch_probe_end");
    let total_words = PATCH_FUNCS_OFFSET_WORDS + 4;
    for written in [2, PATCH_FUNCS_OFFSET_WORDS, total_words - 1] {
        println!("{written} of {total_words} words written");
        let mut words = vec![0u32; written];
        words[0] = total_words as u32;
        let mut hw = start(
            Some(rom.clone()),
            vec![(patch_sram(), words.as_bytes().to_vec())],
        );

        run_until_fatal(&mut hw, McuError::ROM_PATCH_INCOMPLETE);
        let last = patch_sram() + ((total_words - 1) * WORD_BYTES) as u32;
        assert_fault(&mut hw, LOAD_ACCESS_FAULT, probe.clone(), last);
    }
}

/// A patch SRAM store that the hardware rejects while the ROM populates it halts the ROM. The
/// hardware takes only the word at its write pointer: once the ROM has written word 0, the host
/// writes word 1, so the ROM's own store of word 1 faults, in `populate`.
#[test]
fn rom_patch_populate_store_fault() {
    let _lock = lock();
    let (rom, elf, blob) = demo_patch("");
    let populate = function_range(&elf, "caliptra_mcu_rom_common::rom_patch::populate<");
    let mut hw = start(Some(rom), vec![(BLOB_ADDR, blob)]);

    let flag = |hw: &mut DefaultHwModel| read_word(hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE;
    assert_eq!(flag(&mut hw), 0, "the patch SRAM was written before boot");
    // One instruction at a time, so that the ROM has written exactly word 0.
    while flag(&mut hw) == 0 {
        assert!(
            hw.cycle_count() < FATAL_CYCLES,
            "the ROM did not write the patch SRAM"
        );
        hw.step();
    }
    let word_1 = patch_sram() + WORD_BYTES as u32;
    write_words(&mut hw, word_1, &[0; WORD_BYTES]);

    run_until_fatal(&mut hw, McuError::ROM_PATCH_EXCEPTION);
    assert_fault(&mut hw, STORE_ACCESS_FAULT, populate, word_1);
}

/// A fault inside the redirect handler halts the ROM. The patch SRAM holds a table, not a blob:
/// entry 0 redirects `print_banner`, which `rom_start` calls first, to a `ret`; entry 1 targets a
/// byte inside the handler's `mret`. Arming covers the 4-byte word that holds the target, so the
/// handler's own `mret` fetch faults, and the handler finds no entry for that exact address (an
/// entry for the `mret` address itself would match, and the handler would redirect forever).
#[test]
fn rom_patch_redirect_handler_fault() {
    let _lock = lock();
    let (rom, elf) = baseline();
    let handler = symbol_range(
        &elf,
        "rom_patch_redirect_handler",
        "rom_patch_redirect_handler_end",
    );
    let text = (elf.sections.iter())
        .find(|s| (s.addr..s.addr + s.size).contains(&handler.start))
        .expect("the redirect handler's section");
    let mret = (handler.clone())
        .step_by(WORD_BYTES)
        .find(|&addr| {
            let at = (addr - text.addr) as usize;
            text.data[at..at + WORD_BYTES] == MRET.to_le_bytes()
        })
        .expect("the redirect handler's mret");

    let base = patch_sram();
    let funcs = base + PATCH_FUNCS_OFFSET as u32;
    let mut words = vec![0u32; PATCH_FUNCS_OFFSET_WORDS + 1];
    words[0] = words.len() as u32;
    words[REDIRECT_COUNT_OFFSET / WORD_BYTES] = 2;
    let entries = [
        (elf.address_of("print_banner").expect("print_banner"), funcs),
        (mret + 2, funcs),
    ];
    for (i, (target, replacement)) in entries.into_iter().enumerate() {
        let entry = (REDIRECT_TABLE_OFFSET + i * REDIRECT_ENTRY_SIZE) / WORD_BYTES;
        words[entry] = target;
        words[entry + 1] = replacement;
    }
    words[PATCH_FUNCS_OFFSET_WORDS] = RET;
    let mut hw = start(Some(rom), vec![(base, words.as_bytes().to_vec())]);

    // The ROM prints before `print_banner`, so only the banners are checked.
    let out = run_to_fatal(&mut hw, McuError::ROM_PATCH_EXCEPTION);
    assert_eq!(hw.mcu_exit_status(), None, "the ROM exited:\n{out}");
    assert!(!out.contains("Hello from"), "a banner was printed:\n{out}");
    assert_fault(&mut hw, INSTRUCTION_ACCESS_FAULT, mret..mret + 1, mret);
}
