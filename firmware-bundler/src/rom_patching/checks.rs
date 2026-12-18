// Licensed under the Apache-2.0 license

//! Post-link checks of a ROM built for ROM patching. Each catches a way in which the linked ROM
//! can break the design without any test failing.
//!
//! - The ROM arms one PMP entry on the first word of each patched function before it calls
//!   `rom_entry`; a fetch of an armed word traps into the redirect handler.
//! - The code that runs before arming, and the handlers, are linked first in `.text`, before
//!   `PATCHABLE_TEXT_START`, and cannot be patched.

use std::ops::Range;

use anyhow::{bail, Context, Result};

use super::{
    decoder::{self, RefKind, Reference},
    elf::{RomElf, SymbolKind},
};

/// The calls from non-patchable code into patchable code that are allowed, as (caller, callee):
/// - `main` calls `rom_entry` once the redirects are armed;
/// - `_exception_handler` calls `exception_handler`, which the patch builder refuses as a target.
const ALLOWED_EXITS: &[(&str, &str)] = &[
    ("main", "rom_entry"),
    ("_exception_handler", "exception_handler"),
];

/// The patchable `.text` addresses non-patchable code may form: populate passes the bounds to
/// `apply` as data. `PATCHABLE_TEXT_START` is also the first patchable function's address.
const ALLOWED_ADDRESSES: &[&str] = &["PATCHABLE_TEXT_START", "PATCHABLE_TEXT_END"];

/// One NA4 PMP entry covers one aligned word.
const NA4_BYTES: u32 = 4;

/// Runs every post-link check on `rom`. Fails with one line per finding, or if a symbol a check
/// needs is missing.
pub(crate) fn check(rom: &RomElf) -> Result<()> {
    let findings = [
        nonpatchable_check(rom)?,
        redirect_handler_check(rom)?,
        alignment_check(rom)?,
    ]
    .concat();
    if !findings.is_empty() {
        bail!(
            "ROM patching post-link checks failed:\n  {}",
            findings.join("\n  ")
        );
    }
    Ok(())
}

/// A function entry can be reached without executing the preceding instruction.
fn references(rom: &RomElf, range: Range<u32>) -> Result<Vec<Reference>> {
    let entries = rom
        .symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Func && range.contains(&s.value))
        .map(|s| s.value);
    Ok(decoder::references(
        &rom.instructions(range.clone())?,
        entries,
    ))
}

/// Checks that the non-patchable code (`.text` start to `PATCHABLE_TEXT_START`) does not run
/// patchable code.
/// - Hazard: it runs before the redirects are armed, so a call into a patchable function runs the
///   original silently. The compiler can add one (a `core` helper, a `memcpy` for a copy loop).
/// - Allowed: jumps and branches inside, the [`ALLOWED_EXITS`], returns, `mret`, and addresses
///   outside patchable `.text` or in [`ALLOWED_ADDRESSES`].
/// - Findings: any other jump, branch or call; an `auipc`/`lui` address into patchable `.text`;
///   any `jalr` whose target cannot be resolved.
fn nonpatchable_check(rom: &RomElf) -> Result<Vec<String>> {
    let nonpatchable = nonpatchable_text(rom)?;
    let patchable = rom.patchable_text()?;
    let exits = ALLOWED_EXITS
        .iter()
        .map(|&(from, to)| Ok((rom.address_of(from)?, rom.address_of(to)?)))
        .collect::<Result<Vec<_>>>()?;
    let bounds = ALLOWED_ADDRESSES
        .iter()
        .map(|name| rom.address_of(name))
        .collect::<Result<Vec<_>>>()?;

    let mut findings = Vec::new();
    for reference in references(rom, nonpatchable.clone())? {
        let finding = match reference.kind {
            RefKind::Jump { target, .. } | RefKind::Branch { target } => {
                if nonpatchable.contains(&target) {
                    continue;
                }
                let caller = rom.owner(reference.from).map(|s| s.value);
                if exits
                    .iter()
                    .any(|&(from, to)| caller == Some(from) && target == to)
                {
                    continue;
                }
                format!(
                    "{} to {}, outside the non-patchable code {}",
                    kind_name(reference.kind),
                    rom.describe(target),
                    hex_range(&nonpatchable)
                )
            }
            RefKind::Address { target }
                if patchable.contains(&target) && !bounds.contains(&target) =>
            {
                format!(
                    "address of {}, in patchable .text {}",
                    rom.describe(target),
                    hex_range(&patchable)
                )
            }
            RefKind::Indirect { .. } => format!(
                "{}: its target cannot be checked",
                kind_name(reference.kind)
            ),
            RefKind::Address { .. } | RefKind::Return | RefKind::Mret => continue,
        };
        findings.push(format!(
            "non-patchable code: {}: {finding}",
            at(rom, &reference)
        ));
    }
    Ok(findings)
}

/// Checks that the redirect handler (`rom_patch_redirect_handler` to `..._end`) lies in the
/// non-patchable code, makes no calls, and leaves only by `mret` or a jump to
/// `_exception_handler` or `_nonpatchable_fault_handler`.
/// - Hazard: it runs on every trap once armed. A call writes `ra`, which the replacement needs; a
///   redirected callee would trap again inside the handler, which keeps `t0..t3` in fixed scratch;
///   a `jalr` or return goes where the check cannot see.
fn redirect_handler_check(rom: &RomElf) -> Result<Vec<String>> {
    let handler = rom.address_of("rom_patch_redirect_handler")?
        ..rom.address_of("rom_patch_redirect_handler_end")?;
    let exits = [
        rom.address_of("_exception_handler")?,
        rom.address_of("_nonpatchable_fault_handler")?,
    ];
    let nonpatchable = nonpatchable_text(rom)?;
    if handler.is_empty()
        || !nonpatchable.contains(&handler.start)
        || handler.end > nonpatchable.end
    {
        bail!(
            "the redirect handler {} is not in the non-patchable code {}",
            hex_range(&handler),
            hex_range(&nonpatchable)
        );
    }

    let mut findings = Vec::new();
    for reference in references(rom, handler.clone())? {
        let finding = match reference.kind {
            RefKind::Jump { link: true, target } => {
                format!("call to {}", rom.describe(target))
            }
            RefKind::Jump { target, .. } | RefKind::Branch { target }
                if !handler.contains(&target) && !exits.contains(&target) =>
            {
                format!(
                    "{} to {}, outside the handler and not a fault handler",
                    kind_name(reference.kind),
                    rom.describe(target)
                )
            }
            RefKind::Return | RefKind::Indirect { .. } => kind_name(reference.kind).to_string(),
            RefKind::Jump { .. } | RefKind::Branch { .. } | RefKind::Address { .. } => continue,
            RefKind::Mret => continue,
        };
        findings.push(format!(
            "redirect handler: {}: {finding}",
            at(rom, &reference)
        ));
    }
    Ok(findings)
}

/// Checks that every workspace function in patchable `.text` starts 4-byte aligned, as
/// `-align-all-functions=2` should make it: the NA4 entry of a redirect covers one aligned word.
/// Other functions (`compiler_builtins`' `mem*`) are not patchable, and are not checked.
fn alignment_check(rom: &RomElf) -> Result<Vec<String>> {
    if rom.functions.is_empty() {
        bail!("the ROM ELF has no DWARF functions: ROM patching needs debug info");
    }
    let patchable = rom.patchable_text()?;
    let mut findings: Vec<String> = rom
        .symbols
        .iter()
        .filter(|s| {
            s.kind == SymbolKind::Func
                && patchable.contains(&s.value)
                && !s.value.is_multiple_of(NA4_BYTES)
        })
        .filter(|s| s.definition.as_ref().is_some_and(|d| d.is_workspace()))
        .map(|s| {
            format!(
                "alignment: {:#x} ({}) is not {NA4_BYTES}-byte aligned",
                s.value,
                s.display_name()
            )
        })
        .collect();
    findings.dedup();
    Ok(findings)
}

/// The non-patchable code: from the start of `.text` to `PATCHABLE_TEXT_START`.
fn nonpatchable_text(rom: &RomElf) -> Result<Range<u32>> {
    let text = rom.section(".text").context("the ROM ELF has no .text")?;
    Ok(text.addr..rom.address_of("PATCHABLE_TEXT_START")?)
}

/// Names the instruction of `reference`: its address and the function that holds it.
fn at(rom: &RomElf, reference: &Reference) -> String {
    let owner = rom
        .owner(reference.from)
        .map_or_else(|| "?".to_string(), |s| s.display_name());
    format!("{:#x} in {owner}", reference.from)
}

fn kind_name(kind: RefKind) -> &'static str {
    match kind {
        RefKind::Jump { link: true, .. } => "call",
        RefKind::Jump { link: false, .. } => "jump",
        RefKind::Branch { .. } => "branch",
        RefKind::Address { .. } => "address",
        RefKind::Return => "return",
        RefKind::Indirect { link: true } => "call through a register",
        RefKind::Indirect { link: false } => "jump through a register",
        RefKind::Mret => "mret",
    }
}

fn hex_range(range: &Range<u32>) -> String {
    format!("[{:#x}, {:#x})", range.start, range.end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rom_patching::elf::{
        tests::{symbol, text},
        Definition, Symbol,
    };

    const BASE: u32 = 0x8000_0000;
    const NOP: u32 = 0x0000_0013;
    const RET: u32 = 0x0000_8067;
    const MRET: u32 = 0x3020_0073;
    const RA: u32 = 1;
    const T0: u32 = 5;
    const A0: u32 = 10;
    const A5: u32 = 15;

    // Encoders for the test code; the decoder tests check the decoder against real instruction
    // words.
    fn jal(rd: u32, from: u32, to: u32) -> u32 {
        let imm = to.wrapping_sub(from);
        ((imm >> 20) & 1) << 31
            | ((imm >> 1) & 0x3ff) << 21
            | ((imm >> 11) & 1) << 20
            | ((imm >> 12) & 0xff) << 12
            | rd << 7
            | 0x6f
    }
    fn jalr(rd: u32, rs1: u32, offset: u32) -> u32 {
        (offset & 0xfff) << 20 | rs1 << 15 | rd << 7 | 0x67
    }
    /// `auipc rd` at `from` and the low part of `to` for the instruction after it.
    fn auipc(rd: u32, from: u32, to: u32) -> (u32, u32) {
        let delta = to.wrapping_sub(from);
        let hi = delta.wrapping_add(0x800) & 0xffff_f000;
        (hi | rd << 7 | 0x17, delta.wrapping_sub(hi) & 0xfff)
    }
    fn addi(rd: u32, rs1: u32, imm: u32) -> u32 {
        imm << 20 | rs1 << 15 | rd << 7 | 0x13
    }
    /// `lui rd` and the low part of `to` for the instruction after it.
    fn lui(rd: u32, to: u32) -> (u32, u32) {
        let hi = to.wrapping_add(0x800) & 0xffff_f000;
        (hi | rd << 7 | 0x37, to.wrapping_sub(hi) & 0xfff)
    }
    fn sw(rs2: u32, rs1: u32, imm: u32) -> u32 {
        (imm >> 5) << 25 | rs2 << 20 | rs1 << 15 | 0b010 << 12 | (imm & 0x1f) << 7 | 0x23
    }

    fn func(name: &str, offset: u32, definition: Option<(&[&str], &str)>) -> Symbol {
        let mut symbol = symbol(name, BASE + offset, SymbolKind::Func, ".text");
        symbol.definition = definition.map(|(path, name)| Definition {
            path: path.iter().map(|p| p.to_string()).collect(),
            name: name.to_string(),
        });
        symbol
    }
    fn label(name: &str, offset: u32) -> Symbol {
        symbol(name, BASE + offset, SymbolKind::NoType, ".text")
    }

    /// Writes `words` to `rom` at `BASE + offset`.
    fn put(rom: &mut RomElf, offset: u32, words: &[u32]) {
        let data = &mut rom.sections[0].data;
        for (i, word) in words.iter().enumerate() {
            let at = offset as usize + 4 * i;
            data[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
    }

    /// A ROM laid out like the real ones, which passes every check.
    fn good_rom() -> RomElf {
        const ROM_ENTRY: (&[&str], &str) = (&["caliptra_mcu_rom_emulator", "riscv"], "rom_entry");
        const PRINT_BANNER: (&[&str], &str) = (&["caliptra_mcu_rom_common", "rom"], "print_banner");
        let mut rom = RomElf {
            sections: vec![text(BASE, vec![0; 0xe0])],
            symbols: vec![
                label("$x", 0x00),
                label("_start", 0x00),
                label("_exception_handler", 0x10),
                label("NONPATCHABLE_TEXT_START", 0x20),
                label("rom_patch_redirect_handler", 0x20),
                label("rom_patch_redirect_handler_end", 0x30),
                label("_nonpatchable_fault_handler", 0x30),
                func("main", 0x40, None),
                func(
                    "_RNvNtCs1_23caliptra_mcu_rom_common9rom_patch8populate",
                    0x50,
                    None,
                ),
                label("PATCHABLE_TEXT_START", 0x80),
                func(
                    "_RNvNtCs1_25caliptra_mcu_rom_emulator5riscv9rom_entry",
                    0x80,
                    Some(ROM_ENTRY),
                ),
                func(
                    "_RNvNtCs1_23caliptra_mcu_rom_common3rom12print_banner",
                    0x90,
                    Some(PRINT_BANNER),
                ),
                func("exception_handler", 0xa0, None),
                func("memcpy", 0xb2, None),
                label("PATCHABLE_TEXT_END", 0xc0),
                label("$d", 0xc0),
            ],
            ..Default::default()
        };
        for s in &rom.symbols {
            if let Some(definition) = &s.definition {
                rom.functions.insert(s.name.clone(), definition.clone());
            }
        }
        put(&mut rom, 0x00, &[jal(RA, BASE, BASE + 0x40), NOP]);
        put(&mut rom, 0x10, &[jal(RA, BASE + 0x10, BASE + 0xa0), NOP]);
        // The redirect handler: a jump inside it, mret, and the two exits.
        put(
            &mut rom,
            0x20,
            &[
                jal(0, BASE + 0x20, BASE + 0x28),
                MRET,
                jal(0, BASE + 0x28, BASE + 0x10),
                jal(0, BASE + 0x2c, BASE + 0x30),
            ],
        );
        put(&mut rom, 0x30, &[jal(0, BASE + 0x30, BASE + 0x30)]);
        // main: call populate, take the address of a constant, call rom_entry.
        let (hi, lo) = auipc(A0, BASE + 0x44, BASE + 0xc8);
        put(
            &mut rom,
            0x40,
            &[
                jal(RA, BASE + 0x40, BASE + 0x50),
                hi,
                addi(A0, A0, lo),
                jal(RA, BASE + 0x4c, BASE + 0x80),
            ],
        );
        put(&mut rom, 0x50, &[RET]);
        for offset in [0x80, 0x90, 0xa0, 0xb0] {
            put(&mut rom, offset, &[RET]);
        }
        rom
    }

    fn findings(rom: &RomElf) -> String {
        check(rom).unwrap_err().to_string()
    }

    #[test]
    fn passes() {
        check(&good_rom()).unwrap();
    }

    #[test]
    fn nonpatchable_code_reaches_no_patchable_code() {
        let at = |offset| BASE + offset;
        let populate = "0x80000050 in _RNvNtCs1_23caliptra_mcu_rom_common9rom_patch8populate";
        let print_banner = "0x80000090 (caliptra_mcu_rom_common::rom::print_banner)";
        let (auipc_t0, memcpy_lo) = auipc(T0, at(0x50), at(0xb2));
        let (auipc_a0, banner_lo) = auipc(A0, at(0x50), at(0x90));
        let (lui_a0, lui_lo) = lui(A0, at(0x90));
        let (lui_t0, handler_lo) = lui(T0, at(0xa0));
        let (lui_t0_banner, lui_t0_lo) = lui(T0, at(0x90));
        for (code, why) in [
            (
                vec![jal(RA, at(0x50), at(0x90))],
                format!(
                    "{populate}: call to {print_banner}, outside the non-patchable code \
                     [0x80000000, 0x80000080)"
                ),
            ),
            // Only `main` may call `rom_entry`.
            (
                vec![jal(0, at(0x50), at(0x80))],
                format!(
                    "{populate}: jump to 0x80000080 (caliptra_mcu_rom_emulator::riscv::rom_entry)"
                ),
            ),
            (
                vec![auipc_t0, jalr(0, T0, memcpy_lo)],
                "jump to 0x800000b2 (memcpy)".to_string(),
            ),
            (
                vec![auipc_a0, addi(A0, A0, banner_lo), RET],
                format!("address of {print_banner}, in patchable .text [0x80000080, 0x800000c0)"),
            ),
            // `lui` + `addi`, a store or `jalr`: `medlow` addresses and absolute calls.
            (
                vec![lui_a0, addi(A0, A0, lui_lo), RET],
                format!("{populate}: address of {print_banner}, in patchable .text"),
            ),
            (
                vec![lui_t0, sw(A0, T0, handler_lo), RET],
                "address of 0x800000a0 (exception_handler)".to_string(),
            ),
            (
                vec![lui_t0_banner, jalr(RA, T0, lui_t0_lo), RET],
                format!("call to {print_banner}"),
            ),
            (
                vec![jalr(RA, A5, 0)],
                format!("{populate}: call through a register: its target cannot be checked"),
            ),
            (vec![jalr(0, A5, 0)], "jump through a register".to_string()),
        ] {
            let mut rom = good_rom();
            put(&mut rom, 0x50, &code);
            let found = findings(&rom);
            assert!(
                found.starts_with("ROM patching post-link checks failed:\n  non-patchable code: ")
                    && found.contains(&why),
                "{why}: {found}"
            );
        }
    }

    #[test]
    fn nonpatchable_code_may_form_the_patchable_bounds() {
        // populate passes PATCHABLE_TEXT_START and PATCHABLE_TEXT_END to `apply`.
        let mut rom = good_rom();
        let (hi, lo) = lui(A0, BASE + 0x80);
        let (hi2, lo2) = lui(A0 + 1, BASE + 0xc0);
        put(
            &mut rom,
            0x50,
            &[hi, addi(A0, A0, lo), hi2, addi(A0 + 1, A0 + 1, lo2)],
        );
        check(&rom).unwrap();
        let (hi, lo) = auipc(A0, BASE + 0x50, BASE + 0x80);
        put(&mut rom, 0x50, &[hi, addi(A0, A0, lo), RET]);
        check(&rom).unwrap();
        // One word past the start is the first function's body.
        let (hi, lo) = lui(A0, BASE + 0x84);
        put(&mut rom, 0x50, &[hi, addi(A0, A0, lo), RET]);
        assert!(findings(&rom).contains("address of 0x80000084 (caliptra_mcu_rom_emulator"));
    }

    #[test]
    fn redirect_handler_makes_no_calls_and_leaves_only_to_fault_handlers() {
        let handler = "redirect handler: 0x800000";
        let fault = "(_nonpatchable_fault_handler)";
        for (offset, word, why) in [
            (
                0x2c,
                jal(RA, BASE + 0x2c, BASE + 0x30),
                format!("2c in rom_patch_redirect_handler: call to 0x80000030 {fault}"),
            ),
            (
                0x28,
                jal(0, BASE + 0x28, BASE + 0x40),
                "28 in rom_patch_redirect_handler: jump to 0x80000040 (main), outside the \
                 handler and not a fault handler"
                    .to_string(),
            ),
            (
                0x24,
                RET,
                "24 in rom_patch_redirect_handler: return".to_string(),
            ),
        ] {
            let mut rom = good_rom();
            put(&mut rom, offset, &[word]);
            assert_eq!(
                findings(&rom),
                format!("ROM patching post-link checks failed:\n  {handler}{why}")
            );
        }
    }

    #[test]
    fn workspace_functions_are_aligned() {
        let mut rom = good_rom();
        // The workspace's print_banner moves 2 bytes on; memcpy is 2-byte aligned already.
        rom.symbols
            .iter_mut()
            .find(|s| s.name.ends_with("print_banner"))
            .unwrap()
            .value += 2;
        assert_eq!(
            findings(&rom),
            "ROM patching post-link checks failed:\n  alignment: 0x80000092 \
             (caliptra_mcu_rom_common::rom::print_banner) is not 4-byte aligned"
        );
    }

    #[test]
    fn missing_symbols_and_debug_info_fail() {
        for name in [
            "PATCHABLE_TEXT_START",
            "PATCHABLE_TEXT_END",
            "main",
            "rom_entry",
            "_exception_handler",
            "exception_handler",
            "rom_patch_redirect_handler",
            "rom_patch_redirect_handler_end",
            "_nonpatchable_fault_handler",
        ] {
            let mut rom = good_rom();
            rom.symbols
                .retain(|s| s.name != name && s.definition.as_ref().is_none_or(|d| d.name != name));
            assert_eq!(
                findings(&rom),
                format!("symbol `{name}` not found"),
                "{name}"
            );
        }
        let mut rom = good_rom();
        rom.functions.clear();
        assert!(findings(&rom).contains("no DWARF functions"));
    }
}
