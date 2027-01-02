// Licensed under the Apache-2.0 license

//! Host-side MCU ROM patch builder: [`rom_patch_build`] turns the ELF of a ROM as shipped (the
//! baseline) and the ELF of the same ROM built with copies (the modified ROM) into a patch blob.
//!
//! - A copy is `fn __rom_patch`, nested in the body of the function it replaces, with
//!   `#[link_section = ".patch_funcs"]` and `#[inline(never)]`. It takes the arguments the
//!   original takes after LTO, which can differ from the original's signature: a refusal says
//!   what to change ([`ir`]). A method's copy takes the receiver as its first argument `self_`.
//! - Each copy needs its own `#[used]` static in `.patch_funcs.keep` that points at it: LTO drops
//!   an unreferenced copy silently. Check that the report lists one redirect per copy. A keep
//!   static holds that one pointer only; the ROM layout bounds them with `PATCH_FUNCS_KEEP_START`
//!   and `PATCH_FUNCS_KEEP_END`.
//! - Other functions in `.patch_funcs` are helpers: written with the rest, not redirected to.
//! - The modified ROM must come from the same tree, toolchain, checkout path, lockfile and Cargo
//!   features: a feature changes the ROM's code, the toolchain changes the crate hashes in every
//!   symbol name (the bundler drops `-C metadata`), and absolute paths are in the ROM. A `--cfg`
//!   that only gates copies changes none of these, so it is how a copy is switched on.
//! - The platform's addresses come from the baseline's symbols ([`regions`]).
//! - Each ROM's post-LTO LLVM IR is read from `<rom>.ll`, next to its ELF, where the bundler
//!   writes it for a pinned ROM. Keep it with a shipped ROM's ELF.
//!
//! Pairing:
//! - The ROM has Rust v0 symbol names, compared demangled without crate hashes ([`demangle`]).
//! - A copy's path is its original's followed by `::__rom_patch`. Method paths name the self
//!   type (`<rom::Soc>::f`), so a copy pairs only with the function it is nested in.
//! - An original without a v0 name (`#[no_mangle]`) pairs by its DWARF definition path.
//!
//! Refusals, each naming its symbols (an `apply` error code cannot):
//! - a layout change outside `.patch_funcs` ([`shift_guard`]);
//! - a generic copy, or no unique workspace original;
//! - an unfit target, a calling convention mismatch, two copies of one original ([`pair`]);
//! - copies merged by LLVM, or a keep static that is not one pointer to a function
//!   ([`keep_findings`]);
//! - more than [`MAX_REDIRECTS`] redirects, a blob over [`BLOB_AREA_SIZE`], or a `.patch_funcs`
//!   that is not padded to [`PATCH_FUNCS_ALIGN`] bytes.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    mem::size_of,
    path::Path,
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use caliptra_mcu_firmware_bundler::rom_patching::elf::{
    Definition, RomElf, Section, Symbol, SymbolKind,
};
use caliptra_mcu_rom_patch::{
    apply, EndHeader, PatchSram, Redirect, RedirectOp, Regions, StartHeader, WriteOpHeader,
    BLOB_AREA_SIZE, MAX_REDIRECTS, PATCH_FUNCS_OFFSET, PATCH_FUNCS_OFFSET_WORDS,
    REDIRECT_ENTRY_SIZE, REDIRECT_TABLE_OFFSET, WORD_BYTES,
};
use elf::abi::SHF_ALLOC;
use zerocopy::IntoBytes;

use self::ir::RomIr;

mod ir;

/// The section the copies and their data are linked into.
const PATCH_FUNCS: &str = ".patch_funcs";
/// The symbols the ROM layout defines around the keep statics, which the linker merges into
/// `.patch_funcs`.
const KEEP_START: &str = "PATCH_FUNCS_KEEP_START";
const KEEP_END: &str = "PATCH_FUNCS_KEEP_END";
/// The end of a copy's demangled path.
const COPY_SUFFIX: &str = "::__rom_patch";
/// The function `_exception_handler` calls with the trap state live.
const EXCEPTION_HANDLER: &str = "exception_handler";
/// The padding of `.patch_funcs` in the ROM layout, which a custom layout could miss.
const PATCH_FUNCS_ALIGN: usize = 8;
/// The most data words one Write Patch Function operation holds.
const MAX_WRITE_WORDS: usize = u8::MAX as usize;
/// The most layout differences one error lists.
const MAX_REPORTED_DIFFERENCES: usize = 20;
/// [`WORD_BYTES`] as an address offset.
const WORD: u32 = WORD_BYTES as u32;

/// A patch blob and what it does.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RomPatch {
    /// The blob, for the ROM's blob area.
    pub blob: Vec<u8>,
    /// One entry per redirect, in blob order.
    pub redirects: Vec<PatchedFunction>,
    /// The functions in `.patch_funcs` that are not copies, written with the rest.
    pub helpers: Vec<PatchHelper>,
    /// The bytes the blob writes to the `.patch_funcs` window: [`Self::patch_funcs_padding`], then
    /// all of `.patch_funcs` in the modified ROM.
    pub patch_funcs_size: u32,
    /// The zero bytes before `.patch_funcs`, which the linker starts past `PATCH_FUNCS_START` when
    /// an input section needs more alignment.
    pub patch_funcs_padding: u32,
    /// The size of the `.patch_funcs` window.
    pub patch_funcs_capacity: u32,
}

/// A ROM function the patch redirects to its copy.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PatchedFunction {
    /// The original's definition path.
    pub target_name: String,
    /// The original's address in the ROM.
    pub target_addr: u32,
    /// The copy's definition path.
    pub replacement_name: String,
    /// The copy's address in `.patch_funcs`.
    pub replacement_addr: u32,
}

/// A function in `.patch_funcs` that no redirect targets.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PatchHelper {
    /// The function's definition path, or its symbol name if it has none.
    pub name: String,
    /// The function's address in `.patch_funcs`.
    pub addr: u32,
    /// The function's size in bytes.
    pub size: u32,
}

impl fmt::Display for RomPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "ROM patch: {} redirect(s), blob {} of {BLOB_AREA_SIZE} bytes, .patch_funcs {} of {} \
             bytes",
            self.redirects.len(),
            self.blob.len(),
            self.patch_funcs_size,
            self.patch_funcs_capacity
        )?;
        if self.patch_funcs_padding > 0 {
            writeln!(
                f,
                "  {} bytes of alignment padding before .patch_funcs",
                self.patch_funcs_padding
            )?;
        }
        for r in &self.redirects {
            writeln!(
                f,
                "  {} {:#x} -> {} {:#x}",
                r.target_name, r.target_addr, r.replacement_name, r.replacement_addr
            )?;
        }
        for h in &self.helpers {
            writeln!(f, "  helper {} {:#x} ({} bytes)", h.name, h.addr, h.size)?;
        }
        Ok(())
    }
}

/// Builds the patch that makes the ROM whose ELF is `baseline` run the copies in the ELF
/// `modified`, with each ROM's LLVM IR next to its ELF (see the module doc).
pub fn rom_patch_build(baseline: &Path, modified: &Path) -> Result<RomPatch> {
    let read = |elf: &Path| -> Result<(RomElf, RomIr)> {
        Ok((RomElf::read(elf)?, RomIr::read(&elf.with_extension("ll"))?))
    };
    let baseline = read(baseline).context("baseline ROM")?;
    let modified = read(modified).context("modified ROM")?;
    build(&baseline, &modified)
}

/// [`rom_patch_build`] on parsed ELFs and IR.
fn build(baseline: &(RomElf, RomIr), modified: &(RomElf, RomIr)) -> Result<RomPatch> {
    let ((baseline, baseline_ir), (modified, modified_ir)) = (baseline, modified);
    shift_guard(baseline, modified)?;
    let regions = regions(baseline)?;
    let funcs = modified
        .section(PATCH_FUNCS)
        .with_context(|| format!("the modified ROM has no {PATCH_FUNCS} section"))?;
    // The blob writes the window from its start, `PATCH_FUNCS_START`, where the section starts
    // unless an input section needs more alignment: zeros fill the gap, so each byte of the
    // section lands at its linked address. A zero halfword is an illegal instruction.
    let funcs_start = regions.patch_sram_base + PATCH_FUNCS_OFFSET as u32;
    let padding = funcs.addr.checked_sub(funcs_start).with_context(|| {
        format!(
            "the modified ROM's {PATCH_FUNCS} starts at {:#x}, before PATCH_FUNCS_START \
             {funcs_start:#x}",
            funcs.addr
        )
    })?;
    let mut image = vec![0; padding as usize];
    image.extend_from_slice(&funcs.data);
    let funcs_end = funcs_start as usize + image.len();
    ensure!(
        funcs_end.is_multiple_of(PATCH_FUNCS_ALIGN),
        "{PATCH_FUNCS} ends at {funcs_end:#x}, not padded to {PATCH_FUNCS_ALIGN} bytes: VeeR \
         fetches aligned 64-bit groups, and the patch SRAM rejects reads of unwritten words"
    );

    let (patched, helpers) = pair(baseline, modified, (baseline_ir, modified_ir), &regions)?;
    ensure!(
        patched.len() <= MAX_REDIRECTS,
        "{} redirects, more than the {MAX_REDIRECTS} the ROM has PMP entries for",
        patched.len()
    );
    let redirects: Vec<Redirect> = patched
        .iter()
        .map(|p| Redirect {
            target: p.target_addr,
            replacement: p.replacement_addr,
        })
        .collect();
    let blob = encode(&regions, &redirects, &image)?;
    ensure!(
        blob.len() <= BLOB_AREA_SIZE,
        "the blob is {} bytes, {} more than the {BLOB_AREA_SIZE}-byte blob area: use fewer \
         redirects or less code in {PATCH_FUNCS}",
        blob.len(),
        blob.len() - BLOB_AREA_SIZE
    );
    verify(&blob, &regions, &redirects, &image)?;
    Ok(RomPatch {
        blob,
        redirects: patched,
        helpers,
        patch_funcs_size: image.len() as u32,
        patch_funcs_padding: padding,
        patch_funcs_capacity: regions.patch_funcs_capacity,
    })
}

/// The [`Regions`] the ROM passes to `apply`, from the symbols of its ELF.
fn regions(rom: &RomElf) -> Result<Regions> {
    let patchable = rom.patchable_text()?;
    let funcs_start = rom.address_of("PATCH_FUNCS_START")?;
    Ok(Regions {
        rom_base: rom.address_of("ROM_START")?,
        patchable_start: patchable.start,
        patchable_end: patchable.end,
        patch_sram_base: funcs_start
            .checked_sub(PATCH_FUNCS_OFFSET as u32)
            .with_context(|| format!("PATCH_FUNCS_START {funcs_start:#x} is too low"))?,
        patch_funcs_capacity: rom.address_of("PATCH_FUNCS_LENGTH")?,
    })
}

/// Fails if the modified ROM differs from the baseline outside `.patch_funcs`: the copies are
/// linked against the modified ROM, but the baseline is what runs.
/// - Compared: allocated sections (address, size, bytes); absolute symbols and symbols in them
///   (value, size, presence).
/// - Ignored: local labels (`.L*`), renumbered without moving, and mapping symbols (`$x`, `$d`).
fn shift_guard(baseline: &RomElf, modified: &RomElf) -> Result<()> {
    fn sections(rom: &RomElf) -> BTreeMap<&str, &Section> {
        rom.sections
            .iter()
            .filter(|s| in_layout(s))
            .map(|s| (s.name.as_str(), s))
            .collect()
    }
    fn symbols(rom: &RomElf) -> BTreeMap<&str, Vec<(u32, u32)>> {
        let mut map: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
        // The absolute symbols, and the symbols in `in_layout` sections.
        let layout = rom.symbols.iter().filter(|s| match &s.section {
            Some(name) => rom.section(name).is_some_and(in_layout),
            None => true,
        });
        for s in layout.filter(|s| !s.name.starts_with(['.', '$'])) {
            map.entry(&s.name).or_default().push((s.value, s.size));
        }
        map.values_mut().for_each(|v| v.sort_unstable());
        map
    }

    let mut differences = Vec::new();
    let (base, modi) = (sections(baseline), sections(modified));
    for name in base.keys().chain(modi.keys()).collect::<BTreeSet<_>>() {
        match (base.get(name), modi.get(name)) {
            (Some(b), Some(m)) if (b.addr, b.size) != (m.addr, m.size) => {
                differences.push(format!(
                    "section {name}: {:#x}+{:#x} -> {:#x}+{:#x}",
                    b.addr, b.size, m.addr, m.size
                ))
            }
            (Some(b), Some(m)) => {
                // NOBITS has a memory size but no bytes in the file.
                if b.data.len() != m.data.len() {
                    differences.push(format!(
                        "section {name}: file size {} -> {}",
                        b.data.len(),
                        m.data.len()
                    ));
                } else if let Some(i) = b.data.iter().zip(&m.data).position(|(x, y)| x != y) {
                    differences.push(format!(
                        "section {name}: bytes differ from {}",
                        baseline.describe(b.addr + i as u32)
                    ));
                }
            }
            (b, _) => differences.push(format!(
                "section {name}: only in the {} ROM",
                if b.is_some() { "baseline" } else { "modified" }
            )),
        }
    }

    let (base, modi) = (symbols(baseline), symbols(modified));
    let show = |v: Option<&Vec<(u32, u32)>>| match v {
        Some(v) => v
            .iter()
            .map(|(value, size)| format!("{value:#x}+{size:#x}"))
            .collect::<Vec<_>>()
            .join(", "),
        None => "missing".to_string(),
    };
    let mut only_in_one = 0;
    let mut moved = Vec::new();
    for name in base.keys().chain(modi.keys()).collect::<BTreeSet<_>>() {
        let (b, m) = (base.get(name), modi.get(name));
        if b != m {
            only_in_one += usize::from(b.is_none() || m.is_none());
            let addr = b.or(m).map_or(0, |v| v[0].0);
            moved.push((addr, format!("symbol {name}: {} -> {}", show(b), show(m))));
        }
    }
    // Lowest address first: the first symbol listed changed, the ones after it moved.
    moved.sort();
    differences.extend(moved.into_iter().map(|(_, line)| line));

    if differences.is_empty() {
        return Ok(());
    }
    let mut hint = String::new();
    let renamed = only_in_one > base.len() / 2;
    if renamed {
        hint += "\nMost symbol names differ: were the two ROMs built with different toolchains? \
                 The bundler drops -C metadata, so a Cargo feature no longer changes the crate \
                 hashes; a toolchain does.";
    }
    let patchable = modified.patchable_text()?;
    let added: Vec<_> = (modi.iter())
        .filter(|(name, v)| !base.contains_key(*name) && patchable.contains(&v[0].0) && v[0].1 > 0)
        .map(|(name, _)| demangle(name).unwrap_or_else(|| name.to_string()))
        .collect();
    if added.is_empty() && !renamed {
        hint += "\nCode outside .patch_funcs changed: were the two ROMs built with different \
                 features? Switch copies on with a --cfg instead.";
    }
    if !added.is_empty() && !renamed {
        hint += &format!(
            "\nNew functions in .text: {}{}; a copy probably instantiated generic or `core` code \
             that the original inlines or does not use (for example a new trait method such as \
             `PartialEq::ne`, or a generic function called with the copy's closure); write the \
             copy so that it only calls functions the ROM already has.",
            added[..added.len().min(3)].join(", "),
            if added.len() > 3 { ", ..." } else { "" }
        );
    }
    bail!(
        "the modified ROM differs from the baseline outside {PATCH_FUNCS}, so its copies would \
         not match the baseline's layout. {} difference(s) (baseline -> modified), first \
         {MAX_REPORTED_DIFFERENCES}:\n  {}{hint}",
        differences.len(),
        differences
            .iter()
            .take(MAX_REPORTED_DIFFERENCES)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ")
    )
}

/// Returns true for an allocated section other than `.patch_funcs`.
fn in_layout(section: &Section) -> bool {
    section.flags & u64::from(SHF_ALLOC) != 0 && section.name != PATCH_FUNCS
}

/// The path of a Rust v0 symbol name (`_R...`), demangled without crate hashes:
/// `<caliptra_mcu_rom_common::rom::Soc>::run` for an inherent method. `None` for any other name
/// (`#[no_mangle]`, legacy, assembly), or one that does not demangle cleanly.
fn demangle(symbol: &str) -> Option<String> {
    // A `.` starts a suffix that LLVM adds (`.llvm.<hash>`, `.cold`).
    let mangled = symbol.split('.').next()?;
    if !mangled.starts_with("_R") {
        return None;
    }
    let path = format!("{:#}", rustc_demangle::try_demangle(mangled).ok()?);
    // `?` marks what it cannot parse; a note marks a name too deep or too long.
    (!path.contains('?') && !path.contains(" limit reached}")).then_some(path)
}

/// What a function of `.patch_funcs` is, by its demangled path.
#[derive(Debug, PartialEq, Eq)]
enum PatchFunc<'a> {
    /// A copy of the function with this path.
    Copy(&'a str),
    /// A generic copy: each instance would be another copy.
    GenericCopy,
    Helper,
}

impl<'a> PatchFunc<'a> {
    fn of(path: &'a str) -> Self {
        match path.rsplit_once(COPY_SUFFIX) {
            Some((original, "")) => Self::Copy(original),
            Some((_, rest)) if rest.starts_with("::<") => Self::GenericCopy,
            _ => Self::Helper,
        }
    }
}

/// The function symbols of `rom` in `section`, by address, without duplicates.
fn functions<'a>(rom: &'a RomElf, section: &str) -> Vec<&'a Symbol> {
    let mut found: Vec<&Symbol> = rom
        .symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Func && s.section.as_deref() == Some(section))
        .collect();
    found.sort_by(|a, b| (a.value, &a.name).cmp(&(b.value, &b.name)));
    found.dedup_by(|a, b| (a.value, &a.name) == (b.value, &b.name));
    found
}

/// Pairs every copy in the modified ROM's `.patch_funcs` with its original in the baseline, and
/// fails with one line per refusal. Also returns the helpers. A target is refused if:
/// - it is `exception_handler`, which runs with the trap state live that a redirect overwrites;
/// - it is not 4-byte aligned: the NA4 entry would also block the previous function's end, and
///   the format stores word offsets;
/// - it is outside the patchable range: the redirect would never fire, or trap in a loop;
/// - it is shorter than the word a redirect arms;
/// - another function has its address: the redirect would replace that one too;
/// - it is also inlined: the inlined copies keep the old code;
/// - its calling convention after LTO, from `irs` (baseline, modified), differs from the copy's
///   ([`ir::compare`]): a redirect leaves the argument registers as the callers set them;
/// - another copy replaces it: the ROM takes the first redirect that matches.
fn pair(
    baseline: &RomElf,
    modified: &RomElf,
    irs: (&RomIr, &RomIr),
    regions: &Regions,
) -> Result<(Vec<PatchedFunction>, Vec<PatchHelper>)> {
    let patchable = regions.patchable_start..regions.patchable_end;
    let text_functions = functions(baseline, ".text");
    // The baseline's functions by demangled path, or by DWARF path for those without a v0 name.
    let mut by_path: BTreeMap<String, Vec<&Symbol>> = BTreeMap::new();
    for &s in &text_functions {
        let path = demangle(&s.name).or_else(|| s.definition.as_ref().map(|d| d.to_string()));
        if let Some(path) = path {
            by_path.entry(path).or_default().push(s);
        }
    }

    let patch_funcs = functions(modified, PATCH_FUNCS);
    let mut findings = keep_findings(modified, &patch_funcs)?;
    let mut redirects: Vec<PatchedFunction> = Vec::new();
    let mut helpers = Vec::new();
    for copy in patch_funcs {
        let replacement_name = copy.display_name();
        let path = demangle(&copy.name);
        let wanted = match path.as_deref().map(PatchFunc::of) {
            Some(PatchFunc::Copy(wanted)) => wanted,
            Some(PatchFunc::GenericCopy) => {
                findings.push(format!(
                    "{replacement_name}: a copy must not be generic: each instance would be \
                     another copy"
                ));
                continue;
            }
            _ => {
                helpers.push(PatchHelper {
                    name: replacement_name,
                    addr: copy.value,
                    size: copy.size,
                });
                continue;
            }
        };
        let mut originals = by_path.get(wanted).cloned().unwrap_or_default();
        originals.dedup_by_key(|s| s.value);
        let original = match originals[..] {
            [original] => original,
            [] => {
                let inlined_everywhere = baseline
                    .functions
                    .keys()
                    .any(|name| demangle(name).as_deref() == Some(wanted));
                findings.push(if inlined_everywhere {
                    format!(
                        "{replacement_name}: {wanted} has no symbol in the baseline ROM; it is \
                         inlined into every caller"
                    )
                } else {
                    format!(
                        "{replacement_name}: no function {wanted} in the baseline ROM \
                         (misnamed, generic, or inlined into every caller)"
                    )
                });
                continue;
            }
            _ => {
                let list: Vec<String> = originals
                    .iter()
                    .map(|s| format!("{} at {:#x}", s.name, s.value))
                    .collect();
                findings.push(format!(
                    "{replacement_name}: {} functions are {wanted}: {}",
                    originals.len(),
                    list.join(", ")
                ));
                continue;
            }
        };
        let target_name = original.display_name();
        if !original
            .definition
            .as_ref()
            .is_some_and(Definition::is_workspace)
        {
            findings.push(format!(
                "{replacement_name}: its original {target_name} is not in a workspace crate; \
                 patches replace only the workspace's own functions"
            ));
            continue;
        }

        let target = original.value;
        let mut refuse = |why: String| {
            findings.push(format!(
                "{target_name} {target:#x} -> {replacement_name}: {why}"
            ))
        };
        if original.name == EXCEPTION_HANDLER {
            refuse(format!(
                "{EXCEPTION_HANDLER} runs with the trap state live and cannot be redirected"
            ));
        }
        if !target.is_multiple_of(WORD) {
            refuse(format!("the target is not {WORD}-byte aligned"));
        }
        if !(patchable.contains(&target) && target.saturating_add(WORD) <= patchable.end) {
            refuse(format!(
                "the target is outside the patchable code [{:#x}, {:#x})",
                patchable.start, patchable.end
            ));
        }
        if original.size < WORD {
            refuse(format!(
                "the target is {} bytes, shorter than the {WORD}-byte word a redirect arms",
                original.size
            ));
        }
        let aliases: Vec<&str> = text_functions
            .iter()
            .filter(|s| s.value == target && s.name != original.name)
            .map(|s| s.name.as_str())
            .collect();
        if !aliases.is_empty() {
            refuse(format!(
                "other functions share the target's address: {}",
                aliases.join(", ")
            ));
        }
        if baseline.inlined.contains(&original.name) {
            refuse("it is also inlined into callers, which the redirect would miss".to_string());
        }
        match (
            irs.0.functions.get(&original.name),
            irs.1.functions.get(&copy.name),
        ) {
            (Some(theirs), Some(ours)) => {
                if let Err(why) = ir::compare(theirs, ours) {
                    refuse(why);
                }
            }
            (theirs, _) => refuse(format!(
                "the {} is not in its ROM's LLVM IR",
                if theirs.is_none() { "original" } else { "copy" }
            )),
        }
        if let Some(other) = redirects.iter().find(|r| r.target_addr == target) {
            refuse(format!("{} replaces it too", other.replacement_name));
        }
        redirects.push(PatchedFunction {
            target_name,
            target_addr: target,
            replacement_name,
            replacement_addr: copy.value,
        });
    }

    if !findings.is_empty() {
        bail!("refused:\n  {}", findings.join("\n  "));
    }
    ensure!(
        !redirects.is_empty(),
        "nothing to patch: no fn __rom_patch copy in the modified ROM's {PATCH_FUNCS}"
    );
    Ok((redirects, helpers))
}

/// Checks the keep statics, the data objects between [`KEEP_START`] and [`KEEP_END`]:
/// - each must be one word that points at one of `funcs`, the functions of `.patch_funcs`;
/// - two must not point at one function. LLVM merges copies with identical bodies into one
///   function, and only one of them has a symbol, so pairing never sees the other. Each copy's
///   keep static points at it, so a merge shows as two keep statics pointing at one function.
///
/// Other data in `.patch_funcs`, such as a table of function pointers, is not checked. Fails if
/// the modified ROM's layout does not define the bounds.
fn keep_findings(rom: &RomElf, funcs: &[&Symbol]) -> Result<Vec<String>> {
    let keep = rom
        .address_of(KEEP_START)
        .and_then(|start| Ok(start..rom.address_of(KEEP_END)?))
        .with_context(|| {
            format!(
                "the modified ROM's layout must define {KEEP_START} and {KEEP_END} around \
                 KEEP(*({PATCH_FUNCS}.keep))"
            )
        })?;
    let section = rom.section(PATCH_FUNCS).context(PATCH_FUNCS)?;
    let mut objects: Vec<&Symbol> = rom
        .symbols
        .iter()
        .filter(|s| {
            s.kind == SymbolKind::Object
                && s.section.as_deref() == Some(PATCH_FUNCS)
                && keep.contains(&s.value)
        })
        .collect();
    objects.sort_by(|a, b| (a.value, a.size, &a.name).cmp(&(b.value, b.size, &b.name)));
    objects.dedup_by_key(|s| (s.value, s.size));

    let mut findings = Vec::new();
    // The keep statics that point at each function.
    let mut keeps: BTreeMap<u32, (&Symbol, Vec<&str>)> = BTreeMap::new();
    for object in objects {
        let word = (object.size == WORD)
            .then(|| {
                let offset = object.value.checked_sub(section.addr)? as usize;
                let bytes = section.data.get(offset..)?.first_chunk::<WORD_BYTES>()?;
                Some(u32::from_le_bytes(*bytes))
            })
            .flatten();
        match word.and_then(|word| funcs.iter().find(|f| f.value == word)) {
            Some(&func) => keeps
                .entry(func.value)
                .or_insert((func, Vec::new()))
                .1
                .push(&object.name),
            None => findings.push(format!(
                "{}: a keep static must be one pointer to a function in {PATCH_FUNCS}; it is {} \
                 bytes{}",
                object.name,
                object.size,
                word.map_or(String::new(), |word| format!(" holding {word:#x}"))
            )),
        }
    }
    findings.extend(
        keeps
            .into_values()
            .filter(|(_, names)| names.len() > 1)
            .map(|(func, names)| {
                format!(
                    "copies merged: {} keep statics point to {} {:#x}: {}; LLVM merges \
                     functions with identical bodies, and only one has a symbol. Make their \
                     bodies differ or drop one",
                    names.len(),
                    func.display_name(),
                    func.value,
                    names.join(", ")
                )
            }),
    );
    Ok(findings)
}

/// Encodes a patch: a Start Header, one Redirect per entry of `redirects`, Write Patch Function
/// operations of at most 255 words that write `patch_funcs` (the bytes of the `.patch_funcs`
/// window, from `PATCH_FUNCS_START`) from offset 0, and an End Header.
fn encode(regions: &Regions, redirects: &[Redirect], patch_funcs: &[u8]) -> Result<Vec<u8>> {
    let funcs_base = regions.patch_sram_base + PATCH_FUNCS_OFFSET as u32;
    let word_offset = |what: &str, addr: u32, base: u32| -> Result<u16> {
        let offset = addr
            .checked_sub(base)
            .filter(|offset| offset.is_multiple_of(WORD))
            .ok_or_else(|| anyhow!("{what} {addr:#x} is not a word offset from {base:#x}"))?;
        u16::try_from(offset / WORD)
            .map_err(|_| anyhow!("{what} {addr:#x} is too far from {base:#x}"))
    };
    ensure!(
        !patch_funcs.is_empty() && patch_funcs.len().is_multiple_of(WORD_BYTES),
        "{PATCH_FUNCS} is {} bytes, not a non-zero number of words",
        patch_funcs.len()
    );

    let mut body = Vec::new();
    for redirect in redirects {
        let op = RedirectOp::new(
            word_offset("target", redirect.target, regions.rom_base)?,
            word_offset("replacement", redirect.replacement, funcs_base)?,
        );
        body.extend_from_slice(op.as_bytes());
    }
    for (i, chunk) in patch_funcs.chunks(MAX_WRITE_WORDS * WORD_BYTES).enumerate() {
        let offset = u16::try_from(i * MAX_WRITE_WORDS)
            .map_err(|_| anyhow!("{PATCH_FUNCS} is too large for the format"))?;
        // A chunk holds at most `MAX_WRITE_WORDS` words, which fit in a `u8`.
        let header = WriteOpHeader::new((chunk.len() / WORD_BYTES) as u8, offset);
        body.extend_from_slice(header.as_bytes());
        body.extend_from_slice(chunk);
    }

    let words = (size_of::<StartHeader>() + body.len() + size_of::<EndHeader>()) / WORD_BYTES;
    let start = StartHeader::new(
        u8::try_from(redirects.len()).context("too many redirects")?,
        u16::try_from(words).context("the patch is too large for the format")?,
    );
    let mut blob = start.as_bytes().to_vec();
    blob.extend_from_slice(&body);
    blob.extend_from_slice(EndHeader::new().as_bytes());
    Ok(blob)
}

/// A patch SRAM image, as `apply` writes it.
struct PatchSramImage(Vec<u32>);

impl PatchSram for PatchSramImage {
    fn push(&mut self, word: u32) {
        self.0.push(word);
    }
}

/// Checks `blob` with the format's `apply`, as the ROM runs it: it must accept the blob, and
/// write a redirect table with exactly `redirects` and then `patch_funcs`.
fn verify(
    blob: &[u8],
    regions: &Regions,
    redirects: &[Redirect],
    patch_funcs: &[u8],
) -> Result<()> {
    let mut image = PatchSramImage(Vec::new());
    let count = apply(blob, regions, &mut image)
        .map_err(|e| anyhow!("apply rejects the blob: error {:#x}", u32::from(e)))?
        .map(|n| n.get());
    ensure!(
        count == Some(redirects.len()),
        "apply finds {count:?} redirects, not {}",
        redirects.len()
    );
    let table = image
        .0
        .get(REDIRECT_TABLE_OFFSET / WORD_BYTES..PATCH_FUNCS_OFFSET_WORDS)
        .context("apply writes no redirect table")?;
    for (entry, (i, redirect)) in table
        .chunks_exact(REDIRECT_ENTRY_SIZE / WORD_BYTES)
        .zip(redirects.iter().enumerate())
    {
        ensure!(
            entry == [redirect.target, redirect.replacement],
            "apply writes redirect {i} as {entry:#x?}, not [{:#x}, {:#x}]",
            redirect.target,
            redirect.replacement
        );
    }
    let written: Vec<u8> = image.0[PATCH_FUNCS_OFFSET_WORDS..]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    ensure!(
        written == patch_funcs,
        "apply writes {} bytes of {PATCH_FUNCS} that differ from the modified ROM's {}",
        written.len(),
        patch_funcs.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir::IrFunction;

    const ROM: u32 = 0x8000_0000;
    const FUNCS: u32 = 0x2120_0048;
    const ALLOC_EXEC: u64 = (SHF_ALLOC | elf::abi::SHF_EXECINSTR) as u64;
    const ROM_COMMON: &[&str] = &["caliptra_mcu_rom_common", "rom"];
    /// The v0 path of `caliptra_mcu_rom_common::rom`, with a crate hash.
    const ROM_MODULE: &str = "NtCs706KWzqJtpM_23caliptra_mcu_rom_common3rom";

    /// Real v0 names, compiled by rustc, of methods of `caliptra_mcu_rom_common::rom` and of the
    /// copies nested in them.
    const POPULATE_FUSES: &str =
        "_RNvMNtCs706KWzqJtpM_23caliptra_mcu_rom_common3romNtB2_3Soc14populate_fuses";
    const POPULATE_FUSES_COPY: &str = "_RNvNvMNtCs706KWzqJtpM_23caliptra_mcu_rom_common3romNtB4_3Soc14populate_fuses11___rom_patch";
    /// `Other::populate_fuses`, in the module's second impl block.
    const OTHER_POPULATE_FUSES: &str =
        "_RNvMs_NtCs706KWzqJtpM_23caliptra_mcu_rom_common3romNtB4_5Other14populate_fuses";
    const OTHER_POPULATE_FUSES_COPY: &str = "_RNvNvMs_NtCs706KWzqJtpM_23caliptra_mcu_rom_common3romNtB6_5Other14populate_fuses11___rom_patch";
    const FROM: &str = "_RNvXs0_NtCs706KWzqJtpM_23caliptra_mcu_rom_common3romNtB5_8AxiUsersINtNtCsbvqVvG4vL99_4core7convert4FromRNtB5_13RomParametersE4from";
    const FROM_COPY: &str = "_RNvNvXs0_NtCs706KWzqJtpM_23caliptra_mcu_rom_common3romNtB7_8AxiUsersINtNtCsbvqVvG4vL99_4core7convert4FromRNtB7_13RomParametersE4from11___rom_patch";

    /// A v0 identifier.
    fn ident(name: &str) -> String {
        let separator = if name.starts_with('_') { "_" } else { "" };
        format!("{}{separator}{name}", name.len())
    }

    /// The v0 name of `caliptra_mcu_rom_common::rom::<name>`.
    fn v0(name: &str) -> String {
        format!("_RNv{ROM_MODULE}{}", ident(name))
    }

    /// The v0 name of `fn __rom_patch` nested in the function `original` (a v0 name without back
    /// references).
    fn nested(original: &str) -> String {
        format!("_RNv{}{}", &original[2..], ident("__rom_patch"))
    }

    fn def(path: &[&str], name: &str) -> Definition {
        Definition {
            path: path.iter().map(|p| p.to_string()).collect(),
            name: name.to_string(),
        }
    }

    /// The copy nested in `caliptra_mcu_rom_common::rom::<f>`, with its DWARF definition.
    fn copy_of(f: &str) -> (String, Option<Definition>) {
        (
            nested(&v0(f)),
            Some(def(&[ROM_COMMON, &[f]].concat(), "__rom_patch")),
        )
    }

    fn symbol(
        name: &str,
        value: u32,
        size: u32,
        kind: SymbolKind,
        section: Option<&str>,
    ) -> Symbol {
        Symbol {
            name: name.to_string(),
            value,
            size,
            kind,
            global: true,
            section: section.map(str::to_string),
            definition: None,
        }
    }

    /// Adds a function, with its DWARF definition if it has one.
    fn add_func(
        rom: &mut RomElf,
        name: &str,
        value: u32,
        size: u32,
        definition: Option<Definition>,
    ) {
        let section = if value >= ROM { ".text" } else { PATCH_FUNCS };
        let mut s = symbol(name, value, size, SymbolKind::Func, Some(section));
        if let Some(definition) = definition {
            rom.functions.insert(s.name.clone(), definition.clone());
            s.definition = Some(definition);
        }
        rom.symbols.push(s);
    }

    /// A baseline ROM: non-patchable code at `ROM..ROM+0x40` with `main`, patchable code at
    /// `ROM+0x40..ROM+0x180`, and an empty `.patch_funcs`.
    fn baseline() -> RomElf {
        let mut rom = RomElf {
            sections: vec![
                Section {
                    name: ".text".into(),
                    addr: ROM,
                    size: 0x200,
                    flags: ALLOC_EXEC,
                    data: (0..0x200).map(|i| i as u8).collect(),
                },
                Section {
                    name: PATCH_FUNCS.into(),
                    addr: FUNCS,
                    size: 0,
                    flags: ALLOC_EXEC,
                    data: vec![],
                },
            ],
            ..Default::default()
        };
        for (name, value) in [
            ("ROM_START", ROM),
            ("PATCH_FUNCS_START", FUNCS),
            ("PATCH_FUNCS_LENGTH", 0xfb8),
        ] {
            rom.symbols
                .push(symbol(name, value, 0, SymbolKind::NoType, None));
        }
        for (name, value) in [
            ("PATCHABLE_TEXT_START", ROM + 0x40),
            ("PATCHABLE_TEXT_END", ROM + 0x180),
            (".Lanon.1", ROM + 0x180),
        ] {
            rom.symbols
                .push(symbol(name, value, 0, SymbolKind::NoType, Some(".text")));
        }
        // No keep statics: an empty range at the start of `.patch_funcs`.
        for name in [KEEP_START, KEEP_END] {
            rom.symbols.push(symbol(
                name,
                FUNCS,
                0,
                SymbolKind::NoType,
                Some(PATCH_FUNCS),
            ));
        }
        let emulator = |path: &[&str], name: &str| {
            Some(def(&[&["caliptra_mcu_rom_emulator"], path].concat(), name))
        };
        add_func(&mut rom, "main", ROM + 0x10, 0x10, emulator(&[], "main"));
        for i in 0..9 {
            let f = format!("f{i}");
            let definition = Some(def(ROM_COMMON, &f));
            add_func(&mut rom, &v0(&f), ROM + 0x40 + 0x10 * i, 0x10, definition);
        }
        let soc = |name| Some(def(&[ROM_COMMON, &["Soc"]].concat(), name));
        let funcs = [
            (POPULATE_FUSES.to_string(), 0xd0, 8, soc("populate_fuses")),
            (
                OTHER_POPULATE_FUSES.to_string(),
                0xd8,
                8,
                Some(def(&[ROM_COMMON, &["Other"]].concat(), "populate_fuses")),
            ),
            (
                EXCEPTION_HANDLER.to_string(),
                0xe0,
                0x10,
                Some(def(&["caliptra_mcu_rom_common"], EXCEPTION_HANDLER)),
            ),
            // One function in two crates with different hashes: one demangled path.
            (v0("dup"), 0xf0, 0x10, Some(def(ROM_COMMON, "dup"))),
            (
                "_RNvNtCs111111111111_23caliptra_mcu_rom_common3rom3dup".to_string(),
                0x100,
                0x10,
                Some(def(ROM_COMMON, "dup")),
            ),
            (v0("tiny"), 0x110, 2, Some(def(ROM_COMMON, "tiny"))),
            (v0("odd"), 0x112, 0xe, Some(def(ROM_COMMON, "odd"))),
            (
                "_RNvNtCsbvqVvG4vL99_4core3fmt5write".to_string(),
                0x120,
                0x10,
                Some(def(&["core", "fmt"], "write")),
            ),
            ("memcpy".to_string(), 0x130, 0x10, None),
            // A `#[no_mangle]` function in patchable code.
            (
                "cfi_panic_handler".to_string(),
                0x140,
                8,
                Some(def(&["caliptra_mcu_rom_common"], "cfi_panic_handler")),
            ),
            (
                FROM.to_string(),
                0x148,
                8,
                Some(def(&[ROM_COMMON, &["{impl#2}"]].concat(), "from")),
            ),
        ];
        for (name, offset, size, definition) in funcs {
            add_func(&mut rom, &name, ROM + offset, size, definition);
        }
        // Inlined into every caller: in the DWARF, with no symbol.
        rom.functions.insert(v0("gone"), def(ROM_COMMON, "gone"));
        rom
    }

    /// The baseline plus 8-byte functions in `.patch_funcs`, and an 8-byte constant.
    fn modified(base: &RomElf, funcs: &[(String, Option<Definition>)]) -> RomElf {
        let mut rom = base.clone();
        for (i, (name, definition)) in funcs.iter().enumerate() {
            add_func(&mut rom, name, FUNCS + 8 * i as u32, 8, definition.clone());
        }
        let size = 8 * (funcs.len() as u32 + 1);
        rom.symbols.push(symbol(
            "CONST",
            FUNCS + size - 8,
            8,
            SymbolKind::Object,
            Some(PATCH_FUNCS),
        ));
        let section = patch_funcs(&mut rom);
        section.data = (0..size).map(|i| (i * 3) as u8).collect();
        section.size = size;
        rom
    }

    fn patch_funcs(rom: &mut RomElf) -> &mut Section {
        rom.sections
            .iter_mut()
            .find(|s| s.name == PATCH_FUNCS)
            .unwrap()
    }

    /// `rom` with a data object in `.patch_funcs` for each `(name, words)`, padded to 8. With
    /// `keep`, the objects are keep statics: [`KEEP_START`] and [`KEEP_END`] bound them.
    fn with_objects(mut rom: RomElf, objects: &[(&str, &[u32])], keep: bool) -> RomElf {
        let end = |rom: &mut RomElf| {
            let section = patch_funcs(rom);
            section.addr + section.size
        };
        let start = end(&mut rom);
        for (name, words) in objects {
            let value = end(&mut rom);
            let section = patch_funcs(&mut rom);
            section
                .data
                .extend(words.iter().flat_map(|w| w.to_le_bytes()));
            section.size = section.data.len() as u32;
            let size = 4 * words.len() as u32;
            rom.symbols.push(symbol(
                name,
                value,
                size,
                SymbolKind::Object,
                Some(PATCH_FUNCS),
            ));
        }
        let keep_end = end(&mut rom);
        if keep {
            for s in rom.symbols.iter_mut() {
                match s.name.as_str() {
                    KEEP_START => s.value = start,
                    KEEP_END => s.value = keep_end,
                    _ => {}
                }
            }
        }
        let section = patch_funcs(&mut rom);
        section
            .data
            .resize(section.data.len().next_multiple_of(8), 0);
        section.size = section.data.len() as u32;
        rom
    }

    /// `rom` with a keep static in `.patch_funcs` for each `(name, pointer)`.
    fn with_keeps(rom: RomElf, keeps: &[(&str, u32)]) -> RomElf {
        let objects: Vec<(&str, &[u32])> = keeps
            .iter()
            .map(|(name, pointer)| (*name, std::slice::from_ref(pointer)))
            .collect();
        with_objects(rom, &objects, true)
    }

    /// The LLVM IR of `rom`: every function is a `fn()`.
    fn ir(rom: &RomElf) -> RomIr {
        let functions = rom.symbols.iter().filter(|s| s.kind == SymbolKind::Func);
        RomIr {
            functions: functions
                .map(|s| (s.name.clone(), IrFunction::default()))
                .collect(),
        }
    }

    /// [`super::build`], with [`ir`] for each ROM.
    fn build(baseline: &RomElf, modified: &RomElf) -> Result<RomPatch> {
        super::build(
            &(baseline.clone(), ir(baseline)),
            &(modified.clone(), ir(modified)),
        )
    }

    fn refusal(base: &RomElf, funcs: &[(String, Option<Definition>)]) -> String {
        format!("{:#}", build(base, &modified(base, funcs)).unwrap_err())
    }

    #[test]
    fn pairs_nested_copies() {
        let base = baseline();
        let method_copy = |symbol: &str, imp: &str, f: &str| {
            let path = [ROM_COMMON, &[imp, f]].concat();
            (symbol.to_string(), Some(def(&path, "__rom_patch")))
        };
        // Nested in a `#[no_mangle]` function: paired by the original's DWARF path.
        let no_mangle_copy = (
            nested("_RNvCs706KWzqJtpM_23caliptra_mcu_rom_common17cfi_panic_handler"),
            Some(def(
                &["caliptra_mcu_rom_common", "cfi_panic_handler"],
                "__rom_patch",
            )),
        );
        let funcs = [
            copy_of("f3"),
            method_copy(POPULATE_FUSES_COPY, "{impl#0}", "populate_fuses"),
            method_copy(OTHER_POPULATE_FUSES_COPY, "{impl#1}", "populate_fuses"),
            method_copy(FROM_COPY, "{impl#2}", "from"),
            no_mangle_copy,
        ];
        let patch = build(&base, &modified(&base, &funcs)).unwrap();
        let pairs: Vec<(&str, u32, u32)> = patch
            .redirects
            .iter()
            .map(|r| (r.target_name.as_str(), r.target_addr, r.replacement_addr))
            .collect();
        assert_eq!(
            pairs,
            [
                ("caliptra_mcu_rom_common::rom::f3", ROM + 0x70, FUNCS),
                (
                    "caliptra_mcu_rom_common::rom::Soc::populate_fuses",
                    ROM + 0xd0,
                    FUNCS + 8
                ),
                (
                    "caliptra_mcu_rom_common::rom::Other::populate_fuses",
                    ROM + 0xd8,
                    FUNCS + 16
                ),
                (
                    "caliptra_mcu_rom_common::rom::{impl#2}::from",
                    ROM + 0x148,
                    FUNCS + 24
                ),
                (
                    "caliptra_mcu_rom_common::cfi_panic_handler",
                    ROM + 0x140,
                    FUNCS + 32
                ),
            ]
        );
        // Start Header, 5 Redirects, a Write of the 12 words of `.patch_funcs`, End Header.
        assert_eq!(patch.blob.len(), WORD_BYTES * (1 + 10 + 13 + 1));
        assert!(patch.to_string().starts_with(
            "ROM patch: 5 redirect(s), blob 100 of 4096 bytes, .patch_funcs 48 of 4024 bytes\n  \
             caliptra_mcu_rom_common::rom::f3 0x80000070 -> \
             caliptra_mcu_rom_common::rom::f3::__rom_patch 0x21200048\n"
        ));
    }

    #[test]
    fn refuses_copies_without_one_workspace_original() {
        let base = baseline();
        let generic = format!("_RINvNv{ROM_MODULE}3get11___rom_patchmEB6_");
        for (copy, why) in [
            (
                nested(&v0("missing")),
                "no function caliptra_mcu_rom_common::rom::missing in the baseline ROM (misnamed, \
                 generic, or inlined into every caller)",
            ),
            (
                nested(&v0("gone")),
                "caliptra_mcu_rom_common::rom::gone has no symbol in the baseline ROM; it is \
                 inlined into every caller",
            ),
            (generic, "a copy must not be generic"),
            (
                nested(&v0("dup")),
                "2 functions are caliptra_mcu_rom_common::rom::dup",
            ),
            (
                nested("_RNvNtCsbvqVvG4vL99_4core3fmt5write"),
                "its original core::fmt::write is not in a workspace crate",
            ),
        ] {
            let err = refusal(&base, &[(copy.clone(), None)]);
            assert!(err.contains(why), "{copy}: {err}");
        }
    }

    #[test]
    fn refuses_unfit_targets() {
        let base = baseline();
        let main_copy = nested("_RNvCs706KWzqJtpM_25caliptra_mcu_rom_emulator4main");
        let handler_copy = nested("_RNvCs706KWzqJtpM_23caliptra_mcu_rom_common17exception_handler");
        for (copy, why) in [
            (copy_of("odd"), "caliptra_mcu_rom_common::rom::odd 0x80000112 -> caliptra_mcu_rom_common::rom::odd::__rom_patch: the target is not 4-byte aligned"),
            ((main_copy, None), "caliptra_mcu_rom_emulator::main 0x80000010 -> _RNvNvCs706KWzqJtpM_25caliptra_mcu_rom_emulator4main11___rom_patch: the target is outside the patchable code [0x80000040, 0x80000180)"),
            (copy_of("tiny"), "the target is 2 bytes, shorter than the 4-byte word a redirect arms"),
            ((handler_copy, None), "exception_handler runs with the trap state live"),
        ] {
            let err = refusal(&base, std::slice::from_ref(&copy));
            assert!(err.contains(why), "{}: {err}", copy.0);
        }

        let copy = [copy_of("f1")];
        let mut aliased = baseline();
        add_func(&mut aliased, "_Rmerged", ROM + 0x50, 0x10, None);
        assert!(refusal(&aliased, &copy)
            .contains("other functions share the target's address: _Rmerged"));
        let mut inlined = baseline();
        inlined.inlined.insert(v0("f1"));
        assert!(refusal(&inlined, &copy).contains(
            "caliptra_mcu_rom_common::rom::f1 0x80000050 -> \
             caliptra_mcu_rom_common::rom::f1::__rom_patch: it is also inlined into callers"
        ));
    }

    #[test]
    fn checks_the_calling_convention_after_lto() {
        let base = baseline();
        let modi = modified(&base, &[copy_of("f1")]);
        let (copy, original) = (nested(&v0("f1")), v0("f1"));
        let build_with = |original_ir: IrFunction, copy_ir: Option<IrFunction>| {
            let (mut base_ir, mut modi_ir) = (ir(&base), ir(&modi));
            base_ir.functions.insert(original.clone(), original_ir);
            modi_ir.functions.remove(&copy);
            modi_ir.functions.extend(copy_ir.map(|f| (copy.clone(), f)));
            super::build(&(base.clone(), base_ir), &(modi.clone(), modi_ir))
                .map_err(|e| format!("{e:#}"))
        };
        // LTO removed the return value.
        let returns = |ret: &str| IrFunction {
            ret: ret.into(),
            ..Default::default()
        };
        let err = build_with(returns("void"), Some(returns("i32"))).unwrap_err();
        assert!(
            err.contains(
                "caliptra_mcu_rom_common::rom::f1 0x80000050 -> \
                 caliptra_mcu_rom_common::rom::f1::__rom_patch: after LTO the original returns \
                 `void` and the copy `i32`"
            ),
            "{err}"
        );
        let err = build_with(returns("void"), None).unwrap_err();
        assert!(
            err.contains("the copy is not in its ROM's LLVM IR"),
            "{err}"
        );
        // The register convention matches, but the copy loses the return range.
        let ranged = IrFunction {
            ret_range: Some("range(i32 0, 8)".into()),
            ..returns("i32")
        };
        let err = build_with(ranged, Some(returns("i32"))).unwrap_err();
        assert!(err.contains("range(i32 0, 8)"), "{err}");
    }

    #[test]
    fn refuses_two_copies_of_one_original() {
        let base = baseline();
        // A second copy in another block of the same function: a disambiguator, the same path.
        let other = (format!("_RNvNv{ROM_MODULE}2f2s_11___rom_patch"), None);
        assert!(refusal(&base, &[copy_of("f2"), other]).contains(
            "caliptra_mcu_rom_common::rom::f2 0x80000060 -> \
             _RNvNvNtCs706KWzqJtpM_23caliptra_mcu_rom_common3rom2f2s_11___rom_patch: \
             caliptra_mcu_rom_common::rom::f2::__rom_patch replaces it too"
        ));
    }

    #[test]
    fn refuses_more_than_eight_redirects() {
        let base = baseline();
        let copies: Vec<_> = (0..9).map(|i| copy_of(&format!("f{i}"))).collect();
        build(&base, &modified(&base, &copies[..8])).unwrap();
        assert!(refusal(&base, &copies).starts_with("9 redirects, more than the 8"));
    }

    #[test]
    fn refuses_a_blob_too_large_or_unpadded_patch_funcs() {
        let mut base = baseline();
        base.symbols
            .iter_mut()
            .find(|s| s.name == "PATCH_FUNCS_LENGTH")
            .unwrap()
            .value = 0x2000;
        let with_size = |size: usize| {
            let mut modi = modified(&base, &[copy_of("f0")]);
            let section = patch_funcs(&mut modi);
            section.data.resize(size, 0);
            section.size = size as u32;
            format!("{:#}", build(&base, &modi).unwrap_err())
        };
        assert!(with_size(4096).contains(
            "the blob is 4132 bytes, 36 more than the 4096-byte blob area: use fewer redirects or \
             less code in .patch_funcs"
        ));
        assert!(with_size(20).contains(&format!(
            ".patch_funcs ends at {:#x}, not padded to 8",
            FUNCS + 20
        )));
    }

    #[test]
    fn writes_patch_funcs_at_its_linked_offset() {
        let base = baseline();
        // A 16-byte-aligned input section: the linker starts `.patch_funcs` 8 bytes into the
        // window, and every symbol in it moves with it.
        let mut modi = modified(&base, &[copy_of("f0")]);
        patch_funcs(&mut modi).addr = FUNCS + 8;
        for s in modi.symbols.iter_mut() {
            if s.section.as_deref() == Some(PATCH_FUNCS) {
                s.value += 8;
            }
        }
        let data = modi.section(PATCH_FUNCS).unwrap().data.clone();
        let patch = build(&base, &modi).unwrap();
        assert_eq!(patch.redirects[0].replacement_addr, FUNCS + 8);
        assert_eq!((patch.patch_funcs_size, patch.patch_funcs_padding), (24, 8));
        let words: Vec<u32> = patch
            .blob
            .chunks(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        // Start Header; the Redirect, to word 2 of the window; one Write of 6 words at word 0:
        // two zero words, then the section; End Header.
        assert_eq!(&words[1..3], [0xb1, 0x0002_0010]);
        assert_eq!(words[3], 0x0000_06b2);
        assert_eq!(&words[4..6], [0, 0]);
        assert_eq!(patch.blob[24..40], data[..]);
        assert!(patch
            .to_string()
            .contains("\n  8 bytes of alignment padding before .patch_funcs\n"));

        // A section before the window cannot be written.
        let mut modi = modified(&base, &[copy_of("f0")]);
        patch_funcs(&mut modi).addr = FUNCS - 8;
        assert!(format!("{:#}", build(&base, &modi).unwrap_err())
            .contains("starts at 0x21200040, before PATCH_FUNCS_START 0x21200048"));
    }

    #[test]
    fn lists_helpers_and_ignores_keep_statics_and_data() {
        let base = baseline();
        let funcs = [
            (v0("helper"), Some(def(ROM_COMMON, "helper"))),
            copy_of("f0"),
            ("asm_helper".to_string(), None),
        ];
        // Data: a word, a pointer to ROM code, and a table that points to the helper twice.
        let modi = with_objects(
            modified(&base, &funcs),
            &[
                ("DATA", &[0x1234]),
                ("ROM_POINTER", &[ROM + 0x40]),
                ("TABLE", &[FUNCS, FUNCS]),
            ],
            false,
        );
        // A keep static per function.
        let modi = with_keeps(modi, &[("KEEP0", FUNCS), ("KEEP1", FUNCS + 8)]);
        let patch = build(&base, &modi).unwrap();
        assert_eq!(patch.redirects.len(), 1);
        assert_eq!(patch.redirects[0].replacement_addr, FUNCS + 8);
        assert_eq!(
            patch.helpers,
            [
                PatchHelper {
                    name: "caliptra_mcu_rom_common::rom::helper".into(),
                    addr: FUNCS,
                    size: 8,
                },
                PatchHelper {
                    name: "asm_helper".into(),
                    addr: FUNCS + 16,
                    size: 8,
                },
            ]
        );
        assert!(patch
            .to_string()
            .ends_with("  helper asm_helper 0x21200058 (8 bytes)\n"));
        assert!(refusal(&base, &funcs[..1]).contains("nothing to patch"));
    }

    #[test]
    fn refuses_copies_merged_by_llvm() {
        let base = baseline();
        // Two copies with identical bodies: one function, and both keep statics point to it.
        let modi = with_keeps(
            modified(&base, &[copy_of("f0")]),
            &[("KEEP_F0", FUNCS), ("KEEP_F1", FUNCS)],
        );
        let err = format!("{:#}", build(&base, &modi).unwrap_err());
        assert!(
            err.contains(
                "copies merged: 2 keep statics point to \
                 caliptra_mcu_rom_common::rom::f0::__rom_patch 0x21200048: KEEP_F0, KEEP_F1; \
                 LLVM merges functions with identical bodies"
            ),
            "{err}"
        );
    }

    #[test]
    fn refuses_keep_statics_that_are_not_one_function_pointer() {
        let base = baseline();
        let modi = with_objects(
            modified(&base, &[copy_of("f0")]),
            &[
                ("KEEP_F0", &[FUNCS]),
                ("PAIR", &[FUNCS, FUNCS]),
                ("DATA", &[0x1234]),
            ],
            true,
        );
        let err = format!("{:#}", build(&base, &modi).unwrap_err());
        for why in [
            "PAIR: a keep static must be one pointer to a function in .patch_funcs; it is 8 bytes",
            "DATA: a keep static must be one pointer to a function in .patch_funcs; it is 4 bytes \
             holding 0x1234",
        ] {
            assert!(err.contains(why), "{err}");
        }

        // A custom layout without the bounds.
        let mut modi = with_keeps(modified(&base, &[copy_of("f0")]), &[("KEEP_F0", FUNCS)]);
        modi.symbols.retain(|s| s.name != KEEP_END);
        assert!(format!("{:#}", build(&base, &modi).unwrap_err()).contains(
            "the modified ROM's layout must define PATCH_FUNCS_KEEP_START and \
             PATCH_FUNCS_KEEP_END around KEEP(*(.patch_funcs.keep))"
        ));
    }

    #[test]
    fn encodes_offsets_and_splits_writes() {
        let mut regions = regions(&baseline()).unwrap();
        regions.patch_funcs_capacity = 0x800;
        let funcs: Vec<u8> = (0..300 * 4).map(|i| i as u8).collect();
        let redirect = |target, replacement| Redirect {
            target,
            replacement,
        };
        let redirects = [
            redirect(ROM + 0x40, FUNCS),
            redirect(ROM + 0x17c, FUNCS + 0x400),
        ];
        let blob = encode(&regions, &redirects, &funcs).unwrap();
        let words: Vec<u32> = blob
            .chunks(4)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
            .collect();
        // Start Header: 2 redirects, 1 + 4 + (1 + 255) + (1 + 45) + 1 = 308 words.
        assert_eq!(words[0], 0x0134_02a1);
        // Redirects: word offsets from ROM_START and from `.patch_funcs`.
        assert_eq!(&words[1..5], [0xb1, 0x0000_0010, 0xb1, 0x0100_005f]);
        // Writes of 255 words at word 0 and 45 words at word 255.
        assert_eq!(words[5], 0x0000_ffb2);
        assert_eq!(words[5 + 256], 0x00ff_2db2);
        assert_eq!(words[307], 0xa2);
        assert_eq!(words.len(), 308);
        verify(&blob, &regions, &redirects, &funcs).unwrap();

        assert!(encode(&regions, &[redirect(ROM + 0x42, FUNCS)], &funcs).is_err());
        assert!(encode(&regions, &[redirect(ROM + 0x40, FUNCS + 2)], &funcs).is_err());
        assert!(encode(&regions, &[redirect(ROM + 0x40_0000, FUNCS)], &funcs).is_err());
        assert!(encode(&regions, &[redirect(ROM + 0x40, FUNCS)], &funcs[..6]).is_err());
    }

    #[test]
    fn verify_runs_apply() {
        let regions = regions(&baseline()).unwrap();
        let funcs = [1, 2, 3, 4, 5, 6, 7, 8];
        let redirect = |target| Redirect {
            target,
            replacement: FUNCS + 4,
        };
        let blob = encode(&regions, &[redirect(ROM + 0x40)], &funcs).unwrap();
        let err = |result: Result<()>| result.unwrap_err().to_string();
        verify(&blob, &regions, &[redirect(ROM + 0x40)], &funcs).unwrap();
        assert!(err(verify(
            &blob,
            &regions,
            &[redirect(ROM + 0x40)],
            &[1, 2, 3, 4, 5, 6, 7, 9]
        ))
        .contains("differ from the modified ROM's"));
        assert!(
            err(verify(&blob, &regions, &[redirect(ROM + 0x44)], &funcs))
                .contains("apply writes redirect 0")
        );
        // A target outside the patchable range: ROM_PATCH_TARGET_OUT_OF_RANGE.
        let blob = encode(&regions, &[redirect(ROM)], &funcs).unwrap();
        assert_eq!(
            err(verify(&blob, &regions, &[redirect(ROM)], &funcs)),
            "apply rejects the blob: error 0x80008"
        );
    }

    #[test]
    fn demangles_v0_names() {
        let path = |name: &str| demangle(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(
            path(&format!("{POPULATE_FUSES}.llvm.1234")),
            "<caliptra_mcu_rom_common::rom::Soc>::populate_fuses"
        );
        // A nested copy's back references differ from its original's; its path does not.
        assert_eq!(path(FROM_COPY), format!("{}::__rom_patch", path(FROM)));
        assert_eq!(
            [
                path(&nested(&v0("f"))),
                path(&format!("_RINvNv{ROM_MODULE}3get11___rom_patchmEB6_")),
                path(&format!("_RNCNvNv{ROM_MODULE}1f11___rom_patch0B6_")),
            ]
            .iter()
            .map(|p| PatchFunc::of(p))
            .collect::<Vec<_>>(),
            [
                PatchFunc::Copy("caliptra_mcu_rom_common::rom::f"),
                PatchFunc::GenericCopy,
                PatchFunc::Helper,
            ]
        );
        for name in [
            "memcpy",
            "_ZN4core3fmt5write17h0123456789abcdefE",
            "_RNvB_1f",
        ] {
            assert_eq!(demangle(name), None, "{name}");
        }
    }

    #[test]
    fn shift_guard_finds_layout_changes() {
        let base = baseline();
        let shift = |change: &dyn Fn(&mut RomElf)| {
            let mut modi = modified(&base, &[copy_of("f0")]);
            change(&mut modi);
            shift_guard(&base, &modi).map_err(|e| e.to_string())
        };

        // Not shifts: a new symbol order, a renamed local label, a symbol in a debug section.
        shift(&|m| m.symbols.reverse()).unwrap();
        shift(&|m| {
            m.symbols
                .iter_mut()
                .find(|s| s.name == ".Lanon.1")
                .unwrap()
                .name = ".Lanon.2".into()
        })
        .unwrap();
        shift(&|m| {
            m.sections.push(Section {
                name: ".debug_info".into(),
                ..Default::default()
            });
            m.symbols.push(symbol(
                "_Rdbg",
                8,
                0,
                SymbolKind::NoType,
                Some(".debug_info"),
            ));
        })
        .unwrap();

        let err = shift(&|m| m.sections[0].data[0x44] ^= 1).unwrap_err();
        assert!(
            err.contains(
                "section .text: bytes differ from 0x80000044 (caliptra_mcu_rom_common::rom::f0+0x4)"
            ),
            "{err}"
        );
        assert!(!err.contains("New functions"), "{err}");
        assert!(err.contains("built with different features?"), "{err}");
        // NOBITS has no file bytes even when its address and memory size match.
        let err = shift(&|m| m.sections[0].data.clear()).unwrap_err();
        assert!(err.contains("section .text: file size 512 -> 0"), "{err}");
        let err = shift(&|m| m.sections[0].size += 4).unwrap_err();
        assert!(
            err.contains("section .text: 0x80000000+0x200 -> 0x80000000+0x204"),
            "{err}"
        );
        let f2 = v0("f2");
        let err = shift(&|m| m.symbols.iter_mut().find(|s| s.name == f2).unwrap().value += 4)
            .unwrap_err();
        assert!(
            err.contains(&format!("symbol {f2}: 0x80000060+0x10 -> 0x80000064+0x10")),
            "{err}"
        );
        let err = shift(&|m| {
            m.symbols.push(symbol(
                "_Rnew",
                ROM + 0x150,
                4,
                SymbolKind::Func,
                Some(".text"),
            ))
        })
        .unwrap_err();
        assert!(
            err.contains("symbol _Rnew: missing -> 0x80000150+0x4"),
            "{err}"
        );
        assert!(!err.contains("different features"), "{err}");
        assert!(err.contains("New functions in .text: _Rnew;"), "{err}");

        // An added function outside the patchable range gets no "New functions" hint.
        let err = shift(&|m| {
            m.symbols.push(symbol(
                "_Rnew",
                ROM + 0x1c0,
                4,
                SymbolKind::Func,
                Some(".text"),
            ))
        })
        .unwrap_err();
        assert!(!err.contains("New functions"), "{err}");

        // Every symbol renamed, as by a different toolchain.
        let err = shift(&|m| {
            for s in m.symbols.iter_mut().filter(|s| s.name.starts_with("_R")) {
                s.name.insert(2, 'X');
            }
        })
        .unwrap_err();
        assert!(err.contains("built with different toolchains?"), "{err}");
        assert!(!err.contains("different features"), "{err}");
    }
}
