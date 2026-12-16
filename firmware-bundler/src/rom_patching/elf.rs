// Licensed under the Apache-2.0 license

//! A ROM ELF read once into plain structs (sections, symbols, and from the DWARF each function's
//! definition path, signature and inlined copies), so that the post-link checks, the patch builder
//! and their tests work on the structs.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    path::Path,
};

use anyhow::{bail, Context, Result};
use elf::{abi, endian::AnyEndian, ElfBytes};
use gimli::{EndianSlice, LittleEndian};

use super::{
    decoder::{self, Instruction},
    WORKSPACE_CRATE_PREFIX,
};

/// A ROM ELF.
#[derive(Clone, Debug, Default)]
pub struct RomElf {
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    /// Every function in the DWARF, by symbol name: its linkage name, or a workspace
    /// `#[no_mangle]` function's name. Includes functions inlined into every caller (no symbol).
    pub functions: BTreeMap<String, Definition>,
    /// The functions of [`Self::functions`] inlined into at least one caller, by symbol name.
    pub inlined: BTreeSet<String>,
    /// The source signature of each function of [`Self::functions`], by symbol name.
    pub signatures: BTreeMap<String, Signature>,
}

/// A section.
#[derive(Clone, Debug, Default)]
pub struct Section {
    pub name: String,
    pub addr: u32,
    pub size: u32,
    /// `SHF_*` flags.
    pub flags: u64,
    /// The contents of an allocated section; empty for `NOBITS` and unallocated sections.
    pub data: Vec<u8>,
}

/// A symbol.
#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub value: u32,
    pub size: u32,
    pub kind: SymbolKind,
    /// Global or weak binding.
    pub global: bool,
    /// The section the symbol is defined in; `None` for absolute and undefined symbols.
    pub section: Option<String>,
    /// Where a function is defined ([`RomElf::functions`]); `None` for assembly and for
    /// `#[no_mangle]` functions outside the workspace (`compiler_builtins`).
    pub definition: Option<Definition>,
}

/// The type of a symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    /// `STT_NOTYPE`, as for assembly labels and linker script symbols.
    NoType,
    Object,
    Func,
    Other,
}

/// Where a function is defined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Definition {
    /// The namespace path of the definition, crate first, then modules, types and impls.
    pub path: Vec<String>,
    /// The function's name (`DW_AT_name`).
    pub name: String,
}

/// The source signature of a function, from the DWARF: the type names of its parameters (`self`
/// included) and of its return type, as rustc names them, with the namespace path for a struct,
/// enum or union. Not the machine ABI, which LLVM can change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signature {
    pub params: Vec<String>,
    /// `None` for a function that returns `()`.
    pub ret: Option<String>,
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fn({})", self.params.join(", "))?;
        if let Some(ret) = &self.ret {
            write!(f, " -> {ret}")?;
        }
        Ok(())
    }
}

impl Definition {
    /// Returns true if the function is defined in one of the workspace's crates.
    pub fn is_workspace(&self) -> bool {
        self.path
            .first()
            .is_some_and(|krate| krate.starts_with(WORKSPACE_CRATE_PREFIX))
    }

    /// Returns true if the function is a closure body: rustc names it `{closure#N}`.
    pub fn is_closure(&self) -> bool {
        self.name.starts_with("{closure#")
    }
}

impl std::fmt::Display for Definition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for part in &self.path {
            write!(f, "{part}::")?;
        }
        f.write_str(&self.name)
    }
}

impl Section {
    /// The addresses the section covers.
    fn range(&self) -> Range<u32> {
        self.addr..self.addr.wrapping_add(self.size)
    }

    /// Returns true if the section holds code.
    fn is_code(&self) -> bool {
        self.flags & u64::from(abi::SHF_EXECINSTR) != 0
    }
}

impl Symbol {
    /// The function's definition path if the DWARF has it, else the symbol name.
    pub fn display_name(&self) -> String {
        match &self.definition {
            Some(definition) => definition.to_string(),
            None => self.name.clone(),
        }
    }
}

impl RomElf {
    /// Reads the 32-bit little-endian ELF at `path`.
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let file = ElfBytes::<AnyEndian>::minimal_parse(&bytes)
            .with_context(|| format!("parsing {}", path.display()))?;
        let (Some(headers), Some(names)) = file.section_headers_with_strtab()? else {
            bail!("no section headers");
        };
        let mut sections = Vec::new();
        for header in headers.iter() {
            let data = if header.sh_flags & u64::from(abi::SHF_ALLOC) != 0 {
                match file.section_data(&header)? {
                    (data, None) => data.to_vec(),
                    (_, Some(_)) => bail!("compressed allocated section"),
                }
            } else {
                Vec::new()
            };
            sections.push(Section {
                name: names.get(header.sh_name as usize)?.to_string(),
                addr: u32::try_from(header.sh_addr)?,
                size: u32::try_from(header.sh_size)?,
                flags: header.sh_flags,
                data,
            });
        }

        let (functions, inlined, signatures) = dwarf_functions(&file)?;
        let mut symbols = Vec::new();
        if let Some((table, strings)) = file.symbol_table()? {
            for sym in table.iter().skip(1) {
                let name = strings.get(sym.st_name as usize)?.to_string();
                let section = match sym.st_shndx {
                    abi::SHN_UNDEF | abi::SHN_ABS | abi::SHN_COMMON => None,
                    index => sections.get(usize::from(index)).map(|s| s.name.clone()),
                };
                let kind = match sym.st_symtype() {
                    abi::STT_NOTYPE => SymbolKind::NoType,
                    abi::STT_OBJECT => SymbolKind::Object,
                    abi::STT_FUNC => SymbolKind::Func,
                    _ => SymbolKind::Other,
                };
                symbols.push(Symbol {
                    definition: functions.get(&name).cloned(),
                    name,
                    value: u32::try_from(sym.st_value)?,
                    size: u32::try_from(sym.st_size)?,
                    kind,
                    global: matches!(sym.st_bind(), abi::STB_GLOBAL | abi::STB_WEAK),
                    section,
                });
            }
        }
        Ok(Self {
            sections,
            symbols,
            functions,
            inlined,
            signatures,
        })
    }

    /// Returns the section named `name`.
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// The patchable code, `[PATCHABLE_TEXT_START, PATCHABLE_TEXT_END)`.
    pub fn patchable_text(&self) -> Result<Range<u32>> {
        Ok(self.address_of("PATCHABLE_TEXT_START")?..self.address_of("PATCHABLE_TEXT_END")?)
    }

    /// Returns the address of the symbols named `name` or, if there are none, of the functions
    /// whose DWARF name it is. Fails if there is none, or if they have different addresses.
    pub fn address_of(&self, name: &str) -> Result<u32> {
        let mut matches: Vec<u32> = self
            .symbols
            .iter()
            .filter(|s| s.name == name)
            .map(|s| s.value)
            .collect();
        if matches.is_empty() {
            matches = self
                .symbols
                .iter()
                .filter(|s| {
                    s.kind == SymbolKind::Func
                        && s.definition.as_ref().is_some_and(|d| d.name == name)
                })
                .map(|s| s.value)
                .collect();
        }
        matches.sort_unstable();
        matches.dedup();
        match matches[..] {
            [addr] => Ok(addr),
            [] => bail!("symbol `{name}` not found"),
            _ => bail!("symbol `{name}` has several addresses: {matches:#x?}"),
        }
    }

    /// Returns the code label at or nearest before `addr` in its code section: a function or
    /// untyped symbol, other than `.L*` and `$x`/`$d`. At one address, a function wins over a
    /// label, global over local, and a name with lower case over an upper-case linker symbol.
    pub(crate) fn owner(&self, addr: u32) -> Option<&Symbol> {
        let section = self
            .sections
            .iter()
            .find(|s| s.is_code() && s.range().contains(&addr))?;
        let rank = |s: &Symbol| {
            (
                s.value,
                s.kind == SymbolKind::Func,
                s.global,
                s.name.chars().any(|c| c.is_ascii_lowercase()),
            )
        };
        self.symbols
            .iter()
            .filter(|s| {
                s.value <= addr
                    && s.section.as_deref() == Some(section.name.as_str())
                    && matches!(s.kind, SymbolKind::Func | SymbolKind::NoType)
                    && !s.name.starts_with(['$', '.'])
            })
            .max_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| b.name.cmp(&a.name)))
    }

    /// Describes `addr` for a message: the address and the code label it is in, with the offset
    /// into it if `addr` is not its start.
    pub fn describe(&self, addr: u32) -> String {
        match self.owner(addr) {
            Some(owner) if owner.value == addr => format!("{addr:#x} ({})", owner.display_name()),
            Some(owner) => format!(
                "{addr:#x} ({}+{:#x})",
                owner.display_name(),
                addr - owner.value
            ),
            None => format!("{addr:#x}"),
        }
    }

    /// Decodes the code in `range`, which must lie in one code section. Decoding restarts at
    /// every function and mapping symbol, and skips the data after a `$d` up to the next `$x` or
    /// function.
    pub(crate) fn instructions(&self, range: Range<u32>) -> Result<Vec<Instruction>> {
        let Some(section) = self
            .sections
            .iter()
            .find(|s| s.is_code() && s.range().start <= range.start && range.end <= s.range().end)
        else {
            bail!(
                "[{:#x}, {:#x}) is not in one code section",
                range.start,
                range.end
            );
        };
        // Restart points: (address, rank, is code). A mapping symbol (rank 0) wins over a function
        // (rank 1) at the same address, and both over the start of the range (rank 2), which is
        // code unless the last restart point at or before it is a `$d`.
        let in_section = |s: &&Symbol| s.section.as_deref() == Some(section.name.as_str());
        let restarts =
            self.symbols
                .iter()
                .filter(in_section)
                .filter_map(|s| match s.name.as_str() {
                    "$d" => Some((s.value, 0, false)),
                    name if name.starts_with("$x") => Some((s.value, 0, true)),
                    _ => (s.kind == SymbolKind::Func).then_some((s.value, 1, true)),
                });
        let start_is_code = restarts
            .clone()
            .filter(|&(addr, _, _)| addr <= range.start)
            .min_by_key(|&(addr, rank, _)| (std::cmp::Reverse(addr), rank))
            .is_none_or(|(_, _, code)| code);
        let mut marks: Vec<(u32, u8, bool)> = restarts
            .filter(|(addr, _, _)| range.contains(addr))
            .collect();
        marks.push((range.start, 2, start_is_code));
        marks.sort_unstable();
        marks.dedup_by_key(|&mut (addr, _, _)| addr);

        let mut insns = Vec::new();
        for (i, &(start, _, code)) in marks.iter().enumerate() {
            let end = marks.get(i + 1).map_or(range.end, |&(addr, _, _)| addr);
            if code {
                let offset = (start - section.addr) as usize;
                let bytes = section
                    .data
                    .get(offset..offset + (end - start) as usize)
                    .with_context(|| format!("{} has no contents", section.name))?;
                insns.extend(decoder::decode_all(start, bytes));
            }
        }
        Ok(insns)
    }
}

/// The most references [`DwarfFunctions::symbol_of`] follows from one entry.
const MAX_REFERENCE_DEPTH: usize = 8;

/// The tags of the DWARF entries that describe types, which [`DwarfFunctions::type_name`] names.
const TYPE_TAGS: &[gimli::DwTag] = &[
    gimli::DW_TAG_base_type,
    gimli::DW_TAG_pointer_type,
    gimli::DW_TAG_reference_type,
    gimli::DW_TAG_rvalue_reference_type,
    gimli::DW_TAG_structure_type,
    gimli::DW_TAG_union_type,
    gimli::DW_TAG_enumeration_type,
    gimli::DW_TAG_array_type,
    gimli::DW_TAG_subroutine_type,
    gimli::DW_TAG_typedef,
    gimli::DW_TAG_const_type,
    gimli::DW_TAG_volatile_type,
    gimli::DW_TAG_unspecified_type,
];

/// A `DW_TAG_subprogram` entry.
#[derive(Clone, Debug, Default)]
struct Subprogram {
    /// The symbol name, if the entry has one (see [`dwarf_functions`]).
    symbol: Option<String>,
    /// The entries its `DW_AT_specification` and `DW_AT_abstract_origin` refer to.
    refers_to: Vec<u64>,
    /// The `DW_AT_type` of each of its `DW_TAG_formal_parameter` children, in order (`None` for a
    /// parameter without one).
    params: Vec<Option<u64>>,
    /// Its own `DW_AT_type`, the return type (`None` for `()`).
    ret: Option<u64>,
}

/// A type entry: its name with the namespace path, if it has a name, its tag, and the entry its
/// `DW_AT_type` refers to.
#[derive(Clone, Debug)]
struct TypeEntry {
    name: Option<String>,
    tag: gimli::DwTag,
    inner: Option<u64>,
}

/// The subprograms, inlined copies and types of a DWARF, by `.debug_info` offset.
#[derive(Default)]
struct DwarfFunctions {
    subprograms: BTreeMap<u64, Subprogram>,
    /// The `DW_AT_abstract_origin` of each `DW_TAG_inlined_subroutine`.
    origins: Vec<u64>,
    types: HashMap<u64, TypeEntry>,
}

impl DwarfFunctions {
    /// The symbol name of the subprogram at `offset`: its own or, for an entry without one, that
    /// of the entry it refers to (`DW_AT_specification`, `DW_AT_abstract_origin`), followed up to
    /// [`MAX_REFERENCE_DEPTH`] times.
    fn symbol_of(&self, offset: u64, depth: usize) -> Option<&str> {
        let subprogram = self.subprograms.get(&offset)?;
        if let Some(symbol) = &subprogram.symbol {
            return Some(symbol);
        }
        if depth >= MAX_REFERENCE_DEPTH {
            return None;
        }
        subprogram
            .refers_to
            .iter()
            .find_map(|&next| self.symbol_of(next, depth + 1))
    }

    /// The name of the type at `offset`: its name with the namespace path if it has one, else its
    /// tag and the name of the type it refers to (an array or a C-style qualifier). `?` for an
    /// offset that is not a type.
    fn type_name(&self, offset: u64, depth: usize) -> String {
        let Some(entry) = self.types.get(&offset) else {
            return "?".to_string();
        };
        if let Some(name) = &entry.name {
            return name.clone();
        }
        let inner = match entry.inner {
            Some(inner) if depth < MAX_REFERENCE_DEPTH => self.type_name(inner, depth + 1),
            Some(_) => "?".to_string(),
            None => "()".to_string(),
        };
        format!("{}({inner})", entry.tag.static_string().unwrap_or("?"))
    }

    /// The signature of the subprogram `subprogram`.
    fn signature(&self, subprogram: &Subprogram) -> Signature {
        let name =
            |offset: Option<u64>| offset.map_or_else(|| "?".to_string(), |t| self.type_name(t, 0));
        Signature {
            params: subprogram.params.iter().map(|&param| name(param)).collect(),
            ret: subprogram.ret.map(|ret| self.type_name(ret, 0)),
        }
    }
}

/// The functions [`dwarf_functions`] finds.
type Functions = (
    BTreeMap<String, Definition>,
    BTreeSet<String>,
    BTreeMap<String, Signature>,
);

/// Returns the functions in the DWARF of `file` by symbol name, with their definitions, the ones
/// inlined into a caller, and their signatures.
/// - The symbol name is the linkage name, or a workspace `#[no_mangle]` function's name.
/// - The definition path comes from the enclosing namespace and type entries, under which rustc
///   nests every function, also when another crate instantiates it (a demangled name cannot tell
///   who defines `<Result<T, E> as Try>::branch`). Trait-impl methods and functions nested in
///   methods are under `{impl#N}`; an inherent method is declared in its self type's entry.
/// - An inlined copy's `DW_AT_abstract_origin`, and the `DW_AT_specification` or
///   `DW_AT_abstract_origin` of an entry without a linkage name, are followed to the entry with it.
fn dwarf_functions(file: &ElfBytes<AnyEndian>) -> Result<Functions> {
    let dwarf = gimli::Dwarf::load(|id| -> Result<_> {
        let data = match file.section_header_by_name(id.name())? {
            Some(header) => match file.section_data(&header)? {
                (data, None) => data,
                (_, Some(_)) => bail!("{} is compressed", id.name()),
            },
            None => &[],
        };
        Ok(EndianSlice::new(data, LittleEndian))
    })?;
    read_dwarf(&dwarf)
}

/// [`dwarf_functions`] on loaded DWARF sections.
fn read_dwarf(dwarf: &gimli::Dwarf<EndianSlice<'_, LittleEndian>>) -> Result<Functions> {
    let mut functions = BTreeMap::new();
    let mut found = DwarfFunctions::default();
    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        // One slot per ancestor of the current entry: the namespace or type name, or `None`.
        let mut scope: Vec<Option<String>> = Vec::new();
        // The subprogram whose parameters are being read: its depth and offset.
        let mut open: Option<(isize, u64)> = None;
        let mut depth = 0;
        let mut entries = unit.entries();
        while let Some((delta, entry)) = entries.next_dfs()? {
            depth += delta;
            scope.truncate(usize::try_from(depth)?);
            if open.is_some_and(|(open_depth, _)| depth <= open_depth) {
                open = None;
            }
            let string = |attr| -> Result<Option<String>> {
                Ok(match entry.attr_value(attr)? {
                    Some(value) => Some(
                        dwarf
                            .attr_string(&unit, value)?
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    None => None,
                })
            };
            let reference = |attr| -> Result<Option<u64>> {
                Ok(match entry.attr_value(attr)? {
                    Some(gimli::AttributeValue::UnitRef(offset)) => offset
                        .to_debug_info_offset(&unit.header)
                        .map(|offset| offset.0 as u64),
                    Some(gimli::AttributeValue::DebugInfoRef(offset)) => Some(offset.0 as u64),
                    _ => None,
                })
            };
            let Some(offset) = entry
                .offset()
                .to_debug_info_offset(&unit.header)
                .map(|offset| offset.0 as u64)
            else {
                scope.push(None);
                continue;
            };
            let mut namespace = None;
            if TYPE_TAGS.contains(&entry.tag()) {
                let name = string(gimli::DW_AT_name)?;
                if matches!(
                    entry.tag(),
                    gimli::DW_TAG_structure_type
                        | gimli::DW_TAG_enumeration_type
                        | gimli::DW_TAG_union_type
                ) {
                    namespace.clone_from(&name);
                }
                let qualified = name.map(|name| {
                    scope
                        .iter()
                        .flatten()
                        .map(String::as_str)
                        .chain([name.as_str()])
                        .collect::<Vec<_>>()
                        .join("::")
                });
                found.types.insert(
                    offset,
                    TypeEntry {
                        name: qualified,
                        tag: entry.tag(),
                        inner: reference(gimli::DW_AT_type)?,
                    },
                );
            } else if entry.tag() == gimli::DW_TAG_namespace {
                namespace = string(gimli::DW_AT_name)?;
            } else if entry.tag() == gimli::DW_TAG_subprogram {
                let definition = Definition {
                    path: scope.iter().flatten().cloned().collect(),
                    name: string(gimli::DW_AT_name)?.unwrap_or_default(),
                };
                let symbol = match string(gimli::DW_AT_linkage_name)? {
                    Some(linkage_name) => Some(linkage_name),
                    None if definition.is_workspace() && !definition.name.is_empty() => {
                        Some(definition.name.clone())
                    }
                    None => None,
                };
                if let Some(symbol) = &symbol {
                    functions.entry(symbol.clone()).or_insert(definition);
                }
                let refers_to = [gimli::DW_AT_specification, gimli::DW_AT_abstract_origin]
                    .into_iter()
                    .map(reference)
                    .collect::<Result<Vec<_>>>()?
                    .into_iter()
                    .flatten()
                    .collect();
                found.subprograms.insert(
                    offset,
                    Subprogram {
                        symbol,
                        refers_to,
                        params: Vec::new(),
                        ret: reference(gimli::DW_AT_type)?,
                    },
                );
                open = Some((depth, offset));
            } else if entry.tag() == gimli::DW_TAG_formal_parameter {
                if let Some((open_depth, subprogram)) = open {
                    if depth == open_depth + 1 {
                        let param = reference(gimli::DW_AT_type)?;
                        if let Some(subprogram) = found.subprograms.get_mut(&subprogram) {
                            subprogram.params.push(param);
                        }
                    }
                }
            } else if entry.tag() == gimli::DW_TAG_inlined_subroutine {
                found
                    .origins
                    .extend(reference(gimli::DW_AT_abstract_origin)?);
            }
            scope.push(namespace);
        }
    }
    let inlined = found
        .origins
        .iter()
        .filter_map(|&offset| found.symbol_of(offset, 0).map(str::to_string))
        .collect();
    // The first entry with a symbol name gives its signature, as it gives its definition.
    let mut signatures = BTreeMap::new();
    for subprogram in found.subprograms.values() {
        if let Some(symbol) = &subprogram.symbol {
            if !signatures.contains_key(symbol) {
                signatures.insert(symbol.clone(), found.signature(subprogram));
            }
        }
    }
    Ok((functions, inlined, signatures))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A symbol for a test ROM, without a DWARF definition.
    pub(crate) fn symbol(name: &str, value: u32, kind: SymbolKind, section: &str) -> Symbol {
        Symbol {
            name: name.to_string(),
            value,
            size: 0,
            kind,
            global: !name.starts_with(['$', '.']),
            section: Some(section.to_string()),
            definition: None,
        }
    }

    /// A code section `.text` at `addr` holding `code`.
    pub(crate) fn text(addr: u32, code: Vec<u8>) -> Section {
        Section {
            name: ".text".to_string(),
            addr,
            size: code.len() as u32,
            flags: u64::from(abi::SHF_ALLOC | abi::SHF_EXECINSTR),
            data: code,
        }
    }

    #[test]
    fn definition_display_and_workspace() {
        let definition = Definition {
            path: vec!["caliptra_mcu_rom_common".into(), "rom".into()],
            name: "print_banner".into(),
        };
        assert_eq!(
            definition.to_string(),
            "caliptra_mcu_rom_common::rom::print_banner"
        );
        assert!(definition.is_workspace());
        assert!(!definition.is_closure());
        let builtin = Definition {
            path: vec!["compiler_builtins".into(), "mem".into()],
            name: "memcpy".into(),
        };
        assert!(!builtin.is_workspace());
        let closure = Definition {
            path: vec![
                "caliptra_mcu_rom_common".into(),
                "rom".into(),
                "{impl#0}".into(),
                "set_axi_users".into(),
            ],
            name: "{closure#1}".into(),
        };
        assert!(closure.is_closure());
        assert_eq!(
            closure.to_string(),
            "caliptra_mcu_rom_common::rom::{impl#0}::set_axi_users::{closure#1}"
        );
        // The closure's environment type, not a function.
        assert!(!Definition {
            name: "{closure_env#0}".into(),
            ..closure
        }
        .is_closure());
    }

    #[test]
    fn address_of_by_symbol_or_dwarf_name() {
        let mut entry = symbol(
            "_RNvNtCs1_5crate5riscv9rom_entry",
            0x40,
            SymbolKind::Func,
            ".text",
        );
        entry.definition = Some(Definition {
            path: vec!["caliptra_mcu_rom_emulator".into(), "riscv".into()],
            name: "rom_entry".into(),
        });
        let rom = RomElf {
            symbols: vec![
                symbol("main", 0x10, SymbolKind::Func, ".text"),
                symbol("twice", 0x20, SymbolKind::NoType, ".text"),
                symbol("twice", 0x20, SymbolKind::NoType, ".text"),
                symbol("split", 0x20, SymbolKind::NoType, ".text"),
                symbol("split", 0x24, SymbolKind::NoType, ".text"),
                entry,
            ],
            ..Default::default()
        };
        assert_eq!(rom.address_of("main").unwrap(), 0x10);
        assert_eq!(rom.address_of("twice").unwrap(), 0x20);
        assert_eq!(rom.address_of("rom_entry").unwrap(), 0x40);
        assert!(rom.address_of("split").is_err());
        assert!(rom.address_of("missing").is_err());
    }

    #[test]
    fn owner_prefers_functions_and_lower_case_names() {
        let rom = RomElf {
            sections: vec![text(0, vec![0; 0x40])],
            symbols: vec![
                symbol("$x", 0x10, SymbolKind::NoType, ".text"),
                symbol("NONPATCHABLE_TEXT_START", 0x10, SymbolKind::NoType, ".text"),
                symbol("handler", 0x10, SymbolKind::NoType, ".text"),
                symbol("PATCHABLE_TEXT_START", 0x20, SymbolKind::NoType, ".text"),
                symbol("f", 0x20, SymbolKind::Func, ".text"),
                symbol("DATA", 0x30, SymbolKind::Object, ".text"),
            ],
            ..Default::default()
        };
        assert!(rom.owner(0xf).is_none());
        assert!(rom.owner(0x40).is_none());
        assert_eq!(rom.describe(0x40), "0x40");
        assert_eq!(rom.owner(0x12).unwrap().name, "handler");
        assert_eq!(rom.owner(0x20).unwrap().name, "f");
        assert_eq!(rom.owner(0x34).unwrap().name, "f");
        assert_eq!(rom.describe(0x20), "0x20 (f)");
        assert_eq!(rom.describe(0x26), "0x26 (f+0x6)");
    }

    #[test]
    fn instructions_restart_at_symbols_and_skip_data() {
        let mut code = Vec::new();
        code.extend(0x0000_0013_u32.to_le_bytes()); // 0x00: nop
        code.extend(0x8082_u16.to_le_bytes()); // 0x04: ret
        code.extend([0x03, 0x00]); // 0x06: data: the first half of a 32-bit instruction
        code.extend(0x8082_u16.to_le_bytes()); // 0x08: f: ret
        code.extend([0xff, 0xff, 0xff, 0xff]); // 0x0a: data
        code.extend(0x8082_u16.to_le_bytes()); // 0x0e: ret
        let rom = RomElf {
            sections: vec![text(0x100, code)],
            symbols: vec![
                symbol("$x", 0x100, SymbolKind::NoType, ".text"),
                symbol("f", 0x108, SymbolKind::Func, ".text"),
                symbol("$d", 0x10a, SymbolKind::NoType, ".text"),
                symbol("$x", 0x10e, SymbolKind::NoType, ".text"),
            ],
            ..Default::default()
        };
        let addrs = |range| {
            rom.instructions(range)
                .unwrap()
                .iter()
                .map(|i| i.addr)
                .collect::<Vec<_>>()
        };
        assert_eq!(addrs(0x100..0x110), [0x100, 0x104, 0x108, 0x10e]);
        // A range that starts in data skips it.
        assert_eq!(addrs(0x10c..0x110), [0x10e]);
        // A range that starts in a function after data decodes it: a function is code.
        let mut rom = rom.clone();
        rom.symbols
            .push(symbol("g", 0x10c, SymbolKind::Func, ".text"));
        rom.sections[0].data[0x0c..0x0e].copy_from_slice(&0x8082_u16.to_le_bytes());
        let addrs = |range| {
            rom.instructions(range)
                .unwrap()
                .iter()
                .map(|i| i.addr)
                .collect::<Vec<_>>()
        };
        assert_eq!(addrs(0x10c..0x110), [0x10c, 0x10e]);
        assert_eq!(addrs(0x10e..0x110), [0x10e]);
        assert_eq!(addrs(0x100..0x110), [0x100, 0x104, 0x108, 0x10c, 0x10e]);
        assert!(rom.instructions(0x100..0x112).is_err());
    }

    /// A DWARF 4 entry for [`dwarf`]: its abbreviation code, a label other entries refer to it by,
    /// its attribute values in the order of the abbreviation, and its children, if the
    /// abbreviation has them.
    struct Die {
        code: u8,
        label: &'static str,
        values: Vec<Value>,
        children: Option<Vec<Die>>,
    }

    enum Value {
        /// `DW_FORM_string`.
        Str(&'static str),
        /// `DW_FORM_ref4` to the entry with this label.
        Ref(&'static str),
    }

    fn die(code: u8, label: &'static str, values: Vec<Value>, children: Option<Vec<Die>>) -> Die {
        Die {
            code,
            label,
            values,
            children,
        }
    }

    /// An abbreviation: code, tag, whether entries have children, and (attribute, form) pairs.
    type Abbrev = (
        u8,
        gimli::DwTag,
        bool,
        &'static [(gimli::DwAt, gimli::DwForm)],
    );
    /// The abbreviations of the unit [`dwarf`] encodes.
    const ABBREVS: &[Abbrev] = &[
        (1, gimli::DW_TAG_compile_unit, true, &[]),
        (
            2,
            gimli::DW_TAG_namespace,
            true,
            &[(gimli::DW_AT_name, gimli::DW_FORM_string)],
        ),
        (
            3,
            gimli::DW_TAG_structure_type,
            true,
            &[(gimli::DW_AT_name, gimli::DW_FORM_string)],
        ),
        (
            4,
            gimli::DW_TAG_subprogram,
            true,
            &[
                (gimli::DW_AT_linkage_name, gimli::DW_FORM_string),
                (gimli::DW_AT_name, gimli::DW_FORM_string),
                (gimli::DW_AT_type, gimli::DW_FORM_ref4),
                (gimli::DW_AT_declaration, gimli::DW_FORM_flag_present),
            ],
        ),
        (
            5,
            gimli::DW_TAG_formal_parameter,
            false,
            &[(gimli::DW_AT_type, gimli::DW_FORM_ref4)],
        ),
        (
            6,
            gimli::DW_TAG_subprogram,
            true,
            &[(gimli::DW_AT_specification, gimli::DW_FORM_ref4)],
        ),
        (
            7,
            gimli::DW_TAG_subprogram,
            true,
            &[
                (gimli::DW_AT_linkage_name, gimli::DW_FORM_string),
                (gimli::DW_AT_name, gimli::DW_FORM_string),
            ],
        ),
        (
            8,
            gimli::DW_TAG_inlined_subroutine,
            false,
            &[(gimli::DW_AT_abstract_origin, gimli::DW_FORM_ref4)],
        ),
        (
            9,
            gimli::DW_TAG_base_type,
            false,
            &[(gimli::DW_AT_name, gimli::DW_FORM_string)],
        ),
        (
            10,
            gimli::DW_TAG_pointer_type,
            false,
            &[
                (gimli::DW_AT_type, gimli::DW_FORM_ref4),
                (gimli::DW_AT_name, gimli::DW_FORM_string),
            ],
        ),
        (
            11,
            gimli::DW_TAG_subprogram,
            true,
            &[(gimli::DW_AT_abstract_origin, gimli::DW_FORM_ref4)],
        ),
    ];

    /// Encodes one DWARF 4 unit with the root entry `root` and returns `.debug_info` and
    /// `.debug_abbrev`.
    fn dwarf(root: &Die) -> (Vec<u8>, Vec<u8>) {
        // Every value here is below 128, so its ULEB128 encoding is one byte.
        let mut abbrev = Vec::new();
        for &(code, tag, children, attrs) in ABBREVS {
            abbrev.extend([code, tag.0 as u8, u8::from(children)]);
            for (attr, form) in attrs {
                abbrev.extend([attr.0 as u8, form.0 as u8]);
            }
            abbrev.extend([0, 0]);
        }
        abbrev.push(0);

        fn emit(
            die: &Die,
            info: &mut Vec<u8>,
            labels: &mut BTreeMap<&str, u32>,
            fixups: &mut Vec<(usize, &'static str)>,
        ) {
            labels.insert(die.label, info.len() as u32);
            info.push(die.code);
            for value in &die.values {
                match value {
                    Value::Str(text) => {
                        info.extend(text.as_bytes());
                        info.push(0);
                    }
                    Value::Ref(label) => {
                        fixups.push((info.len(), label));
                        info.extend([0; 4]);
                    }
                }
            }
            if let Some(children) = &die.children {
                for child in children {
                    emit(child, info, labels, fixups);
                }
                info.push(0);
            }
        }
        // Unit header: length, version 4, abbreviation offset 0, address size 4.
        let mut info = vec![0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 4];
        let (mut labels, mut fixups) = (BTreeMap::new(), Vec::new());
        emit(root, &mut info, &mut labels, &mut fixups);
        for (at, label) in fixups {
            info[at..at + 4].copy_from_slice(&labels[label].to_le_bytes());
        }
        let length = (info.len() - 4) as u32;
        info[..4].copy_from_slice(&length.to_le_bytes());
        (info, abbrev)
    }

    #[test]
    fn follows_specifications_to_inlined_methods_and_reads_signatures() {
        use Value::{Ref, Str};
        // An inherent method `Fuses::is_locked(&self) -> bool`: declared in its type with the
        // linkage name, defined at the crate level with `DW_AT_specification` and no name, and
        // inlined into `caller` through that definition and through a concrete entry for it.
        let root = die(
            1,
            "cu",
            vec![],
            Some(vec![
                die(
                    2,
                    "ns",
                    vec![Str("caliptra_mcu_x")],
                    Some(vec![
                        die(
                            3,
                            "fuses",
                            vec![Str("Fuses")],
                            Some(vec![die(
                                4,
                                "declaration",
                                vec![Str("_Rlocked"), Str("is_locked"), Ref("bool")],
                                Some(vec![die(5, "self", vec![Ref("&fuses")], None)]),
                            )]),
                        ),
                        die(
                            7,
                            "caller",
                            vec![Str("_Rcaller"), Str("caller")],
                            Some(vec![
                                die(8, "inline1", vec![Ref("definition")], None),
                                die(8, "inline2", vec![Ref("concrete")], None),
                            ]),
                        ),
                        die(
                            7,
                            "other",
                            vec![Str("_Rother"), Str("other")],
                            Some(vec![
                                die(5, "a", vec![Ref("bool")], None),
                                die(5, "b", vec![Ref("&fuses")], None),
                            ]),
                        ),
                    ]),
                ),
                die(
                    6,
                    "definition",
                    vec![Ref("declaration")],
                    Some(vec![die(5, "self2", vec![Ref("&fuses")], None)]),
                ),
                die(11, "concrete", vec![Ref("definition")], Some(vec![])),
                die(9, "bool", vec![Str("bool")], None),
                die(
                    10,
                    "&fuses",
                    vec![Ref("fuses"), Str("&caliptra_mcu_x::Fuses")],
                    None,
                ),
            ]),
        );
        let (info, abbrev) = dwarf(&root);
        let dwarf = gimli::Dwarf::load(|id| -> Result<_> {
            let data: &[u8] = match id {
                gimli::SectionId::DebugInfo => &info,
                gimli::SectionId::DebugAbbrev => &abbrev,
                _ => &[],
            };
            Ok(EndianSlice::new(data, LittleEndian))
        })
        .unwrap();
        let (functions, inlined, signatures) = read_dwarf(&dwarf).unwrap();

        assert_eq!(
            functions.keys().collect::<Vec<_>>(),
            ["_Rcaller", "_Rlocked", "_Rother"]
        );
        assert_eq!(
            functions["_Rlocked"].to_string(),
            "caliptra_mcu_x::Fuses::is_locked"
        );
        assert_eq!(inlined, BTreeSet::from(["_Rlocked".to_string()]));
        assert_eq!(
            signatures["_Rlocked"].to_string(),
            "fn(&caliptra_mcu_x::Fuses) -> bool"
        );
        assert_eq!(signatures["_Rcaller"].to_string(), "fn()");
        assert_eq!(
            signatures["_Rother"],
            Signature {
                params: vec!["bool".into(), "&caliptra_mcu_x::Fuses".into()],
                ret: None
            }
        );
    }
}
