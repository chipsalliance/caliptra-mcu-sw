// Licensed under the Apache-2.0 license

//! The post-LTO LLVM IR of a ROM, `<rom>.ll` next to its ELF, which the bundler writes for a
//! pinned ROM: the calling convention of each function after LTO.
//!
//! LTO rewrites a function that is only called directly: it drops an unused or constant argument
//! and an unused return value, passes the fields a reference is read for instead of the
//! reference, and switches to `fastcc`. A copy keeps its declared calling convention, as its keep
//! static takes its address. A redirect leaves the argument registers as the callers set them, so
//! the copy must take the arguments the original takes after LTO ([`compare`]).

use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result};

/// The calling convention of a function after LTO, from its `define`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct IrFunction {
    /// `ccc`, `fastcc`, ...
    pub cc: String,
    pub params: Vec<IrParam>,
    /// The return type, with the attributes that change how it is returned.
    pub ret: String,
    /// The `range(...)` of the return value, which callers may rely on.
    pub ret_range: Option<String>,
    /// The `memory(...)` effects, which callers may rely on; `None` for any.
    pub memory: Option<String>,
    /// `noreturn`: callers have no code after a call.
    pub noreturn: bool,
}

/// A parameter after LTO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct IrParam {
    /// The source parameter it is: `x`; `x.0` for half of a pair; `x_8` for the field at byte
    /// offset 8 that LTO passes instead of the reference `x`. `None` if the IR does not say.
    pub name: Option<String>,
    /// The IR type, with the attributes that change how it is passed.
    pub ty: String,
}

/// The functions of a ROM's LLVM IR, by symbol name.
#[derive(Clone, Debug, Default)]
pub(super) struct RomIr {
    pub functions: BTreeMap<String, IrFunction>,
}

/// The attributes that change how a parameter or a return value is passed, as written alone or
/// as the start of one (`byval(...)`), and `returned`, which lets callers use the argument in
/// place of the result. A hidden `sret` pointer also carries the caller's buffer contract.
const ABI_ATTRS: &[&str] = &[
    "zeroext", "signext", "inreg", "byval(", "byref(", "returned", "sret(",
];

impl RomIr {
    /// Reads the IR file `path`.
    pub fn read(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "reading the ROM's LLVM IR {}, which the bundler writes next to a pinned ROM",
                path.display()
            )
        })?;
        Ok(Self::parse(&text))
    }

    /// Parses IR text. Unnamed parameters (`%0`) get the name of the source parameter their first
    /// debug record (`#dbg_value`, `#dbg_declare`) is for.
    pub fn parse(text: &str) -> Self {
        let mut attributes = BTreeMap::new();
        let mut arg_names = BTreeMap::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("attributes #") {
                if let Some((id, attrs)) = rest.split_once(" = ") {
                    attributes.insert(id, attrs);
                }
            } else if let Some((id, var)) = line.split_once(" = !DILocalVariable(name: \"") {
                if let Some((name, rest)) = var.split_once('"') {
                    let scope = rest
                        .split_once(", scope: ")
                        .and_then(|(_, s)| s.split(',').next());
                    if let (true, Some(scope)) = (rest.starts_with(", arg: "), scope) {
                        arg_names.insert(id, (name, scope));
                    }
                }
            }
        }

        let mut functions = BTreeMap::new();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            let Some(define) = line.strip_prefix("define ") else {
                continue;
            };
            let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "}").collect();
            // The function's own debug scope: records of inlined callees have another.
            let scope = define
                .split_once("!dbg ")
                .and_then(|(_, s)| s.split(' ').next())
                .unwrap_or("");
            if let Some((name, mut function)) = parse_define(define, &attributes) {
                for param in &mut function.params {
                    let Some(value) = param.name.take() else {
                        continue;
                    };
                    param.name = if value.bytes().all(|b| b.is_ascii_digit()) {
                        debug_name(&body, &value, scope, &arg_names)
                    } else {
                        Some(source_name(&value))
                    };
                }
                functions.insert(name, function);
            }
        }
        Self { functions }
    }
}

/// Parses a `define` after `define `: the symbol name and the function, with each parameter's
/// IR value name (no `%`) in place of its source name.
fn parse_define(define: &str, attributes: &BTreeMap<&str, &str>) -> Option<(String, IrFunction)> {
    let (head, rest) = define.split_once(" @")?;
    let open = rest.find('(')?;
    let name = rest[..open].trim_matches('"').to_string();
    let close = open + matching_paren(&rest[open..])?;
    let params_text = &rest[open + 1..close];
    let tail = &rest[close + 1..];

    let mut cc = "ccc".to_string();
    let mut ret_attrs = Vec::new();
    let mut ret_range = None;
    let mut ret = None;
    for token in split_top(head, ' ') {
        if token.ends_with("cc") && !token.contains('(') {
            cc = token.to_string();
        } else if token.starts_with("range(") {
            ret_range = Some(token.to_string());
        } else if is_abi_attr(token) {
            ret_attrs.push(token);
        }
        ret = Some(token);
    }
    let ret = std::iter::once(ret?)
        .chain(ret_attrs)
        .collect::<Vec<_>>()
        .join(" ");

    let params = split_top(params_text, ',')
        .into_iter()
        .filter(|param| *param != "...")
        .map(|param| {
            let tokens = split_top(param, ' ');
            let name = tokens
                .last()
                .and_then(|t| t.strip_prefix('%'))
                .map(|t| t.trim_matches('"').to_string());
            let mut ty = tokens
                .iter()
                .take(1)
                .chain(tokens.iter().skip(1).filter(|t| is_abi_attr(t)))
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(sret) = tokens.iter().find(|t| t.starts_with("sret(")) {
                // The pinned rustc spells the buffer as a byte array. A named type
                // could have different layouts in the two modules. Refuse unknown
                // layouts rather than comparing just the pointer registers.
                sret.strip_prefix("sret([")?
                    .strip_suffix(" x i8])")?
                    .parse::<u32>()
                    .ok()?;
                let align = tokens.windows(2).find(|w| w[0] == "align")?[1]
                    .parse::<u32>()
                    .ok()?;
                ty.push_str(&format!(" align {align}"));
            }
            Some(IrParam { name, ty })
        })
        .collect::<Option<Vec<_>>>()?;

    // The function attributes, inline or in an attribute group.
    let group = (tail.split_once('#'))
        .and_then(|(_, group)| group.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|id| attributes.get(id))
        .copied()
        .unwrap_or("");
    let attrs = format!("{tail} {group}");
    Some((
        name,
        IrFunction {
            cc,
            params,
            ret,
            ret_range,
            memory: memory_of(&attrs),
            noreturn: attrs.split_whitespace().any(|a| a == "noreturn"),
        },
    ))
}

/// The `memory(...)` attribute in `attrs`, if any.
fn memory_of(attrs: &str) -> Option<String> {
    let start = attrs.find("memory(")?;
    let len = matching_paren(&attrs[start + "memory".len()..])?;
    Some(attrs[start..start + "memory".len() + len + 1].to_string())
}

fn is_abi_attr(token: &str) -> bool {
    ABI_ATTRS
        .iter()
        .any(|attr| token == *attr || (attr.ends_with('(') && token.starts_with(attr)))
}

/// The byte offset of the `)` that closes the `(` at the start of `text`.
fn matching_paren(text: &str) -> Option<usize> {
    let mut depth = 0;
    for (i, c) in text.char_indices() {
        match c {
            '(' | '{' | '[' | '<' => depth += 1,
            ')' | '}' | ']' | '>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits `text` at each `separator` outside brackets, trimmed, without empty parts.
fn split_top(text: &str, separator: char) -> Vec<&str> {
    let (mut parts, mut depth, mut start) = (Vec::new(), 0, 0);
    for (i, c) in text.char_indices() {
        match c {
            '(' | '{' | '[' | '<' => depth += 1,
            ')' | '}' | ']' | '>' => depth -= 1,
            c if c == separator && depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
        .into_iter()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect()
}

/// The source name of an IR value name: `x`, `x.0`, or `x_8` for the field LTO's argument
/// promotion loaded from offset 8 of the reference `x` (`x.8.val`).
fn source_name(value: &str) -> String {
    let mut parts = value.split('.');
    let mut name = parts.next().unwrap_or_default().to_string();
    let rest: Vec<&str> = parts.collect();
    let mut i = 0;
    while i < rest.len() {
        if rest.get(i + 1) == Some(&"val") {
            name = format!("{name}_{}", rest[i]);
            i += 2;
        } else {
            name = format!("{name}.{}", rest[i]);
            i += 1;
        }
    }
    name
}

/// The name of the source parameter the first debug record for the value `%value` in `body` is
/// for, or, for a value stored to a stack slot (`store i32 %0, ptr %x`), the slot's record. Only
/// a record for a whole parameter (`!DIExpression()`) of the function itself (debug scope
/// `scope`) counts.
fn debug_name(
    body: &[&str],
    value: &str,
    scope: &str,
    arg_names: &BTreeMap<&str, (&str, &str)>,
) -> Option<String> {
    let record = |value: &str| {
        let needle = format!(" %{value}, !");
        body.iter().find_map(|line| {
            let start = line
                .find("#dbg_value(")
                .or_else(|| line.find("#dbg_declare("))?;
            let (_, var) = line[start..].split_once(&needle)?;
            let id = var.split(|c: char| !c.is_ascii_digit()).next()?;
            let whole = var[id.len()..].starts_with(", !DIExpression(),");
            match arg_names.get(format!("!{id}").as_str()) {
                Some((name, s)) if whole && *s == scope => Some(name.to_string()),
                _ => None,
            }
        })
    };
    record(value).or_else(|| {
        let store = format!(" %{value}, ptr %");
        let slot = body.iter().find_map(|line| {
            let (_, slot) = line
                .trim_start()
                .strip_prefix("store ")?
                .split_once(&store)?;
            slot.split([',', ' ']).next()
        })?;
        record(slot)
    })
}

/// The 32-bit argument words of the IR type `ty` (without attributes), and whether it holds an
/// integer wider than 64 bits.
fn words(ty: &str) -> (usize, bool) {
    let sum = |types: Vec<&str>, times: usize| {
        let (n, wide) =
            (types.into_iter().map(words)).fold((0, false), |(n, wide), (m, w)| (n + m, wide || w));
        (n * times, wide)
    };
    if let Some(fields) = ty.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
        sum(split_top(fields, ','), 1)
    } else if let Some((count, element)) = (ty.strip_prefix('['))
        .and_then(|t| t.strip_suffix(']'))
        .and_then(|t| t.split_once(" x "))
    {
        sum(vec![element.trim()], count.trim().parse().unwrap_or(0))
    } else if let Some(bits) = ty.strip_prefix('i').and_then(|b| b.parse::<usize>().ok()) {
        (bits.div_ceil(32), bits > 64)
    } else {
        (if ty == "double" { 2 } else { 1 }, false)
    }
}

/// Whether `fastcc` and the C convention pass `params` alike: up to 8 words, none in an integer
/// wider than 64 bits. Beyond that, `fastcc` passes arguments in registers, the C convention on
/// the stack or by reference.
fn c_compatible(params: &[IrParam]) -> bool {
    let (n, wide) = params
        .iter()
        .map(|p| words(split_top(&p.ty, ' ').first().copied().unwrap_or("")))
        .fold((0, false), |(n, wide), (m, w)| (n + m, wide || w));
    n <= 8 && !wide
}

/// The copy's parameters `copy` as the original's are named: a copy cannot name a parameter
/// `self`, so it takes the receiver as `self_`, unless the original has a parameter `self_`.
fn receiver_as_self(copy: &[IrParam], original: &[IrParam]) -> Vec<IrParam> {
    fn receiver(name: &str) -> Option<&str> {
        (name.strip_prefix("self_")).filter(|rest| rest.is_empty() || rest.starts_with('.'))
    }
    let keep = (original.iter()).any(|p| p.name.as_deref().and_then(receiver).is_some());
    (copy.iter())
        .map(|p| IrParam {
            name: (p.name.as_deref()).map(|name| match receiver(name) {
                Some(rest) if !keep => format!("self{rest}"),
                _ => name.to_string(),
            }),
            ty: p.ty.clone(),
        })
        .collect()
}

/// The IR type `ty` as passed in registers: `ptr` and `i32` are one register on RV32.
fn passed(ty: &str) -> String {
    ty.replace("ptr", "i32")
}

/// Whether `a` and `b` are passed alike: the same source names and [`passed`] types.
fn same(a: &[IrParam], b: &[IrParam]) -> bool {
    a.len() == b.len()
        && (a.iter().zip(b)).all(|(a, b)| a.name == b.name && passed(&a.ty) == passed(&b.ty))
}

fn show(params: &[IrParam]) -> String {
    params
        .iter()
        .map(|p| format!("{}: {}", p.name.as_deref().unwrap_or("?"), p.ty))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Checks the calling convention and the guarantees used to optimize the shipped callers.
pub(super) fn compare(original: &IrFunction, copy: &IrFunction) -> Result<(), String> {
    let c_or_fast = |cc: &str| cc == "ccc" || cc == "fastcc";
    if original.cc != copy.cc
        && !(c_or_fast(&original.cc)
            && c_or_fast(&copy.cc)
            && c_compatible(&original.params)
            && c_compatible(&copy.params))
    {
        return Err(format!(
            "the original is `{}` after LTO and the copy `{}`, which pass over 8 argument words or \
             an integer wider than 64 bits differently: the original is not patchable",
            original.cc, copy.cc
        ));
    }
    for (who, f) in [("original", original), ("copy", copy)] {
        if let Some(i) = f.params.iter().position(|p| p.name.is_none()) {
            return Err(format!(
                "the {who}'s LLVM IR names no source parameter for argument {i}, so its calling \
                 convention cannot be checked{}",
                if who == "copy" {
                    " (an argument the copy does not use can lose its name: use it)"
                } else {
                    ""
                }
            ));
        }
    }
    let copy_params = receiver_as_self(&copy.params, &original.params);
    let mut why = Vec::new();
    if !same(&original.params, &copy_params) {
        let mut hints = Vec::new();
        let theirs: Vec<&str> = (original.params.iter())
            .filter_map(|p| p.name.as_deref())
            .collect();
        // Named as the original's, and as written in the copy.
        let ours = (copy_params.iter().zip(&copy.params))
            .filter_map(|(p, written)| Some((p.name.as_deref()?, written.name.as_deref()?)));
        for (name, written) in ours.filter(|(n, _)| !theirs.contains(n)) {
            let fields: Vec<&IrParam> = (original.params.iter())
                .filter(|p| {
                    p.name
                        .as_ref()
                        .is_some_and(|n| n.starts_with(&format!("{name}_")))
                })
                .collect();
            hints.push(if fields.is_empty() {
                format!("remove `{written}`: LTO found it unused or always the same")
            } else {
                format!(
                    "take {} instead of `{written}`: LTO passes the fields it is read for",
                    show(&fields.into_iter().cloned().collect::<Vec<_>>())
                )
            });
        }
        why.push(format!(
            "after LTO callers pass ({}), but the copy takes ({}){}",
            show(&original.params),
            show(&copy.params),
            if hints.is_empty() {
                String::new()
            } else {
                format!(": {}", hints.join("; "))
            }
        ));
    }
    if passed(&original.ret) != passed(&copy.ret) {
        why.push(format!(
            "after LTO the original returns `{}` and the copy `{}`{}",
            original.ret,
            copy.ret,
            if original.ret == "void" {
                ": LTO removed the return value, as callers ignore it or know it; return nothing"
            } else {
                ""
            }
        ));
    }
    if original.noreturn && !copy.noreturn {
        why.push(
            "the original never returns after LTO (`noreturn`), so callers have no code after \
             the call: the copy must not return either"
                .to_string(),
        );
    }
    // A redirect cannot undo optimizations in the caller. Require an exact match
    // for constrained originals until we can prove a different attribute is stronger.
    if let Some(range) = &original.ret_range {
        if copy.ret_range.as_ref() != Some(range) {
            why.push(format!(
                "callers may rely on the original returning {range} (to skip a bounds check); \
                 the copy returns {}",
                copy.ret_range.as_deref().unwrap_or("any value")
            ));
        }
    }
    if let Some(memory) = &original.memory {
        if copy.memory.as_ref() != Some(memory) {
            why.push(format!(
                "callers may rely on the original's {memory} (to keep values in registers across \
                 the call); the copy has {}",
                copy.memory.as_deref().unwrap_or("any memory effect")
            ));
        }
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(why.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Post-LTO IR as rustc writes it for the ROM, trimmed.
    const IR: &str = r#"
define internal fastcc void @_Rwdt(ptr %self.0.val, i32 noundef range(i32 0, 2) %index, i32 noundef %value) unnamed_addr #35 !dbg !10 {
start:
  ret void
}

define internal fastcc void @_Rlock(ptr noalias noundef nonnull readonly align 4 captures(none) dereferenceable(4) %otp, i32 noundef %0) unnamed_addr #24 !dbg !20 {
start:
    #dbg_value(i32 %0, !22, !DIExpression(), !23)
  ret void
}

define internal fastcc void @_Rslot(i32 noundef %0) unnamed_addr #35 !dbg !40 {
start:
  %index = alloca [4 x i8], align 4
  store i32 %0, ptr %index, align 4
    #dbg_declare(ptr %index, !42, !DIExpression(), !23)
  ret void
}

define internal fastcc noundef range(i32 0, 8) i32 @_Rindex(i1 noundef zeroext %flag) unnamed_addr #24 !dbg !30 {
  ret i32 0
}

define void @_Rcopy(ptr sret([16 x i8]) align 4 %_0, { i32, i32 } %pair) unnamed_addr #35 {
  ret void
}

define internal fastcc void @_Rfatal(i32 noundef %0, i32 noundef %1) unnamed_addr #36 !dbg !50 {
start:
    #dbg_value(i32 %0, !52, !DIExpression(DW_OP_LLVM_fragment, 0, 32), !23)
    #dbg_value(i32 %1, !22, !DIExpression(), !23)
  unreachable
}

attributes #24 = { minsize nounwind optsize memory(read, inaccessiblemem: none) }
attributes #35 = { minsize nounwind optsize }
attributes #36 = { minsize noreturn nounwind optsize }
!22 = !DILocalVariable(name: "selected_index", arg: 4, scope: !20, file: !1, line: 9, type: !5)
!42 = !DILocalVariable(name: "index", arg: 1, scope: !40, file: !1, line: 9, type: !5)
!52 = !DILocalVariable(name: "pair", arg: 1, scope: !50, file: !1, line: 9, type: !5)
"#;

    fn param(name: &str, ty: &str) -> IrParam {
        IrParam {
            name: Some(name.into()),
            ty: ty.into(),
        }
    }

    #[test]
    fn reads_calling_conventions_after_lto() {
        let ir = RomIr::parse(IR);
        let f = |name: &str| &ir.functions[name];
        assert_eq!(f("_Rwdt").cc, "fastcc");
        assert_eq!(
            f("_Rwdt").params,
            [
                param("self_0", "ptr"),
                param("index", "i32"),
                param("value", "i32")
            ]
        );
        assert_eq!(f("_Rwdt").memory, None);
        // Unnamed parameters, named by their debug record or their stack slot's.
        assert_eq!(
            f("_Rlock").params,
            [param("otp", "ptr"), param("selected_index", "i32")]
        );
        assert_eq!(f("_Rslot").params, [param("index", "i32")]);
        assert_eq!(
            f("_Rlock").memory.as_deref(),
            Some("memory(read, inaccessiblemem: none)")
        );
        assert_eq!(f("_Rindex").ret, "i32");
        assert_eq!(f("_Rindex").ret_range.as_deref(), Some("range(i32 0, 8)"));
        assert_eq!(f("_Rindex").params, [param("flag", "i1 zeroext")]);
        assert_eq!(f("_Rcopy").cc, "ccc");
        assert_eq!(
            f("_Rcopy").params,
            [
                param("_0", "ptr sret([16 x i8]) align 4"),
                param("pair", "{ i32, i32 }")
            ]
        );
        // Only records of a whole parameter of the function itself name one.
        assert_eq!(f("_Rfatal").params[0].name, None);
        assert_eq!(f("_Rfatal").params[1].name, None);
        assert!(f("_Rfatal").noreturn && !f("_Rcopy").noreturn);
        assert_eq!(source_name("x.0"), "x.0");
        assert_eq!(source_name("x.8.val.4.val"), "x_8_4");
    }

    fn function(cc: &str, params: &[(&str, &str)], ret: &str) -> IrFunction {
        IrFunction {
            cc: cc.into(),
            params: params.iter().map(|(n, t)| param(n, t)).collect(),
            ret: ret.into(),
            ..Default::default()
        }
    }

    #[test]
    fn compares_calling_conventions() {
        let original = function("fastcc", &[("a", "i32"), ("c", "i32")], "i32");
        // `fastcc` is the C convention up to 8 argument words.
        assert_eq!(
            compare(
                &original,
                &function("ccc", &[("a", "i32"), ("c", "i32")], "i32")
            ),
            Ok(())
        );
        let err = |copy: IrFunction| compare(&original, &copy).unwrap_err();
        // An argument LTO removed.
        let why = err(function(
            "ccc",
            &[("a", "i32"), ("unused", "i32"), ("c", "i32")],
            "i32",
        ));
        assert!(
            why.contains("after LTO callers pass (a: i32, c: i32), but the copy takes (a: i32, unused: i32, c: i32): remove `unused`"),
            "{why}"
        );
        // Two `i32`s, in the other order.
        assert!(err(function("ccc", &[("c", "i32"), ("a", "i32")], "i32"))
            .contains("takes (c: i32, a: i32)"));
        // A return value LTO removed.
        let void = function("fastcc", &[("a", "i32"), ("c", "i32")], "void");
        let why = compare(
            &void,
            &function("ccc", &[("a", "i32"), ("c", "i32")], "i32"),
        )
        .unwrap_err();
        assert!(
            why.contains("returns `void` and the copy `i32`: LTO removed the return value"),
            "{why}"
        );
        // A reference LTO passes as the field it is read for.
        let promoted = function("fastcc", &[("self_0", "ptr"), ("index", "i32")], "void");
        let why = compare(
            &promoted,
            &function("ccc", &[("self", "ptr"), ("index", "i32")], "void"),
        )
        .unwrap_err();
        assert!(why.contains("take self_0: ptr instead of `self`"), "{why}");
        // Over 8 words: `fastcc` passes the rest in registers.
        let many: Vec<(String, &str)> = (0..9).map(|i| (format!("p{i}"), "i32")).collect();
        let many: Vec<(&str, &str)> = many.iter().map(|(n, t)| (n.as_str(), *t)).collect();
        assert!(compare(
            &function("fastcc", &many, "void"),
            &function("ccc", &many, "void")
        )
        .unwrap_err()
        .contains("over 8 argument words or an integer wider than 64 bits"));
        // A `u128`: the C convention passes it by reference, `fastcc` in four registers.
        let wide = function("fastcc", &[("token", "i128")], "void");
        assert!(
            compare(&wide, &function("ccc", &[("token", "i128")], "void"))
                .unwrap_err()
                .contains("not patchable")
        );
        // The receiver is `self_` in a copy, and `ptr` and `i32` are one register.
        let method = function(
            "fastcc",
            &[("self", "ptr"), ("self_0", "ptr")],
            "{ ptr, ptr }",
        );
        let copy = function(
            "ccc",
            &[("self_", "ptr"), ("self_0", "i32")],
            "{ i32, ptr }",
        );
        assert_eq!(compare(&method, &copy), Ok(()));
        // The message names the receiver as the copy writes it.
        let promoted = function("fastcc", &[("self_0", "ptr")], "void");
        assert!(
            compare(&promoted, &function("ccc", &[("self_", "ptr")], "void"))
                .unwrap_err()
                .contains("copy takes (self_: ptr): take self_0: ptr instead of `self_`")
        );
        // A function whose own parameter is `self_`.
        let free = function("fastcc", &[("self_", "i32")], "void");
        assert_eq!(
            compare(&free, &function("ccc", &[("self_", "i32")], "void")),
            Ok(())
        );
        // Callers of a `noreturn` original have no code after the call.
        let fatal = IrFunction {
            noreturn: true,
            ..function("fastcc", &[], "void")
        };
        assert!(compare(&fatal, &function("ccc", &[], "void"))
            .unwrap_err()
            .contains("the copy must not return either"));
        // A parameter the IR does not name.
        let mut unnamed = original.clone();
        unnamed.params[1].name = None;
        assert!(compare(&unnamed, &original)
            .unwrap_err()
            .contains("names no source parameter for argument 1"));
    }

    #[test]
    fn checks_return_buffer_size_and_alignment() {
        // RV32 rustc -Oz definitions for [u32; 4], [u32; 8] and [u64; 2], trimmed.
        let ir = RomIr::parse(
            r#"
define void @block(ptr sret([16 x i8]) align 4 %_0, i32 noundef %x) {
}
define void @large(ptr sret([32 x i8]) align 4 %_0, i32 noundef %x) {
}
define void @aligned(ptr sret([16 x i8]) align 8 %_0, i32 noundef %x) {
}
"#,
        );
        let original = &ir.functions["block"];
        assert!(compare(original, original).is_ok());
        for name in ["large", "aligned"] {
            let err = compare(original, &ir.functions[name]).unwrap_err();
            assert!(err.contains("sret"), "{err}");
        }
    }

    #[test]
    fn refuses_lost_caller_guarantees() {
        let original = IrFunction {
            ret: "i32".into(),
            ret_range: Some("range(i32 0, 8)".into()),
            memory: Some("memory(read)".into()),
            ..Default::default()
        };
        let copy = IrFunction {
            ret: "i32".into(),
            ..Default::default()
        };
        let err = compare(&original, &copy).unwrap_err();
        assert!(err.contains("range(i32 0, 8)"), "{err}");
        assert!(err.contains("memory(read)"), "{err}");
        let wider = IrFunction {
            ret_range: Some("range(i32 0, 16)".into()),
            ..original.clone()
        };
        assert!(compare(&original, &wider).is_err());
        let writes = IrFunction {
            memory: Some("memory(write)".into()),
            ..original.clone()
        };
        assert!(compare(&original, &writes).is_err());
        assert!(compare(&original, &original).is_ok());
        assert!(compare(&copy, &original).is_ok());
    }
}
