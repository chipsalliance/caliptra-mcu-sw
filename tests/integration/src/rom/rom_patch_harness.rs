// Licensed under the Apache-2.0 license

//! Builds the ROMs that the ROM patch tests patch, each copied out of the bundler's output paths
//! (the next build of the same ROM overwrites them) into its own directory, with its ELF and its
//! LLVM IR next to it.
//!
//! The replacements of a test live in sets, `tests/integration/rom_patches/<set>/`, one `.rs` file
//! each, and are in the ROM source only while the modified ROM builds. Line 1 of a file is the
//! license; line 2 says where the rest goes, by a path relative to the repository root:
//! - `// insert: <path>, after the body's "{" of: <anchor>`: right after the first `{` at bracket
//!   depth 0 from `<anchor>`, which must occur once in the file. The code is joined into one line
//!   without its `//` comment lines, so that the file keeps its line numbers: panic locations in
//!   `.rodata` hold them, and the patch builder refuses any change outside `.patch_funcs`.
//! - `// append: <path>`: at the end of the file.

use crate::test::{build_lock, build_rom, BuildLock, PROJECT_ROOT};
use std::collections::btree_map::{BTreeMap, Entry};
use std::collections::HashMap;
use std::hash::Hash;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

const LICENSE: &str = "// Licensed under the Apache-2.0 license";
const INSERT: &str = "// insert: ";
const INSERT_ANCHOR: &str = ", after the body's \"{\" of: ";
const APPEND: &str = "// append: ";
const LEFTOVER: &str = "restoring the ROM source that a killed run left edited";
/// Next to each backup: the source as the harness wrote it.
const WRITTEN: &str = ".written";
const PARTIAL: &str = ".partial";

/// The tests' directory for `name`, under this checkout's `target/`: the backups are of this
/// checkout's source, which a shared `CARGO_TARGET_DIR` would mix up.
fn work_dir(name: &str) -> PathBuf {
    PROJECT_ROOT
        .join("target")
        .join("rom-patch-tests")
        .join(name)
}

/// Returns the value `make` gives for `key`, made once.
pub(super) fn memo<K: Eq + Hash, V: Clone>(
    cache: &Mutex<HashMap<K, V>>,
    key: K,
    make: impl FnOnce() -> V,
) -> V {
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    cache.entry(key).or_insert_with(make).clone()
}

/// Builds the ROM with `feature` and `cfgs`, pinned `noinline` as a patch needs, and copies it to
/// the directory `name`. Returns the copy of the binary, `rom.bin`.
pub(super) fn patchable_rom(feature: &str, cfgs: &[&str], name: &str) -> PathBuf {
    let lock = build_lock();
    restore().expect(LEFTOVER);
    build_and_keep(&lock, feature, cfgs, name)
}

fn build_and_keep(lock: &BuildLock, feature: &str, cfgs: &[&str], name: &str) -> PathBuf {
    let rom = build_rom(lock, feature, cfgs, true);
    let dir = work_dir(name);
    std::fs::create_dir_all(&dir).expect("creating the ROM directory");
    for ext in ["bin", "elf", "ll"] {
        let to = dir.join("rom").with_extension(ext);
        std::fs::copy(rom.with_extension(ext), &to)
            .unwrap_or_else(|e| panic!("copying the ROM to {}: {e}", to.display()));
    }
    dir.join("rom.bin")
}

/// [`patchable_rom`] without cfgs: the ROM a patch for `feature` applies to. Built once.
pub(super) fn baseline_rom(feature: &str) -> PathBuf {
    static ROMS: LazyLock<Mutex<HashMap<String, PathBuf>>> = LazyLock::new(Default::default);
    memo(&ROMS, feature.to_string(), || {
        patchable_rom(feature, &[], &format!("baseline-{feature}"))
    })
}

/// [`patchable_rom`] without features, with the replacements of `rom_patches/<set>/` for each of
/// `sets` in its source. `--cfg rom_patch_<name>`, where `<name>` joins the sets with `_`, gives
/// the build its own output paths, apart from the baseline's.
pub(super) fn rom_with_replacements(sets: &[&str]) -> PathBuf {
    let lock = build_lock();
    restore().expect(LEFTOVER);
    let _restore = Restore;
    let mut sources = BTreeMap::new();
    for set in sets {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("rom_patches")
            .join(set);
        let mut files: Vec<PathBuf> = (std::fs::read_dir(&dir).expect("reading the replacements"))
            .map(|entry| entry.expect("reading the replacements").path())
            .collect();
        files.sort();
        for file in files {
            insert(&file, &mut sources).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        }
    }
    for (target, source) in &sources {
        write(target, source).unwrap_or_else(|e| panic!("{target}: {e}"));
    }
    let name = sets.join("_");
    build_and_keep(&lock, "", &[&format!("rom_patch_{name}")], &name)
}

/// Puts the code of the replacement file `file` where its line 2 says, in `sources`, the edited
/// ROM source files by their paths.
fn insert(file: &Path, sources: &mut BTreeMap<String, String>) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
    let lines: Vec<&str> = text.lines().collect();
    let [LICENSE, directive, code @ ..] = &lines[..] else {
        return Err(format!(
            "line 1 must be `{LICENSE}`, then line 2 says where the code goes"
        ));
    };
    let (target, anchor) = match directive.strip_prefix(APPEND) {
        Some(target) => (target, None),
        None => (directive.strip_prefix(INSERT))
            .and_then(|rest| rest.split_once(INSERT_ANCHOR))
            .map(|(target, anchor)| (target, Some(anchor)))
            .ok_or(format!(
                "line 2 is not `{APPEND}...` or `{INSERT}...{INSERT_ANCHOR}...`"
            ))?,
    };
    let source = match sources.entry(target.to_string()) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) => entry.insert(
            std::fs::read_to_string(PROJECT_ROOT.join(target))
                .map_err(|e| format!("{target}: {e}"))?,
        ),
    };
    match anchor {
        None => *source = format!("{}\n\n{}\n", source.trim_end(), code.join("\n")),
        Some(anchor) => source.insert_str(body_start(source, anchor)?, &one_line(code)?),
    }
    Ok(())
}

/// Writes `source` to the ROM source file `target`, after backing up the file and recording what
/// is written, so that a later run restores the file only if nobody has changed it since.
fn write(target: &str, source: &str) -> std::io::Result<()> {
    let path = PROJECT_ROOT.join(target);
    let backup = work_dir("backup").join(target.replace('/', "%"));
    std::fs::create_dir_all(work_dir("backup"))?;
    atomic_write(&backup, &std::fs::read(&path)?)?;
    atomic_write(
        &PathBuf::from(format!("{}{WRITTEN}", backup.display())),
        source.as_bytes(),
    )?;
    atomic_write(&path, source.as_bytes())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("file has no parent"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    match std::fs::metadata(path) {
        Ok(metadata) => temporary
            .as_file()
            .set_permissions(metadata.permissions())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Restores the ROM source on drop, also on a panic.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(e) = restore() {
            eprintln!(
                "restoring the ROM source from {}: {e}",
                work_dir("backup").display()
            );
        }
    }
}

/// Writes each backed-up file back, if it still holds what the harness wrote, and removes the
/// backups. A file changed since keeps its content and backup, with an error. A restored file gets a new
/// modification time, so that cargo rebuilds what it built from the edited source.
fn restore() -> std::io::Result<()> {
    let dir = work_dir("backup");
    restore_in(&dir, &PROJECT_ROOT)
}

fn restore_in(dir: &Path, root: &Path) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let backup = entry?.path();
        let name = backup.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.ends_with(WRITTEN) || name.ends_with(PARTIAL) {
            continue;
        }
        let path = root.join(name.replace('%', "/"));
        let current = std::fs::read(&path)?;
        let original = std::fs::read(&backup)?;
        let written_path = dir.join(format!("{name}{WRITTEN}"));
        if current != original {
            if current != std::fs::read(&written_path)? {
                return Err(std::io::Error::other(format!(
                    "{} changed since the test edited it; original retained at {}",
                    path.display(),
                    backup.display()
                )));
            }
            atomic_write(&path, &original)?;
        }
        std::fs::remove_file(&backup)?;
        match std::fs::remove_file(written_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    if std::fs::read_dir(dir)?.next().is_none() {
        std::fs::remove_dir(dir)?;
    }
    Ok(())
}

#[test]
fn restoring_source_preserves_conflicting_edits_and_backups() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("backup");
    std::fs::create_dir(&dir).unwrap();
    let live = root.path().join("source.rs");
    let backup = dir.join("source.rs");
    let written = dir.join("source.rs.written");
    atomic_write(&backup, b"original with uncommitted edits").unwrap();
    atomic_write(&written, b"injected").unwrap();
    atomic_write(&live, b"user edit or interrupted old write").unwrap();
    assert!(restore_in(&dir, root.path()).is_err());
    assert_eq!(
        std::fs::read(&live).unwrap(),
        b"user edit or interrupted old write"
    );
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        b"original with uncommitted edits"
    );
    atomic_write(&live, b"injected").unwrap();
    restore_in(&dir, root.path()).unwrap();
    assert_eq!(
        std::fs::read(&live).unwrap(),
        b"original with uncommitted edits"
    );
    assert!(!dir.exists());
}

/// The offset just past the first `{` at bracket depth 0 from `anchor`, which must occur once in
/// `source`.
fn body_start(source: &str, anchor: &str) -> Result<usize, String> {
    let mut found = source.match_indices(anchor).map(|(start, _)| start);
    let (Some(start), None) = (found.next(), found.next()) else {
        return Err(format!("{anchor:?} must occur exactly once in the file"));
    };
    let mut depth = 0;
    for (i, c) in source[start..].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' if depth == 0 => return Ok(start + i + 1),
            _ => {}
        }
    }
    Err(format!("no body \"{{\" after {anchor:?}"))
}

/// `code` on one line, after a space, without its `//` comment lines.
fn one_line(code: &[&str]) -> Result<String, String> {
    let mut line = String::new();
    for code in code
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
    {
        if code.contains("//") {
            return Err(format!("a comment after code cannot be joined: {code:?}"));
        }
        line = format!("{line} {code}");
    }
    Ok(line)
}
