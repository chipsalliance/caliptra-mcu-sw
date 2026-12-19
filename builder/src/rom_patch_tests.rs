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

use crate::{CaliptraBuildArgs, PROJECT_ROOT};
use anyhow::{Context, Result};
use std::collections::btree_map::{BTreeMap, Entry};
use std::io::Write;
use std::path::{Path, PathBuf};

const LICENSE: &str = "// Licensed under the Apache-2.0 license";
const INSERT: &str = "// insert: ";
const INSERT_ANCHOR: &str = ", after the body's \"{\" of: ";
const APPEND: &str = "// append: ";
const LEFTOVER: &str = "restoring the ROM source that a killed run left edited";
/// Next to each backup: the source as the harness wrote it.
const WRITTEN: &str = ".written";
const PARTIAL: &str = ".partial";

/// Keep this file open while compiling ROMs. Fixture builds temporarily edit
/// the same sources, and a killed build may have left those edits behind.
pub(crate) fn lock_and_restore() -> Result<std::fs::File> {
    std::fs::create_dir_all(PROJECT_ROOT.join("target"))?;
    let lock = std::fs::File::create(PROJECT_ROOT.join("target/firmware-build.lock"))?;
    lock.lock()?;
    restore().context(LEFTOVER)?;
    Ok(lock)
}

/// Return the same named inputs for a firmware bundle or a standalone run.
/// No caller keeps paths into the build directory after releasing the lock.
pub fn build_rom_patch_test_artifacts(platform: &str) -> Result<Vec<(String, Vec<u8>)>> {
    anyhow::ensure!(
        matches!(platform, "emulator" | "fpga"),
        "unsupported ROM patch test platform: {platform}"
    );
    anyhow::ensure!(
        crate::hardware_revision()?.supports(caliptra_mcu_hw_revision::Capability::RomPatching),
        "ROM patch test artifacts require patch-capable hardware"
    );
    let _lock = lock_and_restore()?;
    let tempdir = tempfile::tempdir_in(PROJECT_ROOT.join("target"))?;
    let output = tempdir.path();
    std::fs::write(output.join("platform.txt"), platform)?;
    for feature in [
        "",
        "test-rom-exception",
        "test-fw-manifest-dot-hitless",
        "test-rom-patch-otp",
    ] {
        let baseline = build_and_keep(
            output,
            platform,
            feature,
            &[],
            &format!("baseline-{feature}"),
        )?;
        let modified = build_and_keep(
            output,
            platform,
            feature,
            &["rom_patch_demo"],
            &format!("demo-{feature}"),
        )?;
        let patch = crate::rom_patch_build(
            &baseline.with_extension("elf"),
            &modified.with_extension("elf"),
        )?;
        save_patch(&output.join(format!("demo-{feature}")), &patch)?;
    }
    let baseline = output.join("baseline-/rom.elf");
    let redirects = rom_with_replacements(output, platform, &["redirects"])?;
    let patch = crate::rom_patch_build(&baseline, &redirects.with_extension("elf"))?;
    save_patch(&output.join("redirects"), &patch)?;

    // Refusal tests consume these reports; their deliberately incompatible
    // builds also belong to the build stage, never to hardware execution.
    for sets in [&["refusals"][..], &["redirects", "ninth_redirect"][..]] {
        let modified = rom_with_replacements(output, platform, sets)?;
        let error = crate::rom_patch_build(&baseline, &modified.with_extension("elf"))
            .err()
            .context("invalid patch fixture was unexpectedly accepted")?;
        std::fs::write(
            output.join(sets.join("_")).join("refusal.txt"),
            format!("{error:#}"),
        )?;
    }
    let error = crate::rom_patch_build(
        &baseline,
        &output.join("baseline-test-rom-exception/rom.elf"),
    )
    .err()
    .context("ROMs with different features were unexpectedly compatible")?;
    std::fs::write(output.join("different-features.txt"), format!("{error:#}"))?;
    let runtime = crate::runtime_build_with_apps(&CaliptraBuildArgs {
        platform: Some(platform),
        features: Some("hw-2-1,release"),
        output_name: Some(format!("runtime-rom-patch-release-{platform}.bin")),
        profile: Some("release"),
        no_default_features: true,
        ..Default::default()
    })?;
    std::fs::copy(&runtime, output.join("runtime-release.bin"))?;
    let mut builder = crate::CaliptraBuilder::new(&CaliptraBuildArgs {
        fpga: platform == "fpga",
        mcu_firmware: Some(runtime),
        ..Default::default()
    });
    let manifest = output.join("runtime-release-manifest.bin");
    builder.get_soc_manifest(Some(
        manifest
            .to_str()
            .context("release manifest path is not UTF-8")?,
    ))?;
    bundle_files(output, platform)
}

fn save_patch(output: &Path, patch: &crate::RomPatch) -> Result<()> {
    std::fs::write(output.join("patch.bin"), &patch.blob)?;
    std::fs::write(output.join("patch.json"), serde_json::to_vec(patch)?)?;
    Ok(())
}

/// Files included under `rom-patch-tests/` in a platform firmware bundle.
fn bundle_files(root: &Path, platform: &str) -> Result<Vec<(String, Vec<u8>)>> {
    fn collect(
        root: &Path,
        dir: &Path,
        platform: &str,
        files: &mut Vec<(String, Vec<u8>)>,
    ) -> Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                collect(root, &path, platform, files)?;
            } else {
                let relative = path.strip_prefix(root)?;
                let ext = path.extension().and_then(|e| e.to_str());
                // Runners never read LLVM IR, and FPGA runners never read ELFs.
                if ext == Some("ll") || (platform == "fpga" && ext == Some("elf")) {
                    continue;
                }
                files.push((
                    format!("rom-patch-tests/{}", relative.display()),
                    std::fs::read(&path)?,
                ));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    collect(root, root, platform, &mut files)?;
    files.push((
        "mcu-test-runtime-test-rom-patch-release.bin".into(),
        std::fs::read(root.join("runtime-release.bin"))?,
    ));
    files.push((
        "mcu-test-soc-manifest-test-rom-patch-release.bin".into(),
        std::fs::read(root.join("runtime-release-manifest.bin"))?,
    ));
    files.sort();
    Ok(files)
}

/// The tests' directory for `name`, under this checkout's `target/`: the backups are of this
/// checkout's source, which a shared `CARGO_TARGET_DIR` would mix up.
fn work_dir(name: &str) -> PathBuf {
    PROJECT_ROOT
        .join("target")
        .join("rom-patch-tests")
        .join(name)
}

/// Builds the ROM with `feature` and `cfgs`, pinned `noinline` as a patch needs, and copies it to
/// `output/name`. Returns the copy of the binary, `rom.bin`.
fn build_and_keep(
    output: &Path,
    platform: &str,
    feature: &str,
    cfgs: &[&str],
    name: &str,
) -> Result<PathBuf> {
    // Match the existing integration-test ROM configuration, including its
    // flash/streaming boot support. Hardware revision is still selected separately.
    let features = if feature.is_empty() {
        "hw-2-1".to_string()
    } else {
        format!("hw-2-1,{feature}")
    };
    let rom = crate::rom_build(&CaliptraBuildArgs {
        platform: Some(platform),
        features: Some(&features),
        rom_cfgs: cfgs
            .iter()
            .map(|cfg| cfg.to_string())
            .chain((platform == "fpga").then(|| "rom_patch_fpga_console".to_string()))
            .collect(),
        rom_patchable: true,
        ..Default::default()
    })?;
    let dir = output.join(name);
    std::fs::create_dir_all(&dir)?;
    for ext in ["bin", "elf", "ll"] {
        let to = dir.join("rom").with_extension(ext);
        std::fs::copy(rom.with_extension(ext), &to)?;
    }
    Ok(dir.join("rom.bin"))
}

/// [`build_and_keep`] without features, with the replacements of `rom_patches/<set>/` for each of
/// `sets` in its source. `--cfg rom_patch_<name>`, where `<name>` joins the sets with `_`, gives
/// the build its own output paths, apart from the baseline's.
fn rom_with_replacements(output: &Path, platform: &str, sets: &[&str]) -> Result<PathBuf> {
    let _restore = Restore;
    let mut sources = BTreeMap::new();
    for set in sets {
        let dir = PROJECT_ROOT.join("tests/integration/rom_patches").join(set);
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()?;
        files.sort();
        for file in files {
            insert(&file, &mut sources).map_err(anyhow::Error::msg)?;
        }
    }
    for (target, source) in &sources {
        write(target, source)?;
    }
    let name = sets.join("_");
    let built = build_and_keep(output, platform, "", &[&format!("rom_patch_{name}")], &name);
    restore().context("restoring ROM source after patch fixture build")?;
    built
}

/// Puts the code of the replacement file `file` where its line 2 says, in `sources`, the edited
/// ROM source files by their paths.
fn insert(file: &Path, sources: &mut BTreeMap<String, String>) -> std::result::Result<(), String> {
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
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
fn body_start(source: &str, anchor: &str) -> std::result::Result<usize, String> {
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
fn one_line(code: &[&str]) -> std::result::Result<String, String> {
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
