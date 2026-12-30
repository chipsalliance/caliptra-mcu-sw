// Licensed under the Apache-2.0 license

//! A module for handling the build step of firmware binaries for the bundler.  This will take as
//! an input the name of the package to build, and the previously generated linker files and utilze
//! the standard rust buld system to generate appropriate binaries.  It will rely on the
//! `.cargo/config.toml` associated with the workspace the package is in to determine any features
//! or compilation flags to include.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{anyhow, bail, Context, Result};
use caliptra_mcu_hw_revision::HardwareRevision;
use caliptra_mcu_tbf_header::TbfHeader;

use crate::manifest::RuntimeVariant;
use crate::{
    args::{BuildArgs, Common},
    ld::{BuildDefinition, LinkerScript},
    manifest::{Manifest, Memory},
    rom_patching::{self, elf::RomElf},
    utils::{find_workspace_directory, objcopy},
};

// The OBJCOPY flags to produce smaller binaries when translating to binary format.
// `.patch_funcs` is linked at its patch SRAM address so the builder can read it from the ELF; it is
// not part of the ROM image.
const ROM_OBJCOPY_FLAGS: &str = "--strip-sections --strip-all --remove-section=.patch_funcs";
const KERNEL_OBJCOPY_FLAGS: &str =
    "--strip-sections --strip-all --remove-section .apps --remove-section .attributes";
const APP_OBJCOPY_FLAGS: &str = "--strip-sections --strip-all";
const RUNTIME_OBJCOPY_FLAGS: &str = "--strip-sections --strip-all";

fn user_app_defmt_log_level(features: &Option<String>) -> Option<&'static str> {
    let features = features.as_deref()?;
    let has_feature = |name: &str| features.split(',').any(|feature| feature == name);

    if has_feature("test-defmt-logging-mailbox") || has_feature("test-defmt-logging-vdm") {
        Some("trace")
    } else if has_feature("release")
        || has_feature("userspace-log")
        || has_feature("test-defmt-logging-release")
    {
        Some("info")
    } else {
        None
    }
}

/// Returns the environment variable and value that add `flags` to the rustflags for `tuple`.
///
/// Cargo takes rustflags from the first source that is set: `CARGO_ENCODED_RUSTFLAGS`, then
/// `RUSTFLAGS`, then `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`. A variable counts as set even when it is
/// empty, and Cargo then ignores the later ones, so the flags are appended to the
/// highest-precedence variable that is set. `env` looks up an environment variable.
fn merged_rustflags(
    tuple: &str,
    flags: &str,
    env: impl Fn(&str) -> Option<String>,
) -> (String, String) {
    // Appends `extra` to `existing`, with no separator when `existing` is empty.
    let append = |existing: String, sep: &str, extra: &str| {
        if existing.is_empty() {
            extra.to_string()
        } else {
            format!("{existing}{sep}{extra}")
        }
    };
    if let Some(existing) = env("CARGO_ENCODED_RUSTFLAGS") {
        // Encoded flags are separated by 0x1f, so each flag in `flags` is one entry.
        let extra = flags.split_whitespace().collect::<Vec<_>>().join("\x1f");
        return (
            "CARGO_ENCODED_RUSTFLAGS".to_string(),
            append(existing, "\x1f", &extra),
        );
    }
    if let Some(existing) = env("RUSTFLAGS") {
        return ("RUSTFLAGS".to_string(), append(existing, " ", flags));
    }
    let var = format!(
        "CARGO_TARGET_{}_RUSTFLAGS",
        tuple.to_uppercase().replace(['-', '.'], "_")
    );
    let value = append(env(&var).unwrap_or_default(), " ", flags);
    (var, value)
}

/// A pairing of application name to the linker script it should be built with.
#[derive(Debug, Clone)]
pub struct BuiltBinary {
    pub name: String,
    pub elf: PathBuf,
    pub binary: PathBuf,
}

/// A built TockOS application.
#[derive(Debug, Clone)]
pub struct BuiltApp {
    pub binary: BuiltBinary,
    pub header: TbfHeader,
    pub instruction_block: Memory,
}

/// The build definition for a collection of applications.  The ROM and Runtime are both fully
/// specified with their linker files.  This is the output of the generation step.
#[derive(Debug, Clone)]
pub struct BuildOutput {
    pub rom: Option<BuiltBinary>,
    pub runtime: RuntimeVariant<(BuiltBinary, Memory)>,
    pub apps: Vec<BuiltApp>,
}

/// Execute the `rustc` compiler against the specified packages with the associated linker files.
/// If successful the elf files and binaries will exist in the `<workspace>/target/<tuple>/release`
/// directory on the hard drive.  The BuildOutput will include the package name, along with the
/// path to the binary to eventually be bundled.
///
/// This could fail if the package is unable to be compiled for any reason, including exceeding
/// the memory restrictions placed on the binary by the generated ld file.  It could also fail if
/// a hard drive operation errors.
pub fn build(
    manifest: &Manifest,
    build_definition: &BuildDefinition,
    common: &Common,
    build: &BuildArgs,
) -> Result<BuildOutput> {
    BuildPass::new(manifest, common, build)?.run(build_definition)
}

/// Execute the `rustc` compiler against the ROM with the given linker script.  If successful the
/// elf file and binary will exist in the `<workspace>/target/<tuple>/release` directory on the hard
/// drive.
///
/// This could fail if the ROM is unable to compile for any reason, including exceeding the memory
/// restrictions placed on the binary by the generated ld file.  It could also fail if a hard drive
/// operation errors.
pub fn build_rom(
    manifest: &Manifest,
    rom: &LinkerScript,
    common: &Common,
    build: &BuildArgs,
) -> Result<()> {
    BuildPass::new(manifest, common, build)?
        .build_binary(
            rom,
            &build.rom_features,
            ROM_OBJCOPY_FLAGS,
            build.binary_output.as_deref(),
        )
        .map(|_| ())
}

/// Execute the `rustc` compiler against the specified target package within the manifest.  If
/// successful the elf file and binary will exist in the `<workspace>/target/<tuple>/release`
/// directory on the hard drive.
///
/// This could fail if the package is unable to compile for any reason, including exceeding the
/// memory restrictions placed on the binary by the generated ld file.  It could also fail if a hard
/// drive operation errors.  An error will also occur if the target is not defined in the manifest
/// file.
pub fn build_single_target(
    manifest: &Manifest,
    build_definition: &BuildDefinition,
    common: &Common,
    build: &BuildArgs,
    target: &str,
) -> Result<()> {
    // Put together a list of all the packages specified by this manifest, along with their objcopy
    // flags.
    let mut binaries = build_definition
        .apps
        .iter()
        .map(|a| (a.linker.clone(), &build.runtime_features, APP_OBJCOPY_FLAGS))
        .collect::<Vec<_>>();

    let runtime_linker = &build_definition.runtime.inner().0;
    let runtime_objcopy_flags = if build_definition.runtime.is_bare_metal() {
        RUNTIME_OBJCOPY_FLAGS
    } else {
        KERNEL_OBJCOPY_FLAGS
    };
    binaries.push((
        runtime_linker.clone(),
        &build.runtime_features,
        runtime_objcopy_flags,
    ));

    if let Some(rom) = &build_definition.rom {
        binaries.push((rom.clone(), &build.rom_features, ROM_OBJCOPY_FLAGS));
    }

    // Find the package to build, if none of the binaries matches the specified target error out.
    let (target_to_build, features, objcopy_flags) = binaries
        .into_iter()
        .find(|(b, _, _)| b.name == target)
        .ok_or_else(|| anyhow!("Binary target {target} not found in manifest file."))?;

    let pass = BuildPass::new(manifest, common, build)?;
    pass.build_binary(
        &target_to_build,
        features,
        objcopy_flags,
        build.binary_output.as_deref(),
    )
    .map(|_| ())
}

/// Removes the file `path` if it exists.
fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Copies the post-LTO LLVM IR of the ROM `elf` to `dest`. Rustc writes it next to the ROM's
/// executable in `deps`, as `<crate_name>-<hash>.ll`; the executable with the bytes of `elf`, which
/// cargo copied out of `deps`, gives the hash.
fn save_rom_ir(elf: &Path, crate_name: &str, dest: &Path) -> Result<()> {
    let deps = elf.with_file_name("deps");
    let bytes = std::fs::read(elf)?;
    let prefix = format!("{crate_name}-");
    for entry in std::fs::read_dir(&deps)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if name.starts_with(&prefix)
            && path.extension().is_none()
            && std::fs::metadata(&path)?.len() == bytes.len() as u64
            && std::fs::read(&path)? == bytes
        {
            let ir = path.with_extension("ll");
            std::fs::copy(&ir, dest)
                .with_context(|| format!("copying the ROM's LLVM IR {}", ir.display()))?;
            return Ok(());
        }
    }
    bail!(
        "no executable in {} is the ROM {}, so its LLVM IR is unknown",
        deps.display(),
        elf.display()
    )
}

/// Warns about the workspace functions `unpinned` of the pinned ROM `elf`, and writes them to
/// `list`.
fn report_unpinned(elf: &Path, unpinned: &[String], list: &Path) -> Result<()> {
    if unpinned.is_empty() {
        return Ok(());
    }
    eprintln!(
        "warning: ROM patching: ROM {} has {} workspace functions that are not pinned noinline, \
         listed in {}:\n  {}",
        elf.display(),
        unpinned.len(),
        list.display(),
        unpinned.join("\n  ")
    );
    std::fs::write(list, format!("{}\n", unpinned.join("\n")))?;
    Ok(())
}

/// rustc wrapper for the ROM: it drops Cargo's `-C metadata`, so the ROM layout depends on its code
/// only (as caliptra-sw does for its firmware).
const NO_META_RUSTC_WRAPPER: &str = "no_meta_rustc_wrapper.sh";

/// Passes the caller's RUSTC_WRAPPER on to the ROM's rustc wrapper, which runs rustc through it.
const INNER_RUSTC_WRAPPER_ENV: &str = "NO_META_INNER_RUSTC_WRAPPER";

/// The ROM's target directory, under the target directory.
const ROM_TARGET_SUBDIR: &str = "rom";

/// A helper struct containing the context required to do a build run.
struct BuildPass<'a> {
    manifest: &'a Manifest,
    build_args: &'a BuildArgs,
    workspace_dir: Option<PathBuf>,
    binary_dir: PathBuf,
    target_dir: PathBuf,
    profile: String,
    objcopy: PathBuf,
}

impl<'a> BuildPass<'a> {
    /// Create a new `BuildPass`.
    fn new(manifest: &'a Manifest, common: &Common, build_args: &'a BuildArgs) -> Result<Self> {
        // Determine the release directory which elf files will be placed by `rustc` and where we
        // wish to place binaries.
        let binary_dir = common.release_dir()?;
        let target_dir = common.target_dir()?;
        let profile = common.profile().to_string();

        let objcopy = match &build_args.objcopy {
            Some(o) => o.clone(),
            None => objcopy()?,
        };

        Ok(Self {
            manifest,
            build_args,
            workspace_dir: common.workspace_dir.clone(),
            binary_dir,
            target_dir,
            profile,
            objcopy,
        })
    }

    /// Execute a BuildPass run.  This will include both building the elf with the specified linker
    /// file via `rustc` and then using `objcopy` to produce a binary file from that elf.
    fn run(&self, build_definition: &BuildDefinition) -> Result<BuildOutput> {
        let rom = match &build_definition.rom {
            Some(r) if !self.build_args.skip_rom => Some(self.build_binary(
                r,
                &self.build_args.rom_features,
                ROM_OBJCOPY_FLAGS,
                None,
            )?),
            _ => None,
        };

        let runtime_objcopy_flags = if build_definition.runtime.is_bare_metal() {
            RUNTIME_OBJCOPY_FLAGS
        } else {
            KERNEL_OBJCOPY_FLAGS
        };

        let runtime: RuntimeVariant<Result<(BuiltBinary, Memory)>> = build_definition
            .runtime
            .clone()
            .map(|(linker, instructions)| {
                Ok((
                    self.build_binary(
                        &linker,
                        &self.build_args.runtime_features,
                        runtime_objcopy_flags,
                        None,
                    )?,
                    instructions,
                ))
            });

        // Convert RuntimeVariant<Result<...>> to Result<RuntimeVariant<...>>
        let runtime = match runtime {
            RuntimeVariant::Kernel(r) => RuntimeVariant::Kernel(r?),
            RuntimeVariant::BareMetal(r) => RuntimeVariant::BareMetal(r?),
        };

        let apps = build_definition
            .apps
            .iter()
            .map(|a| {
                Ok(BuiltApp {
                    binary: self.build_binary(
                        &a.linker,
                        &self.build_args.runtime_features,
                        APP_OBJCOPY_FLAGS,
                        None,
                    )?,
                    header: a.header.clone(),
                    instruction_block: a.instruction_block.clone(),
                })
            })
            .collect::<Result<_>>()?;

        Ok(BuildOutput { rom, runtime, apps })
    }

    /// Returns true if `app` is the manifest's ROM.
    fn is_rom(&self, app: &LinkerScript) -> bool {
        self.manifest
            .rom
            .as_ref()
            .is_some_and(|rom| rom.name == app.name)
    }

    /// Returns the ROM's rustc wrapper from the workspace being built, so that a prebuilt bundler
    /// works in another checkout, or else from this crate's sources.
    fn no_meta_rustc_wrapper(&self) -> PathBuf {
        let workspace = self
            .workspace_dir
            .clone()
            .or_else(|| find_workspace_directory().ok());
        workspace
            .map(|dir| dir.join("firmware-bundler").join(NO_META_RUSTC_WRAPPER))
            .filter(|path| path.is_file())
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(NO_META_RUSTC_WRAPPER))
    }

    /// Execute the build step for a single binary.
    ///
    /// A ROM built for ROM patching ([`rom_patching::enabled`]) gets the ROM patching flags, and
    /// its ELF must pass the post-link checks before objcopy. A pinned one
    /// ([`rom_patching::pinned`]) is built twice: [`Self::rom_pins`] gives the pins.
    fn build_binary(
        &self,
        app: &LinkerScript,
        features: &Option<String>,
        objcopy_flags: &str,
        binary_output: Option<&Path>,
    ) -> Result<BuiltBinary> {
        let revision = HardwareRevision::from_env().map_err(anyhow::Error::msg)?;
        let is_rom = self.is_rom(app);
        let patching = is_rom && rom_patching::enabled(revision, &self.manifest.platform);
        let elf = self.binary_dir.join(&app.name);
        let binary = binary_output.map_or_else(|| elf.with_extension("bin"), Path::to_path_buf);

        if is_rom && self.build_args.rom_patchable && !patching {
            bail!(
                "--rom-patchable: ROM {} is not built for ROM patching",
                app.name
            );
        }
        let mut rustflags = if is_rom {
            rom_patching::rom_rustflags(&self.build_args.rom_cfg, patching)
        } else {
            String::new()
        };
        let pins = if patching
            && rom_patching::pinned(features.as_deref(), self.build_args.rom_patchable)
        {
            let pins = self.rom_pins(app, features, revision)?;
            rustflags = format!(
                "{rustflags} {} {}",
                rom_patching::ROM_IR_RUSTFLAGS,
                rom_patching::noinline_flags(&pins)
            );
            Some(pins)
        } else {
            None
        };
        // The pin list, the unpinned list and the LLVM IR sit next to a pinned ROM's binary only,
        // written once it passed the checks.
        let pin_list = binary.with_extension("noinline.txt");
        let unpinned_list = binary.with_extension("unpinned.txt");
        let ir = binary.with_extension("ll");
        if is_rom {
            remove_if_exists(&pin_list)?;
            remove_if_exists(&unpinned_list)?;
            remove_if_exists(&ir)?;
        }
        // Cargo does not track RUSTC_WRAPPER, so the ROM's crates (no -C metadata) get their own
        // target directory and are never reused by the other binaries, nor theirs by the ROM.
        let target_dir = if is_rom {
            self.target_dir.join(ROM_TARGET_SUBDIR)
        } else {
            self.target_dir.clone()
        };
        let built = target_dir
            .join(&self.manifest.platform.tuple)
            .join(&self.profile)
            .join(&app.name);
        self.cargo_rustc(app, features, revision, &rustflags, &target_dir)?;
        if built != elf {
            std::fs::create_dir_all(&self.binary_dir)?;
            std::fs::copy(&built, &elf)?;
        }

        if patching {
            let rom = RomElf::read(&elf)?;
            rom_patching::checks::check(&rom)
                .with_context(|| format!("ROM {} is not fit for ROM patching", elf.display()))?;
            println!("ROM patching: post-link checks passed");
            if let Some(pins) = &pins {
                if let Some(dir) = pin_list.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                save_rom_ir(&built, &app.name.replace('-', "_"), &ir)?;
                let unpinned = rom_patching::unpinned_functions(&rom, pins);
                report_unpinned(&elf, &unpinned, &unpinned_list)?;
                let list: String = pins.iter().map(|pin| format!("{pin}\n")).collect();
                std::fs::write(&pin_list, list)?;
                println!("ROM patching: pin list in {}", pin_list.display());
            }
        }

        // Finally use objcopy to produce a binary from the output elf.
        let mut objcopy_cmd = Command::new(&self.objcopy);
        objcopy_cmd
            .arg("--output-target=binary")
            .args(objcopy_flags.split(' '))
            .arg(&elf)
            .arg(&binary);

        if let Err(e) = objcopy_cmd.status() {
            bail!("objcopy cmd {objcopy_cmd:?} failed with {e:?}");
        }

        Ok(BuiltBinary {
            name: app.name.clone(),
            elf,
            binary,
        })
    }

    /// Pass 1 of a pinned ROM (see [`crate::rom_patching`]): builds `app` with almost no inlining,
    /// in its own target directory, and returns the functions to pin from its DWARF. It leaves out
    /// the `--rom-cfg` options, so a ROM with patch copies gets the pins of the ROM without.
    fn rom_pins(
        &self,
        app: &LinkerScript,
        features: &Option<String>,
        revision: HardwareRevision,
    ) -> Result<BTreeSet<String>> {
        let pass1_dir = self.target_dir.join(rom_patching::PASS1_TARGET_SUBDIR);
        let pass1_flags = format!(
            "{} {}",
            rom_patching::rom_rustflags(&[], true),
            rom_patching::PASS1_RUSTFLAGS
        );
        let start = std::time::Instant::now();
        self.cargo_rustc(app, features, revision, pass1_flags.trim(), &pass1_dir)?;
        let pass1_elf = pass1_dir
            .join(&self.manifest.platform.tuple)
            .join(&self.profile)
            .join(&app.name);
        let pins = rom_patching::noinline_functions(&RomElf::read(&pass1_elf)?)
            .with_context(|| format!("ROM {}", pass1_elf.display()))?;
        println!(
            "ROM patching: first build in {:.0?}; rebuilding with {} functions pinned noinline",
            start.elapsed(),
            pins.len()
        );
        Ok(pins)
    }

    /// Run `cargo rustc` for a single binary in `target_dir`, with `rustflags` added to the
    /// rustflags if it is not empty.
    fn cargo_rustc(
        &self,
        app: &LinkerScript,
        features: &Option<String>,
        revision: HardwareRevision,
        rustflags: &str,
        target_dir: &Path,
    ) -> Result<()> {
        // Setup the linker args based on the associated path provided by the linker generation
        // phase.
        let linker_args = format!(
            "-C link-arg=-T{} -C link-arg=-L{}",
            &app.linker_script.display(),
            app.linker_script
                .parent()
                .ok_or_else(|| anyhow!("Invalid linker script {}", app.linker_script.display()))?
                .display()
        );

        // Instantiate the rustc command
        let mut cmd = Command::new("cargo");
        cmd.env(caliptra_mcu_hw_revision::ENV, revision.as_str());
        if self.is_rom(app) {
            // A wrapper the caller already uses (sccache in CI) still runs, behind this one.
            if let Some(inner) = std::env::var_os("RUSTC_WRAPPER").filter(|w| !w.is_empty()) {
                cmd.env(INNER_RUSTC_WRAPPER_ENV, inner);
            }
            cmd.env("RUSTC_WRAPPER", self.no_meta_rustc_wrapper());
        }
        cmd.arg("rustc")
            .arg("--package")
            .arg(&app.name)
            .arg("--target")
            .arg(&self.manifest.platform.tuple)
            .arg("--target-dir")
            .arg(target_dir)
            .arg("--profile")
            .arg(&self.profile);

        if let Some(workspace) = &self.workspace_dir {
            cmd.arg("--manifest-path").arg(workspace.join("Cargo.toml"));
        }

        if self.build_args.no_default_features {
            cmd.arg("--no-default-features");
        }

        if let Some(f) = features {
            cmd.arg("--features").arg(f);
        }

        if !rustflags.is_empty() {
            let (var, value) = merged_rustflags(&self.manifest.platform.tuple, rustflags, |name| {
                std::env::var(name).ok()
            });
            rom_patching::check_rustflags_len(&var, &value)?;
            cmd.env(var, value);
        }

        if app.name == "user-app" {
            if let Some(level) = user_app_defmt_log_level(features) {
                cmd.env("DEFMT_LOG", level);
            }
            if let Some(fingerprint) = &self.build_args.user_app_config_fingerprint {
                cmd.env("MCU_USER_APP_CONFIG_FINGERPRINT", fingerprint);
            }
        }

        cmd.arg("--").args(linker_args.split(' '));

        if !cmd.status()?.success() {
            bail!("cargo failed to build binary (cmd: {cmd:?})");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUPLE: &str = "riscv32imc-unknown-none-elf";
    const FLAGS: &str = rom_patching::ROM_PATCHING_RUSTFLAGS;

    /// `flags` as `CARGO_ENCODED_RUSTFLAGS` entries.
    fn encoded(flags: &str) -> String {
        flags.split_whitespace().collect::<Vec<_>>().join("\x1f")
    }

    fn merge(vars: &[(&str, &str)]) -> (String, String) {
        merged_rustflags(TUPLE, FLAGS, |name| {
            vars.iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        })
    }

    #[test]
    fn rustflags_target_variable_when_nothing_else_is_set() {
        assert_eq!(
            merge(&[]),
            (
                "CARGO_TARGET_RISCV32IMC_UNKNOWN_NONE_ELF_RUSTFLAGS".into(),
                FLAGS.into()
            )
        );
        assert_eq!(
            merge(&[(
                "CARGO_TARGET_RISCV32IMC_UNKNOWN_NONE_ELF_RUSTFLAGS",
                "-Cfoo"
            )])
            .1,
            format!("-Cfoo {FLAGS}")
        );
    }

    #[test]
    fn rustflags_variable_wins_over_target_variable() {
        let vars = [
            ("RUSTFLAGS", "-Cbar"),
            (
                "CARGO_TARGET_RISCV32IMC_UNKNOWN_NONE_ELF_RUSTFLAGS",
                "-Cfoo",
            ),
        ];
        assert_eq!(merge(&vars), ("RUSTFLAGS".into(), format!("-Cbar {FLAGS}")));
        // Cargo uses an empty `RUSTFLAGS` too, so the flags must go there.
        assert_eq!(
            merge(&[("RUSTFLAGS", "")]),
            ("RUSTFLAGS".into(), FLAGS.into())
        );
        assert_eq!(
            merge(&[("CARGO_ENCODED_RUSTFLAGS", "")]),
            ("CARGO_ENCODED_RUSTFLAGS".into(), encoded(FLAGS))
        );
    }

    #[test]
    fn encoded_rustflags_win_and_use_unit_separator() {
        let vars = [
            ("CARGO_ENCODED_RUSTFLAGS", "-Cbar\x1f-Cbaz"),
            ("RUSTFLAGS", "-Cfoo"),
        ];
        assert_eq!(
            merge(&vars),
            (
                "CARGO_ENCODED_RUSTFLAGS".into(),
                format!("-Cbar\x1f-Cbaz\x1f{}", encoded(FLAGS))
            )
        );
    }

    #[test]
    fn saves_the_ir_of_the_rom_executable() {
        let dir = tempfile::tempdir().unwrap();
        let deps = dir.path().join("deps");
        std::fs::create_dir(&deps).unwrap();
        let elf = dir.path().join("rom-x");
        std::fs::write(&elf, "rom").unwrap();
        // An older build of the same crate, and the build that made `elf`.
        for (hash, bytes) in [("1111", "old"), ("2222", "rom")] {
            std::fs::write(deps.join(format!("rom_x-{hash}")), bytes).unwrap();
            std::fs::write(deps.join(format!("rom_x-{hash}.ll")), hash).unwrap();
        }
        let dest = dir.path().join("rom.ll");
        save_rom_ir(&elf, "rom_x", &dest).unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "2222");
        std::fs::write(&elf, "new").unwrap();
        assert!(save_rom_ir(&elf, "rom_x", &dest).is_err());
    }
}
