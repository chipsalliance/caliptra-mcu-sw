// Licensed under the Apache-2.0 license

//! A module for handling the build step of firmware binaries for the bundler.  This will take as
//! an input the name of the package to build, and the previously generated linker files and utilze
//! the standard rust buld system to generate appropriate binaries.  It will rely on the
//! `.cargo/config.toml` associated with the workspace the package is in to determine any features
//! or compilation flags to include.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{anyhow, bail, Result};
use caliptra_mcu_hw_revision::Capability;
use caliptra_mcu_tbf_header::TbfHeader;

use crate::manifest::RuntimeVariant;
use crate::{
    args::{BuildArgs, Common},
    ld::{BuildDefinition, LinkerScript},
    manifest::{Manifest, Memory},
    utils::objcopy,
};

// The OBJCOPY flags to produce smaller binaries when translating to binary format.
// `.patch_funcs` is linked at its patch SRAM address so the builder can read it from the ELF; it is
// not part of the ROM image.
const ROM_OBJCOPY_FLAGS: &str = "--strip-sections --strip-all --remove-section=.patch_funcs";
const KERNEL_OBJCOPY_FLAGS: &str =
    "--strip-sections --strip-all --remove-section .apps --remove-section .attributes";
const APP_OBJCOPY_FLAGS: &str = "--strip-sections --strip-all";

/// Extra rustc flags for a ROM built for a hardware revision with the `rom-patching` capability.
///
/// `-align-all-functions=2` gives every function compiled from source a 4-byte aligned entry, so
/// the NA4 PMP entry that redirects a patched function covers exactly the function's first
/// instruction word. The precompiled `compiler_builtins` functions (`memcpy`, `memmove`, `memset`,
/// `memcmp`) stay 2-byte aligned, so a patch builder must refuse them as targets.
const ROM_PATCHING_RUSTFLAGS: &str = "-Cllvm-args=-align-all-functions=2";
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

/// A helper struct containing the context required to do a build run.
struct BuildPass<'a> {
    manifest: &'a Manifest,
    build_args: &'a BuildArgs,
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

    /// Execute the build step for a single binary.
    fn build_binary(
        &self,
        app: &LinkerScript,
        features: &Option<String>,
        objcopy_flags: &str,
        binary_output: Option<&Path>,
    ) -> Result<BuiltBinary> {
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
        let revision =
            caliptra_mcu_hw_revision::HardwareRevision::from_env().map_err(anyhow::Error::msg)?;
        cmd.env(caliptra_mcu_hw_revision::ENV, revision.as_str());
        cmd.arg("rustc")
            .arg("--package")
            .arg(&app.name)
            .arg("--target")
            .arg(&self.manifest.platform.tuple)
            .arg("--target-dir")
            .arg(&self.target_dir)
            .arg("--profile")
            .arg(&self.profile);

        if self.build_args.no_default_features {
            cmd.arg("--no-default-features");
        }

        if let Some(f) = features {
            cmd.arg("--features").arg(f);
        }

        let is_rom = self
            .manifest
            .rom
            .as_ref()
            .is_some_and(|rom| rom.name == app.name);
        if is_rom && revision.supports(Capability::RomPatching) {
            let (var, value) = merged_rustflags(
                &self.manifest.platform.tuple,
                ROM_PATCHING_RUSTFLAGS,
                |name| std::env::var(name).ok(),
            );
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

        // Finally use objcopy to produce a binary from the output elf.
        let elf = self.binary_dir.join(&app.name);
        let binary = binary_output.map_or_else(|| elf.with_extension("bin"), Path::to_path_buf);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUPLE: &str = "riscv32imc-unknown-none-elf";
    const FLAGS: &str = ROM_PATCHING_RUSTFLAGS;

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
            ("CARGO_ENCODED_RUSTFLAGS".into(), FLAGS.into())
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
                format!("-Cbar\x1f-Cbaz\x1f{FLAGS}")
            )
        );
    }
}
