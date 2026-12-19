// Licensed under the Apache-2.0 license

//! A collection of functionalities which intend to provide simple support for bundling a
//! caliptra subsystem into a collection of distribution binaries.
//!
//! As a general principle the firmware-bundler is responsible for 2 binaries.
//!     1. ROM - A binary to be burnt into the chip as the first executable code
//!     2. Runtime - A binary to be loaded by the ROM, which contains the functionality of the
//!                  device.
//!
//! For both of these applications the firmware-bundler is responsible for generating appropriate
//! linker scripts and utilizing them during the compilation process.  This allows the compiled
//! binaries to be easily used on systems without virtual addressing, and respecting the
//! configuration which tock expects.
//!
//! For the runtime application, the firmware-bundler will be responsible for concatenating the
//! compiled binaries into a single `.bin` file which can be loaded into ITCM memory space.
//!
//! This package is designed to be easily integrated into the xtask infrastructure within a vendor's
//! repository.  This will provide a number of benefits including simpler integration with `cargo b`
//! commands.  However, a binary application will also be made available if the vendor wishes to
//! only include the distribution composition support, without the build system integration.

pub mod args;
pub mod build;
pub mod bundle;
pub mod ld;
pub mod manifest;
pub mod rom_patching;
pub mod size;
pub mod tbf;
pub mod utils;

use anyhow::{bail, Result};
use args::{BuildArgs, Common, LdArgs};
use caliptra_mcu_image_header::McuImageHeader;
use ld::BuildDefinition;
use manifest::{AllocationRequest, Manifest};

use crate::args::Commands;

/// This alignment is derived from Tocks' requirements within the linker script for the alignment of
/// code and data blocks within a Tock executable.
pub const TOCK_ALIGNMENT: u64 = 4096;

pub fn execute(cmd: Commands) -> Result<()> {
    match cmd {
        Commands::Build {
            common,
            ld,
            build,
            target,
        } => {
            let mut manifest = common.manifest()?;

            // The ROM's layout depends only on the platform's ROM and DCCM regions, so building
            // just the ROM doesn't need the runtime and apps compiled for a sizing pass.
            let rom_only = target
                .as_deref()
                .is_some_and(|t| manifest.rom.as_ref().is_some_and(|rom| rom.name == t));
            if rom_only {
                if manifest.platform.dynamic_sizing() {
                    size_rom(&mut manifest);
                }
                let rom = ld::generate_rom(&manifest, &common, &ld)?;
                return build::build_rom(&manifest, &rom, &common, &build);
            }

            let (manifest, build_definition) = ld_step(manifest, &common, &ld, &build)?;

            match target {
                Some(t) => {
                    build::build_single_target(&manifest, &build_definition, &common, &build, &t)
                }
                None => build::build(&manifest, &build_definition, &common, &build).map(|_| ()),
            }
        }
        Commands::Bundle {
            common,
            ld,
            build,
            bundle,
        } => {
            let (manifest, build_definition) = ld_step(common.manifest()?, &common, &ld, &build)?;
            let build_output = build::build(&manifest, &build_definition, &common, &build)?;
            bundle::bundle(&manifest, &build_output, &common, &bundle)?;
            Ok(())
        }
    }
}

/// A utility function to run the logic for a build step.
fn ld_step(
    mut manifest: Manifest,
    common: &Common,
    ld: &LdArgs,
    build: &BuildArgs,
) -> Result<(Manifest, BuildDefinition)> {
    if common.svn.is_some() {
        manifest.reserve_itcm(size_of::<McuImageHeader>().try_into()?)?;
    }

    if manifest.platform.dynamic_sizing() {
        dynamically_size(&mut manifest, common, ld, build)?;
    }

    let build_definition = ld::generate(&manifest, common, ld)?;
    Ok((manifest, build_definition))
}

/// Give the ROM the platform's entire ROM and DCCM regions.
fn size_rom(manifest: &mut Manifest) {
    if let (Some(rom), Some(dccm)) = (manifest.rom.as_mut(), &manifest.platform.dccm) {
        rom.exec_mem = Some(AllocationRequest {
            size: manifest.platform.rom.size,
            alignment: None,
        });

        rom.data_mem = Some(AllocationRequest {
            size: dccm.size,
            alignment: None,
        });
    }
}

/// Execute a dynamic sizing pass.  This will build each runtime application with a maximal linker
/// script, and then determine the size of each applications instruction and data memory.  It will
/// then update the manifest file to match the minimal size of each applications memory requirement
/// with alignment to the Tock required 4Kb.
fn dynamically_size(
    manifest: &mut Manifest,
    common: &Common,
    ld: &LdArgs,
    build: &BuildArgs,
) -> Result<()> {
    // Generate the maximal linker file, build with it, and then get the size out of the resulting
    // binary.
    //
    // Note: We cannot just build without a linker script, since the application assumes some of
    // the symbols stated in the linker exist, and won't compile without them.
    let maximal_build_definition = ld::generate_maximal_link_scripts(manifest, common, ld)?;
    let maximal_output = build::build(manifest, &maximal_build_definition, common, build)?;
    let sizes = size::sizes(&maximal_output)?;

    size_rom(manifest);

    let is_bare_metal = manifest.runtime.is_bare_metal();
    let runtime_binary = manifest.runtime.inner_mut();
    let runtime_size = sizes.runtime.inner();

    if is_bare_metal {
        runtime_binary.exec_mem = Some(AllocationRequest {
            size: runtime_size.instructions,
            alignment: None,
        });
        runtime_binary.data_mem = Some(AllocationRequest {
            size: runtime_size.data,
            alignment: None,
        });
    } else {
        runtime_binary.exec_mem = Some(AllocationRequest {
            size: runtime_size.instructions.next_multiple_of(TOCK_ALIGNMENT),
            alignment: None,
        });
        runtime_binary.data_mem = Some(AllocationRequest {
            size: runtime_size.data.next_multiple_of(TOCK_ALIGNMENT),
            alignment: None,
        });
    }

    // Update the requirements for each application.
    manifest
        .apps
        .iter_mut()
        .zip(sizes.apps)
        .zip(maximal_build_definition.apps)
        .try_for_each(|((manifest_app, size_app), built_app)| {
            let grant_space = manifest_app.grant_space();
            let manifest_binary = &mut manifest_app.binary;

            // As a sanity test ensure we are talking about the same binary.  Each round iterates
            // through the apps in the same order, so this should always succeed.
            if manifest_binary.name != size_app.name {
                bail!(
                    "Manifest and size application are not aligned ({}, {})",
                    manifest_binary.name,
                    size_app.name
                );
            }

            let header_len = built_app.header.generate()?.get_ref().len();
            manifest_binary.exec_mem = Some(AllocationRequest {
                // Account for the header length, which is placed within the flash block, but not
                // accounted for by the instruction count.
                size: (size_app.instructions + (header_len as u64))
                    .next_multiple_of(TOCK_ALIGNMENT),
                alignment: None,
            });

            manifest_binary.data_mem = Some(AllocationRequest {
                size: (size_app.data + grant_space).next_multiple_of(TOCK_ALIGNMENT),
                alignment: None,
            });

            Ok(())
        })?;

    Ok(())
}
