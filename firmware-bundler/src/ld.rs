// Licensed under the Apache-2.0 license

//! A module for handling the generation of linker scripts for a set of applications based on a
//! manifest file.  This includes allocating memory from the RAM, ITCM, and ROM spaces to be
//! associated with individual applications.

use std::{
    collections::{hash_map::DefaultHasher, HashMap},
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
};

use anyhow::{anyhow, Context, Result};
use caliptra_mcu_hw_revision::HardwareRevision;
use caliptra_mcu_tbf_header::TbfHeader;

use crate::{
    args::{Common, LdArgs},
    manifest::{Binary, Manifest, Memory, RuntimeMemory, RuntimeVariant},
    rom_patching,
    tbf::create_tbf_header,
    TOCK_ALIGNMENT,
};

// To keep the ld file generation simple, a layout is defined for each type of application, and then
// when a build runs it is configured by the individual Memory offsets and sizes for a specific
// platform and budget.  These constants define where the layout files exist within the
// linker-script directory as well as the default contents for those files.
//
// Vendors can choose to override the default layouts via cli arguments if they so choose.
const BASE_ROM_LD_PREFIX: &str = "bundler-rom-layout";
const BASE_KERNEL_LD_PREFIX: &str = "bundler-kernel-layout";
const BASE_APP_LD_PREFIX: &str = "bundler-app-layout";
const BASE_BARE_METAL_LD_PREFIX: &str = "bundler-bare-metal-layout";
const BASE_ROM_LD_CONTENTS: &str = include_str!("../data/default-rom-layout.ld");
const BASE_KERNEL_LD_CONTENTS: &str = include_str!("../data/default-kernel-layout.ld");
const BASE_APP_LD_CONTENTS: &str = include_str!("../data/default-app-layout.ld");
const BASE_BARE_METAL_LD_CONTENTS: &str = include_str!("../data/default-bare-metal-layout.ld");

/// A pairing of application name to the linker script it should be built with.
#[derive(Debug, Clone)]
pub struct LinkerScript {
    pub name: String,
    pub linker_script: PathBuf,
}

/// A TockOS application.
#[derive(Debug, Clone)]
pub struct App {
    pub linker: LinkerScript,
    pub header: TbfHeader,
    pub instruction_block: Memory,
}

/// The build definition for a collection of applications.  The ROM and Runtime are both fully
/// specified with their linker files.  This is the output of the generation step.
#[derive(Debug, Clone)]
pub struct BuildDefinition {
    pub rom: Option<LinkerScript>,
    pub runtime: RuntimeVariant<(LinkerScript, Memory)>,
    pub apps: Vec<App>,
}

/// Generate the collection of linker files required to build the set of applications specified in
/// the manifest.  If successful the linker files will exist in disk space, and the build definition
/// will contain the application names paired with the linker script which they should be built
/// with.
///
/// This could fail for a number of reasons, most likely for an incorrectly configured manifest
/// including the case where the manifest describes an application profile which cannot fit on
/// the Platform.  This could also fail if unable to write the linker files to the hard drive.
pub fn generate(manifest: &Manifest, common: &Common, ld: &LdArgs) -> Result<BuildDefinition> {
    LdGeneration::new(manifest, common, ld)?.run()
}

/// Generate a collection of linker files where every application is given the entirety of the
/// device's memory for both instructions and data.  While the resulting applications cannot be
/// deployed to the device (as their memory overlaps), it can be used to determine the size of
/// each binary as part of a two-pass build process.
///
/// Since the ROM application always has complete access to its memory hierarchy, skip generating an
/// ld file for it, since it would not be interesting for a sizing pass.
///
/// This could fail if an application exceeds the memory bounds of the entire device, or a hard
/// drive operation fails.
pub fn generate_maximal_link_scripts(
    manifest: &Manifest,
    common: &Common,
    ld: &LdArgs,
) -> Result<BuildDefinition> {
    LdGeneration::new(manifest, common, ld)?.maximal()
}

/// Generate only the ROM linker script.  The ROM's memory doesn't overlap with the runtime or apps,
/// so this doesn't require them to be sized first.
///
/// This fails if the manifest does not specify a ROM, or a hard drive operation fails.
pub fn generate_rom(manifest: &Manifest, common: &Common, ld: &LdArgs) -> Result<LinkerScript> {
    LdGeneration::new(manifest, common, ld)?
        .rom()?
        .ok_or_else(|| anyhow!("Manifest does not specify a ROM"))
}

fn split_sram_for_sizing(mut memory: Memory) -> Result<(Memory, Memory)> {
    // Initialized data is also stored in the instruction image, so reserve
    // 10/16 of SRAM for instructions while retaining 6/16 for runtime data.
    let split = (memory.offset + memory.size / 2 + memory.size / 8)
        .next_multiple_of(TOCK_ALIGNMENT)
        - memory.offset;
    let instructions = memory.consume(split)?;
    Ok((instructions, memory))
}

/// A helper struct containing the context required to do a linker script generation.
struct LdGeneration<'a> {
    manifest: &'a Manifest,
    linker_dir: PathBuf,
    base_rom: PathBuf,
    base_kernel: PathBuf,
    base_app: PathBuf,
    base_bare_metal: PathBuf,
}

impl<'a> LdGeneration<'a> {
    /// Create a new LdGeneration.  This will also output the base linker scripts to the target
    /// directory.
    fn new(manifest: &'a Manifest, common: &Common, ld: &LdArgs) -> Result<Self> {
        // Linker files should exist in the target directory for the platform tuple.  Put them in
        // a unique directory to prevent collisions and simplify inspection for debugging.  If
        // the workspace has not been specified attempt to determine it algorithmically.
        let linker_dir = common
            .target_dir()?
            .join(&manifest.platform.tuple)
            .join("linker-scripts");

        // Create all parent directories up to the output directory.
        let _ = std::fs::create_dir_all(&linker_dir);

        // Go through each layout file.  If the user specified a file to use, copy it into the
        // output linker directory, otherwise copy out the default contents.
        let rom_contents = match &ld.rom_ld_base {
            Some(user_base) => &String::from_utf8(std::fs::read(user_base)?)?,
            None => BASE_ROM_LD_CONTENTS,
        };
        let revision = HardwareRevision::from_env().map_err(anyhow::Error::msg)?;
        let rom_patching = rom_patching::enabled(revision, &manifest.platform);
        let rom_contents = rom_patching::rom_layout(rom_contents, rom_patching)?;
        let base_rom = content_aware_write(BASE_ROM_LD_PREFIX, &rom_contents, &linker_dir)?;

        let kernel_contents = match &ld.kernel_ld_base {
            Some(user_base) => &String::from_utf8(std::fs::read(user_base)?)?,
            None => BASE_KERNEL_LD_CONTENTS,
        };
        let base_kernel = content_aware_write(BASE_KERNEL_LD_PREFIX, kernel_contents, &linker_dir)?;

        let app_contents = match &ld.app_ld_base {
            Some(user_base) => &String::from_utf8(std::fs::read(user_base)?)?,
            None => BASE_APP_LD_CONTENTS,
        };
        let base_app = content_aware_write(BASE_APP_LD_PREFIX, app_contents, &linker_dir)?;

        let bare_metal_contents = match &ld.bare_metal_ld_base {
            Some(user_base) => &String::from_utf8(std::fs::read(user_base)?)?,
            None => BASE_BARE_METAL_LD_CONTENTS,
        };
        let base_bare_metal =
            content_aware_write(BASE_BARE_METAL_LD_PREFIX, bare_metal_contents, &linker_dir)?;

        Ok(LdGeneration {
            manifest,
            linker_dir,
            base_rom,
            base_kernel,
            base_app,
            base_bare_metal,
        })
    }

    /// Generate the maximal linker scripts for each application.
    fn maximal(&self) -> Result<BuildDefinition> {
        let binary_context = |name: &str, stage: &str| {
            format!("Linker generation failed for application {name} at stage {stage} with error:")
        };

        // Skip generating a ROM linker script.  The ROM always has full access to its memory space,
        // and is thus not interesting for generating a maximal script for sizing purposes.

        // Determine the maximal size of itcm/dtcm for the application.
        let (itcm, dtcm) = match self.manifest.platform.runtime_memory.clone() {
            RuntimeMemory::Sram(mem) => split_sram_for_sizing(mem)?,
            RuntimeMemory::Tcm { itcm, dtcm } => (itcm, dtcm),
        };

        // Iterate through each application providing it with the entirety of ITCM and DTCM space.
        let mut app_defs = Vec::new();
        for app in &self.manifest.apps {
            let binary = &app.binary;
            // This is a sizing build, so the header values don't matter.
            let header = create_tbf_header(binary)?;

            let content = self
                .app_linker_content(binary, &header, itcm.clone(), dtcm.clone())
                .with_context(|| binary_context(&binary.name, "context generation"))?;
            let path = self.output_ld_file(binary, &content)?;
            app_defs.push(App {
                linker: LinkerScript {
                    name: binary.name.clone(),
                    linker_script: path,
                },
                header,
                instruction_block: itcm.clone(),
            });
        }

        // When apps exist, provide a non-zero application memory region so that
        // linker symbols like _sapps and _eapps resolve to full 32-bit addresses
        // during sizing. Otherwise, they resolve to 0 in Pass 1, emitting 4-byte
        // `li` instructions instead of 8-byte `lui + mv` pairs, which causes the
        // kernel's .text section to expand by 16 bytes in Pass 2.
        let first_app_instructions = if self.manifest.apps.is_empty() {
            None
        } else {
            Some(itcm.clone())
        };

        let runtime_binary = self.manifest.runtime.inner();
        let content = if self.manifest.runtime.is_bare_metal() {
            let mut combined = itcm.clone();
            combined.size += dtcm.size;
            self.bare_metal_linker_content(runtime_binary, itcm.clone(), combined)
        } else {
            self.kernel_linker_content(
                itcm.clone(),
                first_app_instructions,
                dtcm.clone(),
                itcm.clone(),
                dtcm.clone(),
                self.manifest.platform.handoff(),
            )
        }
        .with_context(|| binary_context(&runtime_binary.name, "context generation"))?;

        let path = self.output_ld_file(runtime_binary, &content)?;
        let runtime_def = self.manifest.runtime.clone().map(|_| {
            (
                LinkerScript {
                    name: runtime_binary.name.clone(),
                    linker_script: path,
                },
                itcm.clone(),
            )
        });

        Ok(BuildDefinition {
            rom: None,
            runtime: runtime_def,
            apps: app_defs,
        })
    }

    /// Generate the ROM linker script if an application is specified.
    fn rom(&self) -> Result<Option<LinkerScript>> {
        let binary_context = |name: &str, stage: &str| {
            format!("Linker generation failed for application {name} at stage {stage} with error:")
        };

        self.manifest
            .rom
            .as_ref()
            .map(|binary| -> Result<LinkerScript> {
                let mut rom_tracker = self.manifest.platform.rom.clone();
                let mut dccm_tracker = self.manifest.platform.dccm().clone();

                let exec_mem = binary.exec_mem()?;
                let instructions = self
                    .get_mem_block(exec_mem.size, exec_mem.alignment, &mut rom_tracker)
                    .with_context(|| binary_context(&binary.name, "instruction allocation"))?;
                let data_mem = binary.data_mem()?;
                let data = self
                    .get_mem_block(data_mem.size, data_mem.alignment, &mut dccm_tracker)
                    .with_context(|| binary_context(&binary.name, "data allocation"))?;
                let content = self
                    .rom_linker_content(binary, instructions, data)
                    .with_context(|| binary_context(&binary.name, "context generation"))?;
                let path = self.output_ld_file(binary, &content)?;
                Ok(LinkerScript {
                    name: binary.name.clone(),
                    linker_script: path,
                })
            })
            .transpose()
    }

    /// Execute an Ld Generation pass.  This includes allocating memory from the various spaces to
    /// accommodate the application.  Utilizing this allocated memory generate respective linker
    /// files which can be used to build a complete application.
    fn run(&self) -> Result<BuildDefinition> {
        let binary_context = |name: &str, stage: &str| {
            format!("Linker generation failed for application {name} at stage {stage} with error:")
        };

        // First generate the ROM linker script if an application is specified.
        let rom_def = self.rom()?;

        // Now get trackers for runtime instruction and data memory.
        let (mut itcm_tracker, mut dtcm_tracker) =
            match self.manifest.platform.runtime_memory.clone() {
                RuntimeMemory::Sram(mut mem) => {
                    // Determine the amount of space required within SRAM for the instructions.  It is
                    // equal to the runtime binary imem plus each apps imem, with padding for Tock alignment.
                    let mut split = self.manifest.runtime.inner().exec_mem()?.size;

                    for app in &self.manifest.apps {
                        split += app.binary.exec_mem()?.size;
                    }

                    split = (mem.offset + split).next_multiple_of(TOCK_ALIGNMENT) - mem.offset;

                    let instructions = mem.consume(split)?;
                    (instructions, mem)
                }
                RuntimeMemory::Tcm { itcm, dtcm } => (itcm, dtcm),
            };
        let initial_itcm = itcm_tracker.clone();
        let initial_dtcm = dtcm_tracker.clone();

        let mut first_app_instructions = None;

        let runtime_binary = self.manifest.runtime.inner();
        let runtime_exec_mem = runtime_binary.exec_mem()?;
        // The runtime should be the first element in both ITCM and RAM, therefore allocate it.  Wait
        // before creating the LD file, as application alignment can effect the value of some LD
        // variables.
        let instructions = self
            .get_mem_block(
                runtime_exec_mem.size,
                runtime_exec_mem.alignment,
                &mut itcm_tracker,
            )
            .with_context(|| binary_context(&runtime_binary.name, "instruction allocation"))?;
        let runtime_data_mem = runtime_binary.data_mem()?;
        let data = self
            .get_mem_block(
                runtime_data_mem.size,
                runtime_data_mem.alignment,
                &mut dtcm_tracker,
            )
            .with_context(|| binary_context(&runtime_binary.name, "data allocation"))?;

        // Now iterate through each application and allocate its ITCM and RAM requirements.
        let mut app_defs = Vec::new();
        for app in &self.manifest.apps {
            let binary = &app.binary;
            let header = create_tbf_header(binary)?;

            let exec_mem = binary.exec_mem()?;
            let app_instructions = self
                .get_mem_block(exec_mem.size, exec_mem.alignment, &mut itcm_tracker)
                .with_context(|| binary_context(&binary.name, "instruction allocation"))?;
            let data_mem = binary.data_mem()?;
            let app_data = self
                .get_mem_block(data_mem.size, data_mem.alignment, &mut dtcm_tracker)
                .with_context(|| binary_context(&binary.name, "data allocation"))?;

            if first_app_instructions.is_none() {
                first_app_instructions = Some(app_instructions.clone());
            }

            let content = self
                .app_linker_content(binary, &header, app_instructions.clone(), app_data)
                .with_context(|| binary_context(&binary.name, "context generation"))?;
            let path = self.output_ld_file(binary, &content)?;
            app_defs.push(App {
                linker: LinkerScript {
                    name: binary.name.clone(),
                    linker_script: path,
                },
                header,
                instruction_block: app_instructions,
            });
        }

        // Finally generate the linker file for the runtime.
        let content = if self.manifest.runtime.is_bare_metal() {
            let mut combined = instructions.clone();
            combined.size += data.size;
            self.bare_metal_linker_content(runtime_binary, instructions.clone(), combined)
        } else {
            self.kernel_linker_content(
                instructions.clone(),
                first_app_instructions,
                data,
                initial_itcm,
                initial_dtcm,
                self.manifest.platform.handoff(),
            )
        }
        .with_context(|| binary_context(&runtime_binary.name, "context generation"))?;

        let path = self.output_ld_file(runtime_binary, &content)?;
        let runtime_def = self.manifest.runtime.clone().map(|_| {
            (
                LinkerScript {
                    name: runtime_binary.name.clone(),
                    linker_script: path,
                },
                instructions,
            )
        });

        Ok(BuildDefinition {
            rom: rom_def,
            runtime: runtime_def,
            apps: app_defs,
        })
    }

    /// A small utility for allocating a memory block from a tracker.
    ///
    /// This will return an error if unable to satisfy the request.
    fn get_mem_block(
        &self,
        size: u64,
        binary_alignment: Option<u64>,
        tracker: &mut Memory,
    ) -> Result<Memory> {
        // Determine alignment for the block.
        let alignment =
            binary_alignment.unwrap_or_else(|| self.manifest.platform.default_alignment());

        // If the tracker currently doeesn't match the alignment, consume the number of bytes
        // required to reach that alignment.
        if !tracker.offset.is_multiple_of(alignment) {
            tracker.consume(alignment - (tracker.offset % alignment))?;
        }

        // Finally allocate the requested amount of memory from the tracker and return the allocated
        // block.
        tracker.consume(size)
    }

    /// Output a linker file for the application.
    fn output_ld_file(&self, binary: &Binary, content: &str) -> Result<PathBuf> {
        content_aware_write(&binary.name, content, &self.linker_dir)
    }

    fn rom_linker_content(
        &self,
        binary: &Binary,
        instructions: Memory,
        data: Memory,
    ) -> Result<String> {
        const ROM_LD_TEMPLATE: &str = r#"
ROM_START = $ROM_START;
ROM_LENGTH = $ROM_LENGTH;
RAM_START = $RAM_START;
RAM_LENGTH = $RAM_LENGTH;
HANDOFF_ADDR = $HANDOFF_ADDR;
HANDOFF_SIZE = $HANDOFF_SIZE;
PATCH_FUNCS_START = $PATCH_FUNCS_START;
PATCH_FUNCS_LENGTH = $PATCH_FUNCS_LENGTH;
STACK_SIZE = $STACK_SIZE;
ESTACK_SIZE = $ESTACK_SIZE;
INCLUDE $BASE_LD_CONTENTS
"#;

        let base_ld_file = self.linker_dir.join(&self.base_rom);

        let mut sub_map = HashMap::new();
        sub_map.insert("ROM_START", format!("{:#x}", instructions.offset));
        sub_map.insert("ROM_LENGTH", format!("{:#x}", instructions.size));
        sub_map.insert("RAM_START", format!("{:#x}", data.offset));
        sub_map.insert("RAM_LENGTH", format!("{:#x}", data.size));

        let handoff = self.manifest.platform.handoff();
        sub_map.insert("HANDOFF_ADDR", format!("{:#x}", handoff.offset));
        sub_map.insert("HANDOFF_SIZE", format!("{:#x}", handoff.size));

        let patch_funcs = self.manifest.platform.rom_patch_funcs();
        sub_map.insert("PATCH_FUNCS_START", format!("{:#x}", patch_funcs.offset));
        sub_map.insert("PATCH_FUNCS_LENGTH", format!("{:#x}", patch_funcs.size));
        // If the stack isn't specified we are in a sizing build, and it doesnt matter.  Therefore
        // default to 0.
        sub_map.insert(
            "STACK_SIZE",
            format!("{:#x}", binary.stack().unwrap_or_default()),
        );
        sub_map.insert("ESTACK_SIZE", format!("{:#x}", binary.exception_stack));
        sub_map.insert(
            "BASE_LD_CONTENTS",
            base_ld_file.to_string_lossy().to_string(),
        );

        subst::substitute(ROM_LD_TEMPLATE, &sub_map).map_err(|e| e.into())
    }

    fn bare_metal_linker_content(
        &self,
        binary: &Binary,
        instructions: Memory,
        data: Memory,
    ) -> Result<String> {
        const BARE_METAL_LD_TEMPLATE: &str = r#"
ROM_START = $ROM_START;
ROM_LENGTH = $ROM_LENGTH;
RAM_START = $RAM_START;
RAM_LENGTH = $RAM_LENGTH;
STACK_SIZE = $STACK_SIZE;
ESTACK_SIZE = $ESTACK_SIZE;
INCLUDE $BASE_LD_CONTENTS
"#;

        let base_ld_file = self.linker_dir.join(&self.base_bare_metal);

        let mut sub_map = HashMap::new();
        sub_map.insert("ROM_START", format!("{:#x}", instructions.offset));
        sub_map.insert("ROM_LENGTH", format!("{:#x}", instructions.size));
        sub_map.insert("RAM_START", format!("{:#x}", data.offset));
        sub_map.insert("RAM_LENGTH", format!("{:#x}", data.size));
        // If the stack isn't specified we are in a sizing build, and it doesnt matter.  Therefore
        // default to 0.
        sub_map.insert(
            "STACK_SIZE",
            format!("{:#x}", binary.stack().unwrap_or_default()),
        );
        sub_map.insert("ESTACK_SIZE", format!("{:#x}", binary.exception_stack));
        sub_map.insert(
            "BASE_LD_CONTENTS",
            base_ld_file.to_string_lossy().to_string(),
        );

        subst::substitute(BARE_METAL_LD_TEMPLATE, &sub_map).map_err(|e| e.into())
    }

    fn kernel_linker_content(
        &self,
        instructions: Memory,
        first_app_instructions: Option<Memory>,
        kernel_data: Memory,
        itcm: Memory,
        dtcm: Memory,
        handoff: Memory,
    ) -> Result<String> {
        const KERNEL_LD_TEMPLATE: &str = r#"
/* Licensed under the Apache-2.0 license. */

/* Based on the Tock board layouts, which are: */
/* Licensed under the Apache License, Version 2.0 or the MIT License. */
/* SPDX-License-Identifier: Apache-2.0 OR MIT                         */
/* Copyright Tock Contributors 2023.                                  */

MEMORY
{
    rom (rx)  : ORIGIN = $KERNEL_START, LENGTH = $KERNEL_LENGTH
    prog (rx) : ORIGIN = $APPS_START, LENGTH = $APPS_LENGTH
    ram (rwx) : ORIGIN = $DATA_RAM_START, LENGTH = $DATA_RAM_LENGTH
    app_ram(rwx) : ORIGIN = $APP_RAM_START, LENGTH = $APP_RAM_LENGTH
    storage (rw) : ORIGIN = $STORAGE_START, LENGTH = $STORAGE_LENGTH
    dccm (rw) : ORIGIN = $DCCM_OFFSET, LENGTH = $DCCM_LENGTH
    flash (r) : ORIGIN = $FLASH_OFFSET, LENGTH = $FLASH_LENGTH
    HANDOFF (rw) : ORIGIN = $HANDOFF_ADDR, LENGTH = $HANDOFF_SIZE
}

$PAGE_SIZE

INCLUDE $BASE_LD_CONTENTS

SECTIONS
{
    /* We reserve 1 KB at the end of DCCM for the handoff table.
       This must be 1KB aligned because the runtime requires DCCM regions
       to be 1KB aligned for MEIVT (Machine External Interrupt Vector Table). */
    .handoff (NOLOAD) :
    {
        KEEP(*(.handoff))
    } > HANDOFF
}
"#;
        let base_ld_file = self.linker_dir.join(&self.base_kernel);

        let mut sub_map = HashMap::new();
        sub_map.insert("KERNEL_START", format!("{:#x}", instructions.offset));
        sub_map.insert("KERNEL_LENGTH", format!("{:#x}", instructions.size));

        // The APP Memory region is defined as the region of ITCM utilized by the applications.
        // Utilize the offset of the first app instructions block to determine when it begins, and
        // then assign the rest of the ITCM to the APP memory space.
        //
        // If no APPs are specified in the manifest than it is not used anyway so just use 0s.
        let (apps_start, apps_length) = match first_app_instructions {
            Some(fai) => (fai.offset, itcm.offset + itcm.size - fai.offset),
            None => (0, 0),
        };
        sub_map.insert("APPS_START", format!("{apps_start:#x}",));
        sub_map.insert("APPS_LENGTH", format!("{apps_length:#x}",));

        let storage_size = self.manifest.platform.storage_size();
        // Round storage_size up to a 4 KiB boundary so the value stays consistent with
        // the VeeR mcu_fw_sram_exec_region_size parameter (programmed in 4 KiB units).
        const PAGE_4K: u64 = 0x1000;
        let storage_size = (storage_size + PAGE_4K - 1) & !(PAGE_4K - 1);
        // Validate that the storage region fits within the DTCM.
        if storage_size > 0 && storage_size >= dtcm.size {
            anyhow::bail!(
                "storage_size ({:#x}) must be smaller than the DTCM size ({:#x})",
                storage_size,
                dtcm.size
            );
        }

        sub_map.insert("DATA_RAM_START", format!("{:#x}", kernel_data.offset));
        sub_map.insert(
            "DATA_RAM_LENGTH",
            format!("{:#x}", dtcm.size - storage_size),
        );

        let app_offset = kernel_data.offset + kernel_data.size;
        let app_length = dtcm.size.saturating_sub(kernel_data.size + storage_size);
        sub_map.insert("APP_RAM_START", format!("{:#x}", app_offset));
        sub_map.insert("APP_RAM_LENGTH", format!("{:#x}", app_length));

        let storage_start = kernel_data.offset + dtcm.size - storage_size;
        sub_map.insert("STORAGE_START", format!("{:#x}", storage_start));
        sub_map.insert("STORAGE_LENGTH", format!("{:#x}", storage_size));

        let dccm = self.manifest.platform.dccm();
        sub_map.insert("DCCM_OFFSET", format!("{:#x}", dccm.offset));
        sub_map.insert("DCCM_LENGTH", format!("{:#x}", dccm.size));

        let flash = self.manifest.platform.flash();
        sub_map.insert("FLASH_OFFSET", format!("{:#x}", flash.offset));
        sub_map.insert("FLASH_LENGTH", format!("{:#x}", flash.size));

        sub_map.insert("HANDOFF_ADDR", format!("{:#x}", handoff.offset));
        sub_map.insert("HANDOFF_SIZE", format!("{:#x}", handoff.size));

        sub_map.insert(
            "BASE_LD_CONTENTS",
            base_ld_file.to_string_lossy().to_string(),
        );
        let page_size = self
            .manifest
            .platform
            .page_size
            .map(|pg| format!("PAGE_SIZE = {};", pg))
            .unwrap_or_default();
        sub_map.insert("PAGE_SIZE", page_size);

        subst::substitute(KERNEL_LD_TEMPLATE, &sub_map).map_err(|e| e.into())
    }

    fn app_linker_content(
        &self,
        binary: &Binary,
        header: &TbfHeader,
        instructions: Memory,
        data: Memory,
    ) -> Result<String> {
        // Note: In the future determine the size of the TBF header based on input.  For now assume
        // an 0x84 size.
        const APP_LD_TEMPLATE: &str = r#"
TBF_HEADER_SIZE = $TBF_HEADER_LENGTH;
FLASH_START = $FLASH_START;
FLASH_LENGTH = $FLASH_LENGTH;
RAM_START = $RAM_START;
RAM_LENGTH = $RAM_LENGTH;
STACK_SIZE = $STACK_SIZE;
INCLUDE $BASE_LD_CONTENTS
"#;

        let base_ld_file = self.linker_dir.join(&self.base_app);
        let header_length = header.generate()?.get_ref().len();

        let mut sub_map = HashMap::new();
        sub_map.insert("TBF_HEADER_LENGTH", format!("{:#x}", header_length));
        sub_map.insert("FLASH_START", format!("{:#x}", instructions.offset));
        sub_map.insert("FLASH_LENGTH", format!("{:#x}", instructions.size));
        sub_map.insert("RAM_START", format!("{:#x}", data.offset));
        sub_map.insert("RAM_LENGTH", format!("{:#x}", data.size));
        // If the stack isn't specified we are in a sizing build, and it doesnt matter.  Therefore
        // default to 0.
        sub_map.insert(
            "STACK_SIZE",
            format!("{:#x}", binary.stack().unwrap_or_default()),
        );
        sub_map.insert(
            "BASE_LD_CONTENTS",
            base_ld_file.to_string_lossy().to_string(),
        );

        subst::substitute(APP_LD_TEMPLATE, &sub_map).map_err(|e| e.into())
    }
}

/// Output a linker file for the application.
fn content_aware_write(prefix: &str, content: &str, linker_dir: &Path) -> Result<PathBuf> {
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    let hash = hasher.finish();

    let output_file = linker_dir.join(format!("{prefix}-{hash:016x}.ld"));

    if output_file.exists() {
        return Ok(output_file);
    }

    std::fs::write(&output_file, content)?;
    Ok(output_file)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::manifest::{App, Platform, Runtime};
    use caliptra_mcu_hw_revision::Capability;
    use tempfile::TempDir;

    /// Create a platform with configurable memory sizes.
    /// All memory regions start at offset 0x0, 0x10000, and 0x20000 respectively.
    pub(crate) fn test_platform(
        rom_size: u64,
        itcm_size: u64,
        ram_size: u64,
        dccm_size: u64,
    ) -> Platform {
        Platform {
            name: "test".to_string(),
            tuple: "riscv32imc-unknown-none-elf".to_string(),
            dynamic_sizing: Some(false),
            default_alignment: Some(8),
            page_size: Some(256),
            rom: Memory {
                offset: 0x0,
                size: rom_size,
            },
            runtime_memory: RuntimeMemory::Tcm {
                itcm: Memory {
                    offset: 0x10000,
                    size: itcm_size,
                },
                dtcm: Memory {
                    offset: 0x20000,
                    size: ram_size,
                },
            },
            dccm: Some(Memory {
                offset: 0x30000,
                size: dccm_size,
            }),
            flash: None,
            handoff: None,
            rom_patch_funcs: None,
            storage_size: None,
        }
    }

    /// Create a binary with specified resource requirements.
    fn test_binary(name: &str, exec_size: u64, ram_size: u64) -> Binary {
        Binary::new_for_test(name, exec_size, ram_size, None, 0)
    }

    /// Create an app with specified resource requirements.
    fn test_app(name: &str, exec_size: u64, ram_size: u64) -> App {
        App {
            binary: test_binary(name, exec_size, ram_size),
            grant_space: None,
        }
    }

    /// Create a Common args struct pointing to a temp directory.
    fn test_common(temp_dir: &TempDir) -> Common {
        Common::new_for_test(temp_dir.path().to_path_buf())
    }

    /// Create an LdArgs struct with default values.
    fn test_ld_args() -> LdArgs {
        LdArgs {
            rom_ld_base: None,
            kernel_ld_base: None,
            app_ld_base: None,
            bare_metal_ld_base: None,
        }
    }

    /// Build a complete manifest from components.
    fn test_manifest(
        platform: Platform,
        rom: Option<Binary>,
        runtime: Runtime,
        apps: Vec<App>,
    ) -> Manifest {
        Manifest {
            platform,
            rom,
            runtime,
            apps,
        }
    }

    // ==================== Happy Path Tests ====================

    #[test]
    fn sizing_split_biases_sram_toward_instructions() {
        let memory = Memory {
            offset: 0xa8c0_0000,
            size: 0x8_0000,
        };

        let (instructions, data) = split_sram_for_sizing(memory).unwrap();

        assert_eq!(instructions.offset, 0xa8c0_0000);
        assert_eq!(instructions.size, 0x5_0000);
        assert_eq!(data.offset, 0xa8c5_0000);
        assert_eq!(data.size, 0x3_0000);
    }

    #[test]
    fn kernel_only_fits() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();
        assert!(build_def.rom.is_none());
        assert_eq!(build_def.runtime.inner().0.name, "kernel");
        assert!(build_def.apps.is_empty());
    }

    #[test]
    fn bare_metal_only_fits() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000),
            None,
            RuntimeVariant::BareMetal(test_binary("bare_metal", 0x100, 0x100)),
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();
        assert!(build_def.rom.is_none());
        assert_eq!(build_def.runtime.inner().0.name, "bare_metal");
        assert!(build_def.apps.is_empty());
    }

    #[test]
    fn rom_and_kernel_fit() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000),
            Some(test_binary("rom", 0x100, 0x100)),
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();
        assert!(build_def.rom.is_some());
        assert_eq!(build_def.rom.as_ref().unwrap().name, "rom");
        assert_eq!(build_def.runtime.inner().0.name, "kernel");
        assert!(build_def.apps.is_empty());
    }

    #[test]
    fn kernel_and_single_app_fit() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![test_app("app1", 0x100, 0x100)],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();
        assert!(build_def.rom.is_none());
        assert_eq!(build_def.runtime.inner().0.name, "kernel");
        assert_eq!(build_def.apps.len(), 1);
        assert_eq!(build_def.apps[0].linker.name, "app1");
    }

    #[test]
    fn kernel_and_multiple_apps_fit() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x2000, 0x2000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![
                test_app("app1", 0x100, 0x100),
                test_app("app2", 0x100, 0x100),
                test_app("app3", 0x100, 0x100),
            ],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();
        assert_eq!(build_def.apps.len(), 3);
        assert_eq!(build_def.apps[0].linker.name, "app1");
        assert_eq!(build_def.apps[1].linker.name, "app2");
        assert_eq!(build_def.apps[2].linker.name, "app3");
    }

    #[test]
    fn full_manifest_rom_kernel_apps_fit() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x2000, 0x2000, 0x1000),
            Some(test_binary("rom", 0x200, 0x200)),
            RuntimeVariant::Kernel(test_binary("kernel", 0x200, 0x200)),
            vec![
                test_app("app1", 0x100, 0x100),
                test_app("app2", 0x100, 0x100),
            ],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();
        assert!(build_def.rom.is_some());
        assert_eq!(build_def.rom.as_ref().unwrap().name, "rom");
        assert_eq!(build_def.runtime.inner().0.name, "kernel");
        assert_eq!(build_def.apps.len(), 2);
    }

    #[test]
    fn exact_fit_consumes_all_resources() {
        let temp = TempDir::new().unwrap();
        // Platform with exactly enough space for kernel + 1 app
        // ITCM: 0x200 total, kernel 0x100, app 0x100
        // RAM: 0x200 total, kernel 0x100, app 0x100
        let manifest = test_manifest(
            test_platform(0x1000, 0x200, 0x200, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![test_app("app1", 0x100, 0x100)],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();
        assert_eq!(build_def.runtime.inner().0.name, "kernel");
        assert_eq!(build_def.apps.len(), 1);
    }

    #[test]
    fn linker_scripts_created_on_disk() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000),
            Some(test_binary("my_rom", 0x100, 0x100)),
            RuntimeVariant::Kernel(test_binary("my_kernel", 0x100, 0x100)),
            vec![test_app("my_app", 0x100, 0x100)],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_ok());

        let build_def = result.unwrap();

        // Verify linker script files exist on disk
        assert!(build_def.rom.as_ref().unwrap().linker_script.exists());
        assert!(build_def.runtime.inner().0.linker_script.exists());
        assert!(build_def.apps[0].linker.linker_script.exists());

        // Verify base layout files also exist (with UUID suffixes)
        let linker_dir = temp
            .path()
            .join("target/riscv32imc-unknown-none-elf/linker-scripts");
        let has_file_with_prefix = |prefix: &str| {
            std::fs::read_dir(&linker_dir)
                .map(|entries| {
                    entries.filter_map(|e| e.ok()).any(|e| {
                        e.file_name()
                            .to_str()
                            .map(|n| n.starts_with(prefix) && n.ends_with(".ld"))
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        };
        assert!(has_file_with_prefix("bundler-rom-layout"));
        assert!(has_file_with_prefix("bundler-kernel-layout"));
        assert!(has_file_with_prefix("bundler-app-layout"));
    }

    // ==================== Failure Cases ====================

    #[test]
    fn kernel_exceeds_itcm() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x100, 0x1000, 0x1000), // Small ITCM
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x200, 0x100)), // Kernel exec_mem > ITCM
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn kernel_exceeds_ram() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x100, 0x1000), // Small RAM
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x200)), // Kernel RAM > platform RAM
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn rom_exceeds_rom_memory() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x100, 0x1000, 0x1000, 0x1000), // Small ROM
            Some(test_binary("rom", 0x200, 0x100)),       // ROM exec_mem > platform ROM
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn rom_exceeds_ram() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x100, 0x100), // Small RAM and DCCM
            Some(test_binary("rom", 0x100, 0x200)),      // ROM RAM > platform DCCM
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn single_app_exceeds_remaining_itcm() {
        let temp = TempDir::new().unwrap();
        // ITCM: 0x200 total, kernel takes 0x100, only 0x100 left for app
        let manifest = test_manifest(
            test_platform(0x1000, 0x200, 0x1000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![test_app("app1", 0x200, 0x100)], // App needs 0x200, only 0x100 available
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn single_app_exceeds_remaining_ram() {
        let temp = TempDir::new().unwrap();
        // RAM: 0x200 total, kernel takes 0x100, only 0x100 left for app
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x200, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![test_app("app1", 0x100, 0x200)], // App needs 0x200 RAM, only 0x100 available
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn multiple_apps_exceed_itcm_cumulatively() {
        let temp = TempDir::new().unwrap();
        // ITCM: 0x300 total, kernel takes 0x100, leaves 0x200 for apps
        // Three apps each need 0x100, totaling 0x300 - exceeds available 0x200
        let manifest = test_manifest(
            test_platform(0x1000, 0x300, 0x1000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![
                test_app("app1", 0x100, 0x50),
                test_app("app2", 0x100, 0x50),
                test_app("app3", 0x100, 0x50), // This one should fail
            ],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn multiple_apps_exceed_ram_cumulatively() {
        let temp = TempDir::new().unwrap();
        // RAM: 0x300 total, kernel takes 0x100, leaves 0x200 for apps
        // Three apps each need 0x100 RAM, totaling 0x300 - exceeds available 0x200
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x300, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![
                test_app("app1", 0x50, 0x100),
                test_app("app2", 0x50, 0x100),
                test_app("app3", 0x50, 0x100), // This one should fail
            ],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn last_app_causes_itcm_overflow() {
        let temp = TempDir::new().unwrap();
        // ITCM: 0x280 total, kernel takes 0x100, leaves 0x180 for apps
        // First two apps fit (0x80 each = 0x100), third app (0x100) overflows
        let manifest = test_manifest(
            test_platform(0x1000, 0x280, 0x1000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![
                test_app("app1", 0x80, 0x50),
                test_app("app2", 0x80, 0x50),
                test_app("app3", 0x100, 0x50), // Needs 0x100, only 0x80 left
            ],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn last_app_causes_ram_overflow() {
        let temp = TempDir::new().unwrap();
        // RAM: 0x280 total, kernel takes 0x100, leaves 0x180 for apps
        // First two apps fit (0x80 each = 0x100), third app (0x100) overflows
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x280, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![
                test_app("app1", 0x50, 0x80),
                test_app("app2", 0x50, 0x80),
                test_app("app3", 0x50, 0x100), // Needs 0x100 RAM, only 0x80 left
            ],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn zero_size_memory_regions_fail() {
        let temp = TempDir::new().unwrap();
        // ITCM has zero size - kernel cannot fit
        let manifest = test_manifest(
            test_platform(0x1000, 0x0, 0x1000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        let result = generate(&manifest, &test_common(&temp), &test_ld_args());
        assert!(result.is_err());
    }

    #[test]
    fn rom_linker_defines_patch_funcs_window() {
        let temp = TempDir::new().unwrap();
        let mut platform = test_platform(0x1000, 0x1000, 0x1000, 0x1000);
        platform.rom_patch_funcs = Some(Memory {
            offset: 0x2120_0048,
            size: 0x400,
        });
        let manifest = test_manifest(
            platform,
            Some(test_binary("rom", 0x100, 0x100)),
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        let script = generate_rom(&manifest, &test_common(&temp), &test_ld_args()).unwrap();
        let content = std::fs::read_to_string(script.linker_script).unwrap();
        assert!(content.contains("PATCH_FUNCS_START = 0x21200048;"));
        assert!(content.contains("PATCH_FUNCS_LENGTH = 0x400;"));
    }

    #[test]
    fn rom_layout_sorts_patchable_text_only_with_rom_patching() {
        // The base ROM layout written for `platform`.
        let layout = |platform: Platform| {
            let temp = TempDir::new().unwrap();
            let manifest = test_manifest(
                platform,
                Some(test_binary("rom", 0x100, 0x100)),
                RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
                vec![],
            );
            generate_rom(&manifest, &test_common(&temp), &test_ld_args()).unwrap();
            let linker_dir = temp
                .path()
                .join("target/riscv32imc-unknown-none-elf/linker-scripts");
            std::fs::read_dir(linker_dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.to_string_lossy().contains(BASE_ROM_LD_PREFIX))
                .map(|path| std::fs::read_to_string(path).unwrap())
                .unwrap()
        };
        let mut with_window = test_platform(0x1000, 0x1000, 0x1000, 0x1000);
        with_window.rom_patch_funcs = Some(Memory {
            offset: 0x2120_0048,
            size: 0x400,
        });
        let revision = HardwareRevision::from_env().unwrap();
        let sorted = revision.supports(Capability::RomPatching);
        assert_eq!(
            layout(with_window),
            rom_patching::rom_layout(BASE_ROM_LD_CONTENTS, sorted).unwrap()
        );
        // Without a `.patch_funcs` window the ROM is not built for ROM patching.
        assert_eq!(
            layout(test_platform(0x1000, 0x1000, 0x1000, 0x1000)),
            rom_patching::rom_layout(BASE_ROM_LD_CONTENTS, false).unwrap()
        );

        // The patchable input rule is the only line that depends on ROM patching.
        let unsorted = rom_patching::rom_layout(BASE_ROM_LD_CONTENTS, false).unwrap();
        let sorted = rom_patching::rom_layout(BASE_ROM_LD_CONTENTS, true).unwrap();
        let changed: Vec<_> = unsorted
            .lines()
            .zip(sorted.lines())
            .filter(|(a, b)| a != b)
            .map(|(a, b)| (a.trim(), b.trim()))
            .collect();
        assert_eq!(changed, [("*(.text*)", "*(SORT_BY_NAME(.text*))")]);
        assert_eq!(unsorted.lines().count(), sorted.lines().count());
        assert!(!unsorted.contains('$'));
    }

    #[test]
    fn rom_linker_patch_funcs_window_defaults_to_empty() {
        let temp = TempDir::new().unwrap();
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000),
            Some(test_binary("rom", 0x100, 0x100)),
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        let script = generate_rom(&manifest, &test_common(&temp), &test_ld_args()).unwrap();
        let content = std::fs::read_to_string(script.linker_script).unwrap();
        assert!(content.contains("PATCH_FUNCS_START = 0x0;"));
        assert!(content.contains("PATCH_FUNCS_LENGTH = 0x0;"));
    }
}
