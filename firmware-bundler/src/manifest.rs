// Licensed under the Apache-2.0 license

//! The manifest required for bundling a set of applications for a particular platform.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

/// The configuration for this distribution.  It includes both the platform and binaries to be
/// deployed, as well as any relevent information required for compilation and composition of the
/// binaries.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// A description of the platform to deploy applications to.
    pub platform: Platform,

    /// The rom binary to build.  This will be assumed as the first running code, and will have
    /// sole access to the ROM memory, and assumed to have full access to the RAM memory.
    pub rom: Option<Binary>,

    /// The primary runtime binary. This can either be a Tock kernel or a bare metal binary.
    #[serde(flatten)]
    pub runtime: Runtime,

    /// The set of userspace apps which should be deployed to the given platform.  The ordering of
    /// binaries indicates the order applications should be allocated memory from the space
    /// remaining after the kernel allocation.
    #[serde(rename = "app", default)]
    pub apps: Vec<App>,
}

/// The primary runtime binary.
pub type Runtime = RuntimeVariant<Binary>;

/// A generic wrapper for a runtime binary, supporting both Tock kernel and bare metal variants.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum RuntimeVariant<T> {
    /// A Tock kernel binary.
    #[serde(rename = "kernel")]
    Kernel(T),

    /// A bare metal runtime binary.
    #[serde(rename = "bare_metal")]
    BareMetal(T),
}

impl<T> RuntimeVariant<T> {
    /// Retrieve a reference to the inner value.
    pub fn inner(&self) -> &T {
        match self {
            Self::Kernel(t) => t,
            Self::BareMetal(t) => t,
        }
    }

    /// Retrieve a mutable reference to the inner value.
    pub fn inner_mut(&mut self) -> &mut T {
        match self {
            Self::Kernel(t) => t,
            Self::BareMetal(t) => t,
        }
    }

    /// Return true if this is a bare metal runtime.
    pub fn is_bare_metal(&self) -> bool {
        matches!(self, Self::BareMetal(_))
    }

    /// Map the inner value.
    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> RuntimeVariant<U> {
        match self {
            Self::Kernel(t) => RuntimeVariant::Kernel(f(t)),
            Self::BareMetal(t) => RuntimeVariant::BareMetal(f(t)),
        }
    }
}

impl Manifest {
    /// Reserve a section of ITCM space to be unallocatable for instructions.  This is useful for
    /// things like image headers which consume the initial part of the binary size.
    ///
    /// This could fail if the size is larger than the ITCM.
    pub fn reserve_itcm(&mut self, size: u64) -> Result<()> {
        let mem: &mut Memory = match &mut self.platform.runtime_memory {
            RuntimeMemory::Sram(s) => s,
            RuntimeMemory::Tcm { itcm, dtcm: _ } => itcm,
        };

        if mem.size <= size {
            bail!(
                "Reserve of size {size:#x} would overflow instruction memory of size {:#x}",
                mem.size
            );
        }

        mem.offset += size;

        Ok(())
    }

    /// Verify that a manifest matches the semantic patterns exceeding the syntax requirements of
    /// parsing.
    pub fn validate(&self) -> Result<()> {
        let dynamic_sizing = self.platform.dynamic_sizing();

        if let Some(rom) = &self.rom {
            rom.validate(dynamic_sizing)?;

            if self.platform.dccm.is_none() {
                bail!("ROM Applications require DCCM to be defined");
            }
        }

        self.runtime.inner().validate(dynamic_sizing)?;

        if self.runtime.is_bare_metal() {
            if !self.apps.is_empty() {
                bail!("Apps are not supported with bare_metal runtime");
            }
        } else {
            for app in &self.apps {
                app.binary.validate(dynamic_sizing)?;
            }
        }

        Ok(())
    }
}

/// A description of how the runtime memory space is physically instantiated.  There can be either
/// an SRAM architecture where ITCM and DTCM are combined, or a TCM (Tightly Couple Memory)
/// architecture where they are split.
///
/// To configure a Platform with explicit splits between Instructions and Data, even when physically
/// backed by a single SRAM use the `TCM` option with the SRAM split as desired between instructions
/// and data.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub enum RuntimeMemory {
    /// A singular memory block is used for both Instructions and Data.
    #[serde(rename = "sram")]
    Sram(Memory),

    /// The memory space is split for instructions and data.  This can either be a physical or
    /// logical constraint.
    #[serde(rename = "tcm")]
    Tcm {
        /// The instruction memory for runtime applications.
        itcm: Memory,
        /// The RAM/Data memory for both the ROM and runtime applications.  It is assumed that the ROM
        /// and Runtime applications will not be executed at the same time, and thus can reused between
        /// the two.
        dtcm: Memory,
    },
}

/// A description of the platform to deploy applications to.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    /// The name of this platform.  This may be used the bundle artifact name, if not specified on
    /// the command line.
    pub name: String,

    /// The rustc target tuple this platform should be built with.
    pub tuple: String,

    /// Instead of utilizing budgets for applications specified within the Manifest, dynamically
    /// allocate memory for runtime binaries based on their actual sizes.  This requires a two pass
    /// build process, the first to determine the size of the binaries, and the second to build the
    /// binaries with an appropriate linker file matching their allocations.
    ///
    /// If this option is specified the `exec_mem` and `data_mem` sections must not be specified.
    /// The `stack` section must be specified for each application, as it will not be able to fall
    /// back to the `data_mem` specification.
    pub dynamic_sizing: Option<bool>,

    /// The alignment all binaries should use by default.  If not specified, this will be assume to
    /// be 8 bytes.
    pub default_alignment: Option<u64>,

    /// The page size to specify for the tock kernel linker script.  If this is not defined, the
    /// base linker page size is used.
    pub page_size: Option<u64>,

    /// The instruction location for ROM applications.
    pub rom: Memory,

    /// The memory runtime application should use.
    pub runtime_memory: RuntimeMemory,

    /// Data memory, outside of the RAM used by the application.  This is used for the
    /// _pic_vector_table on VeeR chips.  Defaults to a size and offset of 0 if not defined.
    pub dccm: Option<Memory>,

    /// Location of flash memory.  This can be used for persistent storage, e.g. logs.  Defaults to
    /// a size and offset of 0 if not defined.
    pub flash: Option<Memory>,

    /// Location of the handoff table.  This is used to pass data between ROM and Runtime.
    pub handoff: Option<Memory>,

    /// Location of the `.patch_funcs` window in the MCI ROM Patch SRAM (patch SRAM base + 0x48)
    /// and its capacity.  ROM replacement functions are linked here.  If absent the platform has
    /// no patch SRAM and the window is empty.
    pub rom_patch_funcs: Option<Memory>,

    /// Size in bytes of the persistent storage region reserved at the end of SRAM.
    /// Used for attestation records and other data that must survive across firmware updates.
    /// Defaults to 0 (no storage reserved) if not specified.
    ///
    /// **Platform-dependent**: integrators must choose this value based on the number
    /// of configured SoC TCB and non-TCB components and the record sizes used by
    /// the DPE Handle Storage and Software PCR Storage capsules.  The exact sizing
    /// formula is defined alongside the capsule integration; this field is not a
    /// universal default and should be explicitly set for each platform.
    ///
    /// The value is rounded up to a 4 KiB boundary by the firmware-bundler so that
    /// the layout stays consistent with the VeeR `mcu_fw_sram_exec_region_size`
    /// parameter, which is programmed in 4 KiB units.
    pub storage_size: Option<u64>,
}

impl Platform {
    /// Retrieve the value of dynamic resizing.  If not specified it is false.
    pub fn dynamic_sizing(&self) -> bool {
        self.dynamic_sizing.unwrap_or_default()
    }

    /// Retrieve the default alignment of the platform.  If not specified in the toml file, it is 8
    /// bytes.
    pub fn default_alignment(&self) -> u64 {
        self.default_alignment.unwrap_or(8)
    }

    /// Retrieve the dccm memory layout.  If not specified it is empty.
    pub fn dccm(&self) -> Memory {
        self.dccm.clone().unwrap_or(Memory { offset: 0, size: 0 })
    }

    /// Retrieve the dccm memory layout.  If not specified it is empty.
    pub fn flash(&self) -> Memory {
        self.flash.clone().unwrap_or(Memory { offset: 0, size: 0 })
    }

    /// Retrieve the handoff memory layout.  If not specified it is empty.
    pub fn handoff(&self) -> Memory {
        self.handoff
            .clone()
            .unwrap_or(Memory { offset: 0, size: 0 })
    }

    /// Retrieve the ROM patch functions window.  If not specified it is empty.
    pub fn rom_patch_funcs(&self) -> Memory {
        self.rom_patch_funcs
            .clone()
            .unwrap_or(Memory { offset: 0, size: 0 })
    }

    /// Retrieve the storage size.  Defaults to 0 if not specified.
    pub fn storage_size(&self) -> u64 {
        self.storage_size.unwrap_or(0)
    }
}

/// A specification for a Memory block within a platform.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Memory {
    /// The offset in the memory space which this block starts at, in bytes.
    pub offset: u64,

    /// The size of this memory block, in bytes.
    pub size: u64,
}

impl Memory {
    /// Consume the given number of bytes from the memory block.  This will both update the current
    /// memory blocks offset and size to account for the allocated chunk, as well as return a new
    /// Memory block with the consumed segment.
    pub fn consume(&mut self, bytes: u64) -> Result<Memory> {
        if bytes <= self.size {
            let new_block = Memory {
                offset: self.offset,
                size: bytes,
            };
            self.offset += bytes;
            self.size -= bytes;

            Ok(new_block)
        } else {
            bail!(
                "Bytes {bytes} would exceed remaining memory space {}",
                self.size
            )
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct AllocationRequest {
    pub size: u64,
    pub alignment: Option<u64>,
}

/// A specification for an individual binary to deploy on the Platform.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Binary {
    /// The name of the binary.
    pub name: String,

    /// The amount of instruction memory to request allocation for this binary.  Whether this will
    /// be from ROM or ITCM will depend on the field this binary populates.
    pub exec_mem: Option<AllocationRequest>,

    /// The amount of RAM the code should be able to allocate for uses like the data, bss, stack,
    /// grant, and other arbitrary code blocks.
    pub data_mem: Option<AllocationRequest>,

    /// The amount of stack the application should have.  This memory will exist in the ram segment
    /// and thus must be equal to or smaller, than that value.
    ///
    /// Default: Equivalent to `ram`.
    stack: Option<u64>,

    /// A separate stack allocation to be utilized during exception handling.  This memory will
    /// exist in the ram segment.
    ///
    /// Default: 0
    #[serde(default)]
    pub exception_stack: u64,
}

impl Binary {
    /// Retrieve the exec memory for the binary.  If not defined an error is returned.
    pub fn exec_mem(&self) -> Result<AllocationRequest> {
        // Note: The application should have already verified the exec memory is specified prior to
        // its utilization, so the error case should not be triggered.
        self.exec_mem
            .clone()
            .ok_or_else(|| anyhow!("Binary {} doesn't have exec mem", self.name))
    }

    /// Retrieve the data memory for the binary.  If not defined an error is returned.
    pub fn data_mem(&self) -> Result<AllocationRequest> {
        // Note: The application should have already verified the data memory is specified prior to
        // its utilization, so the error case should not be triggered.
        self.data_mem
            .clone()
            .ok_or_else(|| anyhow!("Binary {} doesn't have data mem", self.name))
    }

    /// Retrieve the stack field of the `Binary` structure.  If not defined the default is
    /// equivalent to the specified RAM value.
    pub fn stack(&self) -> Result<u64> {
        match &self.stack {
            Some(s) => Ok(*s),
            None => self.data_mem().map(|d| d.size),
        }
    }

    /// Verify that a `Binary` matches its semantic requirements.
    ///
    /// This could fail if the binary is misconfigured for any of the following reasons:
    ///     * The stack/estack exceed the RAM specification.
    ///     * The exec or data memory are incorrectly populated in regard to dynamic sizing.
    pub fn validate(&self, dynamic_sizing: bool) -> Result<()> {
        if dynamic_sizing {
            if self.exec_mem.is_some() {
                bail!(
                    "Binary {} has exec mem specified and is using dynamic sizing",
                    self.name
                );
            }

            if self.data_mem.is_some() {
                bail!(
                    "Binary {} has data mem specified and is using dynamic sizing",
                    self.name
                );
            }

            if self.stack.is_none() {
                bail!(
                    "Binary {} has no stack specified and is using dyanmic sizing",
                    self.name
                );
            }
        } else {
            if self.exec_mem.is_none() {
                bail!(
                    "Binary {} does not have exec mem specified and is not using dynamic sizing",
                    self.name
                );
            }

            if self.data_mem.is_none() {
                bail!(
                    "Binary {} does not have data mem specified and is not using dynamic sizing",
                    self.name
                );
            }
        }

        // If the data mem is specified, verify the stack and exception stack can fit within it.
        if let Some(data_mem) = &self.data_mem {
            let stack = self.stack()?;
            if stack + self.exception_stack > data_mem.size {
                bail!(
                "Binary {} ram ({:#x}) is exceeded by stack ({:#x}) and exception stack ({:#x})",
                self.name,
                data_mem.size,
                stack,
                self.exception_stack
            );
            }
        }

        Ok(())
    }

    /// Create a new Binary for testing purposes.
    #[cfg(test)]
    pub fn new_for_test(
        name: &str,
        exec_size: u64,
        ram: u64,
        stack: Option<u64>,
        exception_stack: u64,
    ) -> Self {
        Binary {
            name: name.to_string(),
            exec_mem: Some(AllocationRequest {
                size: exec_size,
                alignment: None,
            }),
            data_mem: Some(AllocationRequest {
                size: ram,
                alignment: None,
            }),
            stack,
            exception_stack,
        }
    }
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct App {
    #[serde(flatten)]
    pub binary: Binary,

    /// The amount of space in addition to the data usage of an application which must be reserved
    /// for TockOS App grants.  If not specified this will default to 4Kb.  This option is only
    /// used with Dynamic Sizing, otherwise the `data_mem` section should include this within its
    /// reservation.
    pub grant_space: Option<u64>,
}

impl App {
    /// Retrieve the amount of grant space to reserve for an application.  This is provided by the
    /// manifest or defaults to 4Kb.
    pub fn grant_space(&self) -> u64 {
        self.grant_space.unwrap_or(4096)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AllocationRequest, App, Binary, Manifest, Memory, Platform, Runtime, RuntimeMemory,
        RuntimeVariant,
    };

    #[test]
    fn memory_consume_with_room() {
        let mut test_mem = Memory {
            size: 0x10,
            offset: 0x00,
        };

        let block = test_mem.consume(8).unwrap();
        assert_eq!(block.offset, 0);
        assert_eq!(block.size, 8);

        assert_eq!(test_mem.offset, 8);
        assert_eq!(test_mem.size, 8);
    }

    #[test]
    fn memory_consume_without_room() {
        let mut test_mem = Memory {
            size: 0x10,
            offset: 0x00,
        };

        assert!(test_mem.consume(0x20).is_err());
    }

    // ==================== Binary::validate() Tests ====================

    #[test]
    fn binary_validate_default_stack_within_ram() {
        // When stack is None, it defaults to ram. With exception_stack = 0,
        // stack() + exception_stack == ram, which should pass.
        let binary = Binary::new_for_test("test", 0x100, 0x200, None, 0);
        assert!(binary.validate(false,).is_ok());
    }

    #[test]
    fn binary_validate_explicit_stack_within_ram() {
        // Explicit stack (0x80) + exception_stack (0x40) = 0xC0 < ram (0x200)
        let binary = Binary::new_for_test("test", 0x100, 0x200, Some(0x80), 0x40);
        assert!(binary.validate(false,).is_ok());
    }

    #[test]
    fn binary_validate_stack_exceeds_ram() {
        // Explicit stack (0x300) > ram (0x200), should fail
        let binary = Binary::new_for_test("test", 0x100, 0x200, Some(0x300), 0);
        assert!(binary.validate(false,).is_err());
    }

    #[test]
    fn binary_validate_exception_stack_causes_overflow() {
        // stack (0x100) fits, but stack + exception_stack (0x100 + 0x150 = 0x250) > ram (0x200)
        let binary = Binary::new_for_test("test", 0x100, 0x200, Some(0x100), 0x150);
        assert!(binary.validate(false,).is_err());
    }

    #[test]
    fn binary_validate_exact_fit() {
        // stack (0x100) + exception_stack (0x100) == ram (0x200), should pass
        let binary = Binary::new_for_test("test", 0x100, 0x200, Some(0x100), 0x100);
        assert!(binary.validate(false,).is_ok());
    }

    #[test]
    fn binary_validate_dynamic_sizing_rejects_exec_mem() {
        // With dynamic_sizing=true, exec_mem must not be specified
        let binary = Binary::new_for_test("test", 0x100, 0x200, None, 0);
        let result = binary.validate(true);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("exec mem specified"));
    }

    #[test]
    fn binary_validate_static_sizing_requires_exec_mem() {
        // With dynamic_sizing=false, exec_mem must be specified
        let binary = Binary {
            name: "test".to_string(),
            exec_mem: None,
            data_mem: Some(AllocationRequest {
                size: 0x200,
                alignment: None,
            }),
            stack: None,
            exception_stack: 0,
        };
        let result = binary.validate(false);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("does not have exec mem"));
    }

    #[test]
    fn binary_validate_dynamic_sizing_rejects_data_mem() {
        // With dynamic_sizing=true, data_mem must not be specified
        let binary = Binary {
            name: "test".to_string(),
            exec_mem: None,
            data_mem: Some(AllocationRequest {
                size: 0x200,
                alignment: None,
            }),
            stack: None,
            exception_stack: 0,
        };
        let result = binary.validate(true);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("data mem specified"));
    }

    #[test]
    fn binary_validate_static_sizing_requires_data_mem() {
        // With dynamic_sizing=false, data_mem must be specified
        let binary = Binary {
            name: "test".to_string(),
            exec_mem: Some(AllocationRequest {
                size: 0x100,
                alignment: None,
            }),
            data_mem: None,
            stack: None,
            exception_stack: 0,
        };
        let result = binary.validate(false);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("does not have data mem"));
    }

    #[test]
    fn binary_validate_dynamic_sizing_requires_stack() {
        // With dynamic_sizing=true, stack must be explicitly specified
        let binary = Binary {
            name: "test".to_string(),
            exec_mem: None,
            data_mem: None,
            stack: None,
            exception_stack: 0,
        };
        let result = binary.validate(true);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("no stack specified"));
    }

    // ==================== Manifest::validate() Tests ====================

    #[test]
    fn manifest_validate_kernel_no_apps() {
        // A manifest with only a kernel is valid.
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000, 0x1000),
            None,
            RuntimeVariant::Kernel(test_binary("kernel", 0x100, 0x100)),
            vec![],
        );
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn manifest_validate_bare_metal_no_apps() {
        // A manifest with only a bare_metal runtime is valid.
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000, 0x1000),
            None,
            RuntimeVariant::BareMetal(test_binary("bare_metal", 0x100, 0x100)),
            vec![],
        );
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn manifest_validate_bare_metal_with_apps() {
        // A manifest with a bare_metal runtime cannot also specify Tock applications.
        let manifest = test_manifest(
            test_platform(0x1000, 0x1000, 0x1000, 0x1000, 0x1000),
            None,
            RuntimeVariant::BareMetal(test_binary("bare_metal", 0x100, 0x100)),
            vec![test_app("app1", 0x100, 0x100)],
        );
        let result = manifest.validate();
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Apps are not supported with bare_metal"));
    }

    fn test_platform(
        rom_size: u64,
        itcm_size: u64,
        ram_size: u64,
        dccm_size: u64,
        handoff_size: u64,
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
            handoff: Some(Memory {
                offset: 0x40000,
                size: handoff_size,
            }),
            flash: None,
            rom_patch_funcs: None,
            storage_size: None,
        }
    }

    fn test_binary(name: &str, exec_size: u64, ram_size: u64) -> Binary {
        Binary::new_for_test(name, exec_size, ram_size, None, 0)
    }

    fn test_app(name: &str, exec_size: u64, ram_size: u64) -> App {
        App {
            binary: test_binary(name, exec_size, ram_size),
            grant_space: None,
        }
    }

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
}
