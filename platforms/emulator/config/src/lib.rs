// Licensed under the Apache-2.0 license

#![cfg_attr(target_arch = "riscv32", no_std)]

pub mod flash;
use caliptra_mcu_config::{McuMemoryMap, McuStraps, MemoryRegionType};

pub const EMULATOR_MEMORY_MAP: McuMemoryMap = McuMemoryMap {
    rom_offset: 0x8000_0000,
    rom_size: 128 * 1024,
    rom_stack_size: 0x2f00,
    rom_estack_size: 0x100,
    rom_properties: MemoryRegionType::MEMORY,

    dccm_offset: 0x5000_0000,
    dccm_size: 16 * 1024,
    dccm_properties: MemoryRegionType::MEMORY,

    sram_offset: 0x4000_0000,
    // 1 MB SRAM declared.  Default `devel` builds use the full region; `release`
    // builds (selected by `xtask runtime-build --profile release`) use a linker
    // layout that fits in the lower 512 KB to mirror the real device.  Setting
    // the const to the larger value covers both cases at runtime — the release
    // image just doesn't reference the upper half.
    sram_size: 1024 * 1024,
    sram_properties: MemoryRegionType::MEMORY,

    storage_size: 0x400,

    pic_offset: 0x6000_0000,
    pic_properties: MemoryRegionType::MMIO,

    i3c_offset: 0x2000_4000,
    i3c_size: 0x1000,
    i3c_properties: MemoryRegionType::MMIO,

    i3c1_offset: 0x2000_5000,
    i3c1_size: 0x1000,
    i3c1_properties: MemoryRegionType::MMIO,

    mci_offset: 0x2100_0000,
    mci_size: 0xe0_0000,
    mci_properties: MemoryRegionType::MMIO,

    mbox_offset: 0x3002_0000,
    mbox_size: 0x28,
    mbox_properties: MemoryRegionType::MMIO,

    soc_offset: 0x3003_0000,
    soc_size: 0x5e0,
    soc_properties: MemoryRegionType::MMIO,

    otp_offset: 0x7000_0000,
    otp_size: 0x140,
    otp_properties: MemoryRegionType::MMIO,

    lc_offset: 0x7000_0400,
    lc_size: 0x8c,
    lc_properties: MemoryRegionType::MMIO,
    handoff_offset: 0x5000_3C00,
    handoff_size: 1024,

    staging_sram_offset: 0xb00c_0000,
    // The emulator's staging SRAM is 1 MiB. The window stops 4 KiB short: the last 4 KiB
    // (`staging_sram_offset + staging_sram_size`..) hold the ROM patch blob, which the ROM reads
    // on every pass, so nothing else may use them.
    staging_sram_size: 1024 * 1024 - 4 * 1024,
};

/// AXI address at which the emulated Caliptra reaches MCI. The emulator's AXI
/// simulation uses FPGA-like addresses, so this differs from
/// `EMULATOR_MEMORY_MAP.mci_offset`, where the MCU sees MCI.
pub const EMULATOR_CALIPTRA_AXI_MCI_OFFSET: u64 = 0xa800_0000;

const ACTIVE_I3C: u8 = if cfg!(feature = "active-i3c1") { 1 } else { 0 };

// A nonzero manufacturer serial number provisioned into the emulator's UEID fuse.
pub const EMULATOR_UEID_SERIAL_NUMBER: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
];

pub const EMULATOR_MCU_STRAPS: McuStraps = McuStraps {
    active_i3c: ACTIVE_I3C,
    ..McuStraps::default()
};

/// Default privileged (PL0) AXI user for MCI mailbox 0 in the emulator.
pub const DEFAULT_MCU_MBOX_AXI_PAUSER: u32 = 0xcccc_cccc;

/// Privileged (PL0) AXI users for MCI mailbox 0.
pub const EMULATOR_MCU_MBOX0_PL0_AXI_USERS: &[u32] = &[DEFAULT_MCU_MBOX_AXI_PAUSER, 0xdddd_dddd];

/// The MRAC value which should be populated for this memory map.  This corresponds to a value
/// utilized within the global start assembly and thus must be unmangled.
#[no_mangle]
pub static MRAC_VALUE: u32 = EMULATOR_MEMORY_MAP.compute_mrac();
