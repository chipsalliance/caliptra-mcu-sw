// Licensed under the Apache-2.0 license

//! Test-only raw MCU transactions. Invalid accesses must fault in hardware,
//! rather than being rejected by the ROM patch parser.

use core::ptr::{read_volatile, write_volatile};

const MCI: usize = caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.mci_offset as usize;
const SRAM: usize = MCI + 0x20_0000;
const WORDS: usize = 4096 / 4;
const STATUS: usize = MCI + 0x34;
const ERROR: usize = MCI + 0x60;
const INFO: usize = MCI
    + core::mem::offset_of!(
        caliptra_mcu_registers_generated::mci::regs::Mci,
        mci_reg_fw_extended_error_info
    );
const WIRES: usize = MCI
    + core::mem::offset_of!(
        caliptra_mcu_registers_generated::mci::regs::Mci,
        mci_reg_generic_input_wires
    );
const NMI: usize = MCI + 0x110;
const GO: usize = MCI
    + core::mem::offset_of!(
        caliptra_mcu_registers_generated::mci::regs::Mci,
        mci_reg_cptra_boot_go
    );
const FAIL: u32 = 0xf052_0001;
const ACTIVE: u32 = 1 << 4;
const FETCH_WORDS: usize = 16;

extern "C" {
    fn _nonpatchable_fault_handler();
}

static TARGET_VALUES: [u32; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

macro_rules! patch_target {
    ($target:ident, $replacement:ident, $index:literal) => {
        #[no_mangle]
        #[inline(never)]
        pub extern "C" fn $target() -> u32 {
            unsafe { read_volatile(TARGET_VALUES.as_ptr().add($index)) }
        }

        #[no_mangle]
        #[link_section = ".patch_funcs"]
        pub extern "C" fn $replacement() -> u32 {
            0x100 + $index
        }
    };
}

patch_target!(rom_patch_hw_target0, rom_patch_hw_replacement0, 0);
patch_target!(rom_patch_hw_target1, rom_patch_hw_replacement1, 1);
patch_target!(rom_patch_hw_target2, rom_patch_hw_replacement2, 2);
patch_target!(rom_patch_hw_target3, rom_patch_hw_replacement3, 3);
patch_target!(rom_patch_hw_target4, rom_patch_hw_replacement4, 4);
patch_target!(rom_patch_hw_target5, rom_patch_hw_replacement5, 5);
patch_target!(rom_patch_hw_target6, rom_patch_hw_replacement6, 6);
patch_target!(rom_patch_hw_target7, rom_patch_hw_replacement7, 7);

#[used]
#[link_section = ".patch_funcs.keep"]
static REPLACEMENTS: [extern "C" fn() -> u32; 8] = [
    rom_patch_hw_replacement0,
    rom_patch_hw_replacement1,
    rom_patch_hw_replacement2,
    rom_patch_hw_replacement3,
    rom_patch_hw_replacement4,
    rom_patch_hw_replacement5,
    rom_patch_hw_replacement6,
    rom_patch_hw_replacement7,
];

#[inline(always)]
unsafe fn read(addr: usize) -> u32 {
    read_volatile(addr as *const u32)
}

#[inline(always)]
unsafe fn write(addr: usize, value: u32) {
    write_volatile(addr as *mut u32, value);
    core::arch::asm!("fence iorw, iorw", options(nostack));
}

#[inline(always)]
fn stop() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[inline(always)]
unsafe fn require(condition: bool) {
    if !condition {
        write(ERROR, FAIL);
        stop();
    }
}

#[inline(always)]
unsafe fn execute(addr: usize) {
    core::arch::asm!("fence.i", options(nostack));
    let function: unsafe extern "C" fn() = core::mem::transmute(addr);
    function();
}

#[inline(always)]
unsafe fn fill() {
    for i in 0..WORDS {
        write(SRAM + i * 4, 0x5a00_0000 ^ i as u32);
    }
}

#[link_section = ".text.nonpatchable"]
pub fn run() -> ! {
    unsafe {
        write(
            NMI,
            _nonpatchable_fault_handler as *const () as usize as u32,
        );
        let scenario = read(WIRES);
        let active = read(STATUS) & ACTIVE;
        write(INFO, 0x5052_0000 | scenario);
        write(INFO + 16, active);
        match scenario {
            1 => {
                require(active == 0);
                write(SRAM, 0x5a00_0000);
                require(read(STATUS) & ACTIVE != 0);
                for i in 1..WORDS {
                    write(SRAM + i * 4, 0x5a00_0000 ^ i as u32);
                }
                for i in 0..WORDS {
                    require(read(SRAM + i * 4) == 0x5a00_0000 ^ i as u32);
                }
                require(read(STATUS) & ACTIVE != 0);
            }
            2 => write(SRAM + 4, 1),
            3 => write_volatile(SRAM as *mut u8, 1),
            4 => write_volatile(SRAM as *mut u16, 1),
            5 => {
                write(SRAM, 1);
                write(SRAM, 2);
            }
            6 => {
                write(SRAM, 1);
                write(SRAM + 8, 2);
            }
            7 => {
                read(SRAM);
            }
            8 => {
                write(SRAM, 1);
                read(SRAM + 4);
            }
            9 => {
                write(SRAM, 0x0000_8067);
                execute(SRAM + 4);
            }
            10 => {
                // Populate a complete fetch line, not just the RET word:
                // VeeR can fetch ahead of the instruction being executed.
                for i in 0..FETCH_WORDS {
                    write(SRAM + i * 4, 0x0000_8067);
                }
                execute(SRAM);
            }
            11 => {
                write(SRAM, 0x1234_5678);
                require(read_volatile(SRAM as *const u8) == 0x78);
                require(read_volatile((SRAM + 1) as *const u8) == 0x56);
                require(read_volatile(SRAM as *const u16) == 0x5678);
                require(read_volatile((SRAM + 2) as *const u16) == 0x1234);
            }
            12 | 15 | 21 => {
                write(SRAM, 0x1234_5678);
                write(GO, 1);
                let mut ready = false;
                for _ in 0..1_000_000 {
                    if read(STATUS) & 0xf == 8 {
                        ready = true;
                        break;
                    }
                }
                require(ready);
                if scenario == 12 {
                    write(SRAM + 4, 2);
                } else {
                    require(read(SRAM) == 0x1234_5678);
                }
            }
            13 | 14 => {
                fill();
                if scenario == 13 {
                    write(SRAM + WORDS * 4, 1);
                } else {
                    // The surrounding MCI decode hole returns zero without an
                    // AXI error. It must not alias valid patch SRAM.
                    require(read(SRAM + WORDS * 4) == 0);
                }
                require(read(SRAM) == 0x5a00_0000);
                require(read(SRAM + (WORDS - 1) * 4) == 0x5a00_03ff);
            }
            16 => {
                if active == 0 {
                    for i in 0..FETCH_WORDS {
                        write(SRAM + i * 4, 0x0000_8067);
                    }
                    write(INFO, 0x5054_0000 | scenario);
                    stop();
                }
                require(read(SRAM) == 0x0000_8067);
                execute(SRAM);
                // Succeeds only if warm reset preserved the write pointer.
                write(SRAM + FETCH_WORDS * 4, 0x1234_5678);
                require(read(SRAM + FETCH_WORDS * 4) == 0x1234_5678);
            }
            20 => {
                let map = caliptra_mcu_config_fpga::FPGA_MEMORY_MAP;
                let blob = core::slice::from_raw_parts(
                    (map.staging_sram_offset + map.staging_sram_size) as *const u8,
                    5 * 1024,
                );
                caliptra_mcu_rom_common::rom_patch::populate_probe_and_arm(blob);
                require(rom_patch_hw_target0() == 0x100);
                require(rom_patch_hw_target1() == 0x101);
                require(rom_patch_hw_target2() == 0x102);
                require(rom_patch_hw_target3() == 0x103);
                require(rom_patch_hw_target4() == 0x104);
                require(rom_patch_hw_target5() == 0x105);
                require(rom_patch_hw_target6() == 0x106);
                require(rom_patch_hw_target7() == 0x107);
            }
            _ => require(false),
        }
        if matches!(scenario, 2..=9 | 12) {
            // A dependent load and fence keep posted access errors in this
            // test window. Success here means hardware accepted an invalid access.
            core::arch::asm!("fence iorw, iorw", options(nostack));
            write(ERROR, FAIL);
            stop();
        }
        write(INFO, 0x5053_0000 | scenario);
        stop();
    }
}
