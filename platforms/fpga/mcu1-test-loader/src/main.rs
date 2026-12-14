// Licensed under the Apache-2.0 license

#![cfg_attr(target_arch = "riscv32", no_std)]
#![cfg_attr(target_arch = "riscv32", no_main)]

#[cfg(target_arch = "riscv32")]
#[used]
#[link_section = ".payload"]
static RUNTIME: [u8; include_bytes!(env!("MCU1_RUNTIME_BIN")).len()] =
    *include_bytes!(env!("MCU1_RUNTIME_BIN"));

#[cfg(target_arch = "riscv32")]
core::arch::global_asm!(
    r#"
    .section .text.init, "ax"
    .global _start
_start:
    csrw mie, zero
    csrci mstatus, 8
    la t0, failed
    csrw mtvec, t0
    li t0, {mrac}
    csrw 0x7c0, t0
    fence.i
    la a0, boot_message
    jal ra, print

    # Initialize ECC before any SRAM or DCCM read.
    li t0, 0xa9c00000
    li t1, 0xa9c80000
1:  sw zero, 0(t0)
    addi t0, t0, 4
    bltu t0, t1, 1b
    li t0, 0x50000000
    li t1, 0x50004000
2:  sw zero, 0(t0)
    addi t0, t0, 4
    bltu t0, t1, 2b
    la a0, copy_message
    jal ra, print

    la t0, _payload_start
    la t1, _payload_end
    li t2, 0xa9c00000
3:  lw t3, 0(t0)
    sw t3, 0(t2)
    addi t0, t0, 4
    addi t2, t2, 4
    bltu t0, t1, 3b

    # Authorize the first 128 KiB for instruction fetch (4-KiB blocks minus one).
    li t0, 0xa900010c
    li t1, 31
    sw t1, 0(t0)
    lw t2, 0(t0)
    bne t1, t2, failed
    la a0, jump_message
    jal ra, print
    fence rw, rw
    fence.i
    li t0, 0xa9c00000
    jr t0

    .balign 4
failed:
    la a0, failed_message
    jal ra, print
4:  wfi
    j 4b
print:
    li t3, 0xa4011014
5:  lbu t4, 0(a0)
    beqz t4, 6f
    ori t4, t4, 0x100
    sw t4, 0(t3)
    addi a0, a0, 1
    j 5b
6:  ret
    .section .rodata
boot_message: .asciz "[mcu1-loader] SRAM initialization\n"
copy_message: .asciz "[mcu1-loader] Copying runtime\n"
jump_message: .asciz "[mcu1-loader] Jumping to SRAM\n"
failed_message: .asciz "[mcu1-loader] Fatal boot error\n"
"#,
    mrac = const caliptra_mcu_config_fpga::FPGA_MEMORY_MAP.compute_mrac(),
);

#[cfg(target_arch = "riscv32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(not(target_arch = "riscv32"))]
fn main() {
    eprintln!("MCU1 test loader must be built for riscv32imc-unknown-none-elf");
    std::process::exit(1);
}
