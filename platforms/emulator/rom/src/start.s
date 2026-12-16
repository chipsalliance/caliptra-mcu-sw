/*++

Licensed under the Apache-2.0 license.

File Name:

    start.s

Abstract:

    File contains startup code for bare-metal RISCV program

--*/

.option norvc

.section .text.init
.global _start
_start:

.option push
.option norelax
    la gp, GLOBAL_POINTER
.option pop

    # Initialize the stack pointer
    la sp, STACK_TOP

    # Interrupts are disabled within the ROM, so the only possible trap trigger is an exception.
    # As such, configure mtvec with the address of the exception handler in direct mode.
    # ROM_RESET_MTVEC is _exception_handler, or _nonpatchable_fault_handler when the ROM is built
    # with ROM patching; the patching code then sets the handler for the rest of the pass.
    la t0, ROM_RESET_MTVEC
    csrw mtvec, t0

    # Initialize MRAC (Region Access Control Register)
    # MRAC controls cacheability and side effects for 16 memory regions (256MB each)
    # The value is computed from the memory map at build time
    # CSR address 0x7c0 = MRAC register
    #
    # The MRAC_VALUE is defined by the emulator config library, based on the used memory windows.
    la     t0, MRAC_VALUE
    lw     t1, 0(t0)
    csrw   0x7c0, t1

    # Copy BSS
    la t0, BSS_START
    la t1, BSS_END
copy_bss:
    bge t0, t1, end_copy_bss
    sw x0, 0(t0)
    addi t0, t0, 4
    j copy_bss
end_copy_bss:

    # Copy data
    la t0, ROM_DATA_START
    la t1, DATA_START
    la t2, DATA_END
copy_data:
    bge t1, t2, end_copy_data
    lw t3, 0(t0)
    sw t3, 0(t1)
    addi t0, t0, 4
    addi t1, t1, 4
    j copy_data
end_copy_data:

    # call main entry point
    call main

    # exit the emulator
    la t0, EMU_CTRL_EXIT
    sw zero, 0(t0)

.section .data
.equ  EMU_CTRL_EXIT, 0x2000F000

.section .text.init
.align 8
.global _exception_handler
_exception_handler:
    # Save the SP to mscratch
    csrw mscratch, sp

    # Switch to the exception stack
    la sp, ESTACK_START

    # Switch to the exception handler function
    jal exception_handler
