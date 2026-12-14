/* Licensed under the Apache-2.0 license */
ENTRY(_start)
MEMORY {
    rom (rx) : ORIGIN = 0xa9c00000, LENGTH = 128K
    ram (rw) : ORIGIN = 0xa9c20000, LENGTH = 384K
    dccm (rw) : ORIGIN = 0x50000000, LENGTH = 16K
}
SECTIONS {
    .text : {
        KEEP(*(.riscv.start))
        KEEP(*(.riscv.trap))
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > rom
    .stack (NOLOAD) : {
        . = ALIGN(16);
        _sstack = .;
        KEEP(*(.stack_buffer))
        _estack = .;
    } > ram
    .data : {
        . = ALIGN(4);
        _srelocate = .;
        *(.data .data.* .sdata .sdata.*)
        . = ALIGN(4);
        _erelocate = .;
    } > ram AT > rom
    _etext = LOADADDR(.data);
    __global_pointer$ = _srelocate + 0x800;
    .bss (NOLOAD) : {
        . = ALIGN(4);
        _szero = .;
        *(.bss .bss.* .sbss .sbss.*)
        . = ALIGN(4);
        _ezero = .;
    } > ram
    /* Match the primary VeeR fast-interrupt vector placement in local DCCM. */
    _pic_vector_table = ORIGIN(dccm) + LENGTH(dccm) - 1024;
    /DISCARD/ : { *(.eh_frame*) }
}
