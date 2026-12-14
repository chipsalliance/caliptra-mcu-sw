/* Licensed under the Apache-2.0 license */
ENTRY(_start)
MEMORY { rom (rx) : ORIGIN = 0xb0060000, LENGTH = 128K - 48 }
SECTIONS {
    .text : {
        KEEP(*(.text.init))
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
    } > rom
    .payload : {
        _payload_start = .;
        KEEP(*(.payload))
        . = ALIGN(4);
        _payload_end = .;
    } > rom
    .data : { *(.data .data.* .sdata .sdata.*) } > rom
    .bss (NOLOAD) : { *(.bss .bss.* .sbss .sbss.*) } > rom
    /DISCARD/ : { *(.eh_frame*) }
}
ASSERT(_payload_end <= ORIGIN(rom) + LENGTH(rom), "MCU1 ROM loader/payload exceeds ROM");
ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "Stackless loader cannot use mutable globals");
