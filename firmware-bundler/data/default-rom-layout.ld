
/* Licensed under the Apache-2.0 license. */

ENTRY(_start)

/*
 * The last 48 bytes of the ROM image are reserved for a SHA-384 digest that is
 * appended by the build step (see `append_rom_digest`). Carve them out of the
 * ROM region so the linker refuses to place code or rodata there.
 */
ROM_DIGEST_SIZE = 48;

MEMORY
{
  ROM   (rx) : ORIGIN = ROM_START, LENGTH = ROM_LENGTH - ROM_DIGEST_SIZE
  RAM  (rwx) : ORIGIN = RAM_START, LENGTH = RAM_LENGTH /* dedicated SRAM for the ROM stack */
  HANDOFF (rw) : ORIGIN = HANDOFF_ADDR, LENGTH = HANDOFF_SIZE
  PATCH_FUNCS (rx) : ORIGIN = PATCH_FUNCS_START, LENGTH = PATCH_FUNCS_LENGTH
}

SECTIONS
{

    .text :
    {
        *(.text.init )
        /* Non-patchable code runs before the PMP redirects are armed. The
           patchable range is [PATCHABLE_TEXT_START, PATCHABLE_TEXT_END). */
        NONPATCHABLE_TEXT_START = .;
        *(.text.nonpatchable .text.nonpatchable.*)
        PATCHABLE_TEXT_START = .;
        /* The firmware bundler fills this in: sorted by name for a ROM built
           for ROM patching (firmware-bundler/src/rom_patching/). */
        $PATCHABLE_TEXT_INPUT
        PATCHABLE_TEXT_END = .;
        *(.rodata*)
        . = ALIGN(4);
    } > ROM

    ROM_DATA = .;

    /* Replacement functions run from the MCI ROM Patch SRAM. The section is
       linked at its patch SRAM address and kept in the ELF (PROGBITS) so the
       patch builder can read its bytes; the ROM objcopy removes it from the
       ROM image. It is empty unless a build tags code into it. It is padded
       to 8 bytes: VeeR fetches aligned 64-bit groups, and the patch SRAM
       rejects reads of unwritten words. The patch builder finds the keep
       statics between PATCH_FUNCS_KEEP_START and PATCH_FUNCS_KEEP_END. */
    .patch_funcs :
    {
        *(.patch_funcs)
        PATCH_FUNCS_KEEP_START = .;
        KEEP(*(.patch_funcs.keep))
        PATCH_FUNCS_KEEP_END = .;
        *(.patch_funcs.*)
        . = ALIGN(8);
    } > PATCH_FUNCS

    .stack (NOLOAD):
    {
        . = ALIGN(4);
        . = . + STACK_SIZE;
        . = ALIGN(4);
    } > RAM

    .estack (NOLOAD):
    {
        . = ALIGN(4);
        . = . + ESTACK_SIZE;
        . = ALIGN(4);
        PROVIDE(ESTACK_START = . );
    } > RAM

    /DISCARD/ :
    {
        *(.eh_frame*)
    }

    .data : AT(ROM_DATA)
    {
        . = ALIGN(4);
        *(.data*);
        *(.sdata*);
        . = ALIGN(4);
        PROVIDE( GLOBAL_POINTER = . + 0x800 );
        . = ALIGN(4);
    } > RAM

    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        *(.bss*)
        *(.sbss*)
        *(COMMON)
        . = ALIGN(4);
    } > RAM

    /* We reserve 1 KB at the end of DCCM for the handoff table.
       This must be 1KB aligned because the runtime requires DCCM regions
       to be 1KB aligned for MEIVT (Machine External Interrupt Vector Table). */
    .handoff (NOLOAD) :
    {
        KEEP(*(.handoff))
    } > HANDOFF

    _end = . ;

    /DISCARD/ :
    {
        *(.eh_frame*)
    }
}

BSS_START = ADDR(.bss);
BSS_END = BSS_START + SIZEOF(.bss);
DATA_START = ADDR(.data);
DATA_END = DATA_START + SIZEOF(.data);
ROM_DATA_START = LOADADDR(.data);
STACK_TOP = ORIGIN(RAM) + SIZEOF(.stack);
STACK_ORIGIN = ORIGIN(RAM);

/* Non-patchable code is only linked in by ROM patching, which also needs the
   `.patch_funcs` window. */
ASSERT(PATCHABLE_TEXT_START == NONPATCHABLE_TEXT_START || PATCH_FUNCS_LENGTH > 0, "ROM patching code needs a .patch_funcs window: set rom_patch_funcs in the platform manifest")

/* The 8-byte padding of .patch_funcs keeps whole 64-bit fetch groups only if
   the section starts 8-byte aligned. */
ASSERT(PATCH_FUNCS_START % 8 == 0, "rom_patch_funcs in the platform manifest must start 8-byte aligned")
