// Licensed under the Apache-2.0 license
// append: romtime/src/lib.rs

/// Prints `text`, then each of `values` in hex, as one line on the emulator console. A helper for
/// replacements: it is in `.patch_funcs` with them, and uses neither `core::fmt` nor constants,
/// which would add to the ROM's `.rodata`. It writes each byte with an assembly store declared to
/// touch no memory, so a replacement that prints still touches only the memory its original does,
/// which the builder requires: the console is not memory the ROM reads.
#[link_section = ".patch_funcs"]
#[inline(never)]
pub fn patch_println(text: &[u8], values: &[u32]) {
    let put = |byte: u8| {
        // SAFETY: stores `byte` to the emulator console register, which no code reads. An FPGA run
        // would need the FPGA console here.
        #[cfg(target_arch = "riscv32")]
        unsafe {
            core::arch::asm!(
                "sb {byte}, 0({console})",
                byte = in(reg) byte,
                console = in(reg) 0x1000_1041u32,
                options(nostack, nomem, preserves_flags)
            )
        };
        #[cfg(not(target_arch = "riscv32"))]
        let _ = byte;
    };
    for byte in text {
        put(*byte);
    }
    for value in values {
        put(b' ');
        let mut shift = 32;
        while shift > 0 {
            shift -= 4;
            let nibble = (value >> shift) as u8 & 0xf;
            put(if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' - 10 + nibble
            });
        }
    }
    put(b'\n');
}
