// Licensed under the Apache-2.0 license
// append: romtime/src/lib.rs

/// Prints `text`, then each of `values` in hex, as one line on the emulator console. A helper for
/// replacements: it is in `.patch_funcs` with them, and uses neither `core::fmt` nor constants,
/// which would add to the ROM's `.rodata`. Only replacements whose original memory effects
/// permit UART writes use this helper; read-only replacements are traced by the host.
#[link_section = ".patch_funcs"]
#[inline(never)]
pub fn patch_println(text: &[u8], values: &[u32]) {
    let put = |byte: u8| {
        // SAFETY: the artifact builder selects the platform's console register.
        #[cfg(target_arch = "riscv32")]
        unsafe {
            #[cfg(not(rom_patch_fpga_console))]
            core::ptr::write_volatile(0x1000_1041 as *mut u8, byte);
            #[cfg(rom_patch_fpga_console)]
            core::ptr::write_volatile(0xa401_1014 as *mut u32, u32::from(byte) | 0x100);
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
