// Licensed under the Apache-2.0 license
// insert: rom/src/rom_patch.rs, after the body's "{" of: fn fatal(code: u32) -> !

/// The original is in `.text.nonpatchable`, which runs before the redirects are armed. The loop
/// uses `code` in an empty assembly statement that touches no memory, so that the target is the
/// only reason for the refusal.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(code: u32) -> ! {
    loop {
        // SAFETY: an empty statement.
        unsafe {
            core::arch::asm!("/* {0} */", in(reg) code, options(nomem, nostack, preserves_flags))
        };
    }
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(u32) -> ! = __rom_patch;
