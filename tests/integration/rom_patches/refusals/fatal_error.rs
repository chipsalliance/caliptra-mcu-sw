// Licensed under the Apache-2.0 license
// insert: rom/src/lib.rs, after the body's "{" of: pub fn fatal_error(error: caliptra_mcu_error::McuError) -> !

/// The original is one 2-byte jump, shorter than the word a redirect arms.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(error: caliptra_mcu_error::McuError) -> ! {
    loop {
        core::hint::black_box(&error);
    }
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(caliptra_mcu_error::McuError) -> ! = __rom_patch;
