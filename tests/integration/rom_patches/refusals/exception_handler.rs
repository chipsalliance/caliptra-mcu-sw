// Licensed under the Apache-2.0 license
// insert: rom/src/lib.rs, after the body's "{" of: pub extern "C" fn exception_handler() -> !

/// `exception_handler` runs with the trap state live, which a redirect overwrites.
#[link_section = ".patch_funcs"]
#[inline(never)]
extern "C" fn __rom_patch() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: extern "C" fn() -> ! = __rom_patch;
