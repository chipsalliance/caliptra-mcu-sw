// Licensed under the Apache-2.0 license
// insert: rom/src/rom.rs, after the body's "{" of: let matches = || {

/// The original is the closure `matches`: its replacement is nested in the closure's body. LTO
/// passes the closure the fields it reads through its captures, named after the closure's own
/// argument `_1`: the `Soc` registers, and the digest. It takes the registers as a reference, not a
/// `StaticRef`, which is passed as an integer: reads through a pointer argument touch only argument
/// memory, as in the original, which callers may rely on.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(_1_0_0: &soc::regs::Soc, _1_4_0: &[u32; 12]) -> bool {
    #[link_section = ".patch_funcs.owner_pk_hash_matches"]
    static MARKER: [u8; 37] = *b"[mcu-rom-patch] owner_pk_hash_matches";
    caliptra_mcu_romtime::patch_println(&MARKER, &[_1_4_0[0], _1_0_0.cptra_owner_pk_hash[0].get()]);
    let mut i = 0;
    while i < _1_4_0.len() {
        match (_1_0_0.cptra_owner_pk_hash.get(i), _1_4_0.get(i)) {
            (Some(register), Some(expected)) => {
                if register.get() != *expected {
                    return false;
                }
            }
            _ => break,
        }
        i += 1;
    }
    true
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&soc::regs::Soc, &[u32; 12]) -> bool = __rom_patch;
