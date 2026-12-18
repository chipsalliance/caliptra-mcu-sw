// Licensed under the Apache-2.0 license
// insert: rom/src/rom.rs, after the body's "{" of: pub(crate) fn wait_for_firmware_ready_with(

/// Nested in a generic function: the ROM has only its instances, so the replacement has no
/// original.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(self_: &Soc, mci: &caliptra_mcu_romtime::Mci) {
    core::hint::black_box((self_, mci));
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&Soc, &caliptra_mcu_romtime::Mci) = __rom_patch;
