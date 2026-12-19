// Licensed under the Apache-2.0 license
// insert: romtime/src/mci.rs, after the body's "{" of: pub fn set_fw_fatal_error(&self, code: u32)

/// A ninth replacement, with the eight of `redirects/`.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(self_: &Mci, code: u32) {
    self_.registers.mci_reg_fw_error_fatal.set(code);
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&Mci, u32) = __rom_patch;
