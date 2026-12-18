// Licensed under the Apache-2.0 license
// insert: rom/src/rom.rs, after the body's "{" of: pub fn set_cptra_wdt_cfg(&self, index: usize, value: u32)

/// Takes the receiver, but LTO passes the original the field it reads, `self.registers`.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(self_: &Soc, index: usize, value: u32) {
    if let Some(reg) = self_.registers.cptra_wdt_cfg.get(index) {
        reg.set(value);
    }
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&Soc, usize, u32) = __rom_patch;
