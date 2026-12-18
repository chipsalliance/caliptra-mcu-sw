// Licensed under the Apache-2.0 license
// insert: romtime/src/mci.rs, after the body's "{" of: pub fn read_mbox0_valid_axi_user(&self, index: usize) -> Option<u32>

/// Returns an `Option<u32>`, in two registers. It also runs when the replacement of
/// `verify_mcu_mbox_axi_users` calls the original: the call traps and redirects here, and this
/// returns into that replacement. It takes the registers as a reference, not a `StaticRef`, which
/// is passed as an integer: reads through a pointer argument touch only argument memory, as in the
/// original, which callers may rely on.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(self_0: &mci::regs::Mci, index: usize) -> Option<u32> {
    #[link_section = ".patch_funcs.read_mbox0_valid_axi_user"]
    static MARKER: [u8; 41] = *b"[mcu-rom-patch] read_mbox0_valid_axi_user";
    let user = match self_0.mci_reg_mbox0_valid_axi_user.get(index) {
        Some(register) => Some(register.get()),
        None => None,
    };
    crate::patch_println(&MARKER, &[index as u32, user.unwrap_or(0)]);
    user
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&mci::regs::Mci, usize) -> Option<u32> = __rom_patch;
