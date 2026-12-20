// Licensed under the Apache-2.0 license
// insert: romtime/src/mci.rs, after the body's "{" of: pub fn configure_wdt(&self, wdt1_timeout: u64, wdt2_timeout: u64)

/// A method: the replacement takes the receiver as its first argument, `self_`. Each `u64` comes in
/// a register pair, as for the original.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(self_: &Mci, wdt1_timeout: u64, wdt2_timeout: u64) {
    #[link_section = ".patch_funcs.configure_wdt"]
    static MARKER: [u8; 29] = *b"[mcu-rom-patch] configure_wdt";
    crate::patch_println(
        &MARKER,
        &[
            (wdt1_timeout >> 32) as u32,
            wdt1_timeout as u32,
            (wdt2_timeout >> 32) as u32,
            wdt2_timeout as u32,
        ],
    );
    let registers = &self_.registers;
    registers.mci_reg_wdt_timer1_timeout_period[0].set(wdt1_timeout as u32);
    registers.mci_reg_wdt_timer1_timeout_period[1].set((wdt1_timeout >> 32) as u32);
    registers.mci_reg_wdt_timer2_timeout_period[0].set(wdt2_timeout as u32);
    registers.mci_reg_wdt_timer2_timeout_period[1].set((wdt2_timeout >> 32) as u32);
    registers.mci_reg_wdt_timer1_ctrl.set(1);
    registers.mci_reg_wdt_timer1_en.set(1);
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&Mci, u64, u64) = __rom_patch;
