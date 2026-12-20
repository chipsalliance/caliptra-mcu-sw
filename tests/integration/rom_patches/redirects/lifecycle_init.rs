// Licensed under the Apache-2.0 license
// insert: romtime/src/lifecycle.rs, after the body's "{" of: pub fn init(&self) -> McuResult<()>

/// LTO passes the original the field it reads, `self.registers`, instead of `&self`: the
/// replacement takes it as `self_0`, `self`'s field at byte offset 0. LTO also removed the return
/// value, as the callers unwrap a result that is always `Ok`: the replacement returns nothing.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(self_0: StaticRef<lc_ctrl::regs::LcCtrl>) {
    #[link_section = ".patch_funcs.lifecycle_init"]
    static MARKER: [u8; 30] = *b"[mcu-rom-patch] lifecycle_init";
    crate::patch_println(&MARKER, &[self_0.lc_state.get() & 0x1f]);
    crate::println!("[mcu-lcc] Initializing Lifecycle controller...");
    while !self_0.status.is_set(lc_ctrl::bits::Status::Ready) {}
    while !self_0.status.is_set(lc_ctrl::bits::Status::Initialized) {}

    crate::println!(
        "[mcu-lcc] Lifecycle state: {} (count {})",
        HexWord(self_0.lc_state.get() & 0x1f),
        self_0.lc_transition_cnt.get()
    );

    crate::println!("Lifecycle controller initialization done");
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(StaticRef<lc_ctrl::regs::LcCtrl>) = __rom_patch;
