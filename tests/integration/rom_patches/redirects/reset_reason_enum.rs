// Licensed under the Apache-2.0 license
// insert: romtime/src/mci.rs, after the body's "{" of: pub fn reset_reason_enum(&self) -> McuResetReason

/// Returns an enum. Every ROM pass picks its boot flow by it, so the replacement returns exactly
/// the variants the original returns.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(self_: &Mci) -> McuResetReason {
    let register = &self_.registers.mci_reg_reset_reason;
    let warm_reset = register.read(mci::bits::ResetReason::WarmReset) != 0;
    let fw_boot_upd = register.read(mci::bits::ResetReason::FwBootUpdReset) != 0;
    let fw_hitless_upd = register.read(mci::bits::ResetReason::FwHitlessUpdReset) != 0;
    let reason = match (warm_reset, fw_boot_upd, fw_hitless_upd) {
        (false, false, false) => McuResetReason::ColdBoot,
        (true, false, false) => McuResetReason::WarmReset,
        (false, true, false) => McuResetReason::FirmwareBootReset,
        (false, false, true) => McuResetReason::FirmwareHitlessUpdate,
        _ => McuResetReason::Invalid,
    };
    reason
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&Mci) -> McuResetReason = __rom_patch;
