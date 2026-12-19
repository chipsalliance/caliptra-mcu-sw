// Licensed under the Apache-2.0 license
// insert: rom/src/cold_boot.rs, after the body's "{" of: fn recover_locked_dot_or_fail(

/// The original takes more than 8 argument words after LTO, which `fastcc` passes differently
/// from the replacement's C convention.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(
    _env: &mut RomEnv,
    _dot_fuses: &crate::DotFuses,
    _params: &RomParameters,
    _dot_flash: &dyn crate::hil::FlashStorage,
    _i3c_base: I3cRegs,
    original_err: McuError,
    _preserve_original_err: bool,
) -> Option<OwnerPkHash> {
    fatal_error(original_err)
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(
    &mut RomEnv,
    &crate::DotFuses,
    &RomParameters,
    &dyn crate::hil::FlashStorage,
    I3cRegs,
    McuError,
    bool,
) -> Option<OwnerPkHash> = __rom_patch;
