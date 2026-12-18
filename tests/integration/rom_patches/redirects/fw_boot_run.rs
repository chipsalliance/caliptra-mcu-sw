// Licensed under the Apache-2.0 license
// insert: rom/src/fw_boot.rs, after the body's "{" of: fn run(env: &mut RomEnv, params: RomParameters) -> !

/// A trait method's replacement is nested in the method the same way. The original never returns,
/// so the replacement must not either: it ends in the jump to the firmware. It keeps all that the
/// original does: the hooks, the checkpoint and milestone, and the check that the firmware is
/// there. With `println!`, a string it shares with `FwHitlessUpdate::run` would move in `.rodata`,
/// which the builder refuses, so it prints from its own statics.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(env: &mut RomEnv, params: RomParameters) -> ! {
    #[link_section = ".patch_funcs.fw_boot_run"]
    static MARKER: [u8; 27] = *b"[mcu-rom-patch] fw_boot_run";
    #[link_section = ".patch_funcs.fw_boot_run"]
    static STARTING: [u8; 37] = *b"[mcu-rom] Starting fw boot reset flow";
    #[link_section = ".patch_funcs.fw_boot_run"]
    static INVALID: [u8; 34] = *b"Invalid firmware detected; halting";
    #[link_section = ".patch_funcs.fw_boot_run"]
    static JUMPING: [u8; 29] = *b"[mcu-rom] Jumping to firmware";
    if let Some(hooks) = params.hooks {
        hooks.pre_fw_boot();
    }
    caliptra_mcu_romtime::patch_println(&STARTING, &[]);
    env.mci
        .set_flow_checkpoint(McuRomBootStatus::FirmwareBootFlowStarted.into());

    let firmware_offset =
        process_firmware_headers(env, &params, params.mcu_image_header_size as u32);
    caliptra_mcu_romtime::patch_println(&MARKER, &[firmware_offset]);
    // SAFETY: the memory map is a constant, and the firmware entry is in MCU SRAM.
    let firmware_entry = unsafe { MCU_MEMORY_MAP.sram_offset } + firmware_offset;
    if unsafe { core::ptr::read_volatile(firmware_entry as *const u32) } == 0 {
        caliptra_mcu_romtime::patch_println(&INVALID, &[]);
        fatal_error(McuError::ROM_FW_BOOT_INVALID_FIRMWARE);
    }

    caliptra_mcu_romtime::patch_println(&JUMPING, &[]);
    env.mci
        .set_flow_milestone(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE.into());
    if let Some(hooks) = params.hooks {
        hooks.post_fw_boot();
    }
    // SAFETY: the firmware was loaded at its entry, checked above.
    unsafe { core::arch::asm!("jr {0}", in(reg) firmware_entry, options(noreturn)) }
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&mut RomEnv, RomParameters) -> ! = __rom_patch;
