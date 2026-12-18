// Licensed under the Apache-2.0 license
// insert: rom/src/rom.rs, after the body's "{" of: pub fn pk_hash_volatile_lock(&self, otp: &Otp, mci: &Mci, selected_index: usize)

/// LTO removed the receiver, which the original does not use: the replacement leaves it out.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(otp: &Otp, mci: &Mci, selected_index: usize) {
    #[link_section = ".patch_funcs.pk_hash_volatile_lock"]
    static MARKER: [u8; 37] = *b"[mcu-rom-patch] pk_hash_volatile_lock";
    let input_wires = mci.registers.mci_reg_generic_input_wires[1].get();
    caliptra_mcu_romtime::patch_println(&MARKER, &[selected_index as u32, input_wires]);
    if (input_wires & Soc::PK_HASH_SKIP_LOCK_STRAPPING_MASK) != 0 {
        caliptra_mcu_romtime::println!(
            "[mcu-fuse-write] PK Hash provisioning mode detected, skipping vendor PK hash lock."
        );
    } else {
        caliptra_mcu_romtime::println!(
            "[mcu-fuse-write] Locking vendor PK hash slots from index {}",
            selected_index
        );
        if let Err(err) = otp.volatile_lock(selected_index) {
            caliptra_mcu_romtime::println!(
                "[mcu-rom] Vendor PK lock error: {}",
                HexWord(err.into())
            );
            fatal_error(err);
        }
    }
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(&Otp, &Mci, usize) = __rom_patch;
