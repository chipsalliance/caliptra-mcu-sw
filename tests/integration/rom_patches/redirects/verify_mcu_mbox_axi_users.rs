// Licensed under the Apache-2.0 license
// insert: rom/src/rom.rs, after the body's "{" of: pub fn verify_mcu_mbox_axi_users(

/// A free function, passed the field of `mci` it reads, as `mci_0`. Its callers use the `Result`,
/// so the replacement returns the same errors. Its closure is inlined into it (a closure called out
/// of line would land in `.text`, which the builder refuses), and is not passed to generic code,
/// which would build a new instance of that code in the ROM. The calls to
/// `Mci::read_mbox0_valid_axi_user`, which this patch also redirects, trap and run that
/// replacement, which returns here.
#[link_section = ".patch_funcs"]
#[inline(never)]
fn __rom_patch(
    mci_0: StaticRef<mci::regs::Mci>,
    expected: &McuMboxAxiUserConfig,
) -> Result<(), McuError> {
    #[link_section = ".patch_funcs.verify_mcu_mbox_axi_users"]
    static MARKER: [u8; 41] = *b"[mcu-rom-patch] verify_mcu_mbox_axi_users";
    caliptra_mcu_romtime::patch_println(
        &MARKER,
        &[
            expected.mbox0_users[0].unwrap_or(0),
            expected.mbox1_users[0].unwrap_or(0),
        ],
    );
    let mci = Mci::new(mci_0);
    let lock_matches = |expected: Option<&bool>, actual: Option<bool>| {
        expected.copied().unwrap_or(false) == actual.unwrap_or(false)
    };

    let mut i = 0;
    while i < MCU_MBOX_USERS {
        if let Some(Some(user)) = expected.mbox0_users.get(i) {
            if mci.read_mbox0_valid_axi_user(i).unwrap_or(0) != *user {
                return Err(McuError::ROM_SOC_MCU_MBOX0_AXI_USER_VERIFY_FAILED);
            }
        }
        if !lock_matches(expected.mbox0_locks.get(i), mci.read_mbox0_axi_user_lock(i)) {
            return Err(McuError::ROM_SOC_MCU_MBOX0_AXI_USER_LOCK_VERIFY_FAILED);
        }
        i += 1;
    }

    let mut i = 0;
    while i < MCU_MBOX_USERS {
        if let Some(Some(user)) = expected.mbox1_users.get(i) {
            if mci.read_mbox1_valid_axi_user(i).unwrap_or(0) != *user {
                return Err(McuError::ROM_SOC_MCU_MBOX1_AXI_USER_VERIFY_FAILED);
            }
        }
        if !lock_matches(expected.mbox1_locks.get(i), mci.read_mbox1_axi_user_lock(i)) {
            return Err(McuError::ROM_SOC_MCU_MBOX1_AXI_USER_LOCK_VERIFY_FAILED);
        }
        i += 1;
    }

    caliptra_mcu_romtime::println!("[mcu-rom] MCU mailbox AXI user verification passed");
    Ok(())
}

#[used]
#[link_section = ".patch_funcs.keep"]
static KEEP: fn(StaticRef<mci::regs::Mci>, &McuMboxAxiUserConfig) -> Result<(), McuError> =
    __rom_patch;
