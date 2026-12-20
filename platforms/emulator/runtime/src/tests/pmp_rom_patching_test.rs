// Licensed under the Apache-2.0 license

//! Emulator runtime regression hooks for the ROM-patching PMP handoff.
//!
//! The host integration test selects a scenario through
//! `mci_reg_generic_input_wires[0]`. Before `VeeRProtectionMMLEPMP::new` runs,
//! [`pre_pmp_init`] programs the corresponding PMP CSRs in M-mode as the MCU
//! ROM would prior to jumping to Tock. On the happy paths,
//! [`verify_post_pmp_init`] reads back the PMP CSRs to prove that reserved
//! locked entries survived intact, unlocked reserved entries across both
//! `pmpcfg14` and `pmpcfg15` were reset, and kernel PMP allocation landed in
//! `(56 - N)..56` without touching `56..63`.

use crate::MCU_MEMORY_MAP;
use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_romtime::StaticRef;
use caliptra_mcu_tock_veer::pmp::AVAILABLE_ENTRIES;
use kernel::utilities::registers::interfaces::Readable;
use rv32i::csr;

const USER_MPU_ENTRIES: usize = 32;
const ROM_PATCH_FIRST_ENTRY: usize = 56;

// PMPCFG octet encodings (RISC-V Privileged Spec & css_mcu0_el2_dec_pmp_ctl.sv):
// bit 7 = L, bits 4:3 = A (01=TOR, 10=NA4), bit 0 = R.
const PMP_CFG_LOCKED_NA4_R: u8 = 0x91;
const PMP_CFG_UNLOCKED_NA4_R: u8 = 0x11;
const PMP_CFG_LOCKED_TOR_R: u8 = 0x89;
const PMP_CFG_LOCK_BIT: u8 = 0x80;
const PMP_CFG_A_MASK: u8 = 0x18;

// Word-addressed (byte_addr >> 2) ROM addresses derived from MCU_MEMORY_MAP.rom_offset.
// These exercise pmpaddr bit 29 while fitting in bits [29:0] (css_mcu0_el2_dec_pmp_ctl.sv
// masks pmpaddr[31:30] to 0).
const fn rom_pmpaddr(offset: usize) -> usize {
    ((MCU_MEMORY_MAP.rom_offset as usize) + offset) >> 2
}

const LOCKED_FIRST_ADDR: usize = rom_pmpaddr(0x1000);
const LOCKED_LAST_ADDR: usize = rom_pmpaddr(0x1004);
const UNLOCKED_PMPCFG14_ADDR: usize = rom_pmpaddr(0x1008);
const UNLOCKED_PMPCFG15_ADDR: usize = rom_pmpaddr(0x100c);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PmpPatchScenario {
    /// Lock NA4 at 56 and 63, and seed active unlocked NA4 entries at 57
    /// (`pmpcfg14`) and 62 (`pmpcfg15`).
    LockedNa4InReserved,
    /// Lock a TOR entry at the reservation boundary (entry 56).
    LockedTorAtBoundary,
    /// Lock an NA4 entry just outside the reservation (entry 55).
    LockedOutsideReserved,
    /// Lock only the last reserved entry (entry 63), leaving 56..62 unlocked
    /// so an out-of-bounds kernel write to 56 is observable on `latest`.
    LockedNa4AtLast,
}

impl PmpPatchScenario {
    fn from_wire(val: u32) -> Self {
        match val {
            1 => Self::LockedNa4InReserved,
            2 => Self::LockedTorAtBoundary,
            3 => Self::LockedOutsideReserved,
            4 => Self::LockedNa4AtLast,
            other => panic!("Unknown PMP ROM patching test scenario: {}", other),
        }
    }
}

fn read_scenario() -> PmpPatchScenario {
    let mci: StaticRef<mci::regs::Mci> =
        unsafe { StaticRef::new(MCU_MEMORY_MAP.mci_offset as *const mci::regs::Mci) };
    PmpPatchScenario::from_wire(mci.mci_reg_generic_input_wires[0].get())
}

fn pmpcfg_octet(i: usize) -> u8 {
    let shift = (i % 4) * 8;
    ((csr::CSR.pmpconfig_get(i / 4) >> shift) & 0xff) as u8
}

fn write_pmp_entry(i: usize, addr: usize, cfg_octet: u8) {
    csr::CSR.pmpaddr_set(i, addr);
    let shift = (i % 4) * 8;
    let cur = csr::CSR.pmpconfig_get(i / 4);
    let next = (cur & !(0xff << shift)) | ((cfg_octet as usize) << shift);
    csr::CSR.pmpconfig_set(i / 4, next);
    assert_eq!(
        csr::CSR.pmpaddr_get(i),
        addr,
        "pre-init pmpaddr{} write did not stick",
        i
    );
    assert_eq!(
        pmpcfg_octet(i),
        cfg_octet,
        "pre-init pmpcfg[{}] write did not stick",
        i
    );
}

/// Program pre-existing PMP entries before `VeeRProtectionMMLEPMP::new`.
pub(crate) fn pre_pmp_init() -> PmpPatchScenario {
    let scenario = read_scenario();
    caliptra_mcu_romtime::println!("[pmp-rom-patching-test] Pre-init scenario: {:?}", scenario);

    match scenario {
        PmpPatchScenario::LockedNa4InReserved => {
            write_pmp_entry(
                ROM_PATCH_FIRST_ENTRY,
                LOCKED_FIRST_ADDR,
                PMP_CFG_LOCKED_NA4_R,
            );
            write_pmp_entry(
                ROM_PATCH_FIRST_ENTRY + 1,
                UNLOCKED_PMPCFG14_ADDR,
                PMP_CFG_UNLOCKED_NA4_R,
            );
            write_pmp_entry(
                AVAILABLE_ENTRIES - 2,
                UNLOCKED_PMPCFG15_ADDR,
                PMP_CFG_UNLOCKED_NA4_R,
            );
            write_pmp_entry(
                AVAILABLE_ENTRIES - 1,
                LOCKED_LAST_ADDR,
                PMP_CFG_LOCKED_NA4_R,
            );
        }
        PmpPatchScenario::LockedTorAtBoundary => {
            // Set pmpaddr55 as the TOR lower bound (entry 55 remains OFF) so the
            // locked TOR region covers [0x8000_1000, 0x8000_1004) in ROM rather
            // than [0, 0x8000_1004) across executing kernel SRAM.
            csr::CSR.pmpaddr_set(ROM_PATCH_FIRST_ENTRY - 1, LOCKED_FIRST_ADDR);
            write_pmp_entry(
                ROM_PATCH_FIRST_ENTRY,
                LOCKED_LAST_ADDR,
                PMP_CFG_LOCKED_TOR_R,
            );
        }
        PmpPatchScenario::LockedOutsideReserved => {
            write_pmp_entry(
                ROM_PATCH_FIRST_ENTRY - 1,
                LOCKED_FIRST_ADDR,
                PMP_CFG_LOCKED_NA4_R,
            );
        }
        PmpPatchScenario::LockedNa4AtLast => {
            write_pmp_entry(
                AVAILABLE_ENTRIES - 1,
                LOCKED_LAST_ADDR,
                PMP_CFG_LOCKED_NA4_R,
            );
        }
    }

    scenario
}

fn verify_kernel_window(actual_kernel_entries: usize) {
    let kernel_start = ROM_PATCH_FIRST_ENTRY - actual_kernel_entries;

    // Entry right before the kernel window (if above user MPU) must remain OFF/empty.
    if kernel_start > USER_MPU_ENTRIES {
        let before = kernel_start - 1;
        assert_eq!(
            pmpcfg_octet(before) & (PMP_CFG_LOCK_BIT | PMP_CFG_A_MASK),
            0,
            "entry {} below kernel window was unexpectedly configured",
            before
        );
        assert_eq!(
            csr::CSR.pmpaddr_get(before),
            0,
            "entry {} below kernel window had non-zero pmpaddr",
            before
        );
    }

    // First kernel entry must be populated (catches allocation shifting upward),
    // and top kernel entry 55 must be active (catches allocation shifting downward).
    assert_ne!(
        csr::CSR.pmpaddr_get(kernel_start),
        0,
        "first kernel entry {} was not populated",
        kernel_start
    );
    let top_kernel_entry = ROM_PATCH_FIRST_ENTRY - 1;
    assert_ne!(
        pmpcfg_octet(top_kernel_entry) & PMP_CFG_A_MASK,
        0,
        "top kernel entry 55 was not configured"
    );
}

fn assert_entry_reset_off(i: usize) {
    let cfg = pmpcfg_octet(i);
    assert_eq!(
        cfg & (PMP_CFG_LOCK_BIT | PMP_CFG_A_MASK),
        0,
        "unlocked reserved entry {} was not reset to OFF (pmpcfg=0x{:02x})",
        i,
        cfg
    );
}

fn assert_entry_untouched(i: usize) {
    assert_eq!(
        pmpcfg_octet(i),
        0,
        "reserved entry {} pmpcfg was overwritten by kernel allocation",
        i
    );
    assert_eq!(
        csr::CSR.pmpaddr_get(i),
        0,
        "reserved entry {} pmpaddr was overwritten by kernel allocation",
        i
    );
}

/// Verify PMP CSR state immediately after `VeeRProtectionMMLEPMP::new` succeeds.
pub(crate) fn verify_post_pmp_init(scenario: PmpPatchScenario, actual_kernel_entries: usize) {
    match scenario {
        PmpPatchScenario::LockedNa4InReserved => {
            // Locked NA4 entries at both ends of 56..63 must be preserved verbatim.
            assert_eq!(
                pmpcfg_octet(ROM_PATCH_FIRST_ENTRY),
                PMP_CFG_LOCKED_NA4_R,
                "entry 56 pmpcfg was modified"
            );
            assert_eq!(
                csr::CSR.pmpaddr_get(ROM_PATCH_FIRST_ENTRY),
                LOCKED_FIRST_ADDR,
                "entry 56 pmpaddr was modified"
            );
            assert_eq!(
                pmpcfg_octet(AVAILABLE_ENTRIES - 1),
                PMP_CFG_LOCKED_NA4_R,
                "entry 63 pmpcfg was modified"
            );
            assert_eq!(
                csr::CSR.pmpaddr_get(AVAILABLE_ENTRIES - 1),
                LOCKED_LAST_ADDR,
                "entry 63 pmpaddr was modified"
            );

            // Seeded unlocked entries in both pmpcfg14 (57) and pmpcfg15 (62)
            // must be turned OFF; untouched entries 58..61 must remain zero.
            assert_entry_reset_off(ROM_PATCH_FIRST_ENTRY + 1);
            assert_entry_reset_off(AVAILABLE_ENTRIES - 2);
            for i in (ROM_PATCH_FIRST_ENTRY + 2)..(AVAILABLE_ENTRIES - 2) {
                assert_entry_untouched(i);
            }

            verify_kernel_window(actual_kernel_entries);
            caliptra_mcu_romtime::println!(
                "[pmp-rom-patching-test] PASS: preserved locked NA4 entries 56 & 63, reset 57 & 62, kernel entries={}",
                actual_kernel_entries
            );
        }
        PmpPatchScenario::LockedNa4AtLast => {
            // Entry 63 preserved verbatim; unlocked entries 56..62 (including
            // entry 56) must remain untouched by kernel PMP allocation.
            assert_eq!(
                pmpcfg_octet(AVAILABLE_ENTRIES - 1),
                PMP_CFG_LOCKED_NA4_R,
                "entry 63 pmpcfg was modified"
            );
            assert_eq!(
                csr::CSR.pmpaddr_get(AVAILABLE_ENTRIES - 1),
                LOCKED_LAST_ADDR,
                "entry 63 pmpaddr was modified"
            );
            for i in ROM_PATCH_FIRST_ENTRY..(AVAILABLE_ENTRIES - 1) {
                assert_entry_untouched(i);
            }

            verify_kernel_window(actual_kernel_entries);
            caliptra_mcu_romtime::println!(
                "[pmp-rom-patching-test] PASS: preserved locked NA4 entry 63, left 56..62 untouched, kernel entries={}",
                actual_kernel_entries
            );
        }
        PmpPatchScenario::LockedTorAtBoundary | PmpPatchScenario::LockedOutsideReserved => {
            panic!(
                "Scenario {:?} should not survive PMP initialization",
                scenario
            );
        }
    }
}
