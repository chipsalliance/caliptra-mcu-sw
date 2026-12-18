/*++

Licensed under the Apache-2.0 license.

File Name:

    rom_patch.rs

Abstract:

    ROM patching: populates the MCI ROM Patch SRAM from the patch blob, probes
    the patch SRAM (after populating it, or when an earlier pass left a patch),
    arms the PMP redirects (entries 56..63) and installs the redirect handler.
    In lifecycle states whose hardware refuses the patch SRAM, the ROM boots
    unpatched.

    Platform contract. A platform ROM built with the `rom-patching` hardware
    capability must:

    - call `populate_probe_and_arm(blob)` from its `main`, before any other
      ROM code runs. `main` itself must be in `.text.nonpatchable`
      (`#[link_section = ".text.nonpatchable"]`), and `blob` is the platform's
      patch blob area (it stands in for the OTP read on silicon);
    - in its `start.s`, export `_exception_handler` (`.global`) and set `mtvec`
      at reset to `_nonpatchable_fault_handler` instead of
      `_exception_handler`. This module then sets `mtvec` for the rest of the
      pass: to the redirect handler, or back to `_exception_handler`;
    - define the `rom_patch_funcs` window (patch SRAM base + 0x48, and its
      capacity) in its firmware-bundler manifest, which gives the linker
      symbols `PATCH_FUNCS_START` and `PATCH_FUNCS_LENGTH`;
    - build its ROM with the firmware bundler, which, given the window above,
      builds it for ROM patching (see `firmware-bundler/src/rom_patching/`):
      among others, it aligns every function to 4 bytes, so that one NA4 PMP
      entry covers the first instruction word of a redirected function;
    - define `MCU_MEMORY_MAP` (see `rom.rs`). Its `mci_offset`, `lc_offset`
      and `rom_offset` are read at run time, also by the assembly below.

    Everything in this file is non-patchable: it runs before the redirects
    are armed (populate, probe, arm) or while they are armed (the redirect
    handler), so a redirect on it would never fire or would recurse. Rules for
    editing it:

    - Functions are `#[link_section = ".text.nonpatchable"]` and
      `#[inline(never)]`; only tiny helpers are `#[inline(always)]`.
    - No panics, no `memcpy`/`memset`, no jump tables, and no calls into
      patchable code (the UART printer and `fatal_error` included).
    - Only 32-bit writes to the patch SRAM (the hardware rejects narrower
      ones).

--*/

use crate::MCU_MEMORY_MAP;
use caliptra_mcu_config::McuMemoryMap;
use caliptra_mcu_error::McuError;
use caliptra_mcu_otp_lifecycle::LifecycleControllerState;
use caliptra_mcu_registers_generated::{lc_ctrl, mci};
use caliptra_mcu_rom_patch::{
    apply, PatchSram, Regions, MAX_REDIRECTS, OP_START, PATCH_FUNCS_OFFSET,
    PATCH_FUNCS_OFFSET_WORDS, REDIRECT_COUNT_OFFSET, REDIRECT_ENTRY_SIZE, REDIRECT_TABLE_OFFSET,
    TOTAL_WORDS_OFFSET, WORD_BYTES,
};
use core::mem::offset_of;
use core::ptr::{addr_of, read_volatile, write_volatile};

/// Size of the patch blob area each platform passes to [`populate_probe_and_arm`].
pub use caliptra_mcu_rom_patch::BLOB_AREA_SIZE;

/// Byte offset of `mci_offset` in `McuMemoryMap`, for the assembly below.
const MEMORY_MAP_MCI_OFFSET: usize = offset_of!(McuMemoryMap, mci_offset);
const HW_FLOW_STATUS_OFFSET: usize = offset_of!(mci::regs::Mci, mci_reg_hw_flow_status);
const FW_ERROR_FATAL_OFFSET: usize = offset_of!(mci::regs::Mci, mci_reg_fw_error_fatal);
const FW_EXTENDED_ERROR_INFO_OFFSET: usize =
    offset_of!(mci::regs::Mci, mci_reg_fw_extended_error_info);
const MCU_NMI_VECTOR_OFFSET: usize = offset_of!(mci::regs::Mci, mci_reg_mcu_nmi_vector);
/// `HW_FLOW_STATUS.mcu_rom_patch_active`: set by the first patch SRAM write,
/// cleared only by a cold reset.
const ROM_PATCH_ACTIVE: u32 = mci::bits::HwFlowStatus::McuRomPatchActive.mask
    << mci::bits::HwFlowStatus::McuRomPatchActive.shift;
/// Byte offset of `FW_EXTENDED_ERROR_INFO[i]`. Index 0 is used by the
/// `test-rom-hooks` instrumentation; `_nonpatchable_fault_handler` uses 1..=3.
const fn fw_extended_error_info_offset(i: usize) -> usize {
    FW_EXTENDED_ERROR_INFO_OFFSET + i * WORD_BYTES
}

const LC_STATUS_OFFSET: usize = offset_of!(lc_ctrl::regs::LcCtrl, status);
const LC_STATE_OFFSET: usize = offset_of!(lc_ctrl::regs::LcCtrl, lc_state);
const LC_STATUS_INITIALIZED: u32 =
    lc_ctrl::bits::Status::Initialized.mask << lc_ctrl::bits::Status::Initialized.shift;
const LC_STATUS_STATE_ERROR: u32 =
    lc_ctrl::bits::Status::StateError.mask << lc_ctrl::bits::Status::StateError.shift;
/// `LC_STATE` holds the 5-bit state repeated six times.
const LC_STATE_REPEAT: u32 = 0x0210_8421;
const LC_TEST_UNLOCKED0: u32 = LifecycleControllerState::TestUnlocked0 as u32;
const LC_DEV: u32 = LifecycleControllerState::Dev as u32;

/// The hardware allows patch SRAM accesses only in TEST_UNLOCKED0..7,
/// TEST_LOCKED0..6 and DEV (states 1..=16), initialized and without a state error.
#[inline(always)]
const fn lc_allows_patching(status: u32, lc_state: u32) -> bool {
    let state = lc_state & 0x1f;
    status & LC_STATUS_INITIALIZED != 0
        && status & LC_STATUS_STATE_ERROR == 0
        && state >= LC_TEST_UNLOCKED0
        && state <= LC_DEV
        && lc_state == state * LC_STATE_REPEAT
}

/// First PMP entry used for ROM patch redirects. Entries `PMP_FIRST_ENTRY..`
/// `PMP_FIRST_ENTRY + PMP_ENTRY_COUNT` must match `ROM_PATCH_ENTRY_RANGE` in
/// `runtime/kernel/veer/src/pmp.rs`, which reserves them in Tock. The two
/// constants are separate for now.
const PMP_FIRST_ENTRY: usize = 56;
/// Number of PMP entries used for ROM patch redirects, one per redirect.
const PMP_ENTRY_COUNT: usize = 8;
/// CSR number of `pmpaddr<PMP_FIRST_ENTRY>`.
const PMPADDR_FIRST: usize = 0x3B0 + PMP_FIRST_ENTRY;
/// `pmpcfg` lane value of an armed entry: L=1, A=NA4, X=0, W=0, R=1. Only
/// instruction fetch of the target word faults; data reads still work.
const PMP_CFG_NA4_LOCKED_R: u32 = 0x91;

// The assembly uses these offsets as 12-bit load and store immediates.
const _: () = assert!(MEMORY_MAP_MCI_OFFSET.is_multiple_of(4) && MEMORY_MAP_MCI_OFFSET < 2048);
const _: () = assert!(fw_extended_error_info_offset(3) < 2048);
const _: () = assert!(HW_FLOW_STATUS_OFFSET == 0x34);
const _: () = assert!(FW_ERROR_FATAL_OFFSET == 0x60);
const _: () = assert!(FW_EXTENDED_ERROR_INFO_OFFSET == 0x70);
const _: () = assert!(MCU_NMI_VECTOR_OFFSET == 0x110);
const _: () = assert!(ROM_PATCH_ACTIVE == 1 << 4);
const _: () = assert!(PMP_ENTRY_COUNT == MAX_REDIRECTS);
const _: () = assert!(PMP_FIRST_ENTRY + PMP_ENTRY_COUNT == 64);
// Entries 56..63 are lanes 0..3 of pmpcfg14 and pmpcfg15, as `arm` assumes.
const _: () = assert!(PMP_FIRST_ENTRY == 14 * 4);
const _: () = assert!(PMPADDR_FIRST == 0x3E8);
const _: () = assert!(PATCH_FUNCS_OFFSET == 0x48);
const _: () = assert!(TOTAL_WORDS_OFFSET == 0);
const _: () = {
    let mut state = 0;
    while state <= 23 {
        let allowed = state >= 1 && state <= 16;
        assert!(lc_allows_patching(LC_STATUS_INITIALIZED, state * LC_STATE_REPEAT) == allowed);
        state += 1;
    }
    let (ok, dev) = (LC_STATUS_INITIALIZED, LC_DEV * LC_STATE_REPEAT);
    assert!(!lc_allows_patching(0, dev));
    assert!(!lc_allows_patching(ok | LC_STATUS_STATE_ERROR, dev));
    assert!(!lc_allows_patching(ok, dev ^ (1 << 5)));
};

extern "C" {
    // Linker script symbols; only their addresses are meaningful. The
    // platform manifest sets the `.patch_funcs` window (patch SRAM base +
    // `PATCH_FUNCS_OFFSET`, and its capacity in bytes).
    static PATCH_FUNCS_START: u8;
    static PATCH_FUNCS_LENGTH: u8;
    static PATCHABLE_TEXT_START: u8;
    static PATCHABLE_TEXT_END: u8;

    // Assembly below and in the platform's start.s.
    fn rom_patch_redirect_handler();
    fn rom_patch_probe(last_word: usize);
    fn _nonpatchable_fault_handler();
    fn _exception_handler();
}

/// Address of the MCI register at byte offset `offset`, from the platform
/// memory map.
#[inline(always)]
fn mci_reg(offset: usize) -> usize {
    // SAFETY: `MCU_MEMORY_MAP` is a constant the platform defines.
    (unsafe { MCU_MEMORY_MAP.mci_offset } as usize).wrapping_add(offset)
}

#[inline(always)]
fn read_lc_reg(offset: usize) -> u32 {
    // SAFETY: lifecycle controller register from the platform memory map.
    unsafe { read_volatile((MCU_MEMORY_MAP.lc_offset as usize).wrapping_add(offset) as *const u32) }
}

/// Patch SRAM base address, from the linker's `.patch_funcs` window.
#[inline(always)]
fn patch_sram_base() -> usize {
    (addr_of!(PATCH_FUNCS_START) as usize).wrapping_sub(PATCH_FUNCS_OFFSET)
}

/// `.patch_funcs` capacity in bytes, from the linker's `.patch_funcs` window.
#[inline(always)]
fn patch_funcs_capacity() -> usize {
    addr_of!(PATCH_FUNCS_LENGTH) as usize
}

/// Writes the patch SRAM sequentially from its base, one word at a time.
struct PatchSramWriter {
    addr: usize,
}

impl PatchSram for PatchSramWriter {
    #[inline(always)]
    fn push(&mut self, word: u32) {
        // SAFETY: `apply` pushes at most `PATCH_FUNCS_OFFSET` + capacity bytes
        // from the base, all inside the patch SRAM.
        unsafe { write_volatile(self.addr as *mut u32, word) };
        self.addr = self.addr.wrapping_add(WORD_BYTES);
    }
}

#[inline(always)]
fn write_mtvec(handler: usize) {
    // SAFETY: `handler` is a 4-byte aligned trap handler (direct mode).
    unsafe { core::arch::asm!("csrw mtvec, {0}", in(reg) handler, options(nostack)) };
}

#[inline(always)]
fn fence_i() {
    // SAFETY: instruction fence, no memory or register effects.
    unsafe { core::arch::asm!("fence.i", options(nostack)) };
}

/// Runs on every ROM pass, from the platform's `main`, before any other ROM
/// code. `blob` is the platform's patch blob area; only the size its Start
/// Header declares is read.
///
/// - `mcu_rom_patch_active` clear, blob starts with a Start Header: populate the
///   patch SRAM, probe it, then arm.
/// - `mcu_rom_patch_active` set: an earlier pass populated the patch SRAM;
///   probe it, then arm. The blob is not read.
/// - Otherwise there is no patch: restore `mtvec` to `_exception_handler`.
///
/// In a lifecycle state that refuses the patch SRAM, the first two cases boot
/// unpatched as in the third.
///
/// Every failure is fatal: it is reported in `FW_ERROR_FATAL` and the ROM halts.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
pub fn populate_probe_and_arm(blob: &[u8]) {
    // SAFETY: MCI register address from the platform memory map.
    let hw_flow_status = unsafe { read_volatile(mci_reg(HW_FLOW_STATUS_OFFSET) as *const u32) };
    let active = hw_flow_status & ROM_PATCH_ACTIVE != 0;
    // Every pass with the flag clear and a Start Header in the blob populates. The
    // blob stands in for OTP, which is constant, so a bad blob fails the same way
    // on every pass. With the flag set the blob is not read at all.
    if !active {
        let blob_has_patch = match blob.first() {
            // SAFETY: `first` is a reference into the blob area the platform passed.
            Some(first) => (unsafe { read_volatile(first) }) == OP_START,
            None => false,
        };
        if !blob_has_patch {
            write_mtvec(_exception_handler as *const () as usize);
            return;
        }
    }
    // Elsewhere every patch SRAM access is a bus error that would halt every
    // boot, including after a DEV to PROD transition and a warm reset (the flag
    // survives it). Writes refused after the Caliptra core left reset are not
    // visible in any register: a later pass with the flag clear still halts.
    if !lc_allows_patching(read_lc_reg(LC_STATUS_OFFSET), read_lc_reg(LC_STATE_OFFSET)) {
        write_mtvec(_exception_handler as *const () as usize);
        return;
    }

    // VeeR reports AXI load and store bus errors as imprecise NMIs (mcause
    // 0xF000_0000 / 0xF000_0001), which bypass mtvec, so route them to the
    // silent handler before touching the patch SRAM. The previous vector is
    // saved and written back before returning, so the silent handler is the NMI
    // vector only while populate, probe and arm run. Known limitation: an NMI
    // raised later by the redirect handler's table read goes to whatever vector
    // the ROM or runtime set by then, as without patching.
    let nmi_vector = mci_reg(MCU_NMI_VECTOR_OFFSET);
    // SAFETY: MCI register address from the platform memory map.
    let saved_nmi_vector = unsafe { read_volatile(nmi_vector as *const u32) };
    // SAFETY: as above.
    unsafe {
        write_volatile(
            nmi_vector as *mut u32,
            _nonpatchable_fault_handler as *const () as usize as u32,
        )
    };

    let base = patch_sram_base();
    if !active {
        populate(base, blob);
    }
    // After populate as well as on later passes. On silicon populate's stores
    // are posted, and a rejected write (for example a patch SRAM smaller than
    // the configured window) raises an imprecise NMI. The probe's dependent
    // load of the last written word makes that fault happen inside the probe
    // window, while the NMI vector still points at
    // `_nonpatchable_fault_handler`, not after the vector is restored.
    probe(base);
    arm(base);
    // SAFETY: as above.
    unsafe { write_volatile(nmi_vector as *mut u32, saved_nmi_vector) };
}

/// Writes the patch in the blob to the patch SRAM. Fatal if the blob is
/// rejected or holds no patch.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
fn populate(base: usize, blob: &[u8]) {
    let regions = Regions {
        // SAFETY: `MCU_MEMORY_MAP` is a constant the platform defines.
        rom_base: unsafe { MCU_MEMORY_MAP.rom_offset },
        patchable_start: addr_of!(PATCHABLE_TEXT_START) as u32,
        patchable_end: addr_of!(PATCHABLE_TEXT_END) as u32,
        patch_sram_base: base as u32,
        patch_funcs_capacity: patch_funcs_capacity() as u32,
    };
    let mut sram = PatchSramWriter { addr: base };
    match apply(blob, &regions, &mut sram) {
        Err(err) => fatal(u32::from(err)),
        // Unreachable after the Start Header check in the caller.
        Ok(None) => fatal(u32::from(McuError::ROM_PATCH_EXCEPTION)),
        Ok(Some(_)) => fence_i(),
    }
}

/// Checks that an earlier pass finished writing the patch SRAM.
///
/// The hardware writes the patch SRAM in order and fails reads at or above
/// the write pointer, so reading the last word `apply` wrote proves every
/// earlier word was written. `total_words` is the first word written, so it
/// is readable whenever the flag is set.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
fn probe(base: usize) {
    // SAFETY: patch SRAM address; word 0 is written whenever the flag is set.
    let total_words = unsafe { read_volatile((base + TOTAL_WORDS_OFFSET) as *const u32) } as usize;
    let max_words = PATCH_FUNCS_OFFSET_WORDS + patch_funcs_capacity() / WORD_BYTES;
    // `apply` always writes at least one `.patch_funcs` word after the table.
    if total_words <= PATCH_FUNCS_OFFSET_WORDS || total_words > max_words {
        fatal(u32::from(McuError::ROM_PATCH_INCOMPLETE));
    }
    // A fault on this read reaches `_nonpatchable_fault_handler`, which
    // reports `ROM_PATCH_INCOMPLETE`.
    // SAFETY: the address is inside the patch SRAM (bounds checked above).
    unsafe { rom_patch_probe(base.wrapping_add((total_words - 1) * WORD_BYTES)) };
}

/// Arms PMP entry `PMP_FIRST_ENTRY + k` on the `k`-th redirect target if
/// `count > k`, and sets its lane in `cfg`. Unrolled, with a constant CSR
/// number, so there is no jump table.
macro_rules! arm_entry {
    ($k:literal, $base:ident, $count:ident, $cfg:ident) => {
        if $count > $k {
            let target = read_volatile(
                ($base + REDIRECT_TABLE_OFFSET + $k * REDIRECT_ENTRY_SIZE) as *const u32,
            );
            core::arch::asm!(
                "csrw {csr}, {addr}",
                csr = const PMPADDR_FIRST + $k,
                addr = in(reg) target >> 2,
                options(nostack),
            );
            $cfg |= PMP_CFG_NA4_LOCKED_R << (8 * ($k % 4));
        }
    };
}

/// Arms one NA4 PMP entry per redirect in the patch SRAM table, then
/// installs the redirect handler. The entries stay locked until the next MCU
/// reset.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
fn arm(base: usize) {
    // SAFETY: patch SRAM addresses inside the table, and PMP and mtvec CSR
    // writes. A table read that faults reaches `_nonpatchable_fault_handler`.
    unsafe {
        let mut count = read_volatile((base + REDIRECT_COUNT_OFFSET) as *const u32);
        if count > MAX_REDIRECTS as u32 {
            count = MAX_REDIRECTS as u32;
        }
        // All addresses first: the lock bit in a cfg lane also freezes its
        // pmpaddr.
        let mut cfg14 = 0u32; // entries 56..59
        let mut cfg15 = 0u32; // entries 60..63
        arm_entry!(0, base, count, cfg14);
        arm_entry!(1, base, count, cfg14);
        arm_entry!(2, base, count, cfg14);
        arm_entry!(3, base, count, cfg14);
        arm_entry!(4, base, count, cfg15);
        arm_entry!(5, base, count, cfg15);
        arm_entry!(6, base, count, cfg15);
        arm_entry!(7, base, count, cfg15);
        core::arch::asm!(
            "csrw pmpcfg14, {c14}",
            "csrw pmpcfg15, {c15}",
            "fence.i",
            "csrw mtvec, {handler}",
            c14 = in(reg) cfg14,
            c15 = in(reg) cfg15,
            handler = in(reg) rom_patch_redirect_handler as *const () as usize,
            options(nostack),
        );
    }
}

/// Reports `code` in MCI `FW_ERROR_FATAL` and halts in a loop. No UART and no
/// `fatal_error()`: both are patchable code.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
fn fatal(code: u32) -> ! {
    // SAFETY: MCI register address from the platform memory map.
    unsafe { write_volatile(mci_reg(FW_ERROR_FATAL_OFFSET) as *mut u32, code) };
    loop {
        core::hint::spin_loop();
    }
}

/// Redirect handler scratch for t1..t3 (the handler has no stack); t0 is
/// parked in mscratch.
#[no_mangle]
static mut ROM_PATCH_HANDLER_SCRATCH: [u32; 3] = [0; 3];

// Non-patchable trap handlers and the patch SRAM probe.
//
// `rom_patch_redirect_handler` is installed in mtvec (direct mode) by `arm`.
// On an instruction access fault (mcause 1) whose mepc is a redirect target,
// it sets mepc to the replacement and returns, with every register as it was
// at trap entry. A fault inside the handler itself goes to
// `_nonpatchable_fault_handler`; any other trap goes to the platform's
// `_exception_handler` with every register restored.
//
// `_nonpatchable_fault_handler` is mtvec from reset until this module sets it
// to the redirect handler or back to `_exception_handler`, and the NMI vector
// while populate, probe and arm run (the previous NMI vector is restored before
// returning). It uses no stack, makes no calls and prints nothing. It reads the
// MCI base from `MCU_MEMORY_MAP`, records mcause, mepc and mtval in
// FW_EXTENDED_ERROR_INFO[1..=3], reports ROM_PATCH_INCOMPLETE if mepc is in the
// probe window and ROM_PATCH_EXCEPTION otherwise, and halts in a loop.
//
// `rom_patch_probe(a0)` loads the word at a0, the last word written to the
// patch SRAM. A read at or above the hardware write pointer is a bus error,
// which VeeR may report as an imprecise NMI taken some instructions after
// the load. The window [rom_patch_probe_start, rom_patch_probe_end) therefore
// also holds an instruction that uses the loaded value (it stalls until the
// load completes), a fence and a nop, so the NMI's mepc stays in the window.
core::arch::global_asm!(
    ".pushsection .text.nonpatchable,\"ax\",@progbits",
    ".balign 4",
    ".global rom_patch_redirect_handler",
    "rom_patch_redirect_handler:",
    "    csrw mscratch, t0",
    "    la   t0, ROM_PATCH_HANDLER_SCRATCH",
    "    sw   t1, 0(t0)",
    "    sw   t2, 4(t0)",
    "    sw   t3, 8(t0)",
    "    csrr t1, mcause",
    "    li   t2, 1",
    "    bne  t1, t2, 3f",
    // t0 = patch SRAM base, t1 = redirect count clamped to the PMP entries.
    "    la   t0, PATCH_FUNCS_START",
    "    addi t0, t0, -{patch_funcs_off}",
    "    lw   t1, {count_off}(t0)",
    "    li   t2, {max}",
    "    bleu t1, t2, 1f",
    "    mv   t1, t2",
    "1:",
    "    addi t0, t0, {table_off}",
    "    csrr t2, mepc",
    "2:",
    "    beqz t1, 3f",
    "    lw   t3, 0(t0)",
    "    beq  t3, t2, 4f",
    "    addi t0, t0, {entry_size}",
    "    addi t1, t1, -1",
    "    j    2b",
    // Match: resume at the replacement.
    "4:",
    "    lw   t3, 4(t0)",
    "    csrw mepc, t3",
    "    la   t0, ROM_PATCH_HANDLER_SCRATCH",
    "    lw   t1, 0(t0)",
    "    lw   t2, 4(t0)",
    "    lw   t3, 8(t0)",
    "    csrr t0, mscratch",
    "    mret",
    // Not a redirect. A fault in this handler re-entered it and overwrote the
    // saved registers; that path is fatal, so they are not needed.
    "3:",
    "    csrr t1, mepc",
    "    la   t2, rom_patch_redirect_handler",
    "    bltu t1, t2, 5f",
    "    la   t2, rom_patch_redirect_handler_end",
    "    bgeu t1, t2, 5f",
    "    j    _nonpatchable_fault_handler",
    "5:",
    "    la   t0, ROM_PATCH_HANDLER_SCRATCH",
    "    lw   t1, 0(t0)",
    "    lw   t2, 4(t0)",
    "    lw   t3, 8(t0)",
    "    csrr t0, mscratch",
    "    j    _exception_handler",
    ".global rom_patch_redirect_handler_end",
    "rom_patch_redirect_handler_end:",
    "",
    ".balign 4",
    ".global _nonpatchable_fault_handler",
    "_nonpatchable_fault_handler:",
    // t0 = MCI base, from the platform memory map in ROM.
    "    la   t0, MCU_MEMORY_MAP",
    "    lw   t0, {map_mci_off}(t0)",
    "    csrr t1, mcause",
    "    sw   t1, {ext_info_1}(t0)",
    "    csrr t1, mepc",
    "    sw   t1, {ext_info_2}(t0)",
    "    csrr t2, mtval",
    "    sw   t2, {ext_info_3}(t0)",
    "    li   t2, {exception}",
    "    la   t3, rom_patch_probe_start",
    "    bltu t1, t3, 1f",
    "    la   t3, rom_patch_probe_end",
    "    bgeu t1, t3, 1f",
    "    li   t2, {incomplete}",
    "1:",
    "    sw   t2, {fatal_off}(t0)",
    "2:",
    "    j    2b",
    "",
    ".balign 4",
    ".global rom_patch_probe",
    "rom_patch_probe:",
    ".global rom_patch_probe_start",
    "rom_patch_probe_start:",
    "    lw   t0, 0(a0)",
    "    add  t0, t0, zero",
    "    fence",
    "    nop",
    ".global rom_patch_probe_end",
    "rom_patch_probe_end:",
    "    ret",
    ".popsection",
    patch_funcs_off = const PATCH_FUNCS_OFFSET,
    count_off = const REDIRECT_COUNT_OFFSET,
    max = const MAX_REDIRECTS,
    table_off = const REDIRECT_TABLE_OFFSET,
    entry_size = const REDIRECT_ENTRY_SIZE,
    map_mci_off = const MEMORY_MAP_MCI_OFFSET,
    ext_info_1 = const fw_extended_error_info_offset(1),
    ext_info_2 = const fw_extended_error_info_offset(2),
    ext_info_3 = const fw_extended_error_info_offset(3),
    fatal_off = const FW_ERROR_FATAL_OFFSET,
    exception = const McuError::ROM_PATCH_EXCEPTION.0.get(),
    incomplete = const McuError::ROM_PATCH_INCOMPLETE.0.get(),
);
