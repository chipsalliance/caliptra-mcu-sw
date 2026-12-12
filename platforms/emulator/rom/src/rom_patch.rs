/*++

Licensed under the Apache-2.0 license.

File Name:

    rom_patch.rs

Abstract:

    ROM patching: populates the MCI ROM Patch SRAM from the patch blob, probes
    the patch SRAM (after populating it, or when an earlier pass left a patch),
    arms the PMP redirects (entries 56..63) and installs the redirect handler.

    `populate_probe_and_arm` runs on every ROM pass, from `main`, before
    `rom_entry`. Everything in this file is non-patchable: it runs before the
    redirects are armed (populate, probe, arm) or while they are armed (the
    redirect handler), so a redirect on it would never fire or would recurse.
    Rules for editing it:

    - Functions are `#[link_section = ".text.nonpatchable"]` and
      `#[inline(never)]`; only tiny helpers are `#[inline(always)]`.
    - No panics, no `memcpy`/`memset`, no jump tables, and no calls into
      patchable code (the UART printer and `fatal_error` included).
    - Only 32-bit accesses to the patch SRAM.

--*/

use caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP;
use caliptra_mcu_error::McuError;
use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_rom_patch::{
    apply, PatchSram, Regions, MAX_REDIRECTS, OP_START, PATCH_FUNCS_OFFSET,
    PATCH_FUNCS_OFFSET_WORDS, REDIRECT_COUNT_OFFSET, REDIRECT_ENTRY_SIZE, REDIRECT_TABLE_OFFSET,
    TOTAL_WORDS_OFFSET, WORD_BYTES,
};
use core::mem::offset_of;
use core::ptr::{addr_of, read_volatile, write_volatile};

const MCI_BASE: usize = EMULATOR_MEMORY_MAP.mci_offset as usize;
const HW_FLOW_STATUS_OFFSET: usize = offset_of!(mci::regs::Mci, mci_reg_hw_flow_status);
const FW_ERROR_FATAL_OFFSET: usize = offset_of!(mci::regs::Mci, mci_reg_fw_error_fatal);
const FW_EXTENDED_ERROR_INFO_OFFSET: usize =
    offset_of!(mci::regs::Mci, mci_reg_fw_extended_error_info);
const MCU_NMI_VECTOR_OFFSET: usize = offset_of!(mci::regs::Mci, mci_reg_mcu_nmi_vector);
const HW_FLOW_STATUS: usize = MCI_BASE + HW_FLOW_STATUS_OFFSET;
const FW_ERROR_FATAL: usize = MCI_BASE + FW_ERROR_FATAL_OFFSET;
const MCU_NMI_VECTOR: usize = MCI_BASE + MCU_NMI_VECTOR_OFFSET;
/// `HW_FLOW_STATUS.mcu_rom_patch_active`: set by the first patch SRAM write,
/// cleared only by a cold reset.
const ROM_PATCH_ACTIVE: u32 = mci::bits::HwFlowStatus::McuRomPatchActive.mask
    << mci::bits::HwFlowStatus::McuRomPatchActive.shift;
/// Byte offset of `FW_EXTENDED_ERROR_INFO[i]`. Index 0 is used by the
/// `test-rom-hooks` instrumentation; `_nonpatchable_fault_handler` uses 1..=3.
const fn fw_extended_error_info_offset(i: usize) -> usize {
    FW_EXTENDED_ERROR_INFO_OFFSET + i * WORD_BYTES
}
/// Writing an exit code here stops the emulator (see `io::exit_emulator`).
const EMULATOR_EXIT: usize = 0x1000_2000;

/// Patch blob in MCU SRAM. It stands in for the OTP read on silicon.
const BLOB_ADDR: usize = 0x400F_6000;
/// Size of the patch blob area. The whole area is passed to `apply`, which
/// reads only the size the Start Header declares.
const BLOB_SIZE: usize = 1024;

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

const _: () = assert!(MCI_BASE == 0x2100_0000);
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

extern "C" {
    // Linker script symbols; only their addresses are meaningful. The
    // platform manifest sets the `.patch_funcs` window (patch SRAM base +
    // `PATCH_FUNCS_OFFSET`, and its capacity in bytes).
    static PATCH_FUNCS_START: u8;
    static PATCH_FUNCS_LENGTH: u8;
    static PATCHABLE_TEXT_START: u8;
    static PATCHABLE_TEXT_END: u8;

    // Assembly below and in start.s.
    fn rom_patch_redirect_handler();
    fn rom_patch_probe(last_word: usize);
    fn _nonpatchable_fault_handler();
    fn _exception_handler();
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

/// Runs on every ROM pass, before `rom_entry`.
///
/// - `mcu_rom_patch_active` clear, blob starts with a Start Header: populate the
///   patch SRAM, probe it, then arm.
/// - `mcu_rom_patch_active` set: an earlier pass populated the patch SRAM;
///   probe it, then arm.
/// - Otherwise there is no patch: restore `mtvec` to `_exception_handler`.
///
/// Every failure is fatal and reported in `FW_ERROR_FATAL`.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
pub fn populate_probe_and_arm() {
    // SAFETY: MCI register address from the emulator memory map.
    let active = unsafe { read_volatile(HW_FLOW_STATUS as *const u32) } & ROM_PATCH_ACTIVE != 0;
    // Every pass with the flag clear and a Start Header in the blob populates. The
    // blob stands in for OTP, which is constant, so a bad blob fails the same way
    // on every pass. On a pass after the cold pass with the flag still 0 and a
    // valid blob, silicon refuses the patch SRAM writes (the Caliptra core has
    // left reset), so the ROM stops with `ROM_PATCH_EXCEPTION` instead of booting
    // unpatched. The emulator does not model that write gate. With the flag set
    // the blob is not read at all.
    if !active {
        // SAFETY: MCU SRAM address from the emulator memory map.
        let blob_has_patch = unsafe { read_volatile(BLOB_ADDR as *const u8) } == OP_START;
        if !blob_has_patch {
            write_mtvec(_exception_handler as *const () as usize);
            return;
        }
    }

    // VeeR reports AXI load and store bus errors as imprecise NMIs (mcause
    // 0xF000_0000 / 0xF000_0001), which bypass mtvec, so route them to the
    // silent handler before touching the patch SRAM. The previous vector is
    // saved and written back before returning, so the silent handler is the NMI
    // vector only while populate, probe and arm run. Known limitation: an NMI
    // raised later by the redirect handler's table read goes to whatever vector
    // the ROM or runtime set by then, as without patching.
    // SAFETY: MCI register address from the emulator memory map.
    let saved_nmi_vector = unsafe { read_volatile(MCU_NMI_VECTOR as *const u32) };
    // SAFETY: as above.
    unsafe {
        write_volatile(
            MCU_NMI_VECTOR as *mut u32,
            _nonpatchable_fault_handler as *const () as usize as u32,
        )
    };

    let base = patch_sram_base();
    if !active {
        populate(base);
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
    unsafe { write_volatile(MCU_NMI_VECTOR as *mut u32, saved_nmi_vector) };
}

/// Writes the patch in the blob to the patch SRAM. Fatal if the blob is
/// rejected or holds no patch.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
fn populate(base: usize) {
    // SAFETY: the blob area is `BLOB_SIZE` bytes of MCU SRAM, readable and not
    // written while `apply` runs.
    let blob = unsafe { core::slice::from_raw_parts(BLOB_ADDR as *const u8, BLOB_SIZE) };
    let regions = Regions {
        rom_base: EMULATOR_MEMORY_MAP.rom_offset,
        patchable_start: addr_of!(PATCHABLE_TEXT_START) as u32,
        patchable_end: addr_of!(PATCHABLE_TEXT_END) as u32,
        patch_sram_base: base as u32,
        patch_funcs_capacity: patch_funcs_capacity() as u32,
    };
    let mut sram = PatchSramWriter { addr: base };
    match apply(blob, &regions, &mut sram) {
        Err(err) => fatal(u32::from(err)),
        // Unreachable after the Start Header check in the caller. Booting
        // unpatched with a blob present would contradict the rule, so stop.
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

/// Reports `code` in MCI `FW_ERROR_FATAL` and halts. No UART and no
/// `fatal_error()`: both are patchable code.
#[link_section = ".text.nonpatchable"]
#[inline(never)]
fn fatal(code: u32) -> ! {
    // SAFETY: MCI register and emulator exit register addresses.
    unsafe {
        write_volatile(FW_ERROR_FATAL as *mut u32, code);
        write_volatile(EMULATOR_EXIT as *mut u32, code);
    }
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
// `_nonpatchable_fault_handler`; any other trap goes to start.s
// `_exception_handler` with every register restored.
//
// `_nonpatchable_fault_handler` is mtvec from reset until this module sets it
// to the redirect handler or back to `_exception_handler`, and the NMI vector
// while populate, probe and arm run (the previous NMI vector is restored before
// `rom_entry`). It uses no stack, makes no calls and prints nothing. It records
// mcause, mepc and mtval in FW_EXTENDED_ERROR_INFO[1..=3], reports
// ROM_PATCH_INCOMPLETE if mepc is in the probe window and ROM_PATCH_EXCEPTION
// otherwise, and halts.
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
    "    li   t0, {mci}",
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
    "    li   t0, {exit}",
    "    sw   t2, 0(t0)",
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
    mci = const MCI_BASE,
    ext_info_1 = const fw_extended_error_info_offset(1),
    ext_info_2 = const fw_extended_error_info_offset(2),
    ext_info_3 = const fw_extended_error_info_offset(3),
    fatal_off = const FW_ERROR_FATAL_OFFSET,
    exception = const McuError::ROM_PATCH_EXCEPTION.0.get(),
    incomplete = const McuError::ROM_PATCH_INCOMPLETE.0.get(),
    exit = const EMULATOR_EXIT,
);
