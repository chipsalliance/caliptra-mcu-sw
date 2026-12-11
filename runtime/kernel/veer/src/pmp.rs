// Licensed under the Apache-2.0 license.

// Copyright Tock Contributors 2022.

// Based on https://github.com/tock/tock/blob/b128ae817b86706c8c4e39d27fae5c54b98659f1/arch/rv32i/src/pmp.rs
// KernelProtectionMMLEPMP

use core::cell::Cell;
use core::fmt;
use core::ops::Range;
use kernel::platform::mpu;
use kernel::utilities::registers::interfaces::{Readable, Writeable};
use kernel::utilities::registers::{FieldValue, LocalRegisterCopy};
use rv32i::csr;
use rv32i::pmp::PMPUserMPU;
use rv32i::pmp::{pmpcfg_octet, NAPOTRegionSpec, TORRegionSpec, TORUserPMP, TORUserPMPCFG};

const MPU_REGIONS: usize = 16;
pub const AVAILABLE_ENTRIES: usize = 64;

/// Number of PMP entries reserved for MCU ROM patching. With the
/// `rom-patching` hardware capability (Caliptra 2.2), the MCU ROM may lock
/// these entries before jumping to Tock, and a locked entry only clears on an
/// MCU reset, so Tock must neither reset them nor allocate kernel regions over
/// them. Zero on hardware without it (2.1).
#[cfg(hw_capability = "rom-patching")]
const ROM_PATCH_ENTRIES: usize = 8;
#[cfg(not(hw_capability = "rom-patching"))]
const ROM_PATCH_ENTRIES: usize = 0;

/// First PMP entry reserved for MCU ROM patching. The reservation takes the
/// highest-numbered entries, so the leftover ROM entries have the lowest
/// priority and never override a region Tock configures.
///
/// The flip side: while the MCU ROM has patches armed, any of entries 0..55
/// that matches a patched ROM word wins over the patch entry, and the patch
/// never traps. So PMP must not be used on the ROM address range during ROM
/// execution (for example, to make it read-only) on a part that is patched.
/// After the jump to firmware the patch entries are inert, so this does not
/// constrain Tock.
const ROM_PATCH_FIRST_ENTRY: usize = AVAILABLE_ENTRIES - ROM_PATCH_ENTRIES;

/// PMP entries reserved for MCU ROM patching: 56..64 with the `rom-patching`
/// hardware capability, empty without it. Must match the entries the MCU ROM
/// arms.
const ROM_PATCH_ENTRY_RANGE: Range<usize> = ROM_PATCH_FIRST_ENTRY..AVAILABLE_ENTRIES;

const MAX_KERNEL_ENTRIES: usize = AVAILABLE_ENTRIES - MPU_REGIONS * 2 - ROM_PATCH_ENTRIES;

// User regions, the kernel budget and the ROM patching reservation must not
// overlap.
const _: () = assert!(MPU_REGIONS * 2 + MAX_KERNEL_ENTRIES <= ROM_PATCH_ENTRY_RANGE.start);

/// Maximum number of logical kernel PMP regions that can fit in a
/// `PMPRegionList`.
///
/// Equal to `MAX_KERNEL_ENTRIES` because each region consumes at least one
/// PMP entry (NAPOT).  This is used to size the in-list array; the binding
/// hardware constraint is the *entry* budget (`MAX_KERNEL_ENTRIES`), which
/// `add_region` enforces precisely via `total_entries`.
const MAX_KERNEL_REGIONS: usize = MAX_KERNEL_ENTRIES;

pub type VeeRPMP = PMPUserMPU<MPU_REGIONS, VeeRProtectionMMLEPMP>;

fn pmpcfg_octet_of(i: usize) -> LocalRegisterCopy<u8, pmpcfg_octet::Register> {
    let pmpcfg_csr = csr::CSR.pmpconfig_get(i / 4);
    LocalRegisterCopy::new(pmpcfg_csr.overflowing_shr(((i % 4) * 8) as u32).0 as u8)
}

fn is_locked(i: usize) -> bool {
    pmpcfg_octet_of(i).is_set(pmpcfg_octet::l)
}

fn reset_entry(i: usize) {
    // Read the entry's CSR:
    let pmpcfg_csr = csr::CSR.pmpconfig_get(i / 4);

    // Extract the entry's pmpcfg octet:
    let pmpcfg: LocalRegisterCopy<u8, pmpcfg_octet::Register> =
        LocalRegisterCopy::new(pmpcfg_csr.overflowing_shr(((i % 4) * 8) as u32).0 as u8);

    // As outlined above, we never touch a locked region. Thus, bail
    // out if it's locked:
    if pmpcfg.is_set(pmpcfg_octet::l) {
        panic!("PMP region was locked");
    }

    // Now that it's not locked, we can be sure that regardless of
    // any ePMP bits, this region is either ignored or entirely
    // denied for machine-mode access. Hence, we can change it in
    // arbitrary ways without breaking our own memory access. Try to
    // flip the R/W/X bits:
    csr::CSR.pmpconfig_set(i / 4, pmpcfg_csr ^ (7 << ((i % 4) * 8)));

    // Check if the CSR changed:
    if pmpcfg_csr == csr::CSR.pmpconfig_get(i / 4) {
        // Didn't change! This means that this region is not backed
        // by HW. Return an error as `AVAILABLE_ENTRIES` is
        // incorrect:
        panic!("AVAILABLE_ENTRIES is incorrect: PMP region changes did not persist");
    }

    // Finally, turn the region off:
    csr::CSR.pmpconfig_set(i / 4, pmpcfg_csr & !(0x18 << ((i % 4) * 8)));
}

// Helper to modify an arbitrary PMP entry.
fn write_pmpaddr_pmpcfg(i: usize, pmpcfg: u8, pmpaddr: usize) {
    // Important to set the address first. Locking the pmpcfg
    // register will also lock the adress register!
    csr::CSR.pmpaddr_set(i, pmpaddr);
    csr::CSR.pmpconfig_modify(
        i / 4,
        FieldValue::<usize, csr::pmpconfig::pmpcfg::Register>::new(
            0x000000FF_usize,
            (i % 4) * 8,
            u32::from_be_bytes([0, 0, 0, pmpcfg]) as usize,
        ),
    );
}

// ---------- Kernel memory-protection PMP memory region wrapper types -----
//
// These types exist primarily to avoid argument confusion in the
// [`VeeRProtectionMMLEPMP`] constructor, which accepts the addresses of
// these memory regions as arguments. They further encode whether a region
// must adhere to the `NAPOT` or `TOR` addressing mode constraints:

/// A read-only data region (e.g., the ROM area covering constants, strings
/// and other non-executable read-only data from the code section).
///
/// Configured in the PMP as a `TOR` region with R-only permissions.
#[derive(Copy, Clone, Debug)]
pub struct ReadOnlyRegion(pub TORRegionSpec);

/// The Data RAM region address range.
///
/// Configured in the PMP as a `TOR` region with R+W permissions.
#[derive(Copy, Clone, Debug)]
pub struct DataRegion(pub TORRegionSpec);

/// The MMIO region address range.
///
/// Configured in the PMP as a `NAPOT` region.
#[derive(Copy, Clone, Debug)]
pub struct MMIORegion(pub NAPOTRegionSpec);

/// The PMP region specification for the kernel `.text` section.
///
/// This is to be made accessible to machine-mode as read-execute.
/// Configured in the PMP as a `TOR` region.
#[derive(Copy, Clone, Debug)]
pub struct KernelTextRegion(pub TORRegionSpec);

/// Enum containing all possible PMP region types for platform configuration
#[derive(Debug, Clone, Copy)]
pub enum PMPRegion {
    ReadOnly(ReadOnlyRegion),
    Data(DataRegion),
    KernelText(KernelTextRegion),
    UserMMIO(MMIORegion),
    MachineMMIO(MMIORegion),
}

impl PMPRegion {
    /// Returns the number of PMP hardware entries this region consumes.
    /// TOR regions use 2 entries (start + end), NAPOT regions use 1 entry.
    pub const fn entry_count(&self) -> usize {
        match self {
            PMPRegion::KernelText(_) | PMPRegion::ReadOnly(_) | PMPRegion::Data(_) => 2,
            PMPRegion::UserMMIO(_) | PMPRegion::MachineMMIO(_) => 1,
        }
    }
}

/// An ordered list of kernel-side PMP regions, ready to be programmed into
/// the PMP hardware.
///
/// The list is bounded by the kernel PMP hardware entry budget
/// (`MAX_KERNEL_ENTRIES`), not by an artificial region count: NAPOT regions
/// consume 1 PMP entry each while TOR regions consume 2, so the maximum
/// number of logical regions depends on the mix of addressing modes. The
/// internal storage is sized to `MAX_KERNEL_REGIONS` (the theoretical
/// maximum when every region is NAPOT).
///
/// Invariants (maintained by [`PMPRegionList::add_region`]):
/// - `count() <= MAX_KERNEL_REGIONS`
/// - `total_entries() <= MAX_KERNEL_ENTRIES`
/// - `total_entries() == sum of region.entry_count() over iter()`
///
/// Construct with [`PMPRegionList::new`], populate with
/// [`PMPRegionList::add_region`], inspect with [`PMPRegionList::iter`],
/// [`PMPRegionList::count`] and [`PMPRegionList::total_entries`].
pub struct PMPRegionList {
    regions: [Option<PMPRegion>; MAX_KERNEL_REGIONS],
    // Number of populated entries in `regions`.
    count: usize,
    // Cached sum of `region.entry_count()` over the populated entries.
    total_entries: usize,
}

impl PMPRegionList {
    /// Create a new empty region list.
    pub const fn new() -> Self {
        Self {
            regions: [None; MAX_KERNEL_REGIONS],
            count: 0,
            total_entries: 0,
        }
    }

    /// Add a region to the list
    ///
    /// Returns `Err(())` if either:
    /// - the in-list array is already full (`MAX_KERNEL_REGIONS` regions), or
    /// - accepting this region would exceed the kernel PMP hardware entry
    ///   budget (`MAX_KERNEL_ENTRIES`).
    ///
    /// Both conditions are checked explicitly. Today they are equivalent
    /// (`MAX_KERNEL_REGIONS == MAX_KERNEL_ENTRIES` and every region uses at
    /// least one entry, so the entry-budget check implies the array-bound
    /// check), but they guard distinct concerns — the array bound protects
    /// the `regions` storage while the entry budget protects the PMP
    /// hardware — so they are kept separate so the function remains correct
    /// even if the two constants ever diverge.
    pub fn add_region(&mut self, region: PMPRegion) -> Result<(), ()> {
        let entries_needed = region.entry_count();
        let new_total = self.total_entries + entries_needed;

        // Array bound: refuse if the in-list array is already full.
        if self.count >= MAX_KERNEL_REGIONS {
            return Err(());
        }
        // Hardware budget: refuse if accepting this region would exceed the
        // PMP hardware entries reserved for the kernel side.
        if new_total > MAX_KERNEL_ENTRIES {
            return Err(());
        }

        self.regions[self.count] = Some(region);
        self.count += 1;
        self.total_entries = new_total;
        Ok(())
    }

    /// Iterate through all regions in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &PMPRegion> {
        self.regions[..self.count].iter().filter_map(|r| r.as_ref())
    }

    /// Number of logical regions currently stored in the list.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Total PMP hardware entries consumed by the regions in this list.
    /// TOR regions contribute 2 entries each, NAPOT regions contribute 1.
    /// Always `<= MAX_KERNEL_ENTRIES`.
    pub fn total_entries(&self) -> usize {
        self.total_entries
    }
}

impl Default for PMPRegionList {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PMPRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PMPRegion::ReadOnly(region) => {
                write!(
                    f,
                    "ReadOnly({:#x}..{:#x}) [TOR, R--, LOCK]",
                    region.0.start() as usize,
                    region.0.end() as usize
                )
            }
            PMPRegion::Data(region) => {
                write!(
                    f,
                    "Data({:#x}..{:#x}) [TOR, RW-, LOCK]",
                    region.0.start() as usize,
                    region.0.end() as usize
                )
            }
            PMPRegion::KernelText(region) => {
                write!(
                    f,
                    "KernelText({:#x}..{:#x}) [TOR, R-X, LOCK]",
                    region.0.start() as usize,
                    region.0.end() as usize
                )
            }
            PMPRegion::UserMMIO(region) => {
                write!(
                    f,
                    "UserMMIO({:#x}+{:#x}) [NAPOT, RW-, USER]",
                    region.0.start() as usize,
                    region.0.size()
                )
            }
            PMPRegion::MachineMMIO(region) => {
                write!(
                    f,
                    "MachineMMIO({:#x}+{:#x}) [NAPOT, RW-, LOCK]",
                    region.0.start() as usize,
                    region.0.size()
                )
            }
        }
    }
}

impl fmt::Display for PMPRegionList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "PMPRegionList ({} regions, {}/{} kernel PMP entries used):",
            self.count, self.total_entries, MAX_KERNEL_ENTRIES
        )?;
        writeln!(f, "  Format: [MODE, RWX, LOCK] where:")?;
        writeln!(
            f,
            "    MODE: TOR=Top-of-Range, NAPOT=Naturally-Aligned-Power-of-Two"
        )?;
        writeln!(f, "    RWX:  R=Read, W=Write, X=Execute, -=Not-Allowed")?;
        writeln!(f, "    LOCK: LOCK=Locked-to-Machine, USER=User-Accessible")?;
        write!(
            f,
            "  PMP Entry Layout: User regions (0..{})",
            MPU_REGIONS * 2 - 1
        )?;
        write!(
            f,
            ", Kernel regions (({}-N)..{})",
            ROM_PATCH_ENTRY_RANGE.start,
            ROM_PATCH_ENTRY_RANGE.start - 1
        )?;
        if !ROM_PATCH_ENTRY_RANGE.is_empty() {
            write!(
                f,
                ", ROM patch regions ({}..{}, reserved)",
                ROM_PATCH_ENTRY_RANGE.start,
                ROM_PATCH_ENTRY_RANGE.end - 1
            )?;
        }
        writeln!(f)?;
        for (i, region) in self.iter().enumerate() {
            writeln!(f, "  [{}]: {}", i, region)?;
        }
        Ok(())
    }
}

/// A RISC-V ePMP implementation which supports machine-mode (kernel) memory
/// protection by using the machine-mode lockdown mode (MML), with direct
/// 1:1 mapping from PMPRegionList to PMP hardware entries.
///
/// This implementation will configure the ePMP in the following way:
///
/// - `mseccfg` CSR:
///   ```text
///   |-------------+-----------------------------------------------+-------|
///   | MSECCFG BIT | LABEL                                         | STATE |
///   |-------------+-----------------------------------------------+-------|
///   |           0 | Machine-Mode Lockdown (MML)                   |     1 |
///   |           1 | Machine-Mode Whitelist Policy (MMWP)          |     1 |
///   |           2 | Rule-Lock Bypass (RLB)                        |     0 |
///   |-------------+-----------------------------------------------+-------|
///   ```
///
/// - `pmpaddrX` / `pmpcfgX` CSRs:
///   ```text
///   +-------------+----------------------------------------+-------+---+-------+
///   | ENTRY RANGE | USAGE                                  | MODE  | L | PERMS |
///   +-------------+----------------------------------------+-------+---+-------+
///   |     0..(M*2-1)| User MPU regions (dynamic allocation)  |       |   |       |
///   |             | - M TOR regions × 2 entries each (M=MPU_REGIONS) |   |       |
///   |             | - Configured via shadow_user_pmpcfgs  | TOR   |   | ????? |
///   |  (R-N)..(R-1)| Kernel regions (1:1 from PMPRegionList)      |   |       |
///   |             | - NAPOT regions (MMIO): 1 entry each  | NAPOT | ? | R/W   |
///   |             | - TOR regions (Code/Data): 2 entries   |       |   |       |
///   |             |   * Entry N:   start address          | OFF   | L | ----- |
///   |             |   * Entry N+1: end address            | TOR   | L | R?W?X |
///   |       R..63 | ROM patching (Caliptra 2.2 only)       |       |   |       |
///   |             | - Locked by MCU ROM, left alone by Tock| NA4   | L | R---- |
///   +-------------+----------------------------------------+-------+---+-------+
///   ```
///
///   R is `ROM_PATCH_FIRST_ENTRY`: 56 with the `rom-patching` hardware capability (Caliptra 2.2),
///   64 without it (2.1).
///
/// **Key Design Principles:**
/// - **1:1 Mapping**: PMPRegionList entries are written directly to PMP registers in order
/// - **Fixed Layout**: User regions occupy entries 0..(MPU_REGIONS*2-1), kernel regions use the last N entries
///   below the ROM patching reservation, (R-N)..(R-1)
/// - **ROM Patching**: With the `rom-patching` hardware capability (Caliptra 2.2), entries 56..63 are
///   reserved for the MCU ROM, which may lock them before jumping to Tock. Kernel regions move down to
///   end at entry 55 and the kernel budget shrinks by 8 entries. As the highest-numbered entries, the
///   ROM entries have the lowest priority. While patches are armed, PMP must not be used on the ROM
///   address range, because any lower-numbered entry matching a patched word wins over the patch entry
/// - **Entry Efficiency**: NAPOT regions use 1 entry, TOR regions use 2 entries
/// - **Security**: Kernel regions are locked (L=1), user regions are dynamic
/// - **Boot Override**: Kernel regions at end allow Tock to override entries during boot as needed
///
/// Crucially, this implementation relies on an unconfigured hardware PMP
/// implementing the ePMP (`mseccfg` CSR) extension, providing the Machine
/// Lockdown Mode (MML) security bit. This bit is required to ensure that
/// any machine-mode (kernel) protection regions (lock bit set) are only
/// accessible to kernel mode.
pub struct VeeRProtectionMMLEPMP {
    user_pmp_enabled: Cell<bool>,
    shadow_user_pmpcfgs: [Cell<TORUserPMPCFG>; MPU_REGIONS],
}

impl VeeRProtectionMMLEPMP {
    // Start user-mode TOR regions at entry 0 (kernel regions are at the end)
    // Entries 0..(MPU_REGIONS*2-1) are used for dynamic user MPU regions (MPU_REGIONS TOR regions × 2 entries each)
    // Entries (R-N)..(R-1) are reserved for kernel regions from PMPRegionList (where N = kernel entries needed
    // and R = ROM_PATCH_FIRST_ENTRY, which is 64 without the `rom-patching` hardware capability)
    // Entries in ROM_PATCH_ENTRY_RANGE are reserved for MCU ROM patching (empty without the capability)
    fn tor_regions_offset(&self) -> usize {
        0
    }

    pub unsafe fn new(pmp_regions: PMPRegionList) -> Result<Self, ()> {
        // Clear all PMP entries first, except the ones the MCU ROM locked in
        // ROM_PATCH_ENTRY_RANGE. Unlocked entries in that range are reset
        // like any other, and a locked entry outside it still panics.
        for i in 0..AVAILABLE_ENTRIES {
            if ROM_PATCH_ENTRY_RANGE.contains(&i) && is_locked(i) {
                // A locked TOR entry also makes pmpaddr[i-1] read-only. At the
                // first reserved entry that is the highest kernel entry, which
                // is written below without reading back.
                if pmpcfg_octet_of(i).matches_all(pmpcfg_octet::a::TOR) {
                    panic!("MCU ROM locked a ROM patching PMP entry as TOR");
                }
                continue;
            }
            reset_entry(i);
        }

        // Use precise entry counting: TOR regions consume 2 entries, NAPOT regions consume 1.
        // `PMPRegionList::add_region` guarantees `total_entries() <= MAX_KERNEL_ENTRIES`;
        // we re-check below as defence in depth.
        let actual_kernel_entries = pmp_regions.total_entries();

        // Check the region storage bound and PMP entry budget (reserve MPU_REGIONS*2 for user MPU
        // and ROM_PATCH_ENTRIES for ROM patching).
        if actual_kernel_entries > MAX_KERNEL_ENTRIES || pmp_regions.count() > MAX_KERNEL_REGIONS {
            return Err(());
        }

        // Calculate starting entry for kernel regions (at the end of PMP entries, below the ROM
        // patching reservation)
        let kernel_start_entry = ROM_PATCH_FIRST_ENTRY - actual_kernel_entries;

        // Process regions from PMPRegionList in order, writing directly to PMP registers
        // This creates a 1:1 mapping from PMPRegionList to PMP hardware entries.
        //
        // PMP Entry Layout:
        // - Entries 0..(MPU_REGIONS*2-1): User MPU regions (using shadow_user_pmpcfgs for dynamic config)
        // - Entries (R-N)..(R-1): Direct mapping from PMPRegionList regions (where N = kernel entries needed
        //   and R = ROM_PATCH_FIRST_ENTRY)
        // - Entries in ROM_PATCH_ENTRY_RANGE: MCU ROM patching, not written here (empty without the
        //   `rom-patching` hardware capability)
        // - NAPOT regions: Use 1 PMP entry each
        // - TOR regions: Use 2 PMP entries each (start=OFF, end=TOR)
        //
        // Maximum entries used: up to (MPU_REGIONS*2) for user regions + up to MAX_KERNEL_ENTRIES for kernel
        // regions + ROM_PATCH_ENTRIES for ROM patching = 64 total
        let mut pmp_entry = kernel_start_entry;

        for region in pmp_regions.iter() {
            match region {
                PMPRegion::KernelText(r) => {
                    // TOR region: start address (OFF) + end address (TOR with R+X)
                    write_pmpaddr_pmpcfg(
                        pmp_entry,
                        (pmpcfg_octet::a::OFF
                            + pmpcfg_octet::r::CLEAR
                            + pmpcfg_octet::w::CLEAR
                            + pmpcfg_octet::x::CLEAR
                            + pmpcfg_octet::l::SET)
                            .into(),
                        (r.0.start() as usize) >> 2,
                    );
                    write_pmpaddr_pmpcfg(
                        pmp_entry + 1,
                        (pmpcfg_octet::a::TOR
                            + pmpcfg_octet::r::SET
                            + pmpcfg_octet::w::CLEAR
                            + pmpcfg_octet::x::SET
                            + pmpcfg_octet::l::SET)
                            .into(),
                        (r.0.end() as usize) >> 2,
                    );
                    pmp_entry += 2;
                }
                PMPRegion::ReadOnly(r) => {
                    // TOR region: start address (OFF) + end address (TOR with R only)
                    write_pmpaddr_pmpcfg(
                        pmp_entry,
                        (pmpcfg_octet::a::OFF
                            + pmpcfg_octet::r::CLEAR
                            + pmpcfg_octet::w::CLEAR
                            + pmpcfg_octet::x::CLEAR
                            + pmpcfg_octet::l::SET)
                            .into(),
                        (r.0.start() as usize) >> 2,
                    );
                    write_pmpaddr_pmpcfg(
                        pmp_entry + 1,
                        (pmpcfg_octet::a::TOR
                            + pmpcfg_octet::r::SET
                            + pmpcfg_octet::w::CLEAR
                            + pmpcfg_octet::x::CLEAR
                            + pmpcfg_octet::l::SET)
                            .into(),
                        (r.0.end() as usize) >> 2,
                    );
                    pmp_entry += 2;
                }
                PMPRegion::Data(r) => {
                    // TOR region: start address (OFF) + end address (TOR with R+W)
                    write_pmpaddr_pmpcfg(
                        pmp_entry,
                        (pmpcfg_octet::a::OFF
                            + pmpcfg_octet::r::CLEAR
                            + pmpcfg_octet::w::CLEAR
                            + pmpcfg_octet::x::CLEAR
                            + pmpcfg_octet::l::SET)
                            .into(),
                        (r.0.start() as usize) >> 2,
                    );
                    write_pmpaddr_pmpcfg(
                        pmp_entry + 1,
                        (pmpcfg_octet::a::TOR
                            + pmpcfg_octet::r::SET
                            + pmpcfg_octet::w::SET
                            + pmpcfg_octet::x::CLEAR
                            + pmpcfg_octet::l::SET)
                            .into(),
                        (r.0.end() as usize) >> 2,
                    );
                    pmp_entry += 2;
                }
                PMPRegion::UserMMIO(_) => {
                    pmp_entry += 1;
                }
                PMPRegion::MachineMMIO(r) => {
                    // NAPOT region: machine-only MMIO (R+W for machine only)
                    write_pmpaddr_pmpcfg(
                        pmp_entry,
                        (pmpcfg_octet::a::NAPOT
                            + pmpcfg_octet::r::SET
                            + pmpcfg_octet::w::SET
                            + pmpcfg_octet::x::CLEAR
                            + pmpcfg_octet::l::SET) // Locked - machine-only access
                            .into(),
                        r.0.napot_addr(),
                    );
                    pmp_entry += 1;
                }
            }
        }

        // Next, attempt to enable the MSECCFG security bits, and verify
        // that they have been set correctly. If they have not been set to
        // the written value, this means that this hardware either does not
        // support ePMP, or it was in some invalid state otherwise.
        //
        // Set RLB(2) = 0, MMWP(1) = 1, MML(0) = 1
        csr::CSR.mseccfg.set(0x00000003);

        // Read back the MSECCFG CSR to ensure that the machine's security
        // configuration was set properly. If this fails, we have set up the
        // PMP in a way that would give userspace access to kernel
        // space. The caller of this method must appropriately handle this
        // error condition by ensuring that the platform will never execute
        // userspace code!
        if csr::CSR.mseccfg.get() != 0x00000003 {
            return Err(()); // Hardware doesn't support ePMP or configuration failed
        }

        // Shared data encoding (RW=01) is only valid once MML is set.
        pmp_entry = kernel_start_entry;
        for region in pmp_regions.iter() {
            if let PMPRegion::UserMMIO(r) = region {
                let pmpcfg = (pmpcfg_octet::a::NAPOT
                    + pmpcfg_octet::r::CLEAR
                    + pmpcfg_octet::w::SET
                    + pmpcfg_octet::x::SET
                    + pmpcfg_octet::l::CLEAR)
                    .into();
                write_pmpaddr_pmpcfg(pmp_entry, pmpcfg, r.0.napot_addr());
                let actual_pmpcfg =
                    (csr::CSR.pmpconfig_get(pmp_entry / 4) >> ((pmp_entry % 4) * 8)) as u8;
                if actual_pmpcfg != pmpcfg || csr::CSR.pmpaddr_get(pmp_entry) != r.0.napot_addr() {
                    return Err(());
                }
            }
            pmp_entry += region.entry_count();
        }

        // Initialize user PMP shadow configuration (entries 0..(MPU_REGIONS*2-1) for dynamic user regions)
        const DEFAULT_USER_PMPCFG_OCTET: Cell<TORUserPMPCFG> = Cell::new(TORUserPMPCFG::OFF);
        Ok(VeeRProtectionMMLEPMP {
            user_pmp_enabled: Cell::new(false),
            shadow_user_pmpcfgs: [DEFAULT_USER_PMPCFG_OCTET; MPU_REGIONS],
        })
    }
}

impl TORUserPMP<MPU_REGIONS> for VeeRProtectionMMLEPMP {
    // this has to be checked in new()
    const CONST_ASSERT_CHECK: () = ();

    fn available_regions(&self) -> usize {
        // Always assume to have `MPU_REGIONS` usable TOR regions. We don't
        // support locking additional regions at runtime.
        MPU_REGIONS
    }

    // This implementation is specific for 32-bit systems. We use
    // `u32::from_be_bytes` and then cast to usize, as it manages to compile
    // on 64-bit systems as well. However, this implementation will not work
    // on RV64I systems, due to the changed pmpcfgX CSR layout.
    fn configure_pmp(
        &self,
        regions: &[(TORUserPMPCFG, *const u8, *const u8); MPU_REGIONS],
    ) -> Result<(), ()> {
        // Configure all of the regions' addresses and store their pmpcfg octets
        // in our shadow storage. If the user PMP is already enabled, we further
        // apply this configuration (set the pmpcfgX CSRs) by running
        // `enable_user_pmp`:
        for (i, (region, shadow_user_pmpcfg)) in regions
            .iter()
            .zip(self.shadow_user_pmpcfgs.iter())
            .enumerate()
        {
            // The ePMP in MML mode does not support read-write-execute
            // regions. If such a region is to be configured, abort. As this
            // loop here only modifies the shadow state, we can simply abort and
            // return an error. We don't make any promises about the ePMP state
            // if the configuration files, but it is still being activated with
            // `enable_user_pmp`:
            if region.0.get()
                == <TORUserPMPCFG as From<mpu::Permissions>>::from(
                    mpu::Permissions::ReadWriteExecute,
                )
                .get()
            {
                return Err(());
            }

            // Set the CSR addresses for this region (if its not OFF, in which
            // case the hardware-configured addresses are irrelevant):
            if region.0 != TORUserPMPCFG::OFF {
                csr::CSR.pmpaddr_set(
                    (i + self.tor_regions_offset()) * 2 + 0,
                    (region.1 as usize).overflowing_shr(2).0,
                );
                csr::CSR.pmpaddr_set(
                    (i + self.tor_regions_offset()) * 2 + 1,
                    (region.2 as usize).overflowing_shr(2).0,
                );
            }

            // Store the region's pmpcfg octet:
            shadow_user_pmpcfg.set(region.0);
        }

        // If the PMP is currently active, apply the changes to the CSRs:
        if self.user_pmp_enabled.get() {
            self.enable_user_pmp()?;
        }

        Ok(())
    }

    fn enable_user_pmp(&self) -> Result<(), ()> {
        // We store the "enabled" PMPCFG octets of user regions in the
        // `shadow_user_pmpcfg` field, such that we can re-enable the PMP
        // without a call to `configure_pmp` (where the `TORUserPMPCFG`s are
        // provided by the caller).

        // Could use `iter_array_chunks` once that's stable.
        let mut shadow_user_pmpcfgs_iter = self.shadow_user_pmpcfgs.iter();
        let mut i = self.tor_regions_offset();

        while let Some(first_region_pmpcfg) = shadow_user_pmpcfgs_iter.next() {
            // If we're at a "region" offset divisible by two (where "region" =
            // 2 PMP "entries"), then we can configure an entire `pmpcfgX` CSR
            // in one operation. As CSR writes are expensive, this is an
            // operation worth making:
            let second_region_opt = if i % 2 == 0 {
                shadow_user_pmpcfgs_iter.next()
            } else {
                None
            };

            if let Some(second_region_pmpcfg) = second_region_opt {
                // We're at an even index and have two regions to configure, so
                // do that with a single CSR write:
                csr::CSR.pmpconfig_set(
                    i / 2,
                    u32::from_be_bytes([
                        second_region_pmpcfg.get().get(),
                        TORUserPMPCFG::OFF.get(),
                        first_region_pmpcfg.get().get(),
                        TORUserPMPCFG::OFF.get(),
                    ]) as usize,
                );

                i += 2;
            } else if i % 2 == 0 {
                // This is a single region at an even index. Thus, modify the
                // first two pmpcfgX octets for this region.
                csr::CSR.pmpconfig_modify(
                    i / 2,
                    FieldValue::<usize, csr::pmpconfig::pmpcfg::Register>::new(
                        0x0000FFFF,
                        0, // lower two octets
                        u32::from_be_bytes([
                            0,
                            0,
                            first_region_pmpcfg.get().get(),
                            TORUserPMPCFG::OFF.get(),
                        ]) as usize,
                    ),
                );

                i += 1;
            } else {
                // This is a single region at an odd index. Thus, modify the
                // latter two pmpcfgX octets for this region.
                csr::CSR.pmpconfig_modify(
                    i / 2,
                    FieldValue::<usize, csr::pmpconfig::pmpcfg::Register>::new(
                        0x0000FFFF,
                        16, // higher two octets
                        u32::from_be_bytes([
                            0,
                            0,
                            first_region_pmpcfg.get().get(),
                            TORUserPMPCFG::OFF.get(),
                        ]) as usize,
                    ),
                );

                i += 1;
            }
        }

        self.user_pmp_enabled.set(true);

        Ok(())
    }

    fn disable_user_pmp(&self) {
        // Simply set all of the user-region pmpcfg octets to OFF:

        let mut user_region_pmpcfg_octet_pairs =
            (self.tor_regions_offset())..(self.tor_regions_offset() + MPU_REGIONS);
        while let Some(first_region_idx) = user_region_pmpcfg_octet_pairs.next() {
            let second_region_opt = if first_region_idx % 2 == 0 {
                user_region_pmpcfg_octet_pairs.next()
            } else {
                None
            };

            if let Some(_second_region_idx) = second_region_opt {
                // We're at an even index and have two regions to configure, so
                // do that with a single CSR write:
                csr::CSR.pmpconfig_set(
                    first_region_idx / 2,
                    u32::from_be_bytes([
                        TORUserPMPCFG::OFF.get(),
                        TORUserPMPCFG::OFF.get(),
                        TORUserPMPCFG::OFF.get(),
                        TORUserPMPCFG::OFF.get(),
                    ]) as usize,
                );
            } else if first_region_idx % 2 == 0 {
                // This is a single region at an even index. Thus, modify the
                // first two pmpcfgX octets for this region.
                csr::CSR.pmpconfig_modify(
                    first_region_idx / 2,
                    FieldValue::<usize, csr::pmpconfig::pmpcfg::Register>::new(
                        0x0000FFFF,
                        0, // lower two octets
                        u32::from_be_bytes([
                            0,
                            0,
                            TORUserPMPCFG::OFF.get(),
                            TORUserPMPCFG::OFF.get(),
                        ]) as usize,
                    ),
                );
            } else {
                // This is a single region at an odd index. Thus, modify the
                // latter two pmpcfgX octets for this region.
                csr::CSR.pmpconfig_modify(
                    first_region_idx / 2,
                    FieldValue::<usize, csr::pmpconfig::pmpcfg::Register>::new(
                        0x0000FFFF,
                        16, // higher two octets
                        u32::from_be_bytes([
                            0,
                            0,
                            TORUserPMPCFG::OFF.get(),
                            TORUserPMPCFG::OFF.get(),
                        ]) as usize,
                    ),
                );
            }
        }

        self.user_pmp_enabled.set(false);
    }
}

impl fmt::Display for VeeRProtectionMMLEPMP {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            " ePMP configuration:\r\n  mseccfg: {:#08X}, user-mode PMP active: {:?}, entries:\r\n",
            csr::CSR.mseccfg.get(),
            self.user_pmp_enabled.get()
        )?;
        unsafe { rv32i::pmp::format_pmp_entries::<AVAILABLE_ENTRIES>(f) }?;

        write!(f, "  Shadow PMP entries for user-mode:\r\n")?;
        for (i, shadowed_pmpcfg) in self.shadow_user_pmpcfgs.iter().enumerate() {
            let (start_pmpaddr_label, startaddr_pmpaddr, endaddr, mode) =
                if shadowed_pmpcfg.get() == TORUserPMPCFG::OFF {
                    (
                        "pmpaddr",
                        csr::CSR.pmpaddr_get((i + self.tor_regions_offset()) * 2),
                        0,
                        "OFF",
                    )
                } else {
                    (
                        "  start",
                        csr::CSR
                            .pmpaddr_get((i + self.tor_regions_offset()) * 2)
                            .overflowing_shl(2)
                            .0,
                        csr::CSR
                            .pmpaddr_get((i + self.tor_regions_offset()) * 2 + 1)
                            .overflowing_shl(2)
                            .0
                            | 0b11,
                        "TOR",
                    )
                };

            write!(
                f,
                "  [{:02}]: {}={:#010X}, end={:#010X}, cfg={:#04X} ({}  ) ({}{}{}{})\r\n",
                (i + self.tor_regions_offset()) * 2 + 1,
                start_pmpaddr_label,
                startaddr_pmpaddr,
                endaddr,
                shadowed_pmpcfg.get().get(),
                mode,
                if shadowed_pmpcfg.get().get_reg().is_set(pmpcfg_octet::l) {
                    "l"
                } else {
                    "-"
                },
                if shadowed_pmpcfg.get().get_reg().is_set(pmpcfg_octet::r) {
                    "r"
                } else {
                    "-"
                },
                if shadowed_pmpcfg.get().get_reg().is_set(pmpcfg_octet::w) {
                    "w"
                } else {
                    "-"
                },
                if shadowed_pmpcfg.get().get_reg().is_set(pmpcfg_octet::x) {
                    "x"
                } else {
                    "-"
                },
            )?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rv32i::pmp::{NAPOTRegionSpec, TORRegionSpec};

    // A valid NAPOT-backed region. NAPOT regions consume exactly 1 PMP entry.
    fn napot() -> PMPRegion {
        // size: power-of-two >= 8; start: naturally aligned to size.
        let spec = NAPOTRegionSpec::new(0x1000_0000 as *const u8, 0x1000).expect("valid NAPOT");
        PMPRegion::MachineMMIO(MMIORegion(spec))
    }

    // A valid TOR-backed region. TOR regions consume exactly 2 PMP entries.
    fn tor() -> PMPRegion {
        // start/end: 4-byte aligned; span >= 4 bytes.
        let spec = TORRegionSpec::new(0x2000_0000 as *const u8, 0x2000_1000 as *const u8)
            .expect("valid TOR");
        PMPRegion::Data(DataRegion(spec))
    }

    #[test]
    fn entry_count_per_addressing_mode() {
        assert_eq!(napot().entry_count(), 1);
        assert_eq!(tor().entry_count(), 2);
    }

    #[test]
    fn accepts_napot_list_filling_entry_budget() {
        // MAX_KERNEL_ENTRIES NAPOT regions (1 entry each) exactly fill the budget.
        let mut list = PMPRegionList::new();
        for _ in 0..MAX_KERNEL_ENTRIES {
            assert!(list.add_region(napot()).is_ok());
        }
        assert_eq!(list.count(), MAX_KERNEL_ENTRIES);
        assert_eq!(list.total_entries(), MAX_KERNEL_ENTRIES);
    }

    #[test]
    fn rejects_napot_region_beyond_budget() {
        let mut list = PMPRegionList::new();
        for _ in 0..MAX_KERNEL_ENTRIES {
            list.add_region(napot()).unwrap();
        }
        // The next NAPOT region is rejected...
        assert!(list.add_region(napot()).is_err());
        // ...and a rejected add must not mutate the list.
        assert_eq!(list.count(), MAX_KERNEL_ENTRIES);
        assert_eq!(list.total_entries(), MAX_KERNEL_ENTRIES);
    }

    // A TOR/NAPOT mix that exactly fills MAX_KERNEL_ENTRIES: 4 NAPOT plus TOR
    // for the rest (14 TOR without the `rom-patching` hardware capability, 10
    // TOR with it).
    fn exact_budget_mix() -> (usize, usize) {
        let tor_count = (MAX_KERNEL_ENTRIES - 4) / 2;
        (tor_count, MAX_KERNEL_ENTRIES - 2 * tor_count)
    }

    #[test]
    fn accepts_mixed_list_reaching_exact_budget() {
        // The mix fills MAX_KERNEL_ENTRIES with fewer regions than
        // MAX_KERNEL_REGIONS, so the entry budget (not the array bound) is
        // the binding constraint.
        let (tor_count, napot_count) = exact_budget_mix();
        assert_eq!(2 * tor_count + napot_count, MAX_KERNEL_ENTRIES);
        assert!(tor_count + napot_count < MAX_KERNEL_REGIONS);

        let mut list = PMPRegionList::new();
        for _ in 0..tor_count {
            list.add_region(tor()).unwrap();
        }
        for _ in 0..napot_count {
            list.add_region(napot()).unwrap();
        }
        assert_eq!(list.total_entries(), MAX_KERNEL_ENTRIES);
        assert_eq!(list.count(), tor_count + napot_count);
    }

    #[test]
    fn rejects_region_after_budget_is_exactly_full() {
        let (tor_count, napot_count) = exact_budget_mix();
        let mut list = PMPRegionList::new();
        for _ in 0..tor_count {
            list.add_region(tor()).unwrap();
        }
        for _ in 0..napot_count {
            list.add_region(napot()).unwrap();
        }
        assert_eq!(list.total_entries(), MAX_KERNEL_ENTRIES);
        let regions_before = list.count();

        // Rejected purely by the entry budget while count < MAX_KERNEL_REGIONS.
        assert!(list.add_region(napot()).is_err()); // would need 1 more entry
        assert!(list.add_region(tor()).is_err()); // would need 2 more entries

        // List is unchanged after the rejected adds.
        assert_eq!(list.total_entries(), MAX_KERNEL_ENTRIES);
        assert_eq!(list.count(), regions_before);
    }

    #[test]
    fn total_entries_equals_sum_of_entry_counts() {
        let mut list = PMPRegionList::new();
        let plan = [tor(), napot(), tor(), napot(), napot(), tor()];
        for region in plan.iter().copied() {
            list.add_region(region).unwrap();
            // Invariant holds after every successful addition.
            let expected: usize = list.iter().map(PMPRegion::entry_count).sum();
            assert_eq!(list.total_entries(), expected);
        }
        assert_eq!(list.count(), plan.len());
    }

    #[cfg(hw_capability = "rom-patching")]
    #[test]
    fn rom_patching_reserves_entries_56_to_63() {
        // The MCU ROM arms exactly these entries.
        assert_eq!(ROM_PATCH_ENTRY_RANGE, 56..64);
        assert_eq!(MAX_KERNEL_ENTRIES, 24);
    }

    #[cfg(not(hw_capability = "rom-patching"))]
    #[test]
    fn no_entries_reserved_without_rom_patching() {
        assert_eq!(ROM_PATCH_ENTRY_RANGE, 64..64);
        assert_eq!(MAX_KERNEL_ENTRIES, 32);
    }
}
