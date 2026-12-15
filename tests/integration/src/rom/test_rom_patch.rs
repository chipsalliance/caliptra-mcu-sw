// Licensed under the Apache-2.0 license

//! Integration tests for MCU ROM patching on the emulator.
//!
//! On every pass with `mcu_rom_patch_active` clear, the ROM reads a patch blob from the reserved
//! last 5 KiB of the staging SRAM and writes it to the MCI ROM Patch SRAM; on every pass it
//! redirects the patched ROM functions with PMP entries. The tests preload the blob (or a broken
//! one) through the model's bus before the ROM starts. A patch error halts the ROM with the error
//! in `FW_ERROR_FATAL`; it does not exit the emulator.

#[cfg(not(feature = "fpga_realtime"))]
use caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP as MEMORY_MAP;
#[cfg(feature = "fpga_realtime")]
use caliptra_mcu_config_fpga::FPGA_MEMORY_MAP as MEMORY_MAP;
use caliptra_mcu_rom_patch::{
    EndHeader, RedirectOp, StartHeader, WriteOpHeader, PATCH_FUNCS_OFFSET,
};
use elf::{abi, endian::LittleEndian, ElfBytes};
use zerocopy::IntoBytes;

/// Size of the blob area.
const BLOB_SIZE: usize = 5 * 1024;
/// MCI ROM Patch SRAM; `.patch_funcs` is `PATCH_FUNCS_OFFSET` bytes into it.
const PATCH_SRAM: u32 = MEMORY_MAP.mci_offset + 0x20_0000;
const PATCH_FUNCS_ADDR: u32 = PATCH_SRAM + PATCH_FUNCS_OFFSET as u32;

/// Returns the only item of `items`, or panics.
fn only<T>(what: &str, items: Vec<T>) -> T {
    assert_eq!(items.len(), 1, "expected exactly one {what}");
    items.into_iter().next().unwrap()
}

/// Converts a value to `u32`, or panics naming what it is.
fn to_u32(what: &str, value: impl TryInto<u32> + Copy + std::fmt::LowerHex) -> u32 {
    value
        .try_into()
        .unwrap_or_else(|_| panic!("{what} {value:#x} does not fit in 32 bits"))
}

/// A symbol of the ROM ELF.
struct Symbol {
    name: String,
    /// `STT_*` symbol type.
    symtype: u8,
    value: u64,
}

/// Returns the symbol table of the ROM ELF.
fn symbols(elf: &ElfBytes<LittleEndian>) -> Vec<Symbol> {
    let (symbols, strings) = elf
        .symbol_table()
        .expect("reading the ELF symbols")
        .expect("the ELF has no symbol table");
    symbols
        .iter()
        .map(|sym| Symbol {
            name: strings
                .get(sym.st_name as usize)
                .expect("symbol name")
                .to_string(),
            symtype: sym.st_symtype(),
            value: sym.st_value,
        })
        .collect()
}

/// Returns the address of the only symbol called `name` in the ELF.
pub(super) fn symbol_addr(elf_bytes: &[u8], name: &str) -> u32 {
    let elf = ElfBytes::<LittleEndian>::minimal_parse(elf_bytes).expect("parsing the ROM ELF");
    let found = symbols(&elf)
        .into_iter()
        .filter(|sym| sym.name == name)
        .map(|sym| sym.value)
        .collect();
    to_u32(name, only(name, found))
}

/// Test glue: builds the patch blob that replaces `print_banner` with
/// `print_banner__rom_patch`, from the ELF of the ROM that will run it. A patch builder would
/// normally produce it.
///
/// The blob is a Start Header, one Redirect, the Write operations for the `.patch_funcs` bytes
/// and an End Header, padded to whole words.
pub(super) fn demo_blob(elf_bytes: &[u8]) -> Vec<u8> {
    let elf = ElfBytes::<LittleEndian>::minimal_parse(elf_bytes).expect("parsing the ROM ELF");

    let mut targets = vec![];
    let mut replacements = vec![];
    let mut patchable_start = vec![];
    let mut patchable_end = vec![];
    for sym in symbols(&elf) {
        let name = sym.name.as_str();
        match name {
            "PATCHABLE_TEXT_START" => patchable_start.push(sym.value),
            "PATCHABLE_TEXT_END" => patchable_end.push(sym.value),
            // Rust mangling wraps the function name, so match on a substring.
            _ if sym.symtype == abi::STT_FUNC && name.contains("print_banner__rom_patch") => {
                replacements.push(sym.value)
            }
            _ if sym.symtype == abi::STT_FUNC && name.contains("print_banner") => {
                targets.push(sym.value)
            }
            _ => {}
        }
    }
    let target = to_u32("print_banner", only("print_banner function", targets));
    let replacement = to_u32(
        "print_banner__rom_patch",
        only("print_banner__rom_patch function", replacements),
    );
    let patchable_start = to_u32(
        "PATCHABLE_TEXT_START",
        only("PATCHABLE_TEXT_START", patchable_start),
    );
    let patchable_end = to_u32(
        "PATCHABLE_TEXT_END",
        only("PATCHABLE_TEXT_END", patchable_end),
    );
    assert_eq!(target % 4, 0, "print_banner is not 4-byte aligned");
    assert!(
        (patchable_start..patchable_end).contains(&target),
        "print_banner {target:#x} is not in the patchable text [{patchable_start:#x}, {patchable_end:#x})"
    );

    let section = elf
        .section_header_by_name(".patch_funcs")
        .expect("reading the ELF sections")
        .expect("the ELF has no .patch_funcs section");
    assert_eq!(section.sh_type, abi::SHT_PROGBITS, ".patch_funcs type");
    assert_eq!(
        to_u32(".patch_funcs address", section.sh_addr),
        PATCH_FUNCS_ADDR,
        ".patch_funcs address"
    );
    let (funcs, _) = elf.section_data(&section).expect("reading .patch_funcs");
    assert!(!funcs.is_empty(), ".patch_funcs is empty");
    let funcs_len = to_u32(".patch_funcs size", funcs.len());
    assert!(
        (PATCH_FUNCS_ADDR..PATCH_FUNCS_ADDR + funcs_len).contains(&replacement),
        "replacement {replacement:#x} is not in .patch_funcs"
    );
    let mut funcs = funcs.to_vec();
    funcs.resize(funcs.len().next_multiple_of(4), 0);

    let target_words = (target - MEMORY_MAP.rom_offset) / 4;
    let replacement_words = (replacement - PATCH_FUNCS_ADDR) / 4;
    let redirect = RedirectOp::new(
        u16::try_from(target_words).expect("redirect target offset"),
        u16::try_from(replacement_words).expect("redirect replacement offset"),
    );

    // A Write operation holds at most 255 words, and writes are contiguous from offset 0.
    let mut writes = vec![];
    let mut written_words = 0usize;
    for chunk in funcs.chunks(255 * 4) {
        let chunk_words = chunk.len() / 4;
        writes.extend_from_slice(
            WriteOpHeader::new(
                u8::try_from(chunk_words).expect("write length"),
                u16::try_from(written_words).expect("write offset"),
            )
            .as_bytes(),
        );
        writes.extend_from_slice(chunk);
        written_words += chunk_words;
    }

    // Start Header, Redirect (2 words), Writes, End Header.
    let size_words = 1 + 2 + writes.len() / 4 + 1;
    let mut blob = StartHeader::new(1, u16::try_from(size_words).expect("patch size"))
        .as_bytes()
        .to_vec();
    blob.extend_from_slice(redirect.as_bytes());
    blob.extend_from_slice(&writes);
    blob.extend_from_slice(EndHeader::new().as_bytes());
    assert_eq!(blob.len(), size_words * 4);
    assert!(
        blob.len() <= BLOB_SIZE,
        "the blob does not fit the blob area"
    );
    blob
}

#[cfg(not(feature = "fpga_realtime"))]
mod emulator {
    use super::*;
    use crate::test::{compile_rom, start_runtime_hw_model, write_words, TestParams, TEST_LOCK};
    use caliptra_mcu_error::McuError;
    use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel, McuManager};
    use caliptra_mcu_romtime::McuBootMilestones;
    use caliptra_ureg::Mmio;
    use std::sync::MutexGuard;

    const BLOB_ADDR: u32 = MEMORY_MAP.staging_sram_offset + MEMORY_MAP.staging_sram_size;
    const MCI_BASE: u32 = MEMORY_MAP.mci_offset;
    const HW_FLOW_STATUS: u32 = MCI_BASE + 0x34;
    const ROM_PATCH_ACTIVE: u32 = 1 << 4;
    const MCU_NMI_VECTOR: u32 = MCI_BASE + 0x110;
    const FW_ERROR_FATAL: u32 = MCI_BASE + 0x60;
    const MAX_CYCLES: u64 = 100_000_000;
    const FATAL_CYCLES: u64 = 20_000_000;
    const SETTLE_CYCLES: u64 = 2_000_000;
    const POLL_STEPS: u64 = 1024;
    const ORIGINAL_BANNER: &str = "[mcu-rom] Hello from ROM";
    const PATCHED_BANNER: &str = "[mcu-rom] Hello from patched ROM\n";

    fn lock() -> MutexGuard<'static, std::sync::atomic::AtomicU32> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads a 32-bit word at bus address `addr`.
    fn read_word(hw: &mut DefaultHwModel, addr: u32) -> u32 {
        let mut mcu = hw.mcu_manager();
        let mmio = mcu.mmio_mut();
        // SAFETY: the model's bus decodes the MCI and patch SRAM addresses.
        unsafe { mmio.read_volatile(addr as usize as *const u32) }
    }

    /// Steps until `done` returns true, the ROM reports a fatal error or exits, or the cycle count
    /// reaches `limit`. Appends the UART output to `out`.
    fn run(
        hw: &mut DefaultHwModel,
        out: &mut String,
        limit: u64,
        mut done: impl FnMut(&mut DefaultHwModel, &str) -> bool,
    ) {
        let mut steps = 0u64;
        hw.step_until(|m| {
            if m.cycle_count() > limit {
                return true;
            }
            steps += 1;
            if !steps.is_multiple_of(POLL_STEPS) {
                return false;
            }
            out.push_str(&m.output().take(usize::MAX));
            m.mci_fw_fatal_error().is_some() || m.mcu_exit_status().is_some() || done(m, out)
        });
        out.push_str(&hw.output().take(usize::MAX));
    }

    /// Creates and boots the model with `rom` and the given preloaded memory. With `rom_only` the
    /// model does not wait for the runtime, so the CPU is not stepped: the tests drive the passes
    /// themselves and read the UART output as they go. The emulator exit is captured: the
    /// platform's fatal error handler exits the emulator (the `GENERIC_EXCEPTION` tests), and
    /// `run_until_fatal` checks that a patch error does not.
    fn start(rom: Option<Vec<u8>>, sram_preload: Vec<(u32, Vec<u8>)>) -> DefaultHwModel {
        start_runtime_hw_model(TestParams {
            custom_mcu_rom: rom,
            sram_preload,
            rom_only: true,
            capture_mcu_exit: true,
            ..Default::default()
        })
    }

    /// Runs until the ROM reports a fatal error, and checks it is `expected`.
    fn run_to_fatal(hw: &mut DefaultHwModel, expected: McuError) -> String {
        let mut out = String::new();
        run(hw, &mut out, FATAL_CYCLES, |_, _| false);
        assert_eq!(
            hw.mci_fw_fatal_error(),
            Some(u32::from(expected)),
            "FW_ERROR_FATAL; output:\n{out}"
        );
        out
    }

    /// Runs the ROM, which halts on a patch error, and checks it reported `expected`, did not exit
    /// the emulator (it halts in a loop), and printed nothing (the error is reported before
    /// `rom_entry`).
    fn run_until_fatal(hw: &mut DefaultHwModel, expected: McuError) -> String {
        let out = run_to_fatal(hw, expected);
        assert_eq!(
            hw.mcu_exit_status(),
            None,
            "the ROM exited the emulator after a patch error:\n{out}"
        );

        // The fatal error is reported before `rom_entry`, so the ROM printed nothing.
        assert!(
            !out.contains("[mcu-rom]"),
            "the ROM printed after a fatal patch error:\n{out}"
        );
        out
    }

    /// A boot with the demo patch (`print_banner` replaced by a function in the patch SRAM)
    /// prints the patched banner on the cold, firmware boot and warm reset passes, and never the
    /// original.
    #[test]
    fn rom_patch_demo() {
        let _lock = lock();
        // Build the ROM from source, so that its ELF is the ELF of the ROM that runs.
        let rom_path = compile_rom("test-rom-patch-demo");
        let rom = std::fs::read(&rom_path).expect("reading the demo ROM");
        let elf = std::fs::read(rom_path.with_extension("elf")).expect("reading the demo ROM ELF");
        let blob = demo_blob(&elf);
        println!("demo patch blob: {} bytes", blob.len());

        let mut hw = start(Some(rom), vec![(BLOB_ADDR, blob)]);
        let mut out = String::new();

        // Cold pass: the patched banner is printed after the ROM populated the patch SRAM, so the
        // blob is not needed any more. Wipe it, so that later passes can only use the patch SRAM.
        run(&mut hw, &mut out, MAX_CYCLES, |_, out| {
            out.contains(PATCHED_BANNER)
        });
        assert!(
            out.contains(PATCHED_BANNER),
            "no patched banner on the cold pass:\n{out}"
        );
        // The blob is not needed any more.
        write_words(&mut hw, BLOB_ADDR, &[0u8; BLOB_SIZE]);

        // Firmware boot pass, then the runtime.
        let limit = hw.cycle_count() + MAX_CYCLES;
        run(&mut hw, &mut out, limit, |m, _| {
            m.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED)
        });
        assert_eq!(
            hw.mci_fw_fatal_error(),
            None,
            "ROM fatal error; output:\n{out}"
        );
        assert!(
            hw.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_OS_INITIALIZED),
            "the runtime did not boot; output:\n{out}"
        );
        assert_eq!(
            read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
            ROM_PATCH_ACTIVE,
            "mcu_rom_patch_active after the cold and firmware boot passes"
        );

        // The ROM points the NMI vector at its fault handler only while it populates and arms; it
        // must have restored the previous vector before `rom_entry`.
        let fault_handler = symbol_addr(&elf, "_nonpatchable_fault_handler");
        assert_ne!(
            read_word(&mut hw, MCU_NMI_VECTOR),
            fault_handler,
            "MCU_NMI_VECTOR still points at _nonpatchable_fault_handler"
        );

        // Warm reset pass, from the patch SRAM alone.
        let settle = hw.cycle_count() + SETTLE_CYCLES;
        run(&mut hw, &mut out, settle, |_, _| false);
        hw.warm_reset();
        let limit = hw.cycle_count() + MAX_CYCLES;
        run(&mut hw, &mut out, limit, |_, out| {
            out.matches("Warm reset detected").count() >= 1
                && out.matches(PATCHED_BANNER).count() >= 3
        });
        assert_eq!(
            hw.mci_fw_fatal_error(),
            None,
            "ROM fatal error; output:\n{out}"
        );
        assert_eq!(
            read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
            ROM_PATCH_ACTIVE,
            "mcu_rom_patch_active after the warm reset"
        );

        // One banner per ROM pass, each followed by its pass's reset line.
        assert!(
            !out.contains(ORIGINAL_BANNER),
            "the original banner was printed:\n{out}"
        );
        let passes: Vec<&str> = out.split("[mcu-rom] Hello from ").skip(1).collect();
        let expected = [
            "Cold boot detected",
            "Firmware boot reset detected",
            "Warm reset detected",
        ];
        assert!(
            passes.len() >= expected.len(),
            "expected {} ROM passes, saw {}:\n{out}",
            expected.len(),
            passes.len()
        );
        for (pass, expected) in passes.iter().zip(expected) {
            assert!(
                pass.starts_with("patched ROM\n"),
                "pass for {expected:?} did not print the patched banner:\n{out}"
            );
            assert!(pass.contains(expected), "missing {expected:?}:\n{out}");
        }
        println!("{out}");
    }

    /// A blob with too many redirects is rejected before anything is written to the patch SRAM.
    #[test]
    fn rom_patch_malformed_blob() {
        let _lock = lock();
        let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
        blob.extend_from_slice(EndHeader::new().as_bytes());
        let mut hw = start(None, vec![(BLOB_ADDR, blob)]);

        run_until_fatal(&mut hw, McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
        // The flag is set by the first patch SRAM write, so a clear flag proves nothing was written.
        // The patch SRAM itself is not read: the hardware fails reads of unwritten words.
        assert_eq!(
            read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
            0,
            "the patch SRAM was written"
        );
    }

    /// A patch SRAM that holds a partial patch (the flag is set, but `total_words` is too small) is
    /// rejected on the probe.
    #[test]
    fn rom_patch_probe_bad_total_words() {
        let _lock = lock();
        // The write sets `mcu_rom_patch_active`.
        let mut hw = start(None, vec![(PATCH_SRAM, 1u32.to_le_bytes().to_vec())]);

        run_until_fatal(&mut hw, McuError::ROM_PATCH_INCOMPLETE);
    }

    /// A patch write interrupted after its first word (a valid `total_words`) is rejected on the
    /// probe: the read of the last word faults, as it is above the write pointer.
    #[test]
    fn rom_patch_probe_interrupted_write() {
        let _lock = lock();
        // The smallest valid patch: the table and one `.patch_funcs` word.
        let total_words = (PATCH_FUNCS_OFFSET / 4 + 1) as u32;
        let mut hw = start(None, vec![(PATCH_SRAM, total_words.to_le_bytes().to_vec())]);

        run_until_fatal(&mut hw, McuError::ROM_PATCH_INCOMPLETE);
    }

    /// A ROM exception with no patch still reaches `_exception_handler`: with no patch, the ROM
    /// restores `mtvec` to it. The original banner is printed first, as nothing patches it.
    #[test]
    fn rom_patch_exception_without_patch() {
        let _lock = lock();
        let rom_path = compile_rom("test-rom-exception");
        let rom = std::fs::read(&rom_path).expect("reading the exception ROM");
        let mut hw = start(Some(rom), vec![]);

        let out = run_to_fatal(&mut hw, McuError::GENERIC_EXCEPTION);
        assert!(out.contains(ORIGINAL_BANNER), "no original banner:\n{out}");
        assert!(out.contains("EXCEPTION"), "no EXCEPTION line:\n{out}");
        assert_eq!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);
    }

    /// With a patch armed, a ROM exception that is not a redirect is forwarded by the redirect
    /// handler to `_exception_handler`.
    #[test]
    fn rom_patch_exception_with_patch() {
        let _lock = lock();
        let rom_path = compile_rom("test-rom-patch-demo,test-rom-exception");
        let rom = std::fs::read(&rom_path).expect("reading the demo exception ROM");
        let elf = std::fs::read(rom_path.with_extension("elf")).expect("reading the ROM ELF");
        let blob = demo_blob(&elf);
        let mut hw = start(Some(rom), vec![(BLOB_ADDR, blob)]);

        let out = run_to_fatal(&mut hw, McuError::GENERIC_EXCEPTION);
        assert!(out.contains(PATCHED_BANNER), "no patched banner:\n{out}");
        assert!(!out.contains(ORIGINAL_BANNER), "original banner:\n{out}");
        assert!(out.contains("EXCEPTION"), "no EXCEPTION line:\n{out}");
        assert_eq!(
            read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
            ROM_PATCH_ACTIVE
        );
    }

    /// The blob stands in for OTP, which does not change: a malformed blob is rejected the same way
    /// on every ROM pass, including after a warm reset.
    #[test]
    fn rom_patch_malformed_blob_after_warm_reset() {
        let _lock = lock();
        let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
        blob.extend_from_slice(EndHeader::new().as_bytes());
        let mut hw = start(None, vec![(BLOB_ADDR, blob)]);

        run_until_fatal(&mut hw, McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
        assert_eq!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);

        // Clear the error, so that the second pass is the one that reports it, then reset.
        write_words(&mut hw, FW_ERROR_FATAL, &0u32.to_le_bytes());
        assert_eq!(hw.mci_fw_fatal_error(), None, "FW_ERROR_FATAL not cleared");
        hw.warm_reset();

        run_until_fatal(&mut hw, McuError::ROM_PATCH_TOO_MANY_REDIRECTS);
        // As above: a clear flag proves the patch SRAM was not written, and it is not read.
        assert_eq!(
            read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE,
            0,
            "the patch SRAM was written"
        );
    }
}
