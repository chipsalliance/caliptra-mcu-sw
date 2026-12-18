// Licensed under the Apache-2.0 license

//! FPGA ROM patch tests require `/dev/mem` access to the external staging SRAM.
//! Only the reserved blob page is host-written, never the protected patch SRAM.
//! Run on a 2.2 VCK190 host with exclusive board access:
//! `CALIPTRA_HW_REV=latest cargo test -p caliptra-mcu-tests-integration --features
//! fpga_realtime rom_patch_fpga -- --test-threads=1 --nocapture`.
//! `CPTRA_ROM_PATCH_TEST_DIR` optionally supplies prebuilt `.bin`/`.elf` pairs
//! named `default`, `test-rom-patch-demo`, `test-rom-exception`,
//! `test-rom-patch-demo+test-rom-exception`, and `test-rom-patch-hw`.
//! FPGA latest `all_build` bundles include these pairs under `rom-patch-tests/`.

use super::test_rom_patch::{demo_blob, symbol_addr};
use crate::test::{compile_rom, start_runtime_hw_model, TestParams, TEST_LOCK};
use caliptra_mcu_config_fpga::FPGA_MEMORY_MAP;
use caliptra_mcu_error::McuError;
use caliptra_mcu_hw_model::{DefaultHwModel, InitParams, McuHwModel, McuManager};
use caliptra_mcu_rom_patch::{
    EndHeader, RedirectOp, StartHeader, WriteOpHeader, PATCH_FUNCS_OFFSET,
};
use caliptra_mcu_romtime::{LifecycleControllerState, McuBootMilestones};
use caliptra_ureg::Mmio;
use std::fs::OpenOptions;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::ptr::NonNull;
use std::time::{Duration, Instant};
use zerocopy::IntoBytes;

const BLOB_SIZE: usize = 4096;
const BLOB_ADDR: u32 = FPGA_MEMORY_MAP.staging_sram_offset + FPGA_MEMORY_MAP.staging_sram_size;
// The FPGA model translates canonical MCU MCI addresses to its host mapping.
const HW_FLOW_STATUS: u32 = 0x2100_0034;
const MCU_NMI_VECTOR: u32 = 0x2100_0110;
const ROM_PATCH_ACTIVE: u32 = 1 << 4;
const ORIGINAL_BANNER: &str = "[mcu-rom] Hello from ROM";
const PATCHED_BANNER: &str = "[mcu-rom] Hello from patched ROM";

fn test_rom(feature: &str) -> PathBuf {
    match std::env::var_os("CPTRA_ROM_PATCH_TEST_DIR") {
        Some(dir) => {
            let name = if feature.is_empty() {
                "default".to_string()
            } else {
                feature.replace(',', "+")
            };
            let path = PathBuf::from(dir).join(format!("{name}.bin"));
            assert!(path.is_file(), "missing FPGA test ROM: {}", path.display());
            assert!(
                path.with_extension("elf").is_file(),
                "missing ELF for FPGA test ROM: {}",
                path.display()
            );
            path
        }
        None => compile_rom(feature),
    }
}

struct BlobPage {
    mapping: NonNull<libc::c_void>,
    mapping_size: usize,
}

impl BlobPage {
    fn new(blob: &[u8]) -> Self {
        assert!(blob.len() <= BLOB_SIZE && blob.len().is_multiple_of(4));
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page_size > 0, "cannot determine host page size");
        let page_size = page_size as usize;
        let page_offset = BLOB_ADDR as usize % page_size;
        let mapping_size = (page_offset + BLOB_SIZE).next_multiple_of(page_size);
        let mapping_addr = BLOB_ADDR as usize - page_offset;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_SYNC)
            .open("/dev/mem")
            .expect("FPGA ROM patch tests require read/write access to /dev/mem");
        // SAFETY: map page-aligned staging SRAM, but access only the reserved
        // blob bytes below. No MCI patch SRAM is host-written.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapping_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                mapping_addr as libc::off_t,
            )
        };
        assert_ne!(
            mapping,
            libc::MAP_FAILED,
            "mapping FPGA staging SRAM: {}",
            std::io::Error::last_os_error()
        );
        let page = Self {
            mapping: NonNull::new(mapping).expect("null staging SRAM mapping"),
            mapping_size,
        };
        // SAFETY: page_offset selects the aligned blob start inside the mapping.
        let words = unsafe { mapping.cast::<u8>().add(page_offset).cast::<u32>() };
        for i in 0..BLOB_SIZE / 4 {
            let word = blob
                .get(i * 4..i * 4 + 4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
                .unwrap_or(0);
            // SAFETY: i selects an aligned word inside the mapped page.
            unsafe {
                let ptr = words.add(i);
                ptr.write_volatile(word);
                assert_eq!(ptr.read_volatile(), word, "blob word {i} readback");
            }
        }
        page
    }
}

impl Drop for BlobPage {
    fn drop(&mut self) {
        // SAFETY: this is the mapping and length returned by mmap above.
        let result = unsafe { libc::munmap(self.mapping.as_ptr(), self.mapping_size) };
        assert_eq!(
            result,
            0,
            "unmapping staging SRAM: {}",
            std::io::Error::last_os_error()
        );
    }
}

fn read_word(hw: &mut DefaultHwModel, addr: u32) -> u32 {
    // SAFETY: these are host-readable MCI status registers via the model bus.
    unsafe {
        hw.mcu_manager()
            .mmio_mut()
            .read_volatile(addr as usize as *const u32)
    }
}

fn start(rom: Vec<u8>) -> DefaultHwModel {
    start_runtime_hw_model(TestParams {
        custom_mcu_rom: Some(rom),
        lifecycle_controller_state: Some(LifecycleControllerState::TestUnlocked0),
        // Flash boot avoids waiting for I3C recovery when a malformed patch
        // halts before the ROM can release Caliptra Core.
        flash_boot: true,
        rom_only: true,
        ..Default::default()
    })
}

fn wait(
    hw: &mut DefaultHwModel,
    expected_fatal: Option<McuError>,
    mut done: impl FnMut(&mut DefaultHwModel, &str) -> bool,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut output = String::new();
    loop {
        output.push_str(&hw.output().take(usize::MAX));
        if done(hw, &output) {
            return output;
        }
        if let Some(error) = hw.mci_fw_fatal_error() {
            assert_eq!(
                Some(error),
                expected_fatal.map(u32::from),
                "unexpected ROM fatal error; output:\n{output}"
            );
        }
        assert!(
            Instant::now() < deadline,
            "FPGA ROM patch timeout; output:\n{output}"
        );
        hw.step();
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn rom_patch_fpga_demo() {
    let _lock = TEST_LOCK.lock().unwrap();
    let rom_path = test_rom("test-rom-patch-demo");
    let elf = std::fs::read(rom_path.with_extension("elf")).expect("reading FPGA ROM ELF");
    let _blob = BlobPage::new(&demo_blob(&elf));
    let mut hw = start(std::fs::read(rom_path).expect("reading FPGA ROM"));
    let output = wait(&mut hw, None, |hw, output| {
        output.matches(PATCHED_BANNER).count() >= 2
            && hw
                .mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
    });
    assert!(!output.contains(ORIGINAL_BANNER), "{output}");
    assert!(output.contains("Cold boot detected"), "{output}");
    assert!(output.contains("Firmware boot reset detected"), "{output}");
    assert_ne!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);
    assert_ne!(
        read_word(&mut hw, MCU_NMI_VECTOR),
        symbol_addr(&elf, "_nonpatchable_fault_handler")
    );
    println!(
        "RESULT demo: patched_banners={} cold_boot=true firmware_boot=true original_banner=false active=true nmi_restored=true",
        output.matches(PATCHED_BANNER).count()
    );
}

#[test]
fn rom_patch_fpga_malformed_blob() {
    let _lock = TEST_LOCK.lock().unwrap();
    let rom = std::fs::read(test_rom("")).expect("reading FPGA ROM");
    let mut blob = StartHeader::new(9, 2).as_bytes().to_vec();
    blob.extend_from_slice(EndHeader::new().as_bytes());
    let _blob = BlobPage::new(&blob);
    let mut hw = start(rom);
    let output = wait(
        &mut hw,
        Some(McuError::ROM_PATCH_TOO_MANY_REDIRECTS),
        |hw, _| hw.mci_fw_fatal_error().is_some(),
    );
    assert_eq!(
        hw.mci_fw_fatal_error(),
        Some(u32::from(McuError::ROM_PATCH_TOO_MANY_REDIRECTS)),
        "{output}"
    );
    assert_eq!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);
    assert!(!output.contains("[mcu-rom]"), "{output}");
    println!(
        "RESULT malformed_blob: fatal=ROM_PATCH_TOO_MANY_REDIRECTS active=false rom_entry=false"
    );
}

fn exception_test(patched: bool) {
    let _lock = TEST_LOCK.lock().unwrap();
    let feature = if patched {
        "test-rom-patch-demo,test-rom-exception"
    } else {
        "test-rom-exception"
    };
    let rom_path = test_rom(feature);
    let blob = if patched {
        demo_blob(&std::fs::read(rom_path.with_extension("elf")).expect("reading FPGA ROM ELF"))
    } else {
        Vec::new()
    };
    let _blob = BlobPage::new(&blob);
    let mut hw = start(std::fs::read(rom_path).expect("reading FPGA ROM"));
    let output = wait(&mut hw, Some(McuError::GENERIC_EXCEPTION), |hw, output| {
        hw.mci_fw_fatal_error().is_some() && output.contains("EXCEPTION")
    });
    assert_eq!(
        hw.mci_fw_fatal_error(),
        Some(u32::from(McuError::GENERIC_EXCEPTION)),
        "{output}"
    );
    assert!(output.contains("EXCEPTION"), "{output}");
    assert_eq!(output.contains(PATCHED_BANNER), patched, "{output}");
    assert_eq!(output.contains(ORIGINAL_BANNER), !patched, "{output}");
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE != 0,
        patched
    );
    println!("RESULT exception: patched={patched} fatal=GENERIC_EXCEPTION exception_output=true banner_matches=true");
}

#[test]
fn rom_patch_fpga_exception_without_patch() {
    exception_test(false);
}

#[test]
fn rom_patch_fpga_exception_with_patch() {
    exception_test(true);
}

const HW_PROBE_FEATURE: &str = "test-rom-patch-hw";
const PROBE_INFO: u32 = 0x2100_0070;
const PROBE_STARTED: u32 = 0x5052_0000;
const PROBE_DONE: u32 = 0x5053_0000;
const PROBE_WARM_READY: u32 = 0x5054_0000;

fn start_probe(scenario: u32, lifecycle: LifecycleControllerState) -> DefaultHwModel {
    let rom = std::fs::read(test_rom(HW_PROBE_FEATURE)).expect("reading FPGA hardware-probe ROM");
    let binaries = caliptra_mcu_builder::FirmwareBinaries::from_env()
        .expect("hardware probes require CPTRA_FIRMWARE_BUNDLE");
    let mut hw = caliptra_mcu_hw_model::new_unbooted(InitParams {
        mcu_rom: &rom,
        caliptra_rom: &binaries.caliptra_rom,
        lifecycle_controller_state: Some(lifecycle),
        initial_mcu_generic_input_wires: [scenario, 0],
        check_booted_to_runtime: false,
        enable_mcu_uart_log: true,
        ..Default::default()
    })
    .expect("creating FPGA hardware-probe model");
    hw.boot().expect("starting FPGA hardware probe");
    hw
}

fn probe(scenario: u32, fault: bool, active: bool, lifecycle: LifecycleControllerState) {
    let mut hw = start_probe(scenario, lifecycle);
    let output = wait(
        &mut hw,
        fault.then_some(McuError::ROM_PATCH_EXCEPTION),
        |hw, _| {
            hw.mci_fw_fatal_error().is_some() || read_word(hw, PROBE_INFO) == PROBE_DONE | scenario
        },
    );
    assert_eq!(
        hw.mci_fw_fatal_error(),
        fault.then_some(u32::from(McuError::ROM_PATCH_EXCEPTION)),
        "scenario {scenario} in {lifecycle:?}; output:\n{output}"
    );
    assert_eq!(
        read_word(&mut hw, PROBE_INFO),
        if fault { PROBE_STARTED } else { PROBE_DONE } | scenario,
        "probe did not reach its intended hardware access"
    );
    assert_eq!(
        read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE != 0,
        active,
        "patch-active after scenario {scenario} in {lifecycle:?}"
    );
    let cause = if fault {
        Some(read_word(&mut hw, PROBE_INFO + 4))
    } else {
        None
    };
    if fault {
        let cause = cause.unwrap();
        assert!(
            matches!(cause, 1 | 5 | 7 | 0xf000_0000 | 0xf000_0001),
            "not an instruction/load/store access fault: {cause:#x}"
        );
    }
    println!(
        "RESULT probe: scenario={scenario} lifecycle={lifecycle:?} fault={fault} active={active} cause={cause:?} marker={:#010x}",
        read_word(&mut hw, PROBE_INFO)
    );
}

#[test]
fn rom_patch_fpga_hw_full_sram() {
    let _lock = TEST_LOCK.lock().unwrap();
    probe(1, false, true, LifecycleControllerState::TestUnlocked0);
}

#[test]
fn rom_patch_fpga_hw_restricted_writes() {
    let _lock = TEST_LOCK.lock().unwrap();
    // Nonzero first offset, byte/halfword stores, overwrite, skipped word,
    // and write after Core release.
    for (scenario, active) in [
        (2, false),
        (3, false),
        (4, false),
        (5, true),
        (6, true),
        (12, true),
    ] {
        probe(
            scenario,
            true,
            active,
            LifecycleControllerState::TestUnlocked0,
        );
    }
    // The address immediately above SRAM is a non-erroring MCI decode hole.
    // A write there must not wrap around and corrupt the loaded patch.
    probe(13, false, true, LifecycleControllerState::TestUnlocked0);
}

#[test]
fn rom_patch_fpga_hw_read_and_fetch_boundaries() {
    let _lock = TEST_LOCK.lock().unwrap();
    // No written words, first unwritten word, fetch above the write pointer.
    for (scenario, active) in [(7, false), (8, true), (9, true)] {
        probe(
            scenario,
            true,
            active,
            LifecycleControllerState::TestUnlocked0,
        );
    }
    // Fetch from written code, byte/halfword reads, and reads after Core release.
    for scenario in [10, 11, 14, 15] {
        probe(
            scenario,
            false,
            true,
            LifecycleControllerState::TestUnlocked0,
        );
    }
}

#[test]
fn rom_patch_fpga_hw_lifecycle_gating() {
    let _lock = TEST_LOCK.lock().unwrap();
    for lifecycle in [
        LifecycleControllerState::TestUnlocked0,
        LifecycleControllerState::TestUnlocked1,
        LifecycleControllerState::TestUnlocked2,
        LifecycleControllerState::TestUnlocked3,
        LifecycleControllerState::TestUnlocked4,
        LifecycleControllerState::TestUnlocked5,
        LifecycleControllerState::TestUnlocked6,
        LifecycleControllerState::TestUnlocked7,
    ] {
        probe(1, false, true, lifecycle);
    }
    for lifecycle in [
        LifecycleControllerState::Prod,
        LifecycleControllerState::ProdEnd,
    ] {
        // A valid first word is rejected by lifecycle, not by format/order.
        probe(10, true, false, lifecycle);
    }
    // The DEV fixture waits for Core's ready-for-fuses handshake, so this
    // probe releases Core after its accepted patch write and readback.
    probe(21, false, true, LifecycleControllerState::Dev);
}

#[test]
fn rom_patch_fpga_hw_warm_and_cold_reset() {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut hw = start_probe(16, LifecycleControllerState::TestUnlocked0);
    wait(&mut hw, None, |hw, _| {
        read_word(hw, PROBE_INFO) == PROBE_WARM_READY | 16
    });
    assert_eq!(read_word(&mut hw, PROBE_INFO + 16), 0);
    assert_ne!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);
    println!("RESULT reset: first_boot entry_active=false write_accepted=true");
    hw.reset_early_rom(false);
    wait(&mut hw, None, |hw, _| {
        read_word(hw, PROBE_INFO) == PROBE_DONE | 16
    });
    assert_eq!(read_word(&mut hw, PROBE_INFO + 16), ROM_PATCH_ACTIVE);
    assert_ne!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);
    println!("RESULT reset: warm_reset entry_active=true retained_code_executed=true next_sequential_write_accepted=true");
    hw.reset_early_rom(true);
    wait(&mut hw, None, |hw, _| {
        read_word(hw, PROBE_INFO) == PROBE_WARM_READY | 16
    });
    assert_eq!(read_word(&mut hw, PROBE_INFO + 16), 0);
    assert_ne!(read_word(&mut hw, HW_FLOW_STATUS) & ROM_PATCH_ACTIVE, 0);
    println!("RESULT reset: cold_reset entry_active=false first_write_accepted=true");
}

#[test]
fn rom_patch_fpga_hw_eight_redirects_fill_linker_window() {
    let _lock = TEST_LOCK.lock().unwrap();
    let elf_bytes = std::fs::read(test_rom(HW_PROBE_FEATURE).with_extension("elf"))
        .expect("reading hardware-probe ELF");
    let elf = elf::ElfBytes::<elf::endian::LittleEndian>::minimal_parse(&elf_bytes).unwrap();
    let section = elf.section_header_by_name(".patch_funcs").unwrap().unwrap();
    let (code, _) = elf.section_data(&section).unwrap();
    let base = FPGA_MEMORY_MAP.mci_offset + 0x20_0000 + PATCH_FUNCS_OFFSET as u32;
    assert_eq!(section.sh_addr, u64::from(base));
    let capacity = symbol_addr(&elf_bytes, "PATCH_FUNCS_LENGTH") as usize;
    assert!(capacity > 0 && capacity.is_multiple_of(4));
    assert!(capacity + PATCH_FUNCS_OFFSET <= 4096);
    assert!(code.len() <= capacity);
    let mut code = code.to_vec();
    code.resize(capacity, 0);
    let mut body = Vec::new();
    for i in 0..8 {
        let target = symbol_addr(&elf_bytes, &format!("rom_patch_hw_target{i}"));
        let replacement = symbol_addr(&elf_bytes, &format!("rom_patch_hw_replacement{i}"));
        assert_eq!(target % 4, 0);
        assert_eq!(replacement % 4, 0);
        body.extend_from_slice(
            RedirectOp::new(
                ((target - FPGA_MEMORY_MAP.rom_offset) / 4)
                    .try_into()
                    .unwrap(),
                ((replacement - base) / 4).try_into().unwrap(),
            )
            .as_bytes(),
        );
    }
    for (i, chunk) in code.chunks(255 * 4).enumerate() {
        body.extend_from_slice(
            WriteOpHeader::new((chunk.len() / 4) as u8, (i * 255) as u16).as_bytes(),
        );
        body.extend_from_slice(chunk);
    }
    let mut blob = StartHeader::new(8, ((body.len() + 8) / 4) as u16)
        .as_bytes()
        .to_vec();
    blob.extend_from_slice(&body);
    blob.extend_from_slice(EndHeader::new().as_bytes());
    assert!(blob.len() <= BLOB_SIZE);
    println!(
        "RESULT multi_redirect_setup: redirects=8 patch_function_bytes={capacity} patch_sram_image_bytes={} source_blob_bytes={}",
        PATCH_FUNCS_OFFSET + capacity, blob.len()
    );
    let _page = BlobPage::new(&blob);
    probe(20, false, true, LifecycleControllerState::TestUnlocked0);
    println!("RESULT multi_redirect: all_eight_replacements_returned_expected_values=true");
}
