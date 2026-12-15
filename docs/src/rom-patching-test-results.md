# MCU ROM Patching: VCK190 Test Results

## Summary

Hardware execution date: **2026-12-15**. **10 tests passed, zero failed.**
Each row links to a separate text file containing actual execution evidence.
Grouped tests exercise multiple raw MCU transactions or lifecycle states.

| Test description | Result | Log filename |
|---|---|---|
| [Normal boot with a replaced function](#1-normal-boot-with-a-replaced-function) | PASS (45.63 s) | [rom_patch_fpga_demo.txt](rom-patching-test-logs/rom_patch_fpga_demo.txt) |
| [Exception forwarding while a patch is armed](#2-exception-forwarding-while-a-patch-is-armed) | PASS (0.96 s) | [rom_patch_fpga_exception_with_patch.txt](rom-patching-test-logs/rom_patch_fpga_exception_with_patch.txt) |
| [Exception handling without a patch](#3-exception-handling-without-a-patch) | PASS (0.96 s) | [rom_patch_fpga_exception_without_patch.txt](rom-patching-test-logs/rom_patch_fpga_exception_without_patch.txt) |
| [Eight independent redirects filling physical 4 KiB SRAM](#4-eight-independent-redirects-filling-physical-4-kib-sram) | PASS (0.89 s) | [rom_patch_fpga_hw_eight_redirects_full_4k.txt](rom-patching-test-logs/rom_patch_fpga_hw_eight_redirects_full_4k.txt) |
| [Physical 4 KiB SRAM and first-write activation](#5-physical-4-kib-sram-and-first-write-activation) | PASS (0.88 s) | [rom_patch_fpga_hw_full_sram.txt](rom-patching-test-logs/rom_patch_fpga_hw_full_sram.txt) |
| [Lifecycle acceptance and rejection](#6-lifecycle-acceptance-and-rejection) | PASS (1.09 s) | [rom_patch_fpga_hw_lifecycle_gating.txt](rom-patching-test-logs/rom_patch_fpga_hw_lifecycle_gating.txt) |
| [Data-read and instruction-fetch boundaries](#7-data-read-and-instruction-fetch-boundaries) | PASS (0.99 s) | [rom_patch_fpga_hw_read_and_fetch_boundaries.txt](rom-patching-test-logs/rom_patch_fpga_hw_read_and_fetch_boundaries.txt) |
| [Write-width, ordering, and closed-window enforcement](#8-write-width-ordering-and-closed-window-enforcement) | PASS (1.00 s) | [rom_patch_fpga_hw_restricted_writes.txt](rom-patching-test-logs/rom_patch_fpga_hw_restricted_writes.txt) |
| [Warm-reset retention and cold-reset clearing](#9-warm-reset-retention-and-cold-reset-clearing) | PASS (0.92 s) | [rom_patch_fpga_hw_warm_and_cold_reset.txt](rom-patching-test-logs/rom_patch_fpga_hw_warm_and_cold_reset.txt) |
| [Malformed input does not activate patch mode](#10-malformed-input-does-not-activate-patch-mode) | PASS (0.96 s) | [rom_patch_fpga_malformed_blob.txt](rom-patching-test-logs/rom_patch_fpga_malformed_blob.txt) |

These are individual reruns, each in a fresh test process. Durations above
are from these evidence logs, not the earlier combined suite run.

## Test environment and evidence

- Board: VCK190, existing 2.2 subsystem bitstream. No RTL modifications or
  newly synthesized bitstreams were needed for this validation.
- MCU checkout: `44fa21f70584f0f32e8bf10ae253ebde81c73549` plus local FPGA test,
  test-ROM feature, and hardware-model changes. This is not a clean-commit
  certification of PR #2491 alone.
- Core checkout: `cd4e3fe2cdec908b6a2e41ac717af71364941729`.
- Firmware bundle and bitstream: artifacts from
  [PR #2491 FPGA CI run 49572089706](https://github.com/chipsalliance/caliptra-mcu-sw/actions/runs/49572089706).
- MCU ROMs: locally built FPGA binaries and matching ELFs. The host runner was
  cross-compiled for `aarch64-unknown-linux-gnu`.
- Patch source: reserved 5 KiB staging-SRAM region at `0xB00FEC00`, not OTP.
- Patch destination: dedicated SRAM at FPGA MCI base + `0x200000`
  (`0xA8200000`). Physical capacity is 4 KiB.
- ROM linker patch-function capacity: 4,024 bytes, starting at `0xA8200048`.
- Board access was serialized using `/tmp/caliptra-fpga-test.lock`.

| Artifact | SHA-256 |
|---|---|
| ARM test runner | `a248ace6256c3ce946114ab1f6d701988aa89dab0dfc430eeb2f0e95679fea93` |
| CI bitstream PDI | `4cbf9665bd39d70d6908a2d97ed9e396087203d5f039571e72ca67a99c762072` |
| CI firmware bundle | `ec6c9f93493f3caea9c4267ec50dd0825608098ad974aabb659cdeb76edccba2` |

The linked evidence files contain **complete, unfiltered stdout/stderr** from
each test invocation, including fixture provisioning, UART output, repetitive
runtime/model logging, assertion-result summaries, and the Rust test result.
They are byte-identical copies of the captured logs under
`scripts/fpga-artifacts-rom-patch/evidence-4k/`. The ten files total approximately
41 MiB, mostly from the normal-boot demo. Binaries remain local artifacts.
`RESULT` summaries are printed only after the corresponding assertions pass.

### Common procedure

1. Load the CI 2.2 bitstream and provide the matching firmware bundle.
2. Deploy the ARM test executable and FPGA ROM/ELF pairs to the board.
3. Configure `CALIPTRA_HW_REV=latest`, `CPTRA_FIRMWARE_BUNDLE`, and
   `CPTRA_ROM_PATCH_TEST_DIR`. ROM pairs are named `default`,
   `test-rom-patch-demo`, `test-rom-exception`,
   `test-rom-patch-demo+test-rom-exception`, and `test-rom-patch-hw`.
4. Ensure no other board user is running tests. Execute each test under the
   board lock with a host timeout:

   ```shell
   flock -n /tmp/caliptra-fpga-test.lock \
     timeout 180 ./rom-patch-tests rom_patch_fpga_demo \
     --test-threads=1 --nocapture
   ```

5. Substitute the exact test name from the summary table for each subsequent
   run. Capture stdout/stderr separately for each test.
6. Require exit status zero and `1 passed; 0 failed`. The `filtered out`
   count means unrelated tests were not selected, not that they passed.

The normal source-based Cargo invocation is documented in
[FPGA ROM patching](testing.md#fpga-rom-patching).

### Probe result interpretation

Raw probes execute from MCU ROM, bypassing patch-format validation. Thus an
invalid write actually reaches the hardware rather than being rejected by
Rust slice bounds or the blob parser.

- `scenario`: raw transaction sequence listed below.
- `fault=true`: hardware must raise a fault, and the non-patchable handler
  must report `ROM_PATCH_EXCEPTION`.
- `active`: observed patch-active bit after the transaction.
- `marker=0x5053xxxx`: successful completion. `0x5052xxxx` remains when the
  intended invalid access faults. The low bits identify the scenario.
- `cause=Some(4026531840)` is `mcause=0xF0000000` (VeeR store-bus-error NMI).
- `cause=Some(4026531841)` is `mcause=0xF0000001` (VeeR load-bus-error NMI).
- `cause=Some(1)` is an instruction-access fault.
- `cause=None` means the probe completed without entering its fault handler.

## Detailed test cases

### 1. Normal boot with a replaced function

**Test:** `rom_patch_fpga_demo`

Steps:

1. Build the demo ROM and extract its original banner function address and
   SRAM replacement bytes from the matching ELF.
2. Preload a one-redirect blob into staging SRAM.
3. Boot in TEST_UNLOCKED0 through cold boot and the firmware-boot ROM pass.
4. Wait for the firmware-boot-complete milestone.
5. Read patch-active and verify the NMI vector no longer points at the
   temporary non-patchable startup fault handler.

Expected output and state:

```text
[mcu-rom] Hello from patched ROM
[mcu-rom] Cold boot detected
[mcu-rom] Hello from patched ROM
[mcu-rom] Firmware boot reset detected
RESULT demo: patched_banners=2 cold_boot=true firmware_boot=true original_banner=false active=true nmi_restored=true
```

The original banner must not appear and ROM must not report a fatal error.
This test proves normal boot continues after the replaced function returns.

### 2. Exception forwarding while a patch is armed

**Test:** `rom_patch_fpga_exception_with_patch`

Steps:

1. Load the banner patch and a ROM built with the intentional exception
   feature.
2. Execute the replacement banner.
3. Execute an illegal instruction that is not a redirect target.
4. Wait for both the fatal-error register and the UART exception message.

Expected: patched banner, `EXCEPTION`, `GENERIC_EXCEPTION`, and patch-active
set. The redirect handler must forward the unrelated exception to the normal
platform handler.

```text
RESULT exception: patched=true fatal=GENERIC_EXCEPTION exception_output=true banner_matches=true
```

### 3. Exception handling without a patch

**Test:** `rom_patch_fpga_exception_without_patch`

Repeat case 2 with an empty source blob. Expect the original banner,
`EXCEPTION`, `GENERIC_EXCEPTION`, and patch-active clear.

```text
RESULT exception: patched=false fatal=GENERIC_EXCEPTION exception_output=true banner_matches=true
```

### 4. Eight independent redirects filling physical 4 KiB SRAM

**Test:** `rom_patch_fpga_hw_eight_redirects_full_4k`

Steps:

1. Build the hardware-probe ROM with eight distinct original functions and
   eight SRAM replacements.
2. Construct eight redirects from ELF symbols. Pad the replacement image
   to `PATCH_FUNCS_LENGTH` (4,024 bytes in this build).
3. Populate/arm through the shared ROM patch loader.
4. Call every original function and assert replacement returns `0x100`
   through `0x107`, rather than the original values 0 through 7.

Expected: scenario 20 completes, patch-active set, no fault, and:

```text
RESULT multi_redirect: all_eight_replacements_returned_expected_values=true
```

This fills **all 4,096 bytes of physical patch SRAM**: 4,024 bytes of code and
padding plus 72 bytes of metadata. The test asserts those sizes and the
4,112-byte encoded blob size. The source fits the expanded 5 KiB staging
reservation without reducing the supported maximum FPGA MCU firmware size.
Case 5 additionally tests physical SRAM independently of the parser.

### 5. Physical 4 KiB SRAM and first-write activation

**Test:** `rom_patch_fpga_hw_full_sram` (scenario 1)

Steps:

1. Verify patch-active is initially clear.
2. MCU writes the first word and immediately checks patch-active is set.
3. Write the remaining 1,023 words in increasing order.
4. Read back all 1,024 words and compare against `0x5A000000 XOR word_index`.

Expected: every comparison passes, completion marker `0x50530001`, active
true, and no fault. This tests the real hardware write pointer and complete
physical SRAM, without the patch loader's smaller linker-capacity bound.

### 6. Lifecycle acceptance and rejection

**Test:** `rom_patch_fpga_hw_lifecycle_gating`

For each row, provision the lifecycle through the FPGA OTP backing fixture,
cold-initialize a fresh model, and execute the specified MCU probe.
These are FPGA test-fuse contents, not irreversible physical OTP programming.

| Lifecycle | Probe | Expected |
|---|---|---|
| TEST_UNLOCKED0 through TEST_UNLOCKED7 | Scenario 1, full SRAM write/readback | Success and active set in all eight states |
| DEV | Scenario 21, write/read then release Core | Success and active set |
| PROD | Scenario 10, attempt first valid aligned word | Store-bus-error NMI and active clear |
| PROD_END | Scenario 10, attempt first valid aligned word | Store-bus-error NMI and active clear |

Production tests fail on the first otherwise-valid store, before instruction
execution. Therefore they demonstrate write gating, not a separate
post-transition instruction-fetch check.

### 7. Data-read and instruction-fetch boundaries

**Test:** `rom_patch_fpga_hw_read_and_fetch_boundaries`

Each scenario starts a fresh model in TEST_UNLOCKED0.

| Scenario | Steps | Expected |
|---|---|---|
| 7 | Read word zero before any write | Load-bus-error NMI, active clear |
| 8 | Write word zero, read word one | Load-bus-error NMI, active set |
| 9 | Write word zero, fetch an instruction at word one | Instruction-access fault, active set |
| 10 | Initialize 64 bytes of return instructions, execute SRAM code | Return normally, active set |
| 11 | Write `0x12345678`, read bytes and halfwords | `0x78`, `0x56`, `0x5678`, and `0x1234` |
| 14 | Fill SRAM, read immediately above its end, verify first/last words | Read zero from decode hole without aliasing SRAM |
| 15 | Write a word, release Core, read the written word | Readback still succeeds after loading closes |

The 64-byte fetch region avoids speculative/fetch-ahead reads beyond the
written range. A single written return instruction was insufficient on the
tested FPGA; this suite does not claim arbitrary one-word code executes safely.

### 8. Write-width, ordering, and closed-window enforcement

**Test:** `rom_patch_fpga_hw_restricted_writes`

Each scenario starts a fresh model in TEST_UNLOCKED0.

| Scenario | Steps | Expected |
|---|---|---|
| 2 | First write at offset 4 instead of 0 | Store-bus-error NMI, active clear |
| 3 | First write is an 8-bit store at offset 0 | Store-bus-error NMI, active clear |
| 4 | First write is a 16-bit store at offset 0 | Store-bus-error NMI, active clear |
| 5 | Write offset 0, then overwrite offset 0 | Store-bus-error NMI, active remains set |
| 6 | Write offset 0, then skip to offset 8 | Store-bus-error NMI, active remains set |
| 12 | Write word zero, release Core and observe boot FSM state 8, write the otherwise-next word | Store-bus-error NMI, active remains set |
| 13 | Fill SRAM, write immediately above its end, verify first/last words | Decode-hole write ignored without aliasing SRAM |

The MCI decoder intentionally does not signal an error for an unmapped hole.
Scenarios 13/14 verify isolation, not an AXI-error requirement outside the
mapped SRAM region.

### 9. Warm-reset retention and cold-reset clearing

**Test:** `rom_patch_fpga_hw_warm_and_cold_reset` (scenario 16)

Steps:

1. On first entry, record active clear, write 64 bytes of return instructions,
   report a ready marker, and stop.
2. Perform a warm reset using the early-ROM-safe model reset helper.
3. Record active set, verify retained code, execute it, then write/read the
   next sequential word. The new write checks retention of the write pointer,
   not just retention of SRAM bits.
4. Perform a cold reset including power-good deassertion.
5. Record active clear, successfully write again from offset zero, and report
   ready.

Expected:

```text
RESULT reset: first_boot entry_active=false write_accepted=true
RESULT reset: warm_reset entry_active=true retained_code_executed=true next_sequential_write_accepted=true
RESULT reset: cold_reset entry_active=false first_write_accepted=true
```

Core remains held in reset during this probe, so the warm-reset sequential
write is permitted. This does not claim writes reopen after a warm reset
following Core release; that is a different case.

### 10. Malformed input does not activate patch mode

**Test:** `rom_patch_fpga_malformed_blob`

Steps:

1. Place a Start/End blob declaring nine redirects in staging SRAM.
2. Start the regular ROM loader.
3. Observe fatal error and active flag without reading unwritten SRAM.

Expected: `ROM_PATCH_TOO_MANY_REDIRECTS`, active clear, and no normal
`[mcu-rom]` output. This is **software parser rejection**, unlike the raw
hardware-invalid transactions in cases 6 through 8.

```text
RESULT malformed_blob: fatal=ROM_PATCH_TOO_MANY_REDIRECTS active=false rom_entry=false
```

## Coverage limits and excluded tests

PASS applies only to the cases above, not every requirement in the
[hardware integration specification](https://github.com/chipsalliance/caliptra-ss/blob/main/docs/CaliptraSSIntegrationSpecification.md#mcu-rom-patch-sram).

| Feature | Not validated in this run |
|---|---|
| SRAM synthesis parameter | Zero, invalid, and alternative `MCU_ROM_PATCH_SRAM_SIZE_KB` values require other hardware configurations |
| ECC | Single-bit correction, double-bit reporting, and fatal ECC flag require injection facilities unavailable in this image |
| Lifecycle | TEST_LOCKED, RAW, RMA, SCRAP, invalid encodings, forced lifecycle-fatal conditions, and live lifecycle transitions |
| Requester isolation | Host/other-AXI requester attempts against protected SRAM |
| Identity protection | UDS/FE delivery zeroization and DAI programming/digest blocking require dedicated observable fixtures and positive controls |
| Release as data memory | Unpatched runtime release and its closure on warm reset |
| Reset after Core release | Write-window stickiness after Core release followed by warm reset |
| OTP source | Loader still consumes the staging-SRAM stand-in |

Tests requiring RTL changes or new bitstreams were intentionally excluded.
No excluded case is represented as PASS, and write-only secret register
readback is not used as evidence of identity zeroization.
