# Testing

The Caliptra MCU software uses integration tests that run on the MCU emulator to verify functionality. These tests are orchestrated using `cargo nextest` and can be run locally or in CI.

## Running Tests

The primary way to run tests is using the `xtask` test command:

```shell
cargo xtask test
```

This command runs all integration tests using `cargo nextest`. It automatically excludes certain packages that do not contain tests or are not relevant for the main test suite.

### Test Environment Variables

Integration tests often require pre-built firmware and emulator binary bundles. These can be provided via command-line arguments:

*   `--firmware-bundle <PATH>`: Path to a ZIP file containing Caliptra Core ROM, Core firmware, MCU ROM, and MCU runtime binaries. This is built with `cargo xtask all-build`.
*   `--emulator-bundle <PATH>`: Path to a ZIP file containing the pre-built emulator binary. This is built with `cargo xtask emulator-build`.

Example of running tests with pre-built bundles:

```shell
cargo xtask test --firmware-bundle target/all-fw.zip --emulator-bundle target/emulators.zip
```

(Note: These can also be provided via `CPTRA_FIRMWARE_BUNDLE` and `CPTRA_EMULATOR_BUNDLE` environment variables.)

### Advanced Test Options

The `xtask test` command supports several advanced options to aid CI flows:

*   `--archive <PATH>`: Instead of running tests, archives the test binaries to a file. This is used in CI to separate the build and test execution phases.
*   `--shard <SHARD>`: Runs a specific shard of tests (e.g., `hash:1/4`) to enable splitting tests across CI machines.
*   `--workspace-remap <PATH>`: Remaps the workspace path when running archived tests.

### FPGA ROM patching

On a 2.2 FPGA host, run the ROM-patching tests with:

```shell
CALIPTRA_HW_REV=latest cargo test -p caliptra-mcu-tests-integration \
  --features fpga_realtime rom_patch_fpga -- --test-threads=1 --nocapture
```

Use the FPGA test environment and Core revision selected by
`cargo xtask switch-version latest`. These tests build feature-specific FPGA
ROMs from source unless `CPTRA_ROM_PATCH_TEST_DIR` points to prebuilt ROM/ELF
pairs. That directory must contain `default`, `test-rom-patch-demo`,
`test-rom-exception`, `test-rom-patch-demo+test-rom-exception`, and
`test-rom-patch-hw`, each with
`.bin` and `.elf` extensions from the same build. The tests require read/write
access to `/dev/mem` as well as the
usual FPGA devices. Do not run them concurrently with other board users.
The host writes only the reserved 5 KiB staging-SRAM blob region at `0xB00FEC00`;
the MCU ROM alone writes the hardware-protected patch SRAM.

The FPGA tests use staging SRAM as the patch source, not OTP. The hardware probe
ROM bypasses the parser to exercise actual MCU bus transactions and reports
results through MCI error/info registers. Run only these probes by filtering
on `rom_patch_fpga_hw`.

| Group | Hardware checks |
|---|---|
| Demo and exceptions | Redirection on cold/firmware boot, malformed-blob rejection before SRAM writes, normal exception forwarding with and without patching |
| Full SRAM | First-write activation, sequential writes and patterned readback of all 1,024 words in the physical 4 KiB SRAM |
| Restricted writes | Nonzero first offset, byte/halfword stores, overwrite, skipped word, and write after Core release are rejected |
| Read/fetch boundaries | Unwritten reads/fetches fault, written code executes, byte/halfword reads work, and written data stays readable after Core release |
| Decode boundary | Access immediately above SRAM does not alias valid words. This MCI decode hole returns zero/ignores writes without an AXI error |
| Lifecycle | TEST_UNLOCKED0 through TEST_UNLOCKED7 and DEV accept writes. PROD and PROD_END reject writes without activating patch mode |
| Reset retention | Warm reset preserves activation, code, and write pointer. Cold reset clears activation and restarts the write pointer |
| Eight redirects | All eight independent function replacements execute, filling all 4 KiB of patch SRAM including metadata |

The reference manifests reserve 4,024 bytes for patch functions plus 72 bytes
of metadata, filling the physical 4 KiB SRAM. The eight-redirect test checks
this exact size and the resulting 4,112-byte blob, which fits the 5 KiB staging
reservation. The fetch probe initializes 64 bytes of return
instructions so instruction fetch-ahead stays within written SRAM.

Not validated by this suite: synthesis sizes of zero/invalid/alternative values,
ECC injection, invalid lifecycle encodings or forced lifecycle-fatal conditions,
TEST_LOCKED/RAW/RMA/SCRAP lifecycle cases, live lifecycle transitions,
non-MCU AXI requester rejection, UDS/FE delivery zeroization, and provisioning
write/digest blocking. Size and ECC-injection cases require other hardware
configurations or RTL facilities and are intentionally excluded here.
Identity/provisioning checks need dedicated observable fixtures and positive
controls, not reads of write-only secret registers. None of these omissions is
reported as a passing hardware test.

## Adding a New Integration Test

Integration tests usually involve a specific feature in the MCU runtime and potentially matching behavior in the emulator. Follow these steps to add a new test:

### 1. Define Feature Flags

Add a new feature flag (e.g., `test-my-feature`) to the following files:

*   `platforms/emulator/runtime/Cargo.toml`: The MCU runtime feature.
*   `emulator/app/Cargo.toml`: (If needed) The emulator feature.
*   `emulator/periph/Cargo.toml`: (If needed) The peripheral emulation feature.

### 2. Implement Runtime Logic

In the runtime (or application) code, use the feature flag to enable your test logic. For example, in `platforms/emulator/runtime/userspace/apps/example/src/main.rs`:

```rust
#[cfg(feature = "test-my-feature")]
{
    // Run your test logic here
    test_my_feature::run().await;
    System::exit(0);
}
```

### 3. Implement Emulator Logic

If your test requires specific emulator behavior (e.g., simulating a hardware event or responding to a mailbox command), implement it in the emulator under the corresponding feature flag.

### 4. Register the Integration Test

In `tests/integration/src/lib.rs`, register your test using the `run_test!` macro:

```rust
run_test!(test_my_feature, example_app);
```

The second argument (`example_app`) indicates that the test uses the example application.

### 5. Add to xtask Feature Lists

To ensure your test is built by default and included in CI, add the feature name to the constants in `builder/src/features.rs`:

*   `RUNTIME_TEST_FEATURES`: Add to this list if the feature should be included in the MCU runtime build.

## Continuous Integration (CI)

### USB stress test suite

| Test | Coverage |
|---|---|
| `test_fpga_usb_stress_dev0_control` | Control echo, multi-packet transfers, short/ZLP responses and oversized-request rejection |
| `test_fpga_usb_stress_dev0_short_loopback` | Bulk payload loopback and data-toggle progression |
| `test_fpga_usb_stress_dev0_chapter9` | Standard descriptors, device/interface status and enumeration requests |
| `test_fpga_usb_stress_dev0_sink` | Bulk OUT payload readback and byte/packet accounting |
| `test_fpga_usb_stress_dev0_source` | Bulk IN source payload verification and byte/packet accounting |
| `test_fpga_usb_stress_dev0_halt_alternate` | Endpoint halt, clear-halt recovery and alternate settings |
| `test_fpga_usb_stress_dev0_soak` | Sustained bulk loopback with payload and counter checks |
| `test_fpga_usb_stress_dev0_states_and_reset` | Address/configuration transitions and bus-reset recovery |
| `test_fpga_usb_stress_dev0_request_validation` | Invalid requests, STALL responses and subsequent recovery |
| `test_fpga_usb_stress_dev0_control_sequencing` | Replacement SETUP handling, deferred status actions and control-transfer ordering |
| `test_fpga_usb_stress_dev0_hub_framework` | Hub descriptors, status and downstream-port requests |
| `test_fpga_usb_stress_dev0_vbus_reconnect` | VBUS loss/restoration and host-reset-driven reconnection without MCU reset |

### Documentation-only classification

The reusable `.github/workflows/check-doc-only.yml` workflow exposes a
`docs-only` string output. Each PR workflow calls it once and shares its output
through `needs`:

```yaml
jobs:
  changes:
    uses: ./.github/workflows/check-doc-only.yml

  test:
    needs: changes
    if: needs.changes.outputs.docs-only != 'true'
    runs-on: ubuntu-latest
    steps:
      - run: echo "Run code checks here"
```

Callers must permit `contents: read` and `pull-requests: read`. Separate caller
workflows each execute their own classification.

Only the root `README.md`, `CHANGELOG.md`, `SECURITY.md`, and `.md` files under
`docs/src/` qualify. Both paths of a rename must qualify. Git tree modes must
identify ordinary, non-executable files, not symlinks or submodules.
Documentation configuration, JavaScript, images, and Markdown elsewhere do not
qualify.

Non-PR events, empty/incomplete file lists, changes reaching the API's 3,000-file
limit, truncated trees, and PR commits changing since the triggering event
produce `false`. API errors fail the job without publishing a successful
classification. Scheduled and manual callers therefore do not skip code tests.

For documentation-only PRs, both revision precheckins and host precheckins still
run, including their build prerequisites and result aggregation. Other code
builds, emulator tests, coverage, FPGA tests, bitstream builds, audits, size
analysis, and automatic backports are skipped. Required emulator and FPGA
aggregate checks are skipped only when classification succeeds with `true`;
classification failures are not accepted as intentional skips.

The Deploy docs workflow is unchanged: it builds and deploys on pushes to
`main` and manual runs, not on PRs. Documentation checks within precheckin
remain unchanged for both documentation-only and code PRs.

The CI workflow in `.github/workflows/build-test.yml` uses the same `xtask` commands to build and run tests. By maintaining the runtime feature list in `builder/src/features.rs`, you ensure that CI always tests the same set of features as your local default build. The emulator itself no longer uses feature flags; all test features are enabled at runtime using the `--test-feature` flag.
