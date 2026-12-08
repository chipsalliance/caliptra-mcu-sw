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

### VCK190 Device 0 kernel USB stress (latest only)

The `test-usb-stress-dev0` runtime exposes the CST1 stress personality from
the kernel, without loading userspace processes. Device 0 USB interrupts
(MCU interrupt 3) schedule deferred kernel service for EP0, EP1 and device-status
events. Endpoint completion status is consumed before rearming transfers;
frame interrupts are disabled. Connected USB traffic is not periodically polled.
A 100-microsecond alarm waits only for the initial start signal. After VBUS
loss, READY is cleared and session state is discarded, but device/hub connection
intent and USB interrupts remain enabled. On replug, the host's bus reset
interrupt resets the session and restores READY without an MCU reset, PHY
reinitialization or a VBUS polling alarm. VBUS restoration alone does not
restore READY; a host must reset the port before enumeration.
Each ARM-side Rust test first boots the USB OCP recovery ROM and transfers Core
firmware, the stress-specific SoC manifest, and the stress-enabled MCU runtime
through the internal ULPI host. Automatic I3C firmware recovery is disabled.
After confirmed USB recovery and MCU runtime boot, the host signals the kernel
through MCI generic input wire 0. Generic output wire 1 reports readiness or
failure. The kernel takes Device 0 out of OCP recovery and initializes CST1;
the host resets and re-enumerates USB before running stress transfers.
Device 0 owns the shared hub/PHY and its private USB SRAM.

For HTG940 with a physical USB host, select
`test-usb-stress-dev0-htg940` instead. This feature includes
`test-usb-stress-dev0` and starts CST1 on the first startup alarm after kernel
initialization, without waiting for MCI generic input wire 0. Readiness/failure
reporting on generic output wire 1 is unchanged. Use the `htg940` ROM feature
and recover the matching Core firmware, SoC manifest and stress runtime first.
The host must rediscover/re-enumerate Device 0 as CST1 before the USB stress
GUI connects; recovery automation must tolerate the immediate personality
handoff. This is a Device 0-only test configuration, not dual-MCU stress.
The default VCK190 feature retains its explicit start handshake.

The internal host serializes command submission by pausing automatic SOFs,
waiting for idle, executing one command, then restoring SOFs. Without this,
an automatic SOF can start after software observes idle; the RTL then ignores
the command write while busy, leaving the previous command's DONE/PID visible.
This is not handled by replaying transfers: ambiguous transaction failures
still fail explicitly.

```shell
CALIPTRA_HW_REV=latest cargo xtask all-build --platform fpga \
  --rom-features core_test --separate-runtimes \
  --runtime-features test-usb-stress-dev0 --output target/usb-stress-fw.zip
```

The standard FPGA CI `nightly-ci` profile selects all twelve hardware stress tests
on latest/2.2. They are not compiled for 2.1. To run only these tests from the
ARM test archive on VCK190, set `CPTRA_FIRMWARE_BUNDLE` to that bundle, use
profile `nightly-ci`, and filter with `-E 'test(test_fpga_usb_stress_dev0)'`.
Alternatively, build the standalone Rust test executable:

```shell
CALIPTRA_HW_REV=latest \
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo test -p caliptra-mcu-tests-integration --features fpga_realtime \
  --target aarch64-unknown-linux-gnu --no-run
```

Copy the executable reported by Cargo and the firmware bundle to VCK190, then
run the executable there with `CPTRA_FIRMWARE_BUNDLE` set to the bundle's
absolute path and arguments
`--nocapture --test-threads=1 test_fpga_usb_stress_dev0`.
This runner does not require Python, Cargo, or nextest on the board.

Every hardware test includes the CST1 handshake and a fresh USB recovery boot.
The Rust suite covers the following subset of the standalone stress application:

| Test | VCK190 coverage |
|---|---|
| `control` | Echo lengths 0, 1, 31, 63, 64, 65, 255, 512 and 1024; short/ZLP termination; oversized request STALL/recovery |
| `chapter9` / descriptors | Full/truncated device descriptors; configuration/alternate/endpoint trees; GET_CONFIGURATION; device/interface/EP0 GET_STATUS; strings; qualifier/other-speed descriptors; SET/GET_INTERFACE; invalid descriptor STALL/recovery; post-check loopback |
| Device states/reset | Default-state enumeration, addressed/configured transitions, deconfiguration, address changes including return to zero, invalid address rejection, reconfiguration clearing alternate/halt/toggles, physical bus reset clearing configuration/control state and DATA0 recovery |
| Request validation | Invalid recipient/value/index/length matrix; absent endpoints/interfaces/alternates; unsupported remote-wakeup controls, SET_DESCRIPTOR, BOS and bulk SYNCH_FRAME; actual STALL and subsequent EP0/bulk recovery |
| Control sequencing | Superseding SETUP aborts unacknowledged configuration changes and partial OUT/IN transfers; control stores commit only after status ACK; next SETUP restarts DATA1 |
| Hub framework | Hub device/configuration/class descriptors, truncation, configuration/status read-back, child port state, invalid descriptor STALL recovery and subsequent child traffic |
| `bulk` sink integrity | Source/sink-mode OUT payload readback after every packet, using varying byte patterns and exact counters |
| `bulk` source integrity | Read and verify zero-filled source payloads at 1, 7, 31, 63 and 64 bytes, DATA0/DATA1 progression and exact counters |
| VBUS reconnect | Two VBUS loss/restore cycles without MCU reset, READY deassert/reassert, re-enumeration and payload loopback |
| `loopback` | 96 OUT/IN pairs at lengths 0, 1, 7, 31, 63 and 64; payload, DATA0/DATA1 and device counter checks |
| `halt` / `alternate` | IN/OUT halt, actual STALL, clear-halt/DATA0 recovery, clear of an unhalted IN endpoint, alternate read-back and subsequent traffic |
| `soak` | Five seconds of 64-byte loopback with payload and device counter checks |

This is a CST1 Chapter 9 subset, not USB-IF compliance certification.
The device retains legal 512-byte HS endpoint descriptors, but the current
internal FPGA host has only 64-byte packet buffers. Control transfers span
multiple EP0 packets; bulk packets remain limited to 64 bytes.

The test peer provides two additive vendor controls for integrity checks:
`0xc0/0x60` reads a snapshot of the last completed bulk OUT payload (up to 512
bytes), and `0x40/0x61` selects the source packet length through `wValue`
(0–512, committed after status ACK; `wIndex` and `wLength` must be zero).
Both require configuration 1; source-length changes also require inactive
alternate 0 so no earlier full-size packet can still be in flight.
Snapshot reads require zero `wValue`/`wIndex`;
normal control-read truncation applies. Source packets default to the negotiated
maximum after reset; the VCK190 source test explicitly selects short packets
without changing HS endpoint descriptors. Existing GUI controls are unchanged.

The following cases are not supported or qualified by this suite:

- HS source-mode IN and full-size HS bulk traffic: the peer emits 512-byte
  source packets, exceeding the host receive buffer.
- `duplex`, `queued_bulk`, and `queued_control`: the MMIO engine executes one
  synchronous transaction at a time, without an asynchronous host queue.
- `cancel`: the internal host has no OS transfer cancellation or pipe APIs.
- `port_cycle`: Windows/libusbK physical-port cycling is not available here.
- Device 1: the current VCK190 image does not expose its CSR/SRAM windows.
- Full-speed enumeration, suspend/resume and remote-wakeup signaling: the current
  host API does not provide these operations. Remote wakeup is not advertised
  by CST1; its unsupported control requests are checked for STALL.
- HS electrical test-mode entry/signaling and USB-IF command-verifier
  qualification. Hub coverage excludes its interrupt endpoint and exhaustive
  hub-class behavior.

State tests avoid requiring any particular response where USB defines behavior
as unspecified. The request matrix is deliberately bounded, not an exhaustive
enumeration of all setup packets. Remaining cases need a suitable physical host
or future FPGA host support. No Python application is needed for this Rust suite.

The CI workflow in `.github/workflows/build-test.yml` uses the same `xtask` commands to build and run tests. By maintaining the runtime feature list in `builder/src/features.rs`, you ensure that CI always tests the same set of features as your local default build. The emulator itself no longer uses feature flags; all test features are enabled at runtime using the `--test-feature` flag.
