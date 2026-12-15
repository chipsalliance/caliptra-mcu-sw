# HTG940 MCU1 USB interrupt stress loader

This branch now requires RTL containing chipsalliance/usb2#199 at
`937d3307992dbb9515f9a48e8d6a5b22f4d74ae1` or an equivalent/superseding fix.
Interrupt reset stages an inactive periodic descriptor with T=1, RF=0, TR=1.
The new hardware must decode it as interrupt, return NAK, and reset DATA0.
Firmware waits for the endpoint event and EPTOGGLE=0 before normal rearming
with T=RF=1/TR=0. This intentionally tests the new decode path; it is not
compatible with older bitstreams, which interpret T=1/RF=0 as ISO.

EP0 must also leave TR and reserved bit 27 clear when arming control transfers:
SETUP initializes both directions to DATA1 in hardware. The old explicit
TR=TV=1 DATA1 override instead forces DATA0 on PR199 and prevents enumeration.
Control continuations likewise leave toggle progression to hardware.

This is a **development-only, unauthenticated** MCU1 boot path for the HTG940
dual-MCU integration. It is not a production ROM or a second Caliptra recovery
flow. MCU0 continues to boot through its normal ROM and authenticated recovery.
Do not use it to qualify production boot security.

## Images and memory

The MCU1 ROM at `0xB0060000` contains a small loader followed by an embedded
runtime binary. The loader initializes ECC-backed MCU1 SRAM and DCCM, copies
the runtime into SRAM at `0xA9C00000`, authorizes the first 128 KiB for
instruction fetch, checks that setting, and jumps to the runtime entry.
Tock startup initializes runtime data/BSS and the stack in the remaining
MCU1 SRAM. The fast-interrupt vector table uses MCU1-local DCCM, matching
the primary VeeR kernel. No MCU0 SRAM is used.

The runtime is a kernel-only test configuration of the FPGA runtime crate:
no userspace, Core commands, OTP initialization, mailbox service or MCU0
boot-handoff dependencies. It reuses the CST1 driver and deferred USB interrupt
service. MCU1 polls shared readiness only during startup (bounded to 60 seconds
at 60 MHz), then services Device 1 with USB interrupts, including host-reset
recovery after replug. MCU0 must enter its stress runtime within that interval.

| Resource | MCU1 configuration |
|---|---|
| ROM | `0xB0060000`, 128 KiB |
| SRAM | `0xA9C00000`, 512 KiB |
| MCI | `0xA9000000` |
| PIC / DCCM | MCU1-local `0x60000000` / `0x50000000` |
| Device 1 CSR / packet memory | `0xA4400000` / `0xA4500000` |
| Identity | `0424:0008` |
| USB interrupt | MCU1 vector 3 |

The gateware must route the compound controller's Device 1 IRQ to MCU1 vector 3.
This is an HTG integration requirement, not generic subsystem wiring.
MCU1 can read the shared hub/recovery status window and MCU0's MCI readiness
register, but its PMP mappings prohibit writes to either. Only MCU0 initializes
the shared PHY/hub or disables the OCP path.

## Build

From the repository root, use a fresh output directory:

```shell
CARGO_BUILD_JOBS=4 bash platforms/fpga/mcu1-test-loader/build-images.sh \
  target/htg940-mcu1-images
```

Requires the repository Rust toolchain, RISC-V target, `rust-objcopy`, and
OpenSSL CLI. The script builds
`test-usb-stress-mcu1-htg940` with default features disabled and its dedicated
SRAM linker layout; do not pass it through the ordinary application bundler.
Then it embeds that exact raw binary into the ROM loader. The linker and script
reject an oversized image. Output names are not overwritten. The ROM image is
padded to 128 KiB with a SHA-384 trailer in the standard ROM image format; the
test loader does not authenticate that digest or the runtime.

The shared `test-stress` personality includes PR #2490's full endpoint sweep,
isolated ISO alternate, interrupt-register diagnostics and live frame status on
both devices. There are no separate endpoint-sweep or minimal-interrupt build
options. Each MCU owns its own statically allocated software buffers; the MCU1
kernel retains its 8-KiB stack. Use the same host GUI/CLI with the appropriate
PID. ISO remains subject to the host backend's support.

Keep both ELFs, both binaries, hashes, source revision/dirty changes and the
matching BIT/MMI provenance together. `mcu1-runtime.bin` is not a normal MCU0
recovery image and must not be sent as MCU0 firmware.

## Load and test

1. Use the dual-MCU ROM updater's `--mcu1-rom` option with `mcu1-rom.bin`,
   preserving the matched Core and MCU0 ROMs. Use a matching dual-MCU BIT/MMI.
   The updater must select the distinct MCU1 ROM instance, not MCU1 SRAM.
   No SRAM initialization MMI mapping or FPGA RTL rebuild is required.
2. Program the repacked image through volatile JTAG.
3. Recover the matching MCU0 Core firmware, manifest and
   `test-usb-stress-dev0-htg940` runtime. MCU1 waits for MCU0's hub connection
   and OCP-path-disable status and MCU0's explicit CST1 READY indication before
   touching Device 1. This avoids starting during MCU0's PHY reinitialization.
4. Require both `0424:0007` and `0424:0008` to enumerate and return CST1
   capabilities. A bitstream update or boot log alone is not a test pass.
5. Run the existing GUI/CLI independently for each PID, then concurrently.
   Cover control, bulk, loopback, halt, alternate settings, duplex, soak,
   Chapter 9, queued transfers and cancellation.
6. With both clients closed, unplug/replug the shared data cable without
   resetting the board. Verify both devices re-enumerate and pass payload tests.

The startup UART messages identify the loader copy/jump and MCU1 kernel entry.
Loader faults print a fatal boot error; kernel faults use the runtime panic
handler. MCU1 MCI generic output wire 1 reports CST1 READY (`0x43535452`) or
FAILED (`0x43535446`); it is distinct from MCU0's output wire.

## Current validation limits

The loader copy/jump, MCU1 SRAM kernel startup, and Device 1 USB interrupt
servicing have been exercised on HTG940. Both PIDs enumerate at HS/512.
Historical validation before rebasing onto PR #2490 exercised the loader
copy/jump, isolated MCU1 traffic, queued traffic and cancellation. Image sizes
and test results must be rechecked for each rebuilt runtime.

Concurrent qualification is **not complete**: simultaneous full-suite runs
have exposed short-control response errors/timeouts and bulk timeouts.
With explicit primary-ready synchronization, MCU1 passed all eleven groups
while MCU0 timed out during bulk testing. Earlier runs had the opposite
outcome. Both devices remained responsive to capability reads afterward.
The cause has not been established; do not describe the dual-MCU configuration
as fully qualified or infer an RTL defect from this observation alone.
Shared physical unplug/replug with both new kernels has not yet been tested.
