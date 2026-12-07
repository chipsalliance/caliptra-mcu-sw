# Caliptra MCU firmware and software

## Building

Install `rustup` to manage your Rust toolchain:

```shell
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

(You may need to open a new shell or source `$HOME/.cargo/env`.)

Do a full clone of the repository

```shell
git clone --recursive https://github.com/chipsalliance/caliptra-mcu-sw.git
```

Now you should be able to run all checks and builds:

```shell
cargo xtask precheckin
```

Commands such as `cargo b` and `cargo t` will also work, but won't execute the extra tests and RISC-V firmware builds.

## Running the emulators

Both the Caliptra Core and MCU emulator will run if you use the `runtime` xtask:

```shell
cargo xtask runtime
```

This uses the full [active, or subsystem, mode boot flow](https://chipsalliance.github.io/caliptra-mcu-sw/rom.html#cold-boot-flow).

## Testing

The primary way to run integration tests with the emulator is using the `test` xtask:

```shell
cargo xtask test
```

For more details on how to run tests locally, how CI works, and how to add new tests, see the [Testing chapter](https://chipsalliance.github.io/caliptra-mcu-sw/testing.html) in the documentation.

## Hardware revisions

Set `CALIPTRA_HW_REV` to `2.1` or `latest` (default) to select the hardware
revision. Use the matching Caliptra software version as shown below.

Functionality is gated by named capabilities rather than revision labels:

```rust
#[cfg(hw_capability = "usb-support")]
```

The shared `caliptra-mcu-hw-revision` build helper derives these cfgs from the
selected hardware revision and its pinned Core:

| Capability | `2.1` | `latest` |
| --- | --- | --- |
| `usb-support` (compound USB registers and packet-memory windows) | No | Yes |
| `recovery-interface-select` (Caliptra recovery register/signal routing) | No | Yes |
| `owner-pk-hash-mailbox` (DOT owner hash via Core mailbox) | Yes | No |
| `owner-pk-hash-registers` (DOT owner hash via architectural registers) | No | Yes |
| `mbox-target-done` (mailbox completion requires DONE) | Yes | No |
| `mbox-status-completion` (mailbox completion uses non-BUSY status) | No | Yes |
| `dedicated-itrng-config` (dedicated CONFIG_2 and independent ES1 configuration) | No | Yes |
| `rom-patching` (reserves PMP entries 56..63 for MCU ROM patching) | No | Yes |
| `rom-i3c-dot-recovery` (legacy ROM I3C DOT command service) | Yes | No |

Add capabilities and their revision mapping in `hw/revision/src/lib.rs`; each
consuming crate's build script must call `emit_build_configuration()`. Ordinary
Rust build scripts emit cfgs only for their own crate, not dependencies.
Keep `hw_rev` gates for exact register snapshots, revision-specific constructor
layouts, and temporary revision-specific test exclusions. Capabilities are not
Cargo features: retain Cargo features for optional software and dependencies.
USB availability does not select USB boot or initialize a USB controller; the
ROM still defaults to I3C routing unless explicitly configured otherwise.

## Caliptra software versions

Use `cargo xtask switch-version` to select `2.1` or `latest` (default).
Set `CALIPTRA_HW_REV` to the matching version when building.

Initialize the submodules and switch to 2.1:

```shell
git submodule update --init --recursive
CALIPTRA_HW_REV=latest cargo xtask switch-version 2.1
CALIPTRA_HW_REV=2.1 cargo xtask rom-build
CALIPTRA_HW_REV=2.1 cargo xtask runtime-build
```

Switch back to latest:

```shell
CALIPTRA_HW_REV=2.1 cargo xtask switch-version latest
CALIPTRA_HW_REV=latest cargo xtask rom-build
CALIPTRA_HW_REV=latest cargo xtask runtime-build
```

CI runs precheckin and emulator tests for both revisions. Stable aggregate checks
retain the `main-2.1` required names (`precheckin` and `test_emulator (1)` through
`test_emulator (8)`) and fail if either revision fails, is cancelled, or is skipped.
Each emulator aggregate requires the entire revision/shard matrix to succeed.
Build artifacts are retained for seven days to support queued jobs and reruns.
FPGA and SPDM execution remains on the validated 2.1 bitstream; latest is
build-only until its separate FPGA integration is qualified.

## Documentation

The specification is published [here](https://chipsalliance.github.io/caliptra-mcu-sw/).

To build the documentation locally, you need to install `mdbook`:

```shell
cargo install --version 0.4.52 mdbook
cargo install --version 0.16.2 mdbook-mermaid
cargo install --version 0.8.0 mdbook-plantuml --no-default-features
wget https://github.com/plantuml/plantuml/releases/download/v1.2025.7/plantuml-asl-1.2025.7.jar -O docs/plantuml-asl-1.2025.7.jar
```

Then you can build the docs with:

```shell
cd docs
mdbook serve --open
```

## Platforms

The MCU can be built for different platforms (e.g., our emulator or for a specific SoC or FPGA).
By default, we provide a default implementation under `platforms/emulator/rom` for our MCU emulator.

Most of the common MCU functionality resides under `rom/`, which relies on the standard Caliptra Subsystem RTL, but otherwise does not rely on anything platform-specific.
Some ROM and runtime shared code resides under `romtime/`.

The general structure of any platform-specific ROM entry point should be:

* At some point, call `caliptra_mcu_rom_common::set_fatal_error_handler()` to set a fatal error handler. (By default, the handler will simply loop forever.)
* At some point, call `caliptra_mcu_romtime::set_printer` if you want the debugging logs to be sent somewhere (by default, the logs will simply be ignored).
* Do any platform-specific initialization
* Name the platform's Caliptra SoC interface: a type that implements `caliptra_api::SocManager` with the platform's `SOC_IFC_ADDR` and `SOC_MBOX_ADDR`. Usually this is an alias of `caliptra_mcu_romtime::CaliptraSoC`:

  ```rust
  pub type PlatformCaliptraSoC = caliptra_mcu_romtime::CaliptraSoC<
      { MY_MEMORY_MAP.soc_offset },
      { MY_MEMORY_MAP.mbox_offset },
  >;
  ```

* Call `caliptra_mcu_rom_common::rom_start::<PlatformCaliptraSoC>()`.
* Do any other platform-specific code, including clearing any state.
* Jump to the firmware.

The `caliptra_mcu_rom_common::rom_start()` function will handle the standard [MCU ROM boot flow](https://chipsalliance.github.io/caliptra-mcu-sw/rom.html).

Additional callbacks and handlers may be defined in the future for the common MCU ROM to utilize.

Any platform ROM can be developed in tree (in this repository) or out of tree (using the shared crates and tools from this repository, as desired).

The `cargo xtask` commands will default to the `emulator` platform (for now).

## Directory structure

* `emulator/`: Emulator to run the ROM and RT firmware
* `hw/model`: Abstraction for running different platforms for tests.
* `rom/`: ROM code
* `runtime/`: runtime firmware
* `romtime/`: Shared code between ROM and runtime
* `tests/`: firmware and end-to-end tests
* `xtask/`: all of the tooling for building, checking, and running everything.

## Runtime layout

The runtime (or "firmware") uses Tock as the kernel. Any RISC-V code that needs to run in M-mode, e.g., low-level drivers, should run in the Tock board or a capsule loaded by the board.

In Tock, the "board" is the code that runs that does all of the hardware initialization and starts the Tock kernel. The Tock board is essentially a custom a kernel for each SoC.

The applications are higher-level RISC-V code that only interact with the rest of the world through Tock system calls. For instance, an app might be responsible for running a PLDM flow and uses a Tock capsule to interact with the MCTP stack to communicate with the rest of the SoC.

The Tock kernel allows us to run multiple applications at the same time.

Each app and board will be buildable through `xtask`, which will produce ELF, TAB, or raw binaries, as needed.

## `runtime/` directory layout

* `apps/`: Higher-level applications that the firmware runs in U-mode
  * `lib/`: shared code for applications, e.g., the Embassy async executor and Tock `Future` implementation.
* `boards/`: Kernels
* `chips/`: microcontroller-specific drivers
* `capsules/`: kernel modules
* `drivers/`: reusable low-level drivers

## Policies

- `cargo xtask`. All builds, tools, emulators, binaries, etc., should be runnable from `cargo xtask` for consistency.

- **NO bash or Makefiles**. It's Rust / `cargo xtask` or nothing. This is better for cross-platform compatibility and consistency.

- `no_std`-compatible for all ROM / runtime code and libraries

- Run `cargo xtask precheckin` before pushing changes. This can be done, for example, by creating a file `.git/hooks/pre-push` with the contents:

```bash
#!/bin/sh
cargo xtask precheckin
```

## Generating Registers from RDL files

You can run the registers RDL to Rust autogenerator as an `xtask`:

```shell
cargo xtask registers-autogen
```

By default, this generates only the selected snapshot, including its fuse map,
OTP input and MCU definitions. It does not overwrite the other snapshot or the
public register-crate facades.

If you only want to check the output, you can use `--check`.

```shell
cargo xtask registers-autogen --check
CALIPTRA_HW_REV=latest cargo xtask registers-autogen
CALIPTRA_HW_REV=latest cargo xtask registers-autogen --check
```

### Quickly checking new RDL files

For testing and quick development, can also run additional RDL files directly with the command-line flags.
For example, if you want to use the RDL `device.rdl` (which defines a type `devtype`) and mount it to the memory location `0x90000000`, you can do so with:

```shell
cargo xtask registers-autogen --files device.rdl --addrmap devtype@0x90000000
```

### The Autogenerated Root Bus

The register autogenerator generates several pieces of code for each peripheral (corresponding to an RDL instance present in the addrmap):

* A set of Tock register bit fields
* A set of Tock registers (for the firmware to use in drivers)
* A trait used to emulate the peripheral (with default implementations for each method)
* An `emulator_registers_generated::AutoRootBus` that maps reads and writes to each peripheral trait

### Development

When implementing a new emulator peripheral and firmware driver, the workflow will typically be:

* Add the RDL files to `hw/` (or add a new submodule linking to them)
* In `xtask/src/registers.rs`:
  * Add a reference to the new RDL files to parse
  * Create a new `addrmap` if encessary in the `scopes` array (if the new instances are not present in the existing `addrmap`s).
* Run `cargo xtask registers-autogen`
* Implement the new trait for your peripheral in `emulator/periph/src`
* Add your new peripheral as an argument to the `AutoRootBus` in `emulator/app/src/main.rs`.
* Implement your driver in `runtime/src/` using the autogenerated Tock registers.

## FPGA

See [specification](https://chipsalliance.github.io/caliptra-mcu-sw/) for FPGA instructions.
