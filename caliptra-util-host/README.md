# Caliptra Utility Host Library

A robust library for communicating with Caliptra devices using different transports. Provides both Rust and C APIs with command translation between internal and external formats.

## Architecture

The library is organized into several focused crates:

- `command-types`: Command structures and types with zerocopy support
- `transport`: Transport abstractions (Mailbox, MCTP VDM, SPDM VDM)
- `session`: Session management for command execution
- `commands`: High-level API functions for device commands
- `osal`: OS abstraction layer for cross-platform compatibility
- `cbinding`: C bindings providing a C-compatible API
- `apps/mailbox`: Mailbox client/server applications
- `apps/mctp-vdm`: MCTP VDM client and validator applications
- `apps/spdm`: SPDM requester/VDM libraries and standalone CLI tools (see [`apps/spdm/README.md`](apps/spdm/README.md))

## Field Entropy, Vendor Key, and HEK Status Commands

The Rust API supports field-entropy, vendor-PK-hash, and HEK status queries over
the mailbox transport.

The status-query validations are disabled by default so existing mailbox
validator runs are unchanged.

The emulator integration validator enables all three status queries. Its main
suite uses an OCP LOCK-enabled ROM and Runtime so the HEK metadata syscall is
available. The isolated fuse suites keep their
non-OCP boot configuration and do not enable the status queries.

## Device Ownership Transfer

The Rust command API supports all ten Runtime Device Ownership Transfer (DOT)
commands over both the `Mailbox` and `SpdmVdm` transports:

- Generic-authorized: `DOT_ENABLE`, `DOT_LOCK`, `DOT_DISABLE`, `DOT_ROTATE`, and
    `GET_DOT_BACKUP_BLOB`
- Native: `DOT_UNLOCK_CHALLENGE`, `DOT_UNLOCK`, `DOT_STATUS`, `DOT_RECOVERY`,
    `DOT_OVERRIDE_CHALLENGE`, and `DOT_OVERRIDE`

Applications use the same high-level API with either transport. The mailbox
transport sends the DOT family command `0x00000011` with a little-endian DOT
FourCC in the payload; the SPDM transport selects the native or authorized VDM
envelope as required by the command.

The integration validator exercises `DOT_STATUS`, lock, backup, rotate, unlock
challenge, unlock, and disable through a UDP bridge to a DOT-enabled emulator
Runtime. The sample UDP mock server does not emulate DOT, and recovery/override
require separately provisioned test states. DOT APIs are not currently exported
by the C bindings. See the
[DOT documentation](../docs/src/dot.md#runtime-commands) for target platform and
authorization requirements.

## Command Authorization

Mailbox and SPDM VDM use the same 7,484-byte, version-1
[Authorization Block](../docs/src/caliptra_spdm_vdm_cmds.md#authorization-block).
The signed fields include the version, authority, 16-byte target manufacturer
serial number, and 48-byte nonce. Both hybrid signatures bind these fields and
the command payload.

`AuthorizationMetadata::default()` selects Owner-only authority and Fleet scope.
The existing `authorize(command_id, payload, nonce)` helper signs that default
metadata. Use `authorize_with_metadata` for an explicit authority or Device
scope, and put the identical metadata in the request. The caller chooses
`offline_authorization` independently for each command:

```rust
use caliptra_mcu_core_util_host_command_types::fuse::{
    AuthorizationMetadata, CommandAuthority,
};

let metadata = AuthorizationMetadata::new(CommandAuthority::Owner, target_ueid);
let nonce = if offline_authorization {
    [0; 48]
} else {
    client.get_auth_challenge()?.challenge
};
let signature = signer.authorize_with_metadata(command_id, payload, &metadata, &nonce)?;
```

`target_ueid` is the exact 16-byte OTP manufacturer serial number; all zeroes
select Fleet scope. A Fleet online request still needs a different device
challenge and signature for each device. Offline authorization intentionally
allows replay and must be selected intentionally by the signer; never fall back
to a zero nonce after a challenge request fails. Runtime accepts both modes
without a global mode switch or separate mode-discovery query.

Mailbox typed requests expose `metadata`. SPDM `AuthorizedCommandData` carries
it alongside the nonce, keys, and signatures. Use the explicit-context
`fe_prog_with_authorization`, `fuse_lock_partition_with_authorization`, and
`provision_owner_pk_hash_with_authorization` methods when selecting Device
scope or non-default authority; their existing convenience methods retain
Owner-only/Fleet metadata. DOT authorization trailers use the same block.

`AsymmetricCommandAuthorizer::anchor()` returns the Core-compatible public-key
digest: SHA-384 of word-encoded ECC X and Y followed by the raw ML-DSA key.
Wire ECC coordinates and signature scalars remain standard big-endian byte
arrays. Provision the standard 48 digest bytes in existing original-manifest
IME `0x4` or Owner-manifest IME `0x6`; the latter must be active in Core for the
reference Owner-only command policy. There is no hardcoded-key or alternate
manifest fallback. Existing manifests and clients using the old nonce-only
trailer require coordinated migration.

## Quick Start

Initialize the parent repository's submodules before building. This workspace
shares the active `core/caliptra-sw` checkout with MCU firmware:

```shell
# From the parent repository root:
git submodule update --init --recursive
cargo xtask switch-version 2.1

# Normal Cargo commands remain available:
cd caliptra-util-host
CALIPTRA_HW_REV=2.1 cargo check --workspace --locked
```

Run software switches from the parent repository, not this workspace's separate
xtask. The switch selects the reviewed lockfile snapshots for both workspaces
and validates them with `--locked`; local lockfile edits are not overwritten.
See [Caliptra software versions](../README.md#caliptra-software-versions) for
pins, the default `latest` checkout, and hardware-selection/concurrency rules.

### Rust API

```rust
use caliptra_util_host_session::CaliptraSession;
use caliptra_util_host_transport::{Mailbox, MailboxDriver};
use caliptra_util_host_commands::api::device_info::caliptra_cmd_get_device_capabilities;

// Implement a custom mailbox driver (e.g., UDP-based)
struct UdpMailboxDriver { /* ... */ }
impl MailboxDriver for UdpMailboxDriver { /* ... */ }

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create mailbox driver and transport
    let mut udp_driver = UdpMailboxDriver::new("127.0.0.1:8080".parse()?);
    let mut mailbox_transport = Mailbox::new(&mut udp_driver);

    // Create session and connect
    let mut session = CaliptraSession::new(1, &mut mailbox_transport)?;
    session.connect()?;

    // Execute get device capabilities command
    let capabilities = caliptra_cmd_get_device_capabilities(&mut session)?;
    println!("MCU Runtime capabilities: 0x{:08X}", capabilities.mcu_runtime_capabilities());

    Ok(())
}
```

### C API

```c
#include "caliptra_util_host.h"

int main() {
    CaliptraError result;
    GetDeviceCapabilitiesResponse capabilities;

    // Create UDP-based mailbox driver
    CMailboxDriver* driver = caliptra_create_udp_mailbox_driver("127.0.0.1", 8080);
    if (!driver) {
        printf("Failed to create mailbox driver\n");
        return -1;
    }

    // Create session with the mailbox driver
    CaliptraSession* session = caliptra_session_create_with_driver(1, driver);
    if (!session) {
        printf("Failed to create session\n");
        caliptra_destroy_mailbox_driver(driver);
        return -1;
    }

    // Connect session
    result = caliptra_session_connect(session);
    if (result != CaliptraSuccess) {
        printf("Failed to connect session\n");
        caliptra_session_destroy(session);
        caliptra_destroy_mailbox_driver(driver);
        return -1;
    }

    // Execute get device capabilities command
    result = caliptra_cmd_get_device_capabilities_c_impl(session, &capabilities);
    if (result == CaliptraSuccess) {
        printf("MCU Runtime capability byte: 0x%02X\n", capabilities.caps[23]);
    } else {
        printf("Failed to get device capabilities\n");
    }

    // Cleanup
    caliptra_session_destroy(session);
    caliptra_destroy_mailbox_driver(driver);
    return 0;
}
```

## Mailbox Applications

The `apps/mailbox/` directory contains ready-to-use applications for sending External Mailbox Commands to Caliptra subsystem:

### Mailbox Server (`apps/mailbox/server`)

A UDP-based mailbox server that receives commands and returns responses. The library can be used by the subsystem to receive commands from a client through the network.

```bash
# Run mailbox server on default address (127.0.0.1:8080)
cargo xtask server

# Run server on custom address with verbose output
cargo xtask server --address 192.168.1.100:9090 --verbose
```

### Mailbox Client (`apps/mailbox/client`)

A client library and validator for sending external mailbox requests to the server (Caliptra subsystem). It also provides a validator binary to execute test commands against the target.

```bash
# Run validator against default server (127.0.0.1:8080)
cargo xtask validator

# Run validator against a custom server with verbose output
cargo xtask validator --server 192.168.1.100:9090 --verbose

# Validate a Caliptra 2.1 target (default: latest)
cargo xtask validator --hw-revision 2.1
```

`--hw-revision` selects revision-specific command policy. For example, Caliptra 2.2 requires ECDH output to be derived through HKDF before use as an AES key, while 2.0/2.1 use it directly.

## Building and Testing with XTask

The library includes a powerful CLI toolkit (`xtask`) for development workflow:

```bash
# Build all components
cargo xtask build

# Build in release mode
cargo xtask build --release

# Build specific packages
cargo xtask build -p caliptra-util-host-transport

# Run all tests (Rust + C bindings)
cargo xtask test

# Run only Rust tests
cargo xtask test --rust-only

# Run only C binding tests
cargo xtask test --c-only

# Format code
cargo xtask fmt

# Run clippy lints
cargo xtask clippy

# Generate C bindings
cargo xtask cbindings

# Clean artifacts
cargo xtask clean

# Run comprehensive checks (build, test, format, clippy)
cargo xtask check
```

## Cargo Aliases

For convenience, you can use the shorter aliases:

```bash
# Short form aliases
cargo x build      # Same as cargo xtask build
cargo x test       # Same as cargo xtask test
cargo x server     # Same as cargo xtask server
cargo x validator  # Same as cargo xtask validator
cargo x clean      # Same as cargo xtask clean
cargo x fmt        # Same as cargo xtask fmt
cargo x clippy     # Same as cargo xtask clippy
```

## Testing

The library includes comprehensive tests that can be run using xtask:

```bash
# Run all tests (Rust + C bindings)
cargo xtask test

# Run only Rust tests
cargo xtask test --rust-only

# Run only C binding tests
cargo xtask test --c-only
```

- **Rust Integration Tests**: `tests/` - Test command execution and session management
- **C Binding Tests**: `cbinding/tests/` - Verify C API functionality

## SPDM Libraries and Tools

The `apps/spdm/` directory separates **standard SPDM protocol handling**
(`requester/`), **typed Caliptra VDM commands** (`client/`), and **standalone
CLI tools** (`tools/`). See [`apps/spdm/README.md`](apps/spdm/README.md) for a
crate/tool selection guide, system prerequisites, `libspdm` build steps,
library integration examples, and CLI usage.

| Path | Crate | Binary | Integrator Use Case |
|------|-------|--------|---------------------|
| `apps/spdm/requester` | `caliptra-spdm-requester` | *(library)* | Standard SPDM protocol over MCTP or PCIe DOE via `libspdm` (VCA, certs, measurements, sessions, `SpdmVdmDriverImpl`) |
| `apps/spdm/client` | `caliptra-spdm-vdm-client` | *(library)* | Typed Caliptra VDM commands (`SpdmVdmClient`) over **any** `SpdmVdmDriver` — no `libspdm` dependency |
| `apps/spdm/tools/caliptra-vdm-validator` | `caliptra-spdm-validator` | `caliptra-spdm-validator` | Validate Caliptra SPDM VDM commands only (OCP Vendor ID `0xA67F`) via SPDM over MCTP |
| `apps/spdm/tools/ocp-dip` | `ocp-dev-identity-provision` | `ocp_dev_identity_provision_tool` | OCP DIP keypair discovery and verified CSR export (also exposes a Rust library) |
| `apps/spdm/tools/test-session-retention` | `spdm-test-session-retention` | `spdm-test-session-retention` | Test SPDM 1.3+ PCIe DOE secure session retention across Hitless Firmware Updates |
| `apps/mailbox/tools/test-signer-context-retention` | `test-signer-context-retention` | `test-signer-context-retention` | Run [exported-CDI signer context tests](../docs/src/testing-signer-context.md) |

```bash
# After building libspdm once (see apps/spdm/README.md):
export LIBSPDM_LIB_DIR=$PWD/target/libspdm-lib

cargo build -p caliptra-spdm-validator
cargo build -p ocp-dev-identity-provision
cargo build -p spdm-test-session-retention
```
