# Caliptra SPDM Host Libraries and Tools

Host-side Rust libraries and standalone CLI tools for Caliptra devices over SPDM
(MCTP and PCIe DOE).

## Overview

| Path | Crate / Binary | Kind | Role | Needs `libspdm`? |
|------|----------------|------|------|------------------|
| `client/` | `caliptra-spdm-vdm-client` | lib | Typed Caliptra VDM API (`SpdmVdmClient`) over any `SpdmVdmDriver` | No |
| `requester/` | `caliptra-spdm-requester` | lib | Standard SPDM over `libspdm` (`SpdmRequester`, `SpdmVdmDriverImpl`) with pluggable `SpdmDeviceIo` | Binary links `libspdm` |
| `tools/caliptra-vdm-validator/` | `caliptra-spdm-validator` | bin | Validate Caliptra SPDM VDM commands only (OCP Vendor ID `0xA67F`) via SPDM over MCTP | Yes (`build.rs`) |
| `tools/ocp-dip/` | `ocp-dev-identity-provision` / `ocp_dev_identity_provision_tool` | bin + lib | OCP DIP keypair discovery, verified CSR export (`ocp_dip` module is transport-independent) | Yes (`build.rs`) |
| `tools/test-session-retention/` | `spdm-test-session-retention` | bin | Test SPDM 1.3+ PCIe DOE secure session retention across Hitless Firmware Updates | Yes (`build.rs`) |

```mermaid
flowchart TD
    classDef tool fill:#FEF3C7,stroke:#D97706,color:#1F2937;
    classDef lib fill:#DBEAFE,stroke:#2563EB,color:#1F2937;
    classDef transport fill:#F3F4F6,stroke:#6B7280,color:#1F2937;

    VDM_TOOLS["tools/caliptra-vdm-validator (bin)<br/>tools/ocp-dip (bin + lib)"]:::tool
    RETENTION["tools/test-session-retention (bin)<br/>standard SPDM only"]:::tool
    CLIENT["client/ — caliptra-spdm-vdm-client (lib)<br/>Typed VDM API, no libspdm"]:::lib
    REQUESTER["requester/ — caliptra-spdm-requester (lib)<br/>libspdm + SpdmVdmDriverImpl"]:::lib
    TRANSPORT["Transport (MCTP / PCIe DOE) ↔ MCU SPDM Responder"]:::transport

    VDM_TOOLS --> CLIENT
    CLIENT -->|SpdmVdmDriver| REQUESTER
    RETENTION --> REQUESTER
    REQUESTER -->|SpdmDeviceIo| TRANSPORT
```

Plug in at `SpdmVdmDriver` to use `client/` with your own SPDM stack, or at
`SpdmDeviceIo` to use `requester/` over a custom transport.

## Prerequisites & Building `libspdm`

Build the `libspdm` static archives once per checkout (Ubuntu/Debian packages):

```bash
sudo apt-get install -y \
    build-essential cmake clang libclang-dev \
    openssl libssl-dev libudev-dev libpci-dev pkg-config

cd caliptra-util-host
cargo fetch

SPDM_UTILS_DIR=$(cargo metadata --format-version=1 | \
    python3 -c 'import json, os, sys; data = json.load(sys.stdin); print(os.path.dirname(next(p["manifest_path"] for p in data["packages"] if p["name"] == "SPDM-Utils")))')
OPENSSL_LIB_DIR=$(pkg-config --variable=libdir openssl)

cmake -S "${SPDM_UTILS_DIR}/third-party/libspdm" -B target/libspdm-build \
    -DARCH=x64 -DTOOLCHAIN=GCC -DTARGET=Debug \
    -DCRYPTO=openssl -DENABLE_BINARY_BUILD=1 -DSTACK_USAGE=ON \
    -DCOMPILED_LIBCRYPTO_PATH="${OPENSSL_LIB_DIR}" \
    -DCOMPILED_LIBSSL_PATH="${OPENSSL_LIB_DIR}" \
    -DDISABLE_TESTS=1 \
    -DCMAKE_C_FLAGS="-DLIBSPDM_MAX_CERT_CHAIN_SIZE=0x3000 \
        -DLIBSPDM_ENABLE_CAPABILITY_EVENT_CAP=0 \
        -DLIBSPDM_ENABLE_CAPABILITY_MEL_CAP=0 \
        -DLIBSPDM_HAL_PASS_SPDM_CONTEXT=1 \
        -DLIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP=0 \
        -DLIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP=0"
cmake --build target/libspdm-build --parallel "$(nproc)"

mkdir -p target/libspdm-lib
find target/libspdm-build/lib -name "*.a" -exec cp {} target/libspdm-lib/ \;
```

Build the workspace or an individual tool (`LIBSPDM_LIB_DIR` defaults to
`caliptra-util-host/target/libspdm-lib`):

```bash
export LIBSPDM_LIB_DIR=$PWD/target/libspdm-lib
cargo xtask build                               # all crates and tools
cargo build -p caliptra-spdm-validator          # or build one tool
cargo build -p ocp-dev-identity-provision
cargo build -p spdm-test-session-retention
```

## Integrating the Libraries

- **`caliptra-spdm-vdm-client` (`client/`)** — zero `libspdm` dependency;
  implement `SpdmVdmDriver` (from `caliptra-mcu-core-util-host-transport`):
  ```rust
  use caliptra_spdm_vdm_client::SpdmVdmClient;

  let mut client = SpdmVdmClient::new(&mut vdm_driver);
  client.connect()?;
  let csr = client.export_attested_csr(0x0001, 0x0001, &nonce)?;
  ```
- **`caliptra-spdm-requester` (`requester/`)** — implement `SpdmDeviceIo` (or
  use built-in `SpdmSocketDeviceIo` / `TcpSpdmDeviceIo`); final binary links
  `libspdm` (see `tools/*/build.rs`):
  ```rust
  use caliptra_spdm_requester::{SpdmConfig, SpdmRequester, SpdmTransport, SpdmVdmDriverImpl};
  use caliptra_spdm_vdm_client::SpdmVdmClient;

  let config = SpdmConfig {
      slot_id: 0,
      transport: SpdmTransport::Mctp, // or SpdmTransport::Doe
      ..SpdmConfig::default()
  };
  let mut requester = SpdmRequester::new(config, Box::new(my_device_io))?;
  requester.connect()?;

  let mut vdm_driver = SpdmVdmDriverImpl::new(&mut requester, None);
  let mut client = SpdmVdmClient::new(&mut vdm_driver);
  client.connect()?;
  ```
- **`ocp-dev-identity-provision` (`tools/ocp-dip/`)** — exposes `ocp_dip`
  (transport-independent COSE_Sign1/CWT verification) and
  `ocp_dev_identity_provision` (SPDM `discover` / `export_csr` flows).

## Tools Usage

Binaries build into `../target/caliptra-util-host/debug/` and connect over TCP
to an SPDM socket bridge (exit `0` on success; pass `--help` for all options).

### 1. `caliptra-spdm-validator`

Validates Caliptra SPDM VDM commands only (IANA / OCP Vendor ID `0xA67F`) via
SPDM over MCTP (`ExportAttestedCsr`, `GetAttestation` with automatic
supported-format discovery, debug unlock, authorized fuse, OCP LOCK, and DOT).
See `apps/spdm/test-config.toml` for TOML format.

```bash
../target/caliptra-util-host/debug/caliptra-spdm-validator \
    --server 127.0.0.1:2323 --key-ids 1,2,3 --algorithm 1
../target/caliptra-util-host/debug/caliptra-spdm-validator \
    --config apps/spdm/test-config.toml
```

### 2. `ocp_dev_identity_provision_tool`

Authenticates Vendor slot 0 via SPDM `CHALLENGE` against `--vendor-trust-anchor`
and verifies signed P-384 EAT (COSE_Sign1/CWT) evidence for keypair discovery
and attested CSR export (`provision-test` is demo-only with a fixed test CA).

```bash
../target/caliptra-util-host/debug/ocp_dev_identity_provision_tool discover \
    --server 127.0.0.1:2323 --vendor-trust-anchor vendor.der --report-json inventory.json

../target/caliptra-util-host/debug/ocp_dev_identity_provision_tool export-csr \
    --server 127.0.0.1:2323 --vendor-trust-anchor vendor.der \
    --key-pair-id 1 --out-csr csr.der --out-eat evidence.cbor --report-json csr.json
```

### 3. `spdm-test-session-retention`

Exercises SPDM 1.3+ PCIe DOE secure session retention across Hitless Firmware
Updates (HFU) over a DOE socket bridge supporting OOB HFU command `0x8010`
(negotiates SPDM 1.3 with pinned `SPDM-Utils v0.7.1`): retained vs. non-retained
continuity, post-HFU signed `GET_MEASUREMENTS`, concurrent retained sessions,
replay protection (`DecryptError` + isolation), `END_SESSION` isolation, and
`GET_VERSION` full clear.

```bash
../target/caliptra-util-host/debug/spdm-test-session-retention \
    --server 127.0.0.1:2323 --slot-id 0
```

## Emulator Integration Tests

From the parent repository root after building `libspdm`:

```bash
export LIBSPDM_LIB_DIR=$PWD/caliptra-util-host/target/libspdm-lib
(cd caliptra-util-host && cargo xtask build)
cargo xtask all-build

# SPDM VDM validator
SPDM_VALIDATOR_BIN=$PWD/target/caliptra-util-host/debug/caliptra-spdm-validator \
cargo test -p caliptra-mcu-tests-integration --lib \
    test_caliptra_util_host_spdm_vdm_validator::test::test_caliptra_util_host_spdm_vdm_validator \
    -- --nocapture --include-ignored

# OCP DIP tool
OCP_DEV_IDENTITY_PROVISION_TOOL_BIN=$PWD/target/caliptra-util-host/debug/ocp_dev_identity_provision_tool \
cargo test -p caliptra-mcu-tests-integration --lib \
    test_ocp_dev_identity_provision_tool -- --nocapture --include-ignored

# SPDM DOE secure session retention
SPDM_TEST_SESSION_RETENTION_BIN=$PWD/target/caliptra-util-host/debug/spdm-test-session-retention \
cargo test -p caliptra-mcu-tests-integration --lib \
    test_spdm_session_retention::test::test_spdm_session_retention \
    -- --nocapture --include-ignored
```

