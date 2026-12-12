# Integrator's Guide

This guide provides recommendations for platform integrators building on
Caliptra MCU.

Identifier convention: this guide uses `lower_snake_case` for integrator-defined
OTP field names from the selected `hw/rev-2_1/fuses.hjson` or
`hw/latest/fuses.hjson`, and `UPPER_SNAKE_CASE` for generated
Rust constants, command IDs, Caliptra registers, and partition names.

## Hardware revision compatibility

Use the OTP map, generated registers, and provisioning fixture for the selected
hardware revision. Latest OTP partitions use eight-byte alignment; do not reuse
2.1 provisioning images without checking their field offsets and layouts.

The latest subsystem no longer exposes the subsystem SPI-host or UART peripheral
ports. This does not remove MCU debug-FIFO or Caliptra Core log-FIFO logging in
the FPGA wrapper. FPGA integration and prebuilt bitstreams must match the
selected subsystem revision.

## DOT Integration Recommendations

For the full DOT protocol, state machine, and I3C recovery command details, see
[Device Ownership Transfer](./dot.md) and
[DOT I3C Recovery Protocol](./dot_i3c.md). This section calls out the platform
choices that must be made by an integrator.

### DOT mode and storage planning

The reference implementation supports mutable-locking DOT:

| Mode | Persistent ownership | Fuse use | Required platform storage |
|---|---|---|---|
| Mutable locking DOT | Yes. Ownership is sealed to the device across power cycles. | `dot_fuse_array` bits consumed by lock/unlock/disable/override and rotation transitions. | Non-volatile DOT blob storage. |

If mutable locking DOT is enabled, the platform must provide non-volatile DOT
blob storage through `RomParameters::dot_flash`. The DOT blob is not secret, but
it must be available and authenticated on every ODD-state boot. If the blob is
missing, erased, corrupt, or HMAC-invalid while the part is in ODD state, ROM
enters the configured locked-state recovery path or reports a fatal DOT error.

The reference ROM and Runtime DOT paths both derive blob keys from stable
IDevID. ROM's `dot_stable_key_type` parameter can select another root for
ROM-only paths, but the reference Runtime remains on IDevID and there is no blob
migration when the root changes.

Integrators should treat the DOT blob flash layout as a platform-owned recovery
asset. Keep enough space for the active blob and any backup blob policy your
platform needs, and make sure recovery agents know which copy is authoritative
for the current fuse count.

### DOT fuse array sizing

The `dot_fuse_array` field in the vendor non-secret OTP partition tracks Device
Ownership Transfer (DOT) state transitions. Lock, unlock, disable, and override
each burn one bit; key rotation burns two bits to preserve lock/unlock parity.
The array uses the current MCU `OneHot` layout name for a monotonic bit-count
counter. The layout name does not mean true one-hot encoding. The total number
of bits determines the maximum number of ownership state transitions over the
lifetime of the part. It must reside in a non-ECC protected partition (such as the
`VENDOR_TEST_PARTITION` in the reference map) because ECC calculation across a
partition forbids writing to it more than once, whereas monotonic bit-count
counters must be incremented sequentially over time.

A full ownership transfer cycle (install → lock → unlock) consumes **2 fuse
bits**: one for the lock transition (EVEN → ODD) and one for the unlock
transition (ODD → EVEN). Therefore:

| Logical fuse bits | Lock/unlock cycles | Notes |
|:---------:|:------------------:|-------|
| 256       | 128                | Size used by the reference fuse map and MCU implementation. |

The right size depends on how many ownership transfers the part is expected to
undergo in its lifetime. There is no way to reclaim burned fuse bits — once the
array is exhausted, no further mutable DOT transition can be committed. Any
operation that requires burning the next DOT bit will fail, so reserve margin for
service events such as unlock, override, and key-rotation flows rather than
sizing only for the happy-path number of ownership transfers.

The reference implementation burns the next sequential bit and reports a fatal
DOT error if no bit remains.

### DOT blob and transition power-loss policy

The DOT fuse and DOT blob must advance together. A state transition that burns a
fuse without leaving a matching HMAC-sealed blob can strand the device in a
state that requires recovery on the next boot.

The ROM-owned firmware manifest DOT section provides an authenticated,
idempotent way to request DOT state changes during boot. Its directives are
covered by the MCU image digest authenticated through the SoC manifest. See
[Firmware Manifest DOT Section](./firmware_format.md#firmware-manifest-dot-section)
for the exact header format and power-loss windows.

For platforms that expose runtime DOT commands directly, Runtime performs the
DOT blob and fuse writes itself. It must follow the command-specific ordering:
write and read-back verify the target blob before the one-bit LOCK, DISABLE, or
UNLOCK burn; ROTATE burns two bits before sealing the rotated-epoch blob.
Maintaining redundant active and backup DOT blobs is strongly recommended for
mutable-locking deployments.

### Vendor recovery PK hash

The `vendor_recovery_pk_hash` fuse stores the SHA-384 hash of the vendor recovery
public key (VendorKey) used for `DOT_OVERRIDE` — a catastrophic recovery
command that force-unlocks the DOT state when no backup DOT blob is available
(e.g., RMA scenarios). This fuse is **optional**: if your deployment does not
require vendor-level catastrophic recovery, it can be left unprovisioned.

If provisioned, the hash is stored in the `VENDOR_NON_SECRET_PROD_PARTITION` and
occupies **48 bytes** (384 bits). It uses a `Single` layout because the value is
a write-once hash, not a monotonic counter. The on-OTP byte layout matches the
`CPTRA_SS_OWNER_PK_HASH` and debug-unlock vendor PK hash convention: each
4-byte word is stored byte-reversed relative to the natural SHA-384 byte order.

Provision this fuse only if the product intentionally supports vendor override.
Leaving it zero permanently disables `DOT_OVERRIDE` for that part; recovery must
then rely on a valid backup DOT blob or a platform-specific recovery mechanism.
If provisioned, protect the corresponding VendorKey private keys as catastrophic
recovery credentials.

### DOT locked-state recovery policy

When ROM detects an ODD-state DOT failure, the platform decides which recovery
policy is compiled into `RomParameters::dot_locked_recovery_handlers`:

| Recovery option | Required platform support | Result |
|---|---|---|
| Reset-flow backup recovery | `dot_recovery_reset_flow`, `DotRecoveryPolicy::BackupBlob`, and `dot_recovery_handler`. | Restores and re-verifies the active blob, then continues the same cold boot without changing DOT fuse state. |
| Ordered backup recovery | A `BackupBlobRecoveryHandler` entry in `dot_locked_recovery_handlers`. | Restores the active blob; the handler manager then requests a warm reset. |
| I3C DOT recovery services (2.1 only) | `I3cServicesModes::DOT_RECOVERY` plus an external recovery agent over I3C. | Allows `DOT_STATUS`, `DOT_RECOVERY`, and `DOT_OVERRIDE` commands over ROM I3C services. |
| DOT recovery reset coordination | `RomParameters::dot_recovery_reset_flow` plus BMC policy for the next boot. | On locked DOT failure, ROM publishes `DEVICE_STATUS_0 = 0x0094_000E` before fatal error. On the subsequent cold boot, BMC writes `DEVICE_RESET.RESET_CTRL = 0x10` to force the fused owner hash, or `0x11` to continue regular DOT verification. |

Integrators may configure more than one locked-state recovery handler; ROM tries
the configured handlers in order and stops at the first one that succeeds. The
ordered handler chain runs only when `dot_recovery_reset_flow` is disabled; the
reset-coordination path instead attempts its singular backup handler and then
reports failure to the BMC. The I3C service path is a ROM recovery protocol and
is separate from Runtime's in-band MCI mailbox and out-of-band SPDM VDM command
paths. DOT I3C service commands are available only on 2.1 when the platform
enables the corresponding ROM service mode. On 2.2, use the
[BMC reset coordination](dot_i3c.md#system-error-recovery-flow) and
[Runtime DOT repair](dot.md#recovery-mechanisms) workflow instead.

### Fuse storage cost summary

| Fuse field | Partition | Size | Encoding | Notes |
|---|---|:---:|---|---|
| `dot_initialized` | `VENDOR_NON_SECRET_PROD_PARTITION` | 1 logical bit encoded in 3 raw bits | `LinearOr` | Gates the DOT flow. |
| `dot_fuse_array` | `VENDOR_TEST_PARTITION` | 256 bits (32 bytes) | `OneHot` (bit-count counter) | State counter. Must be in a non-ECC partition. |
| `vendor_recovery_pk_hash` | `VENDOR_NON_SECRET_PROD_PARTITION` | 384 bits (48 bytes) | `Single` | Optional. For `DOT_OVERRIDE` catastrophic recovery. |

The reference MCU implementation reads the full 256-bit `dot_fuse_array` and
uses 256 as its transition limit; changing that size requires corresponding
implementation changes.

### Non-ECC Partition Requirement for Incremental Counters

Monotonic bit-count counters such as `dot_fuse_array`, `mcu_component_svn_manifest_min_svn`, and SoC image SVN counters (`soc_image_min_svn_*`) are written incrementally over multiple boot cycles or state transitions. They **must not** be placed in ECC-protected partitions (like `VENDOR_NON_SECRET_PROD_PARTITION`), because ECC calculation over a partition prevents subsequent write operations once programmed.

In the reference map, these fields are placed in `VENDOR_TEST_PARTITION` (specifically `VENDOR_TEST`). If the test partition is needed for other testing or integration purposes in your deployment, a new vendor fuse partition that is **not ECC-protected** should be added to accommodate these incremental fuse values.

### SoC Image SVN Counters

In the reference schema and map, `soc_image_min_svn_0` and `soc_image_min_svn_1` are provided as baseline examples. More (or fewer) SoC image SVN values should be added or removed depending on the component architecture and anti-rollback requirements for the integration.

## Owner Public Key Hash Provisioning

- If you are using DOT for ownership management, provisioning
  `CPTRA_SS_OWNER_PK_HASH` is optional. See the
  [cold boot flow](./rom.md#cold-boot-flow) for details on how the ROM
  determines the owner PK hash.
- If you are **not** using DOT, then `CPTRA_SS_OWNER_PK_HASH` is the sole
  source of the owner PK hash and must be provisioned or another integrator-
  specific mechanism must be used.
- Reference platform ROMs also support a force-fuse-owner recovery policy:
    asserting `mci_reg_generic_input_wires[1]` bit 28 sets
    `OwnerPkHashPolicy::ForceFuse`, bypasses the DOT blob, and requires
    `CPTRA_SS_OWNER_PK_HASH` to be provisioned. If the forced fuse owner path is
    requested while the fuse is empty, ROM reports a fatal error.

## SVN Anti-Rollback Integration

For the full SVN format and flow details, see
[SVN Anti-Rollback](./svn.md). The integrator guide calls out the platform
decisions that must be made before enabling the feature.

### SVN ownership model

MCU Runtime does not define a separate runtime SVN. Its running SVN is the SoC
manifest SVN that Caliptra Core authenticates and binds into the MCU Runtime DPE
context. The fuse-backed floor for this value is
`CPTRA_CORE_SOC_MANIFEST_SVN`; Caliptra Core enforces it, but MCU ROM performs
the OTP burn because Caliptra Core cannot write its own fuses.

On 2.2 (`CALIPTRA_HW_REV=latest`), MCU ROM decodes the existing OTP counters
and forwards the SoC and owner floors as independent numeric values in
`FUSE_SOC_MANIFEST_SVN[0]` and `[2]`. Words `[1]` and `[3]` remain zero:
this change does not enable an independent MCU Runtime floor. Caliptra
Runtime firmware SVN remains a separate bitmap. The 2.1 bitmap/strap handoff
is unchanged. See [Core register handoff on 2.2](svn.md#core-register-handoff-on-22)
for the register allocation and activation rules.

The 2.2 ROM also provisions named SOC_IFC configuration before
`CPTRA_FUSE_WR_DONE`: `SS_OTP_FC_STATUS_CFG` carries the OTP status offset and
DAI-idle bit index, `SS_OTP_FC_CMD_CFG` carries the direct-access command
offset, and `SS_FW_FEATURE_CFG` carries stable-owner and vendor-debug policy.
`RomParameters::vendor_debug_images_disabled = None` preserves a value already
written by the platform; use `Some(true)` or `Some(false)` for an explicit MCU
policy. The 2.1 build continues to use the legacy generic straps.

The optional MCU Component SVN Manifest is a 1024-byte authenticated header in
the MCU runtime image. When present and enabled by ROM configuration, it can
request floors for:

| Requested floor | Fuse advanced by MCU ROM | Purpose |
|---|---|---|
| `min_svn` | `MCU_COMPONENT_SVN_MANIFEST_MIN_SVN` | Anti-rollback for the manifest header itself. |
| `caliptra_runtime_min_svn` | `CPTRA_CORE_RUNTIME_SVN` | Caliptra Runtime floor. ROM checks this against `FW_INFO.fw_svn` before burning. |
| `soc_manifest_min_svn` | `CPTRA_CORE_SOC_MANIFEST_SVN` | SoC manifest / MCU Runtime floor. |
| Per-entry `min_svn` | `SOC_IMAGE_MIN_SVN[i]` | Optional per-component SoC image floor. |

ROM performs all anti-rollback and range checks described in the SVN
Anti-Rollback flow before burning any SVN fuse. If one of those validation
checks fails, ROM halts before any SVN floor is advanced. All SVN burns are
skipped when `CPTRA_CORE_ANTI_ROLLBACK_DISABLE` is set.

SVN manifest processing is opt-in. The ROM must be built with the
`svn-manifest` feature and `RomParameters::svn_manifest_enabled` must be set;
otherwise the header format may exist in the image, but ROM will not process it.

### SVN fuse planning

Integrators must allocate any MCU-owned SVN fuses in OTP storage that supports
monotonic in-field updates. These fuses are not static provisioning values:
MCU ROM may burn additional one-hot bits over the lifetime of the device. Do
not place them in a partition that is finalized by ECC, hardware digest, or
software digest in a way that prevents later `0 -> 1` burns or invalidates the
partition integrity check after an update.

In the reference fuse map these fields are described as vendor non-secret
fields, but production integrations must verify the physical partition policy.
If the generated `VENDOR_NON_SECRET_PROD_PARTITION` is digest protected or
locked after provisioning, either configure a vendor partition that is intended
for repeated monotonic updates, or add a separate vendor partition for MCU-owned
SVN fuses.

| Fuse | Recommended layout | Notes |
|---|---|---|
| `MCU_COMPONENT_SVN_MANIFEST_MIN_SVN` | `OneHotLinearOr` with 3x duplication | Required if the MCU Component SVN Manifest is enabled. |
| `SOC_IMAGE_MIN_SVN[i]` | `OneHotLinearOr` with 3x duplication | Optional per-component floors. Allocate as many slots as the platform needs. |

The reference fuse map allocates 10 logical SVN bits for each of these fields,
stored as 30 raw bits and rounded to a 4-byte field. Platforms may choose a
larger logical range, but the encoding must remain one-hot so increments only
burn additional OTP bits.

For per-component enforcement, the platform must compile an `SVN_FUSE_MAP` into
ROM. The map binds Caliptra SoC manifest `component_id` values to
`SOC_IMAGE_MIN_SVN[i]` fuse slots. Multiple component IDs may share one slot if
those components always move together and use the same floor policy.

### Adding SVN fuse storage

The Caliptra SS fuse controller generator controls the physical OTP partition
map. See the Caliptra SS
[Generate `fuse_ctrl` Partitions](https://github.com/chipsalliance/caliptra-ss/blob/main/tools/scripts/fuse_ctrl_script/gen_fuse_ctrl_partitions.md)
documentation for the generator flow, including how
`gen_fuse_ctrl_partitions.yml` and the Mako templates produce
`otp_ctrl_mmap.hjson`, RTL, RDL, and documentation.

When adding storage for MCU-owned SVN fuses, integrators should:

1. Size or add a vendor non-secret in-field partition in the Caliptra SS fuse
    controller configuration. The generator documentation explains the mechanics
    for vendor-specific partition sizing; field names and MCU-specific layouts
    are defined in this repository's revision-specific
    `hw/rev-2_1/fuses.hjson` or `hw/latest/fuses.hjson`.
2. Ensure the selected partition's protection policy is compatible with
    repeated one-hot burns. SVN, DOT counters, and revocation bitmasks should not
    be finalized by ECC/digest protection before the last expected field update.
3. Map each MCU-visible field in the selected `fuses.hjson` to the generated OTP item and
    use a one-hot layout (`OneHot` or `OneHotLinearOr`) so increments require
    only additional `0 -> 1` burns.
4. Update `RomParameters::svn_fuse_map` for every SoC `component_id` that needs
    a per-component floor. Leave entries unmapped only when the component is
    intentionally not enforced by MCU-owned SVN fuses.
5. Validate update and power-loss behavior: ROM intentionally performs the SVN
    Anti-Rollback flow's anti-rollback and range checks before burning any SVN
    fuse, but the platform must still ensure OTP write, digest, and
    partition-lock policy are compatible with the field workflow below.

### Field update workflow

The preferred field workflow for SoC manifest / MCU Runtime SVN increments is a
signed firmware update containing an authenticated MCU Component SVN Manifest
with the desired `soc_manifest_min_svn`. MCU ROM burns the requested floor in
the firmware-boot reset path, or in the hitless-update reset path, after
Caliptra Core has loaded the runtime image into MCU SRAM.

There is also an authorized runtime mailbox command,
`MC_FUSE_INCREASE_MIN_SVN`, that advances the Caliptra Runtime, Base SoC Manifest,
or Owner SoC Manifest floor. The reference runtime exposes this command through
both the in-band MCI mailbox and OOB SPDM VDM paths and requires the runtime
authorization flow. Caliptra Runtime requests that are zero, above 128, lower than the
current fuse floor, or higher than the currently running Caliptra firmware SVN
reported by `FW_INFO` are rejected. Because `FW_INFO` does not expose the running
SoC Manifest SVN, the SoC Manifest target can enforce range, monotonicity, and
the `CPTRA_CORE_SOC_MANIFEST_MAX_SVN` ceiling, but cannot reject a requested
floor above the currently running image. Platforms should prefer the
authenticated SVN-header workflow when that assurance is required.

For Owner SoC Manifest storage, customization, and activation, see
[Owner SoC Manifest SVN](svn.md#owner-soc-manifest-svn).

## Management Command Transport Expectations

The runtime command set has two different management paths that should not be
treated as interchangeable:

| Path | Who can use it | Privileged commands in that path |
|---|---|---|
| MCI mailbox runtime interface | A SoC-side agent with MCI mailbox access, or an explicit platform proxy to that agent | Runtime handlers exist for `MC_PROVISION_VENDOR_PK_HASH`, `MC_FUSE_REVOKE_VENDOR_PUB_KEY`, `MC_FUSE_REVOKE_VENDOR_PK_HASH`, `MC_FUSE_INCREASE_MIN_SVN`, `MC_FE_PROG`, and generic fuse read/write/lock commands. |
| OOB SPDM VDM over MCTP/I3C | External BMC/OOB requester speaking the Caliptra SPDM VDM protocol | `Get Auth Challenge`, `Provision Vendor PK Hash`, `Fuse Increase Min SVN`, `Program Field Entropy`, `Fuse Revoke Vendor Public Key`, and `Fuse Revoke Vendor PK Hash` under SPDM `AuthorizedCommand`. |

The `caliptra-util-host` mailbox transport is a software abstraction that
formats supported MCU mailbox commands through a platform-provided
`MailboxDriver`; it does not give an external BMC native access to the MCI
mailbox, and not every runtime MCI command is wrapped by the current host
utility dispatch tables. MCI-only operations still require a trusted SoC-side
service or bridge that owns MCI access and enforces the deployment policy.

## Measurement And PCR31 Responsibilities

The measurement ownership model is that MCU ROM should stash only ROM-owned
measurements, while Caliptra RT should stash measurements for images and
manifests it authenticates. In the current boot flow, Caliptra RT loads the SoC
manifest, downloads MCU Runtime into MCU SRAM, hashes it, verifies that digest
against the SoC manifest metadata, and stashes the authorized MCU Runtime digest
through the Caliptra `AUTHORIZE_AND_STASH` / `STASH_MEASUREMENT` path, which
extends PCR31.

The SoC manifest itself is verified by Caliptra RT through `SET_AUTH_MANIFEST`.
The current flow stores the manifest digest, but MCU ROM does not stash the
SoC manifest digest into PCR31. If an integrator needs that specific digest in
PCR31, add an explicit Caliptra RT-side stash after manifest verification rather
than asking MCU ROM to stash unverified manifest bytes.

When `RomParameters::stash_rom_digest` is enabled, MCU ROM stashes its own ROM
digest with four-byte ASCII metadata `MROM` after Caliptra RT is ready for
runtime mailbox commands.

## Security-State Integration

The ROM has several security-state hooks that require integrator policy.

### General Security-State Hooks

| Feature | Integrator responsibility | ROM behavior |
|---|---|---|
| FIPS zeroization | Route the FIPS PPD signal and provide `RomParameters::fips_zeroization_mask` before MCI configuration locks. | ROM writes `FC_FIPS_ZEROZATION`, executes Caliptra `ZEROIZE_UDS_FE`, requests LC SCRAP, and halts for cold reset. |

### HEK-Related Hooks

| Feature | Integrator responsibility | ROM behavior |
|---|---|---|
| OCP LOCK | Provide `ocp_lock_config`, HEK seed slots, key-release address/size, and `perma_hek_en` policy when the `ocp-lock` feature is enabled. | ROM selects/programs the HEK state before Caliptra fuse write done. |
| Stable owner key | Provision `stable_owner_key_personalization_seed` only when using the `stable-owner-key` feature. | ROM derives the stable owner key after DOT/owner-key setup. OCP LOCK and stable owner key are mutually exclusive HEK consumers. |

## Vendor Public Key Selection and Rotation

Caliptra MCU supports a vendor public key selection and rotation scheme
based on fuses and hardware strapping pins. This section describes how the ROM
selects the active vendor public key slot and how integrators can manage
rotation and revocation.

### Key Policy and Selection Process

The ROM follows this process to select a vendor public key hash slot (out of 16
available slots):

1. **Validity Check**: The ROM reads the `VENDOR_PK_HASH_VALID` fuse mask.
    Each bit corresponds to a slot. If a bit is set to `1`, the slot is
    considered invalid and skipped.
2. **Revocation Check**: For each valid slot, the ROM checks the revocation
    status of the keys in the `CPTRA_CORE_ECC_REVOCATION_X`,
    `CPTRA_CORE_MLDSA_REVOCATION_X`, and `CPTRA_CORE_LMS_REVOCATION_X` fields:
    - **ECC Keys**: Checked against the ECC revocation fuses (4 bits per
        slot).
    - **PQC Keys**: Checked against PQC revocation fuses (4 bits for MLDSA,
        16 bits for LMS).
    A slot is considered **functional** if it has at least one unrevoked ECC key
    AND at least one unrevoked PQC key.
3. **Default Selection**: By default, the ROM selects the **first functional
    slot** it encounters (searching from slot 0 to 15). However, this logic can
    be overridden by passing a different implementation of the `VendorKeyPolicy`
    into the ROM parameters.

### Key Rotation via Strapping

Integrators can force the ROM to rotate to the next available key by using a
hardware strapping pin:

- **Generic Input Wires**: `mci_reg_generic_input_wires[1]`
- **Bit 1 (Rotation)**: If this bit is set to `1`, the ROM will **skip the
  first functional slot** it finds and select the **second functional slot**.
  This allows a platform to switch to a new key without burning fuses, simply
  by changing a strapping register or GPIO state, provided that a second valid and
  functional key is provisioned in the fuses. This enables rolling back to the
  previous known-good firmware image should the new one have a fatal issue.

If the rotation strap is asserted but only one functional slot exists, the
default policy falls back to that one slot. Platforms that need arbitrary slot
selection or more complex rollout policy should provide a custom
`VendorKeyPolicy` in `RomParameters` instead of relying only on the reference
strap behavior.

### Vendor PK Hash Provisioning

New vendor PK hash slots can be provisioned in the field through
`MC_PROVISION_VENDOR_PK_HASH`. The command writes a 48-byte SHA-384 vendor PK
hash into the requested slot. It is idempotent if the slot already contains the
same hash, and fails if the slot is invalid or contains a different nonzero
hash. It is exposed through both the authorized MCU Runtime mailbox and OOB
SPDM VDM `AuthorizedCommand` paths, so the requester must complete the runtime
authorization flow before invoking it.

### Key Revocation

Keys can be revoked permanently by burning fuses. MCU Runtime exposes
authorized MCI mailbox commands for the supported in-field flows:

- `MC_FUSE_REVOKE_VENDOR_PUB_KEY` revokes an individual firmware
    verification key within a vendor PK hash slot. The command supports ECC
    P-384, LMS, and MLDSA-87 key types and burns the corresponding bit in the
    slot's revocation field. Use it when the other keys covered by that hash
    remain trusted.
- `MC_FUSE_REVOKE_VENDOR_PK_HASH` revokes an entire vendor PK hash slot by
    setting the corresponding bit in `VENDOR_PK_HASH_VALID` to `1`. Use it when
    trust in the entire associated key set must be withdrawn.

See the Runtime fuse API documentation for
[per-key revocation](./fuses.md#mc_fuse_revoke_vendor_pub_key) and
[whole-slot revocation](./fuses.md#mc_fuse_revoke_vendor_pk_hash), including
command payloads and restrictions.

Both commands use the runtime authorization flow. They reject requests that
target the key or PK hash slot used to boot the currently running firmware. This
prevents a requester from bricking the current boot by revoking its own active
trust path; revocation is intended to happen after the device has successfully
booted with a replacement key or replacement PK hash slot.

These revocation commands are exposed through the OOB SPDM VDM
`AuthorizedCommand` path over MCTP/I3C as well as through the MCI mailbox path.

#### Boot Failure and Recovery Planning

Before revoking an old key or slot:

1. Deploy a Caliptra FMC + Runtime bundle signed with the replacement vendor
   key or key set. Cold boot and verify that both Caliptra Core and MCU Runtime
   start successfully using the replacement key or slot.
2. Update fallback and recovery images to use still-trusted keys and satisfy
   the applicable [SVN anti-rollback requirements](./svn.md). Keep a known-good
   recovery bundle that remains valid after the planned revocation.
3. Verify that a supported platform recovery agent can supply that bundle and,
   when needed, select a valid vendor hash slot without relying on MCU Runtime.
   Do not assume automatic slot or image fallback after an authentication
   failure.

On subsequent cold boots, Caliptra Core rejects firmware signed with a revoked
key. MCU ROM skips revoked vendor hash slots; firmware whose keys match only a
revoked slot cannot authenticate against a surviving slot, and boot fails if no
usable slot remains. These failures can prevent normal Caliptra and MCU Runtime
startup, making Runtime-only recovery commands unavailable.

Revocation is permanent: a reset or restoring an older image cannot clear the
OTP revocation state. Recovery must use a still-trusted key or slot; it cannot
undo revocation.

#### Command Authorization Mechanism

MCU mailbox and SPDM VDM use the same versioned
[Authorization Block](caliptra_spdm_vdm_cmds.md#authorization-block). Each request
carries its public keys and both ECDSA P-384 and ML-DSA-87 signatures. Runtime
authenticates the supplied key pair against an existing, authenticated SoC
Manifest IME:

- Vendor+Owner authority selects IME `0x4` in the original SoC Manifest.
- Owner-only authority selects IME `0x6` in the Owner-only SoC Manifest.

The reference policy keeps all existing protected commands **Owner-only**.
Integrators may explicitly enable Vendor+Owner for individual operations through
`CommandAuthorizer::permits_authority`. There is no arbitrary IME selector,
cross-manifest fallback, compiled-in verification-key fallback, or separate
command-key installation command. The Owner manifest must be active in Core
before an Owner command can succeed. Existing DPE identities and logic are
unchanged; configured key digests update the existing IMEs in place.

The signer selects Challenge-bound or Offline authorization independently for
each request, without rebuilding firmware or querying a mode capability.
A nonzero nonce must be a live 48-byte device challenge; an all-zero nonce
selects replayable Offline authorization. Both forms require the same key,
authority, scope, and signature checks. A nonzero 16-byte target UEID must match local OTP;
zero UEID selects Fleet scope. Fleet online signatures are still bound to the
individual device's nonce.

The signed transcript is
`cmd_id(BE) || payload || version(LE) || authority(LE) || UEID[16] || nonce[48]`.
ECDSA signs SHA-384 of these bytes. ML-DSA signs their 64-byte SHA-512 digest
using pure ML-DSA with an empty context. Public keys are bound separately by
`SHA384(CoreWordEncode(ECC_X) || CoreWordEncode(ECC_Y) || MLDSA_public_key)`.
Store the standard 48 digest bytes in the selected IME, not their fuse-word
storage representation.

Configure these entries through the builder's `with_command_auth_key_digests`
API, or `--command-auth-key-digest HEX_DIGEST` on `xtask auth-manifest create`
and `xtask owner-manifest create` respectively. The digest is exactly 96 hex
digits (an optional `0x` prefix is accepted). Repository signing defaults are
test fixtures; real deployment manifests must use the platform's production
vendor/owner signing pipeline and dedicated command keys. Existing legacy
digest fixtures must be reprovisioned in the canonical format for authorization.
For an Owner command-key-only manifest, supply `--command-auth-key-digest`
without `--owner_soc_image`; firmware image inputs are not required.
Authorization integration fixtures explicitly activate an authenticated Owner
manifest containing the test signer digest on both emulator and FPGA. This is
test setup, not a Runtime command-key fallback.

The `caliptra-spdm-validator` host tool supports the authorized fuse VDMs
through the `[provision_vendor_pk_hash]`, `[increase_min_svn]`,
`[revoke_vendor_pub_key]`, and `[revoke_vendor_pk_hash]` configuration sections.
Payload integers below are little-endian. The signed transcript is the one
defined above; supplied public keys and signatures are not included in it.

| Subcommand | Canonical ID | Authorized payload |
|---|---:|---|
| Provision Vendor PK Hash | `0x5056504b` (`PVPK`) | `slot:u32 \| hash:[u8;48] \| AuthorizationBlock` |
| Increase Min SVN | `0x4d434d53` (`MCMS`) | `flags:u32 \| target:u32 \| svn:u32 \| AuthorizationBlock` |
| Revoke Vendor Public Key | `0x4d52564b` (`MRVK`) | `reserved:u32 \| slot:u32 \| key_type:u32 \| key_index:u32 \| AuthorizationBlock` |
| Revoke Vendor PK Hash | `0x52564b48` (`RVKH`) | `reserved:u32 \| slot:u32 \| AuthorizationBlock` |

The shared `[authorized_commands]` section supplies the test signer keys. The
integration harness selects `authorization`, `provision-vendor-pk-hash`,
`increase-min-svn`, `revoke-vendor-pub-key`, or `revoke-vendor-pk-hash` with
`--fuse-suite`; each destructive suite boots a separate emulator instance. It
asserts responder completion codes for malformed, authorization, and policy
failures rather than treating transport/session failures as expected rejection.
These operations burn OTP state: validation must use disposable devices or a
fresh emulator instance for each independently destructive scenario. The
checked-in test keys are test fixtures only and must not be used as
production authorization credentials.

For per-key revocation, the reference implementation rejects the maximum key
index for each key type; it does not dynamically identify the last remaining
unrevoked key. It also rejects the ECC key, or active-type PQC key, that
authenticated the currently running Caliptra firmware.

### Key Revocation Flows

Caliptra MCU supports two revocation flows depending on whether the new key is
within the same PK hash slot or in a different slot.

#### Case 1: Revocation Within the Same PK Hash Slot

This flow is used when a specific verification key covered by a vendor PK hash
needs to be revoked while the remaining keys covered by that hash stay trusted.

**Process**:

1. Stage a Caliptra FMC + RT firmware bundle signed with a replacement vendor
    key covered by the same vendor PK hash.
2. Cold reboot. MCU ROM forwards the selected hash, PQC type, and revocation
    masks to Caliptra Core. Caliptra Core ROM authenticates the new bundle; its
    Runtime then loads and verifies MCU Runtime through the SoC manifest.
3. After MCU Runtime starts, the requester obtains a one-use authorization
    challenge and submits `MC_FUSE_REVOKE_VENDOR_PUB_KEY` for the old key.
4. MCU Runtime reads the active key indexes from Caliptra `FW_INFO`. It rejects
    the request if the requested key was used for the current boot; otherwise,
    it burns that key's revocation bit.
5. On subsequent cold boots, MCU ROM forwards the updated revocation mask and
    Caliptra Core rejects firmware authenticated with the revoked key.

```mermaid
sequenceDiagram
    participant Requester
    participant MCU_ROM as MCU ROM
     participant Core as Caliptra Core
     participant MCU_RT as MCU Runtime
    participant Fuses as OTP Fuses

     Requester->>Requester: Stage Caliptra FMC + RT bundle signed with replacement key
     Requester->>MCU_ROM: Trigger cold reboot
     MCU_ROM->>Fuses: Read selected hash, PQC type, and revocations
    MCU_ROM->>Core: Populate fuses and send RI_DOWNLOAD_FIRMWARE
     Core->>Core: Verify Caliptra bundle with replacement key
     Core->>MCU_RT: Load and verify MCU Runtime
     Requester->>MCU_RT: Get Auth Challenge
     MCU_RT-->>Requester: One-use nonce
    Requester->>Requester: Sign command payload and nonce
     Requester->>MCU_RT: Authorized revoke command for old key
     MCU_RT->>Core: Read FW_INFO and active vendor hash
     Core-->>MCU_RT: Active key indexes and hash
     MCU_RT->>Fuses: Burn old key revocation bit
     MCU_RT-->>Requester: Success
```

#### Case 2: Revocation Across Different PK Hash Slots

This flow is used when an entire vendor PK hash slot must be replaced.

**Process**:

1. Prepare target slot `S`. It must not be marked invalid in
    `VENDOR_PK_HASH_VALID`, and its PQC key type and revocation metadata must
    make it functional. If its hash is empty, complete the authorization flow
    and use `MC_PROVISION_VENDOR_PK_HASH` to write the hash; that command writes
    only the hash.
2. With the default `VendorKeyPolicy`, ensure `S` is the second functional slot
   in the slot 0-to-15 scan order. The rotation strap does not select an
   arbitrary slot or necessarily the numerically adjacent slot. Use a custom
   policy when a different selection rule is required.
3. Stage a Caliptra FMC + RT bundle whose vendor key descriptors match slot `S`,
   assert bit 1 of `mci_reg_generic_input_wires[1]`, and cold reboot.
4. MCU ROM selects the second functional slot and forwards its fuse values.
   Caliptra Core ROM authenticates the bundle against slot `S`.
5. After MCU Runtime starts, obtain a new authorization challenge and submit
   `MC_FUSE_REVOKE_VENDOR_PK_HASH` for old slot `O`. MCU Runtime rejects the
   command if `O` contains the active hash, then marks `O` invalid.
6. Deassert the rotation strap after revoking `O`. On the next cold boot, `S`
   is selected as the first functional slot. Leaving the strap asserted when
   additional functional slots exist could select a different slot.

```mermaid
sequenceDiagram
    participant Requester
    participant Strap as Rotation Strap
    participant MCU_ROM as MCU ROM
    participant Core as Caliptra Core
    participant MCU_RT as MCU Runtime
    participant Fuses as OTP Fuses

    Requester->>MCU_RT: Get Auth Challenge
    MCU_RT-->>Requester: One-use nonce
    Requester->>Requester: Sign provision command and nonce
    Requester->>MCU_RT: Authorized provision hash for slot S, if needed
    MCU_RT->>Fuses: Write and verify hash in slot S
    Requester->>Requester: Stage Caliptra bundle matching slot S
    Requester->>Strap: Assert rotation
    Requester->>MCU_ROM: Trigger cold reboot
    MCU_ROM->>Strap: Read rotation enabled
    MCU_ROM->>Fuses: Scan valid and functional slots
    MCU_ROM->>MCU_ROM: Select second functional slot S
    MCU_ROM->>Core: Populate slot S fuses and send RI_DOWNLOAD_FIRMWARE
    Core->>Core: Verify Caliptra bundle against slot S
    Core->>MCU_RT: Load and verify MCU Runtime
    Requester->>MCU_RT: Get Auth Challenge
    MCU_RT-->>Requester: New one-use nonce
    Requester->>Requester: Sign revoke command and nonce
    Requester->>MCU_RT: Authorized revoke command for old slot O
    MCU_RT->>Core: Read active vendor hash
    Core-->>MCU_RT: Active hash from slot S
    MCU_RT->>Fuses: Mark old slot O invalid
    MCU_RT-->>Requester: Success
    Requester->>Strap: Deassert rotation
```

## ROM Milestone Hooks

The common ROM exposes a lightweight callback trait, `RomHooks`, that lets
integrators observe the boot flow at major milestones without forking the
common ROM code. Typical uses include:

- Structured logging / tracing (e.g. printing to a UART at each milestone)
- Latency measurements between phases
- Integration tests that need to assert the ROM reached a particular state

### Attaching hooks

Provide an implementation of `caliptra_mcu_rom_common::RomHooks` and pass a
reference to it via `RomParameters::hooks`:

```rust
use caliptra_mcu_rom_common::{RomHooks, RomParameters};

struct LoggingRomHooks;

impl RomHooks for LoggingRomHooks {
    fn pre_cold_boot(&self) {
        caliptra_mcu_romtime::println!("[rom-hook] pre_cold_boot");
    }
    fn post_cold_boot(&self) {
        caliptra_mcu_romtime::println!("[rom-hook] post_cold_boot");
    }
    // ...override as few or as many methods as you need; all have no-op defaults.
}

let hooks = LoggingRomHooks;
caliptra_mcu_rom_common::rom_start(RomParameters {
    hooks: Some(&hooks),
    ..Default::default()
});
```

All `RomHooks` methods have empty default implementations, so integrators
only override the hooks they care about. The field defaults to `None`, so
platforms that do not need hooks are unaffected.

Hook methods take `&self`. The common ROM is single-threaded, but
`RomParameters` is passed by value through the boot flows and we do not
want hooks to mutate it, so hook state that must change across calls should
use an interior-mutability primitive such as `core::cell::Cell` or
`core::cell::RefCell`.

### Available hooks

Pre/post pairs are invoked around each of the following milestones:

| Milestone | Pre hook | Post hook |
|---|---|---|
| Cold-boot flow | `pre_cold_boot` | `post_cold_boot` |
| Warm-boot flow | `pre_warm_boot` | `post_warm_boot` |
| Firmware-boot flow | `pre_fw_boot` | `post_fw_boot` |
| Firmware hitless update | `pre_fw_hitless_update` | `post_fw_hitless_update` |
| Caliptra core boot-go / `BOOT_DONE` | `pre_caliptra_boot` | `post_caliptra_boot` |
| Populating fuses to Caliptra | `pre_populate_fuses_to_caliptra` | `post_populate_fuses_to_caliptra` |
| Loading MCU firmware into SRAM | `pre_load_firmware` | `post_load_firmware` |
| OCP LOCK HEK fuse setup | `pre_set_ocp_lock_fuses` | `post_set_ocp_lock_fuses` |
| Stable owner key derivation | `pre_stable_owner_key_derivation` | `post_stable_owner_key_derivation` |
| Encrypted MCU firmware decrypt | `pre_encrypted_firmware_decrypt` | `post_encrypted_firmware_decrypt` |

### Reachability caveats

The `post_*` hooks for the outer boot flows (`post_cold_boot`,
`post_warm_boot`, `post_fw_boot`, `post_fw_hitless_update`) are **best
effort**: the common ROM invokes them as the last action before the
terminating warm reset or jump to mutable firmware, but a fatal error
partway through a flow can prevent the post hook from being reached. Do
not rely on them for liveness guarantees — use them for optional telemetry
only.

Note also that on a single power-on the ROM typically exercises the
cold-boot flow followed by the firmware-boot flow; the warm-boot and
hitless-update hooks only fire on their corresponding reset paths.

### Example in the reference platforms

The emulator and FPGA reference platform ROMs include a `LoggingRomHooks`
example that prints `[mcu-rom-hook] <name>` at every hook. It is gated
behind the `test-rom-hooks` Cargo feature so normal production builds are
unaffected:

```sh
cargo xtask rom-build --platform emulator --features test-rom-hooks
```

The integration test `test_rom_hooks_fire_in_order` builds this ROM and
asserts that each expected hook marker appears exactly once in the
expected order.

## MCU SRAM Partitioning

The MCU's SRAM is divided into several regions by the firmware-bundler at
build time.  One of those regions — at the **top** of SRAM — is the
**persistent storage area**, reserved for attestation and SPDM session
data that must survive across hitless firmware updates.

### Layout overview

For a platform with `sram_size` total SRAM, the firmware-bundler splits
the address space as follows:

```
┌─────────────────────────────────────────────────────────────┐
│  Instruction region (ITCM)                                  │
│  · Kernel .text                                             │
│  · Application .text                                        │
│                                                             │
├─────────────────────────────────────────────────────────────┤
│  Data region (DTCM)                                         │
│  · Kernel .bss / .data / stack                              │
│  · Application heap + grant space                           │
│                                                             │
├─────────────────────────────────────────────────────────────┤  ← _sstorage
│  Persistent storage  (storage_size)                         │
│  · DPE Handle Store          (DPE_STORE_SIZE bytes)         │
│  · Software PCR Store        (PCR_STORE_SIZE bytes)         │
│  · Persistent SRAM Store     (SPDM_STORE_SIZE bytes)        │
└─────────────────────────────────────────────────────────────┘  ← _estorage
```

The linker symbols `_sstorage` and `_estorage` mark the boundaries of
the persistent storage region and are generated automatically by the
firmware-bundler.  The kernel reads them at boot to initialise the DPE
Handle Store, Software PCR Store, and Persistent SRAM Store capsules.

The ITCM / DTCM split point is calculated by the firmware-bundler
(roughly half of total SRAM) and varies by build profile.

### Configuring `storage_size` for your platform

`storage_size` is set in the firmware-bundler manifest for your
platform.  For the reference emulator builds the manifests are:

| File | Profile | SRAM size |
|------|---------|-----------|
| `firmware-bundler/reference/emulator/user-app.toml` | release (shipping) | 512 KiB |
| `firmware-bundler/reference/emulator/user-app-devel.toml` | devel / debug | 0xF_6000 bytes (the top of the 1 MiB MCU SRAM holds the ROM patch blob) |
| `firmware-bundler/reference/fpga/user-app.toml` | FPGA | platform-specific |

Open the manifest for your target and adjust `storage_size`:

```toml
[platform]
# ...

# storage_size: reserve space at the top of SRAM for persistent
# attestation data (DPE Handle Store + Software PCR Store).
# Must be a multiple of 4 KiB;
```

> **Note**: `storage_size` is rounded up to a 4 KiB boundary by the
> firmware-bundler so that the value remains consistent with the VeeR
> `mcu_fw_sram_exec_region_size` parameter, which is programmed in
> 4 KiB units.

### PMP and DMA protection

The persistent storage region is mapped as a kernel-only read/write PMP
region, separate from the application RAM region, and is excluded from
the DMA-accessible SRAM aperture.  Userspace processes cannot access it
directly; they interact with the stored data only through the kernel
capsule syscall interfaces (`DpeHandleStore` driver `0x8000_0020`,
`PcrStore` driver `0x8000_0021`, and `PersistentSramStore` driver
`0x8000_0022`).

### Adding a `PersistentSramStore` slice for another module

`PersistentSramStore` is a generic byte-slice capsule rather than an
SPDM-specific driver.  To persist runtime state for another subsystem
across hitless updates:

1. Carve a disjoint `&'static mut [u8]` slice from `_sstorage.._estorage`
   during board initialization (adjusting `storage_size` in the bundler
   manifest if needed).
2. Assign a dedicated `driver_num` and instantiate a separate
   `PersistentSramStoreComponent::new(board_kernel, driver_num, slice)`,
   routing that `driver_num` in the platform `SyscallDriver` lookup.
3. In userspace, open `PersistentSramStore::new(driver_num)`.  Each
   capsule instance exposes only `0..slice.len()` of its own slice, so
   subsystems cannot read or overwrite one another's persistent storage.
