# Reference ROM Specification

The reference ROM is executed when the MCU starts.

The ROM's main responsibilities to the overall Caliptra subsystem are to:

* Send non-secret fuses to Caliptra core
* Initialize I3C and the firmware recovery interface
* Jump to firmware

It can also handle any other custom SoC-specific initialization that needs to happen early.

## Panic reporting and release validation

A Rust panic reports `McuError::GENERIC_PANIC` (`0x000F0001`) through the
registered `FatalErrorHandler`. If no handler is registered, ROM writes the
same code to the MCI firmware fatal-error register and halts.

Shipping ROMs must not contain reachable Rust panic paths. Before release,
run `cargo xtask panic-check` for the standard variant matrix, and use
`--variants` to check every shipping platform/feature combination not covered
by that matrix. For example, to check a CFI-enabled FPGA OCP LOCK ROM:

```sh
CALIPTRA_HW_REV=latest cargo xtask panic-check --variants fpga:cfi+ocp-lock
```

The check builds each selected ROM and rejects its ELF if it contains
`panic_is_possible`. Use the release's pinned Core checkout and hardware
revision, and perform the check before stripping ELF symbols. A passing check
applies only to the configurations actually built and checked.

## Caliptra Core 2.2 integration contract

The following requirements apply when pairing the `CALIPTRA_HW_REV=latest`
MCU ROM with Caliptra Core 2.2 firmware. The 2.1 build retains its legacy
configuration and fuse handoff.

### Fuse and configuration handoff

On cold boot, MCU ROM supplies the OTP-controller layout through
`SS_OTP_FC_STATUS_CFG` and `SS_OTP_FC_CMD_CFG`, and the firmware feature policy
through `SS_FW_FEATURE_CFG`. See [OTP controller layout and firmware feature
policy](rom-fuses.md#fuse-field-reference) for the reference values and
platform overrides. Zero reset values are not defaults for the OTP-controller
layout.

The SoC, MCU Runtime, and owner manifest floors use the [four independent
numeric SVN words](svn.md#core-register-handoff-on-22), not a 128-bit register
bitmap or an owner-SVN field in generic strap 3. This register handoff does not
change the physical OTP bitmap encoding.
For entropy configuration, 2.2 uses the dedicated iTRNG registers, including
`CPTRA_I_TRNG_ENTROPY_CONFIG_2` for ES0 and a separate register bank for ES1
when configured. Generic strap 2 is the legacy 2.1 handoff only. See the
[fuse field reference](./rom-fuses.md#fuse-field-reference) for provisioning.

Complete the named configuration and SVN writes before asserting
`CPTRA_FUSE_WR_DONE`. The named configuration registers are then locked,
retain their values across warm reset, and clear on `cptra_pwrgood`.
Warm boot must not attempt to reprovision these locked values, but must
still complete the ready-for-fuses/fuse-write-done handshake described below.

### Boot-time stash handoff

Caliptra Core 2.2 rejects the ROM `STASH_MEASUREMENT` mailbox command.
Boot-time measurements instead use the [Core stash register
bank](https://github.com/chipsalliance/caliptra-sw/blob/caliptra-2.2-dev/runtime/README.md#stash_measurement):

1. The platform must assign a trusted early-boot producer, either an MCU ROM
   integration or a SoC agent, to populate slots consecutively from slot 0
   and lock each populated slot after writing its complete contents.
   Non-sequential locked slots are invalid.
1. That producer must assert `END_STASH` after the last slot, including when
   there are no measurements, before waiting for runtime mailbox readiness.
1. Caliptra Runtime waits for `END_STASH`, drains the locked slots into DPE
   and PCR31, and locks the bank before accepting mailbox commands. With
   debug locked, the wait is guarded by the Core watchdog.

**Reference MCU integration status:** the current MCU ROM does not populate
this bank or assert `END_STASH`. Platforms using the 2.2 Core stash contract
must supply and validate that producer/finalization path. The current MCU
ROM hashes measurements with the cryptographic mailbox and submits them
through runtime `STASH_MEASUREMENT` after runtime mailbox readiness. Those
later commands remain distinct from, and do not complete, the boot-time
bank handoff.

## Boot Flows

There are four main boot flows for its role in the Caliptra subsystem:

* Cold Boot Flow
* Firmware Boot Flow
* Hitless Firmware Update Flow
* Warm Reset Flow

These are selected based on the MCI `RESET_REASON` register that is set by hardware whenver the MCU is reset.

### Cold Boot Flow

1. Check the MCI `RESET_REASON` register for MCU status (it should be in cold boot mode)
1. Initialize I3C recovery interface. For AXI bypass boot, only the recovery interface initialization is required; basic I3C initialization can be skipped.
   * For I3C boot: Initialize I3C registers according to the [initialization sequence](https://chipsalliance.github.io/i3c-core/initialization.html), then initialize I3C recovery interface per the [recovery flow](https://chipsalliance.github.io/i3c-core/recovery_flow.html).
   * For AXI bypass boot: Only initialize the recovery interface registers needed for streaming boot.
1. When the selected hardware provides the `recovery-interface-select` capability (currently 2.2 / `latest`), select Caliptra Core's recovery register backend and signal routing through MCI `HW_CAPABILITIES.STREAMING_BOOT_SELECT` before asserting boot go. Hardware resets to USB; the reference ROM explicitly selects I3C by default, including flash and AXI-bypass boot, because these flows use the I3C OCP registers. USB boot integrators must set `RomParameters::recovery_interface` to `RecoveryInterface::Usb` and initialize the USB transport separately. Selection preserves the other hardware capability bits and fails fatally if readback does not match. Warm boot reapplies the same selection before boot go, since hardware resets the selector on warm reset. This parameter is unavailable on 2.1, whose I3C behavior is unchanged.
1. Assert Caliptra boot go signal to bring Caliptra out of reset.
1. Read Caliptra SoC `FLOW_STATUS` register to wait for Caliptra Ready for Fuses state.
1. Anything SoC-specific can happen here
1. Read non-secret fuses from the OTP controller. The authoritative fuse map is contained in [the main Caliptra specification](https://github.com/chipsalliance/Caliptra/blob/main/doc/Caliptra.md#fuse-map).
1. Write fuse data to Caliptra SoC interface fuse registers. The following fuses are written to the corresponding Caliptra registers:
    * [`FUSE_PQC_KEY_TYPE`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_pqc_key_type): Vendor PQC key type (2 bits)
    * [2.1] `FUSE_FMC_KEY_MANIFEST_SVN`: reserved FMC key manifest SVN (32 bits); not forwarded on 2.2.
    * [`FUSE_VENDOR_PK_HASH`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_vendor_pk_hash%5B0%5D): Vendor public key hash (384 bits)
    * [`FUSE_RUNTIME_SVN`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_runtime_svn%5B0%5D): Runtime SVN (128 bits)
    * [`FUSE_SOC_MANIFEST_SVN`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_soc_manifest_svn): four independent numeric words on 2.2; a 128-bit bitmap on 2.1. See [Core register handoff on 2.2](svn.md#core-register-handoff-on-22).
    * [`FUSE_SOC_MANIFEST_MAX_SVN`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_soc_manifest_max_svn): SoC manifest max SVN (32 bits)
    * [`FUSE_MANUF_DBG_UNLOCK_TOKEN`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_manuf_dbg_unlock_token): Manufacturing debug unlock token (128 bits)
    * [`FUSE_ECC_REVOCATION`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_ecc_revocation): Vendor ECC key revocation (4 bits)
    * [`FUSE_LMS_REVOCATION`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_lms_revocation): Vendor LMS key revocation (32 bits)
    * [`FUSE_MLDSA_REVOCATION`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_mldsa_revocation): Vendor MLDSA key revocation (4 bits)
    * [`FUSE_SOC_STEPPING_ID`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_soc_stepping_id): SoC stepping ID (16 bits)
    * [`FUSE_ANTI_ROLLBACK_DISABLE`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_anti_rollback_disable): Anti-rollback disable (1 bit)
    * [`FUSE_IDEVID_CERT_ATTR`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_idevid_cert_attr): IDevID certificate attributes (768 bits)
    * [`FUSE_IDEVID_MANUF_HSM_ID`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.fuse_idevid_manuf_hsm_id): IDevID manufacturing HSM identifier (128 bits)
    * [`SS_UDS_SEED_BASE_ADDR_L/H`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_UDS_SEED_BASE_ADDR_L): UDS/FE partition base address in OTP
    * [2.2] `SS_OTP_FC_STATUS_CFG`: OTP status-register offset and DAI-idle bit index used by Caliptra ROM during UDS/FE programming.
    * [2.2] `SS_OTP_FC_CMD_CFG`: OTP direct-access command-register offset used by Caliptra ROM during UDS/FE programming.
    * [2.1] [`SS_STRAP_GENERIC[0]`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_STRAP_GENERIC): legacy OTP status-register offset and DAI-idle bit index.
    * [2.1] [`SS_STRAP_GENERIC[1]`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_STRAP_GENERIC): legacy OTP direct-access command-register offset.
    * [2.1] [`SS_STRAP_GENERIC[2]`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_STRAP_GENERIC): iTRNG health test window size from OTP (bits\[15:0\]) and bypass mode flag (bit\[31\], from ROM parameters).
    * [2.2] `SS_FW_FEATURE_CFG`: bit 0 is set when MCU ROM is built with `stable-owner-key`. `RomParameters::vendor_debug_images_disabled` can explicitly set or clear bit 31; `None` preserves platform initialization.
    * [2.1] [`SS_STRAP_GENERIC[3]`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_STRAP_GENERIC): legacy stable-owner-key enable, vendor-debug policy, and owner-SVN handoff.
    * [`CPTRA_I_TRNG_ENTROPY_CONFIG_0`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.CPTRA_I_TRNG_ENTROPY_CONFIG_0): iTRNG entropy configuration word 0, from OTP `cptra_itrng_entropy_config_0`
    * [`CPTRA_I_TRNG_ENTROPY_CONFIG_1`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.CPTRA_I_TRNG_ENTROPY_CONFIG_1): iTRNG entropy configuration word 1, from OTP `cptra_itrng_entropy_config_1`
    * [2.2] `CPTRA_I_TRNG_ENTROPY_CONFIG_2`: ES0 window from OTP, with the bypass flag and optional single-bit lane from ROM parameters. The ROM does not write `SS_STRAP_GENERIC[2]` for entropy configuration on 2.2.
    * [2.2] `CPTRA_I_TRNG1_ENTROPY_CONFIG_0/1/2`: on dual-iTRNG hardware, program ES1 independently if `RomParameters::itrng_es1_config` supplies a platform profile. Otherwise preserve the registers (zeros select Core defaults). Dual iTRNG does not allow characterization bypass on either source.
    * [MCI] [`PROD_DEBUG_UNLOCK_PK_HASH_REG`](https://chipsalliance.github.io/caliptra-ss/main/regs/?p=soc.mci_top.mci_reg.PROD_DEBUG_UNLOCK_PK_HASH_REG%5B0%5D%5B0%5D) Production debug unlock public key hashes (384 bytes total for 8 key hashes)
    * [`SS_PROD_DEBUG_UNLOCK_AUTH_PK_HASH_REG_BANK_OFFSET`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_PROD_DEBUG_UNLOCK_AUTH_PK_HASH_REG_BANK_OFFSET): Offset of `PROD_DEBUG_UNLOCK_PK_HASH_REG` within the MCI register bank (`0x480`). Caliptra ROM reads the expected hash for debug level `N` from `MCI_BASE + offset + (N - 1) * 48`.
    * [`SS_NUM_OF_PROD_DEBUG_UNLOCK_AUTH_PK_HASHES`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_NUM_OF_PROD_DEBUG_UNLOCK_AUTH_PK_HASHES): Number of production debug unlock PK hashes available (defaults to the number of entries in the reference fuse map, 8; overridable via the `prod_debug_unlock_auth_pk_hash_count` ROM parameter).
    * See [the ROM fuses](rom-fuses.md) documentation for details on how these are read and interpreted.
1. Configure MCU mailbox AXI users (see [Security Configuration](#security-configuration) below).
1. Set mailbox AXI user lock registers.
1. Configure the MCU SRAM execution region size by writing to the `FW_SRAM_EXEC_REGION_SIZE` register. If not specified in `RomParameters`, it defaults to reserving 32KB at the top of SRAM for the Protected Data Region.
1. [2.1] Set [FC_FIPS_ZEROZATION](https://chipsalliance.github.io/caliptra-ss/main/regs/?p=soc.mci_top.mci_reg.FC_FIPS_ZEROZATION) to the value provided by `RomParameters::fips_zeroization_mask`. This must happen before `SS_CONFIG_DONE` is set because the register becomes read-only once configuration is locked. Platform integrators detect the FIPS PPD signal and supply the appropriate mask; if `None`, the register is left at its reset-default value.
1. Set `SS_CONFIG_DONE_STICKY`, `SS_CONFIG_DONE` registers to lock MCI configuration.
1. Verify PK hashes and MCU mailbox AXI users after locking (see [Security Configuration](#security-configuration) below).
1. Signal `CPTRA_FUSE_WR_DONE` after completing fuse and configuration writes.
1. Poll on Caliptra `FLOW_STATUS` registers for Caliptra to deassert the Ready for Fuses state.
1. **Determine and install the owner public key hash.** After Caliptra completes fuse initialization, the MCU ROM selects the owner public key hash. On 2.1 it sends a nonzero digest through Caliptra's `INSTALL_OWNER_PK_HASH` mailbox command. On latest (2.2) it writes and verifies all twelve `CPTRA_OWNER_PK_HASH` words, then sets and verifies `CPTRA_OWNER_PK_HASH_LOCK` before firmware download. Latest also locks an all-zero digest when no owner is pinned or debug intent suppresses owner authentication. An already locked matching digest is accepted; a locked mismatch or failed readback is fatal. The source depends on whether [Device Ownership Transfer (DOT)](./dot.md) is configured and the current DOT state:
    1. **DOT configured and DOT blob present**: The ROM runs the full DOT flow — derives the `DOT_EFFECTIVE_KEY`, verifies the DOT blob's HMAC, and determines the owner from the blob's state:
        * **Locked state (ODD, blob has a CAK digest)**: The CAK digest from the DOT blob is installed as the owner PK hash.
        * **Disabled state (ODD, zero CAK digest)**: The DOT blob is authentic but does not provide an owner. The ROM falls back to reading `CPTRA_SS_OWNER_PK_HASH` from OTP fuses.
        * **EVEN state (Uninitialized)**: DOT does not provide an owner. The ROM falls back to reading `CPTRA_SS_OWNER_PK_HASH` from OTP fuses.
    1. **DOT blob empty or corrupt in Locked (ODD) state**: The ROM attempts DOT recovery (challenge/response or backup blob, depending on the platform's recovery policy). If recovery fails, this is a fatal error.
    1. **DOT not configured**: The ROM skips DOT entirely and reads the owner PK hash from `CPTRA_SS_OWNER_PK_HASH` in OTP.

    In summary, `CPTRA_SS_OWNER_PK_HASH` in OTP serves as a **fallback** whenever DOT does not provide an owner. When DOT is in the Locked state, the CAK digest from the DOT blob **supersedes** the fuse value.

    > **Note:** Revocation or rotation of the `CPTRA_SS_OWNER_PK_HASH` fuse value is outside the scope of DOT. DOT provides its own key lifecycle (install, lock, unlock, disable) through the DOT blob and fuse array. If an integrator needs to revoke or rotate the fuse-based owner key independently, that must be managed through a separate platform-specific mechanism.

1. [2.2] Assert `END_STASH` to finish the boot measurement-register handshake before Caliptra Runtime waits for it. In `core_test` builds, the test host controls this handshake instead. MCU ROM's optional ROM digest measurement is sent later through the runtime mailbox.
1. Send the `RI_DOWNLOAD_FIRMWARE` command to Caliptra to start the firmware loading process. Caliptra will:
   1. Follow all of the [steps](https://github.com/chipsalliance/caliptra-sw/blob/main/rom/dev/README.md#firmware-processor-stage) in the Caliptra ROM documentation for firmware loading in the ROM cold reset.
   1. Transition to Caliptra runtime firmware.
   1. Load the SoC manifest over the recovery interface and verify it.
   1. Load the MCU runtime over the recovery interface registers to the MCU SRAM.
   1. Verify the MCU runtime against the SoC manifest.
   1. [2.1] If the MCU runtime is encrypted:
      1. Caliptra runtime returns to mailbox processing mode.
      1. MCU derives or imports the decryption key to the Caliptra cryptographic mailbox.
      1. MCU issues a CM_AES_GCM_DECRYPT_DMA command to decrypt the firmware in MCU SRAM.
      1. MCU issues the `ACTIVATE_FIRMWARE` command to Caliptra (with the `INITIAL_ACTIVATE` flag) to publish `FW_EXEC_CTRL[2]` without triggering the hitless update reset sequence.
   1. Caliptra sets the MCI [`FW_EXEC_CTRL[2]`](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.SS_GENERIC_FW_EXEC_CTRL%5B0%5D) bit to indicate that MCU firmware is ready
1. Wait for Caliptra to indicate MCU firmware is ready by polling the firmware ready status.
1. Wait for Caliptra Runtime mailbox readiness. Hash measurement data with the cryptographic mailbox, then submit the field-entropy-state measurement and optional MCU ROM digest through runtime `STASH_MEASUREMENT`. This is separate from the [2.2 boot-time stash handoff](#boot-time-stash-handoff), which must already be complete.
1. MCU ROM triggers a reset by writing `0x1` to the MCI `RESET_REQUEST` register. This generates a hardware reset of the MCU core while maintaining power. The MCI hardware automatically sets `RESET_REASON` to `FirmwareBootReset`, causing the MCU to restart and enter the Firmware Boot Reset flow, which will jump to the loaded firmware.

```mermaid
sequenceDiagram
    note right of mcu: check reset reason
    mcu->>mci: assert Caliptra boot go
    note right of mcu: initialize recovery interface
    loop wait for ready for fuses
    mcu->>caliptra: read flow status
    end
    note right of mcu: SoC-specific init
    mcu->>otp: read non-secret fuses
    otp->>mcu: non-secret fuses
    mcu->>caliptra: set non-secret fuses
    mcu->>mci: configure MCU mailbox AXI users
    mcu->>mci: lock MCU mailbox AXI users
    mcu->>mci: set FW_SRAM_EXEC_REGION_SIZE
    mcu->>mci: set SS_CONFIG_DONE_STICKY
    mcu->>mci: set SS_CONFIG_DONE
    mcu->>mci: verify PK hashes
    mcu->>mci: verify MCU mailbox AXI users
    mcu->>caliptra: signal CPTRA_FUSE_WR_DONE
    loop wait for NOT ready for fuses
    mcu->>caliptra: read flow status
    end
    note right of mcu: determine owner PK hash (DOT or fuse fallback)
    mcu->>caliptra: set owner PK hash
    mcu->>caliptra: RI_DOWNLOAD_FIRMWARE command
    note right of caliptra: authenticate FW header/TOC
    note right of caliptra: verify signatures
    note right of caliptra: load/decrypt Caliptra FW
    note right of caliptra: derive runtime keys
    alt encrypted MCU FW
        note right of caliptra: decrypt and load MCU FW to SRAM
    else unencrypted MCU FW
        note right of caliptra: load MCU FW to SRAM
    end
    caliptra->>mci: set FW_EXEC_CTL[2]
    loop wait for firmware ready
    mcu->>mci: check FW_EXEC_CTL
    end
    mcu->>caliptra: wait for runtime mailbox readiness
    mcu->>caliptra: hash measurements via cryptographic mailbox
    mcu->>caliptra: STASH_MEASUREMENT (runtime)
    mcu->>mci: write RESET_REQUEST (0x1)
    note right of mcu: resets to Firmware Boot flow
```

### Hardware-assisted USB Recovery (2.2)

With `CALIPTRA_HW_REV=latest`, enable the common ROM's `usb-recovery` feature,
select `RomParameters::recovery_interface = RecoveryInterface::Usb`, and provide
`RomParameters::usb` with the platform's generated Device 0 CSR/SRAM mappings,
approved USB identity and VBUS power budget. The platform must release its PHY
reset and supply the required clocks. There are no production identity or power
defaults. Hub topology and Device 1 remain platform responsibilities.

The subsystem USB controller does not mandate a particular PHY. Integrators
choose the PHY, supported controller interface and board-level configuration.
The supplied reference driver uses ULPI and checks the reference PHY identity;
a different PHY or interface requires corresponding initialization and driver
support. Reference platform configurations are not subsystem requirements.

On 2.2, cold and warm boot explicitly select the hardware recovery interface
before Caliptra boot-go and verify readback, preserving other capability bits.
ROM logs the selected Caliptra recovery interface before boot-go on both flows.
The default remains I3C, including flash/provider and network recovery.
USB cannot be combined with an image provider, forced provider-recovery wire,
network boot, or `dot_recovery_reset_flow`. Invalid
combinations fail with `ROM_COLD_BOOT_RECOVERY_NOT_CONFIGURED_ERROR` before
Caliptra boot-go. The DOT reset-recovery handshake is currently I3C-only;
transporting it over USB is not supported. USB does not use I3C AXI bypass.

Normal lifecycle initialization, fuse provisioning, DOT owner policy, mailbox
allowlists and SRAM execution-region configuration remain in effect. Caliptra's
outgoing DMA user defaults to the MCU SRAM-configuration user; a USB override
must match it. DMA configuration precedes `CPTRA_FUSE_WR_DONE` and MCI locks.

ROM initializes the shared LPCIP driver before requesting firmware download.
While waiting for the mailbox response and MCU firmware activation, ROM polls
standard USB requests. The hardware handles OCP commands and FIFO streaming;
Caliptra requests, consumes and authenticates image 0 (Caliptra FMC/runtime),
image 1 (SoC manifest), then image 2 (MCU runtime). Image lengths, authentication,
activation and recovery status are owned by the existing Caliptra recovery flow,
not a second MCU-side image loader. Firmware-ready and runtime-ready checks,
optional MCU header verification and reset handoff are unchanged.

USB uses the existing **recovery watchdog strap policy**: Caliptra timers use
`cptra_wdt_cfg0/1`; MCU timers select debug, manufacturing or production values
according to security state. These are platform build-time constants, not USB
host commands. During normal recovery, ROM does not disable watchdogs or
refresh them indefinitely.
Missing images remain awaiting recovery until the configured watchdog expires;
authentication and hardware errors fail explicitly. PHY/service failures
report `ROM_USB_RECOVERY_ERROR`. An interrupted FIFO batch is
reported through the hardware's general protocol-error mechanism.

If VBUS is lost during USB recovery, MCU ROM stops the boot flow and disables
its own recovery watchdog, but continues servicing USB control requests until
cold reset. Reconnection resets the USB address/configuration and permits
enumeration and OCP status reads. Recovery remains failed; MCU does not resume
image loading or jump to partially transferred firmware. Existing Core
authentication/fatal status and its watchdog policy are preserved. Caliptra Core
may still enter fatal error independently. This diagnostic service does not
promise a firmware recovery retry without cold reset.
In this state ROM disables hardware OCP claims and serves read-only protocol
capabilities, device identity, device/recovery/hardware status and FIFO status
from the existing CSRs through firmware EP0. OCP writes, including activation
and image data, STALL; a subsequent status SETUP remains serviceable.

`UsbParams::enable_hub` optionally selects the hardware-serviced upstream hub,
with Device 0 on port 1. The shared driver applies power policy while the hub is
disconnected and connects it only after PHY initialization and VBUS readiness.
Direct-device fixtures leave this option disabled.
`UsbParams::enable_logs` enables bring-up/link-state messages, without payload
or per-poll logging. Error reporting is independent of verbose logging.
ROM records one read-only failure snapshot of OCP and Core error/status
registers, including hardware-only Core faults with zero firmware fatal status.
The diagnostic never clears errors, resets Core or changes monitoring policy.

At successful completion, `recovery_status_open` leaves USB recovery status in
the booting/open state; otherwise ROM publishes recovery success and healthy
device status without disabling OCP status reads. Warm boot closes recovery.
Handoff reports boot source `HwOcpUsb` (4) and capability `HW_OCP_USB_BOOT`
(bit 11), independently of the image-provider manager.
The software `OcpImageProvider` path instead reports `UsbStreaming` (5) and
`AXI_STREAMING_USB_BOOT` (bit 10): MCU ROM forwards its USB image bytes into
the I3C AXI-bypass FIFO. That path retains the Runtime PLDM streaming loader
for additional SoC images.
The emulator preserves USB configuration and recovery status across MCU-only
firmware reset, matching the RTL's subsystem reset domain; a full subsystem
warm reset still clears the USB controller.
Runtime does not silently select the I3C/PLDM loader for additional images after
hardware OCP USB boot; loading additional SoC images over USB is not implemented
here.

The emulator and FPGA `test-lpcip-usb-ocp-recovery` ROM feature supplies explicitly
test-only identity/power values and exercises this common path:

```sh
CALIPTRA_HW_REV=latest cargo xtask rom-build --features test-lpcip-usb-ocp-recovery
CALIPTRA_HW_REV=latest cargo xtask rom-build --platform fpga --features test-lpcip-usb-ocp-recovery
CALIPTRA_HW_REV=latest cargo test -p caliptra-mcu-tests-integration test_lpcip_usb_common_rom
```

The fixture is prebuilt only for latest hardware. It is distinct from the legacy
emulator-only `test-usb-ocp-recovery` provider. The
[USB recovery host tests](../../emulator/bmc/usb-recovery/README.md#linux-usbip-complete-rom-recovery-tests)
exercise complete Linux USB/IP/libusb recovery with the external CLI.
FPGA execution requires a bitstream exposing the USB CSR/SRAM windows and an
operational PHY connection.

### Firmware Boot Flow

This flow is used to boot the MCU into the MCU Runtime Firmware following either a cold or warm reset. It ensures that the runtime firmware is properly loaded and ready for execution.

1. Check the MCI `RESET_REASON` register for MCU status (it should be in firmware boot reset mode `FirmwareBootReset`).
1. Set flow checkpoint to indicate firmware boot flow has started.
1. Compute the firmware entry offset starting from the MCU image header size.
1. Process enabled optional firmware headers in fixed order, starting after the MCU image header:
    1. If `fw-manifest-dot` is built and `fw_manifest_dot_enabled` is set, process a present firmware-manifest DOT section and advance the entry offset. A validation or command error is fatal.
    1. If `svn-manifest` is built and `svn_manifest_enabled` is set, process a present MCU Component SVN Manifest and advance the entry offset. A validation or anti-rollback error is fatal.
    1. See [MCU Firmware Format](./firmware_format.md) and [SVN](./svn.md) for the implemented formats.
1. Validate that firmware is present by checking that the first word at the computed firmware entry point (`sram_offset + firmware_offset`) is non-zero. A fatal error (`ROM_FW_BOOT_INVALID_FIRMWARE`) is raised otherwise.
1. Set flow milestone to indicate firmware boot flow completion.
1. Jump directly to runtime firmware at the computed SRAM entry point.

```mermaid
sequenceDiagram
    note right of mcu: check reset reason (FirmwareBootReset)
    note right of mcu: set flow checkpoint
    alt enabled optional headers are present
        note right of mcu: process DOT section, then SVN section
        note right of mcu: advance entry offset past each present section
    end
    note right of mcu: validate firmware at entry point
    alt firmware valid
        note right of mcu: set completion milestone
        note right of mcu: jump to runtime firmware
    else firmware invalid
        note right of mcu: fatal error - halt
    end
```


### Hitless Firmware Update Flow

Hitless Update Flow is triggered when MCU runtime FW requests an update of the MCU firmware by sending the `ACTIVATE_FIRMWARE` mailbox command to Caliptra without the `INITIAL_ACTIVATE` flag. Upon receiving the mailbox command, Caliptra initiates the MCU reset sequence, which copies the new firmware image into MCU SRAM and causes the MCU to reboot into ROM with `RESET_REASON` set to `FirmwareHitlessUpdate`.

1. Check the MCI `RESET_REASON` register for reset status (it should be `FirmwareHitlessUpdate`).
1. Release the Caliptra mailbox by completing the response to the original `ACTIVATE_FIRMWARE` command. This is required because the mailbox is still held by the command that triggered this reset. A fatal error (`ROM_FW_HITLESS_UPDATE_CLEAR_MB_ERROR`) is raised if the mailbox cannot be released.
1. Wait for Caliptra to indicate that MCU firmware is ready in SRAM (i.e., Caliptra has finished copying the new image).
1. Starting after the MCU image header, process the enabled optional firmware headers in the same fixed DOT-then-SVN order as the Firmware Boot Flow. Each present header advances the entry offset, and processing errors are fatal.
1. Jump directly to runtime firmware at the computed SRAM entry point.

```mermaid
sequenceDiagram
    note right of mcu: check reset reason (FirmwareHitlessUpdate)
    mcu->>caliptra: release mailbox (finish ACTIVATE_FIRMWARE response)
    loop wait for firmware ready
        mcu->>caliptra: check fw_ready status
    end
    alt enabled optional headers are present
        note right of mcu: process DOT section, then SVN section
        note right of mcu: advance entry offset past each present section
    end
    note right of mcu: jump to runtime firmware
```


### Warm Reset Flow

Warm Reset Flow occurs when the subsystem reset is toggled while `powergood` is maintained high. This is allowed when MCU and Caliptra already loaded their respective mutable firmware prior to the warm reset. MCU and Caliptra firmware will not be reloaded in this flow; the firmware image persists in MCU SRAM across the warm reset because SRAM contents are preserved while `powergood` is held high.

Note that `SS_CONFIG_DONE_STICKY` remains set from cold boot, so sticky registers (PK hashes, fuses, etc.) are already locked and do not need to be rewritten or reverified. However, `SS_CONFIG_DONE` is cleared on warm reset and must be re-asserted. See [Warm Reset Considerations](#warm-reset-considerations) for details on which registers need reconfiguration.

1. Check the MCI `RESET_REASON` register for reset status (it should be in warm reset mode `WarmReset`).
1. Assert Caliptra boot go signal to bring Caliptra out of reset.
1. Wait for Caliptra to be ready for fuses (even though fuses will not be rewritten — the handshake still needs to be completed).
1. Configure the Caliptra watchdog timers (`CPTRA_WDT_CFG[0]` and `[1]`) from straps.
1. Set the MCU NMI vector to the ROM base address.
1. Configure the MCU watchdog timers. The values used depend on the current security state and device lifecycle:
   * Debug unlocked: use the debug watchdog configuration.
   * Debug locked + Manufacturing lifecycle: use the manufacturing watchdog configuration.
   * Debug locked + other lifecycle: use the production watchdog configuration.
1. Reconfigure Caliptra AXI user registers (mailbox users, fuse user, TRNG user, DMA user) from ROM parameters. These are non-sticky and must be re-applied on every warm reset.
1. Reconfigure the MCU mailbox AXI users for mailbox 0 and mailbox 1.
1. Configure the MCU SRAM execution region size by writing to the `FW_SRAM_EXEC_REGION_SIZE` register. The value comes from ROM parameters, or defaults to the SRAM size minus the protected region.
1. Set `SS_CONFIG_DONE_STICKY` (no-op since it is already sticky from cold boot, but asserted for consistency) and then `SS_CONFIG_DONE` to lock MCI configuration until the next warm reset.
1. Verify that both `SS_CONFIG_DONE_STICKY` and `SS_CONFIG_DONE` are actually set. A fatal error is raised if either is not set (`ROM_SOC_SS_CONFIG_DONE_VERIFY_FAILED`).
1. Verify that the MCU mailbox AXI user registers match what was written (detect tampering after locking).
1. Signal fuse write done to Caliptra to complete the fuse handshake protocol. This is required per the [Caliptra integration specification](https://github.com/chipsalliance/caliptra-rtl/blob/main/docs/CaliptraIntegrationSpecification.md#fuses) even though fuses cannot be rewritten on warm reset.
1. Wait for Caliptra to deassert the ready-for-fuses state.
1. Wait for Caliptra boot FSM to reach the DONE state.
1. Wait for Caliptra to indicate that MCU firmware is ready in SRAM (firmware is still present from before the warm reset).
1. Validate that firmware is present by checking that the first word at the firmware entry point (`sram_offset + mcu_image_header_size`) is non-zero. A fatal error (`ROM_WARM_BOOT_INVALID_FIRMWARE`) is raised otherwise.
1. Set flow checkpoint and milestone to indicate warm reset flow completion.
1. Trigger a warm reset to transition to the `FirmwareBootReset` flow, which will jump to the firmware.

```mermaid
sequenceDiagram
    note right of mcu: check reset reason (WarmReset)
    note right of mcu: set flow checkpoint
    mcu->>caliptra: assert boot go signal
    loop wait for ready for fuses
        mcu->>caliptra: check ready for fuses status
    end
    mcu->>caliptra: configure Caliptra watchdog timers
    note right of mcu: set NMI vector
    mcu->>mci: configure MCU watchdog (by security state/lifecycle)
    mcu->>caliptra: configure AXI users (mbox/fuse/trng/dma)
    mcu->>mci: configure MCU mailbox AXI users
    mcu->>mci: set FW_SRAM_EXEC_REGION_SIZE
    mcu->>mci: set SS_CONFIG_DONE_STICKY
    mcu->>mci: set SS_CONFIG_DONE
    mcu->>mci: verify SS_CONFIG_DONE_STICKY and SS_CONFIG_DONE set
    mcu->>mci: verify MCU mailbox AXI users unchanged
    mcu->>caliptra: signal fuse write done
    loop wait for NOT ready for fuses
        mcu->>caliptra: check ready for fuses status
    end
    loop wait for Caliptra boot FSM done
        mcu->>caliptra: check boot FSM status
    end
    loop wait for firmware ready
        mcu->>caliptra: check firmware ready status
    end
    note right of mcu: validate firmware at entry point
    note right of mcu: set completion milestone
    mcu->>mci: trigger warm reset (to FirmwareBootReset)
```

### Failures

On any fatal or non-fatal failure, MCU ROM can use the MCI registers `FW_ERROR_FATAL` and `FW_ERROR_NON_FATAL` to assert the appropriate errors.

In addition, SoC-specific failure handling may occur.

The ROM configures watchdog timers so a stalled boot flow causes an MCU reset.

On Caliptra 2.2, if the MCI boot state machine has a latched fatal error, warm
boot instead reports `Boot Failure` and `Recovery Failed` through the selected
OCP Secure Firmware Recovery Interface. ROM halts without starting Core or
entering MCU Runtime and waits for a cold power-good reset.

## Security Configuration

The MCU ROM is responsible for configuring and locking security-sensitive MCI registers during the boot process. This section describes the security requirements and verification steps that must be performed.

### Configuration Locking

The MCI provides two configuration lock registers:

* **`SS_CONFIG_DONE_STICKY`**: Locks configuration registers until the next cold reset. This is set during cold boot after all sticky configuration is complete.
* **`SS_CONFIG_DONE`**: Locks configuration registers until the next warm reset. This is set during both cold boot and warm boot flows.

These registers must be set after configuring security-sensitive registers and before signaling fuse write done to Caliptra.

**Security Requirement**: After setting these registers, MCU ROM must verify that they are actually set by reading them back. If either register fails to set, the ROM must trigger a fatal error (`ROM_SOC_SS_CONFIG_DONE_VERIFY_FAILED`) and halt. This ensures that the locking mechanism itself has not been tampered with.

### Production Debug Unlock PK Hash Verification

The `PROD_DEBUG_UNLOCK_PK_HASH_REG` registers in MCI store the public key hashes used for production debug unlock authentication. These registers are writable by the MCU but have no access protections before `SS_CONFIG_DONE_STICKY` is set. This creates a window where another AXI user could potentially manipulate the PK hashes between configuration and locking.

**Security Requirement**: MCU ROM must verify that the PK hash values written to MCI match the expected values from the fuse controller after both `SS_CONFIG_DONE_STICKY` and `SS_CONFIG_DONE` are set. If verification fails, the ROM must trigger a fatal error and halt.

The verification process:
1. MCU ROM writes PK hash values from fuses to `PROD_DEBUG_UNLOCK_PK_HASH_REG` registers
1. [2.1] MCU ROM writes the [FC_FIPS_ZEROZATION](https://chipsalliance.github.io/caliptra-ss/main/regs/?p=soc.mci_top.mci_reg.FC_FIPS_ZEROZATION) register
1. MCU ROM sets `SS_CONFIG_DONE_STICKY` and `SS_CONFIG_DONE` to lock the registers
1. MCU ROM reads back the PK hash register values and compares them against the original fuse values
1. [2.1] MCU ROM reads back the FC_FIPS_ZEROIZATION register and verifies its value.
1. If any mismatch is detected, MCU ROM reports a fatal error (`ROM_SOC_PK_HASH_VERIFY_FAILED`)

### MCU Mailbox AXI User Verification

The `MBOX0_VALID_AXI_USER` and `MBOX1_VALID_AXI_USER` registers control which AXI users can access the MCU mailboxes. These registers are locked using `MBOX0_AXI_USER_LOCK` and `MBOX1_AXI_USER_LOCK`, which make the corresponding AXI user registers read-only. Note that unlike the PK hash registers, the MBOX registers are not affected by `SS_CONFIG_DONE*`—only the LOCK registers control their access.

**Security Requirement**: MCU ROM must configure the MCU mailbox AXI users, lock them using the LOCK registers, and verify that both the AXI user values and the lock register values match the expected configuration. If verification fails, the ROM must trigger a fatal error and halt. The verification is performed after `SS_CONFIG_DONE_STICKY` and `SS_CONFIG_DONE` are set to consolidate all MCI register verification in one place.

The verification process:
1. MCU ROM configures `MBOX[0,1]_VALID_AXI_USER` registers with the expected AXI user values
2. MCU ROM sets `MBOX[0,1]_AXI_USER_LOCK` to lock each configured slot (this makes the AXI user registers read-only)
3. MCU ROM sets `SS_CONFIG_DONE_STICKY` and `SS_CONFIG_DONE`
4. MCU ROM verifies that both config done registers are actually set
5. MCU ROM reads back the `MBOX[0,1]_VALID_AXI_USER` register values and compares them against the expected configuration
6. MCU ROM reads back the `MBOX[0,1]_AXI_USER_LOCK` register values and verifies they match the expected lock status
7. If any mismatch is detected in either the AXI user values or lock status, MCU ROM reports a fatal error (`ROM_SOC_MCU_MBOX_AXI_USER_VERIFY_FAILED`)

### Vendor PK Hash Volatile Lock

The MCU ROM supports locking the selected vendor public key hash slot (and all higher order slots) to prevent post-ROM manipulation. The lock registers differ by hardware revision:

*   **Caliptra 2.2**: `MANUF_PK_HASH_VOLATILE_LOCK` bit 0 locks slot 0, and `VENDOR_PK_HASH_VOLATILE_LOCK` bit i locks slot i + 1. Both registers are sticky write-one-to-set: once set, a lock bit stays set until the next subsystem reset.
*   **Caliptra 2.1**: `VENDOR_PK_HASH_VOLATILE_LOCK` holds the 1-based index of the first locked slot. The ROM writes the selected slot index plus one.

On 2.2, a locked slot rejects DAI writes to both its hash and its PQC key type with `AccessError`, without modifying OTP. These locks do not restrict reads or writes outside the locked slot ranges.

**Strapping Override**:
The locking behavior is gated by bit 0 of the MCI generic input wires (`mci_reg_generic_input_wires[1]`).
*   **Production Mode** (Bit 0 is `0`): The ROM automatically applies the volatile lock to the selected key slot index (locking that slot and all higher slots).
*   **Provisioning Mode** (Bit 0 is `1`): The ROM skips applying the lock, allowing potential post-ROM code to provision higher order hash slots.

> **Note:** On 2.1 the lock register remains mutable past ROM, so runtime firmware must be trusted not to overwrite it. On 2.2 the lock registers are write-one-to-set: later software can add locks, but cannot clear them by writing the registers. Provisioning mode skips setting these locks; it does not clear locks that are already set.


### Warm Reset Considerations

On warm reset, `SS_CONFIG_DONE_STICKY` remains set from the cold boot, so sticky registers are already locked and do not need to be reconfigured or verified. However, `SS_CONFIG_DONE` is cleared on warm reset, so:

* MCU ROM must set `SS_CONFIG_DONE` after configuring any non-sticky registers
* MCU ROM must verify that `SS_CONFIG_DONE` is actually set
* Verification of sticky registers (PK hashes, MCU mailbox AXI users) is not required on warm reset since they are already locked