# MCU ROM Patching

On Caliptra 2.2 (`latest`), MCU ROM can redirect selected ROM functions to
replacement code in the dedicated MCI ROM Patch SRAM. The emulator and FPGA
ROMs currently read the source blob from the last 5 KiB of external staging
SRAM as a stand-in for OTP. Reading the blob from OTP is not implemented yet.

The linker reserves 4,024 bytes (`0xFB8`) for patch code and constants, leaving
72 bytes of metadata in the physical 4 KiB patch SRAM. An eight-redirect image
filling SRAM needs a 4,112-byte source blob, which fits the 5 KiB reservation.

The hardware activation indicator is
[`HW_FLOW_STATUS.mcu_rom_patch_active`](https://chipsalliance.github.io/caliptra-ss/main/regs/?p=soc.mci_top.mci_reg.HW_FLOW_STATUS),
bit 4 at MCI register offset `0x34`. The first accepted patch SRAM write sets
it. Only cold reset clears it and the hardware write pointer.

## Boot and redirection sequence

```mermaid
sequenceDiagram
    participant Source as Patch source
    participant ROM as MCU ROM
    participant MCI as MCI patch controller
    participant SRAM as Patch SRAM
    participant PMP as PMP and trap handler
    participant Core as Caliptra Core
    participant FW as MCU runtime

    Note over ROM,MCI: Cold reset clears patch validity and write pointer
    ROM->>MCI: Read patch-active flag

    alt Patch already active
        ROM->>SRAM: Probe retained image
        Note over ROM,Source: Do not reload from source
    else No active patch
        ROM->>Source: Read blob from staging SRAM
        Note over Source: OTP source is not implemented yet
        alt No patch present
            Note over ROM,SRAM: Leave patch SRAM untouched
        else Patch present
            ROM->>ROM: Validate entire blob
            alt Invalid blob
                ROM->>MCI: Report fatal error
                Note over ROM: Halt
            else Valid blob
                loop Sequential 32-bit writes from offset zero
                    ROM->>SRAM: Write metadata and replacement code
                end
                Note over MCI,Core: First write activates patch mode
                Note over MCI,Core: Zeroize delivered UDS and FE
                Note over MCI,Core: Block UDS and FE provisioning
                ROM->>SRAM: Probe loaded image
            end
        end
    end

    opt Valid patch active
        ROM->>PMP: Arm locked no-execute entries
        ROM->>PMP: Install redirect handler
    end

    ROM->>ROM: Enter normal ROM flow

    opt Patched function called
        ROM->>PMP: Instruction access fault
        PMP->>SRAM: Find replacement address in redirect table
        PMP->>SRAM: Redirect execution
        SRAM-->>ROM: Return to caller
    end

    Note over PMP: Other exceptions use normal exception handling
    ROM->>MCI: Set CPTRA_BOOT_GO
    MCI->>Core: Release reset
    Note over MCI,SRAM: Patch loading window closes
    Core->>Core: Authenticate and load MCU firmware

    Note over ROM: Firmware-boot ROM pass
    opt Patch active
        ROM->>SRAM: Probe retained patch
        ROM->>PMP: Arm redirects
    end
    ROM->>FW: Jump to runtime
    FW->>PMP: Preserve reserved locked entries

    Note over ROM,FW: Later warm reset
    FW->>ROM: Return to ROM startup
    ROM->>MCI: Read retained patch-active flag
    opt Patch active
        ROM->>SRAM: Probe retained image without reloading
        ROM->>PMP: Arm redirects
    end
    ROM->>ROM: Continue warm-boot flow

    Note over ROM,SRAM: Probe failure reports a fatal error and halts
    Note over MCI,SRAM: Only cold reset clears patch validity
```

Fatal paths terminate execution and do not continue to normal ROM boot.
Startup validation, probing, and trap setup run from non-patchable ROM.
The ROM temporarily installs its non-patchable fault handler as the NMI vector
while accessing patch SRAM and restores the previous vector before normal
ROM entry. PMP entries 56 through 63 are reserved for ROM redirects.

## Hardware restrictions

The [subsystem integration specification](https://github.com/chipsalliance/caliptra-ss/blob/main/docs/CaliptraSSIntegrationSpecification.md#mcu-rom-patch-sram)
defines these restrictions:

- Loading is allowed only in valid TEST_LOCKED, TEST_UNLOCKED, or DEV lifecycle
  states and before Caliptra Core first leaves reset in the power cycle.
- Only MCU load/store accesses may write the patch, using sequential 32-bit
  writes from SRAM offset zero. ROM must load before `CPTRA_BOOT_GO`.
- MCU reads and instruction fetches are permitted only below the write pointer
  and while the lifecycle condition holds. Warm reset retains the loaded patch.
- Active patching zeroizes UDS and Field Entropy delivered to Caliptra Core and
  blocks their fuse provisioning.
- If no patch is loaded, the SRAM can be released as data-only memory once MCU
  runtime is running. Loaded patch SRAM is never released.

Persistent blob storage is an integrator choice. The specification gives the
vendor non-secret fuse partition as an example, not a required source.
