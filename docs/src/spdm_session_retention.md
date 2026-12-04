# SPDM Secure Session Retention

Caliptra Subsystem SPDM responders support retaining established secure sessions across hitless firmware updates (`FW_HITLESS_UPD_RESET`). Session state is preserved in a PMP-protected, kernel-only reserved SRAM region (`_sstorage.._estorage`) that is excluded from startup zeroing on hitless resets and isolated from DMA access.

The implementation separates byte-level SRAM isolation from SPDM protocol state management:

| Component | Layer | Purpose |
| --- | --- | --- |
| `PersistentSramStore` | Tock kernel capsule (`0x8000_0022`) | Provides bounds-checked byte-range read, write, and clear access to an assigned reserved SRAM subregion. |
| `McuSpdmSessionStore` | Userspace PAL (`spdm-lib/pal`) | Manages the DOE session store header, Responder retention policy (`retain_session`), and fixed-size session records in reserved SRAM. |
| `SpdmStack` / `SessionManager` | Userspace SPDM stack (`spdm-lib/stack`) | Enforces session retention policy (`TerminationPolicy` and `retain_session`), persists eligible established sessions, and restores retained sessions on hitless update. |

## Reserved SRAM layout

The platform partitions the reserved `_sstorage.._estorage` region into non-overlapping subregions for attestation and SPDM session storage:

```text
_sstorage
+-------------------------------------------------------+
| DPE Handle Storage Subregion                          |
+-------------------------------------------------------+
| Software PCR Storage Subregion                        |
+-------------------------------------------------------+
| Persistent SRAM Storage Subregion (SPDM Sessions)     |
|   - Session store header                              |
|   - Session records[capacity]                         |
+-------------------------------------------------------+
_estorage
```

The full `_sstorage.._estorage` reservation lies outside kernel/app RAM, startup zeroing, and the DMA-accessible SRAM aperture. Cold-boot and non-hitless warm-boot clearing are performed explicitly during runtime initialization through capsule syscalls.

Store capacity is derived from the size of the assigned SRAM subregion (`(subregion_len - header_size) / record_size`). See [MCU SRAM Partitioning in the Integrator's Guide](./integrator-guide.md#mcu-sram-partitioning) for configuring `storage_size`.

## Board initialization

During board initialization, the platform constructs each storage capsule with only its assigned SRAM subregion and registers the capsules in the platform `SyscallDriver` lookup:

* DPE Handle Storage: `0x8000_0020`
* Software PCR Storage: `0x8000_0021`
* Persistent SRAM Storage (SPDM): `0x8000_0022`

## Persistent SRAM Storage capsule

The `PersistentSramStore` capsule is a generic kernel `SyscallDriver` that mediates access to a fixed-size byte slice in `_sstorage.._estorage`. It does not interpret the stored bytes; record layout and cryptographic validation belong to userspace. Each consumer subsystem is wired in `board.rs` with its own `PersistentSramStore` instance, disjoint SRAM slice, and `driver_num` (`SPDM_STATE_STORE_DRIVER_NUM = 0x8000_0022` for SPDM), isolating offsets `0..slice.len()` per consumer.

### Userspace syscall API

```Rust
pub struct PersistentSramStore<S: Syscalls = DefaultSyscalls> {
    _syscalls: core::marker::PhantomData<S>,
    driver_num: u32,
}

impl<S: Syscalls> PersistentSramStore<S> {
    pub const fn new(driver_num: u32) -> Self;
    pub fn size(&self) -> Result<usize, ErrorCode>;
    pub fn read(&self, offset: usize, buf: &mut [u8]) -> Result<(), ErrorCode>;
    pub fn write(&self, offset: usize, buf: &[u8]) -> Result<(), ErrorCode>;
    pub fn clear(&self, offset: usize, len: usize) -> Result<(), ErrorCode>;
}
```

### Syscalls provided

The `PersistentSramStore` capsule implements the `SyscallDriver` trait.

1. Read-Write Allow
    - Allow number: 0
        - Description: Output buffer used by `READ`.
        - Argument: Mutable userspace buffer of at least `len` bytes.

2. Read-Only Allow
    - Allow number: 0
        - Description: Input buffer used by `WRITE`.
        - Argument: Userspace buffer of at least `len` bytes.

3. Subscribe
    - Not used. `PersistentSramStore` operations are synchronous.

4. Command
    - Command number 0:
        - Description: `SIZE`
        - Argument 1: Reserved, must be zero.
        - Argument 2: Reserved, must be zero.
        - Output: Returns the byte length of the assigned SRAM slice via `CommandReturn::success_u32`.
    - Command number 1:
        - Description: `READ`
        - Argument 1: `offset`
        - Argument 2: `len`
        - Output: Copies `slice[offset..offset + len]` into the Read-Write Allow buffer.
    - Command number 2:
        - Description: `WRITE`
        - Argument 1: `offset`
        - Argument 2: `len`
        - Input: Copies `len` bytes from the Read-Only Allow buffer into `slice[offset..offset + len]`.
    - Command number 3:
        - Description: `CLEAR`
        - Argument 1: `offset`
        - Argument 2: `len` (`0` clears from `offset` to the end of the slice)
        - Behavior: Zeroizes the requested byte range in place.

### Error behavior

The capsule returns:

| Condition | Error |
| --- | --- |
| Unsupported command | `NOSUPPORT` |
| Invalid allow-buffer lookup or non-zero reserved argument | `INVAL` |
| Process/grant or buffer-access failure | `FAIL` |
| Allow buffer smaller than `len`, or `offset + len` exceeds slice bounds | `SIZE` |

## SPDM Session Store

The SPDM PAL (`spdm-lib/pal`) and SPDM stack (`spdm-lib/stack`) coordinate session persistence and restoration through the synchronous `SpdmPalSessionStore` trait. Session retention is supported on the **DOE** SPDM responder when enabled by the `spdm-session-retention` feature; the MCTP management responder uses the default no-op `SpdmPalSessionStore` implementation and does not retain sessions across hitless updates.

### API entry points

| Consumer | Interface | Purpose |
| --- | --- | --- |
| **DOE SPDM responder startup** | `init(store, boot_kind, retain_session)` | Clears and initializes the session store on cold or warm boot; validates the store header on hitless update and configures the Responder's `retain_session` policy. |
| **DOE SPDM stack startup** | `restore_retained_sessions()` | Reads and restores retained sessions into `SessionManager`. |
| **`FINISH` handler** | `retain_session()`, `save_session()` | Writes a newly established session record when the Requester sets `TerminationPolicy == 1` and Responder policy (`retain_session()`) is enabled. |
| **Secured message handler** | `retain_session()` | Evaluates Responder policy for a restored session (`restored_from_hfu`); returns `RequestResynch` (`0x43`, SPDM 1.3) or `RequestSessionTerminated` (`0x46`, SPDM 1.4+) if rejected. |
| **Secured message handler** | `update_seq_numbers()` | Updates `request_seq` and `response_seq` in place for a retained session. |
| **Session termination (`END_SESSION`, `DecryptError`, policy termination)** | `remove_session()` | Zeroizes the session record slot and decrements the stored session count. |
| **Connection reset (`GET_VERSION`)** | `clear_sessions()` | Zeroizes all retained session records for the DOE responder. |

### Storage and record format

The SPDM session subregion begins with a 16-byte store header followed by `record_capacity` 296-byte session record slots (`records[0..record_capacity]`). A single session requires 312 bytes (`16 + 296 = 312`). All multi-byte integers use little-endian byte order:

```text
offset  0 : magic            u32 LE   // 0x5350_5353 ("SPSS")
offset  4 : version          u8       // 1
offset  5 : flags            u8       // Reserved (0)
offset  6 : header_size      u16 LE   // 16 bytes
offset  8 : record_size      u16 LE   // 296 bytes
offset 10 : record_capacity  u16 LE   // (subregion_len - 16) / 296
offset 12 : session_count    u16 LE   // Active records across all slots
offset 14 : reserved         u16 LE   // 0
offset 16 : records[0..record_capacity] // 296 bytes each
```

Each 296-byte record slot is naturally 8-byte aligned (`#[repr(C)]` with zero implicit padding):

```text
offset   0 : request_seq              u64 LE    // Next expected request sequence number
offset   8 : response_seq             u64 LE    // Next outbound response sequence number
offset  16 : session_id               u32 LE    // (rsp_session_id << 16) | req_session_id
offset  20 : peer_data_transfer_size  u32 LE    // Negotiated peer DataTransferSize
offset  24 : peer_max_spdm_msg_size   u32 LE    // Negotiated peer MaxSPDMmsgSize
offset  28 : peer_cap_flags           u32 LE    // Negotiated peer capability flags
offset  32 : version                  u8        // Negotiated SPDM version
offset  33 : asym_algo                u8        // Negotiated asymmetric signing algorithm
offset  34 : flags                    u8        // bit 0: valid
offset  35 : other_param_sel          u8        // Negotiated OtherParamsSelection bitmap
offset  36 : reserved                 [u8; 4]   // 0
offset  40 : request_data_secret      [u8; 128] // Caliptra CMK handle for request traffic secret
offset 168 : response_data_secret     [u8; 128] // Caliptra CMK handle for response traffic secret
```

### Cryptographic continuity and SRAM isolation

`request_data_secret` and `response_data_secret` are 128-byte Caliptra Cryptographic Mailbox Keys (`Cmk`, usage `CmKeyUsage::Hmac`). Caliptra Core wraps CMKs with an AES-GCM key (`cbk`) held in DCCM `PersistentData`, which is preserved across hitless updates (`FW_HITLESS_UPD_RESET`) and regenerated on cold or warm resets. Any corrupted or stale CMK from a prior boot epoch is rejected by Caliptra Core during `CMB_HKDF_EXPAND` / `CMB_AES_GCM_ENCRYPT` / `CMB_AES_GCM_DECRYPT`.

The `_sstorage.._estorage` region is isolated in hardware and software via:
- Kernel-only PMP permissions (inaccessible to userspace except through `PersistentSramStore` syscalls).
- Exclusion from the DMA-accessible SRAM aperture.
- Explicit zeroization on cold and non-hitless warm resets.

### Boot initialization and hitless restoration

```mermaid
sequenceDiagram
    participant SpdmTask as "DOE SPDM responder task"
    participant Stack as "SpdmStack"
    participant PalStore as "McuSpdmSessionStore"
    box rgb(239, 248, 255) Tock syscall capsules
        participant Mci as "MCI"
        participant SramStore as "PersistentSramStore"
    end

    SpdmTask->>Mci: Read RESET_REASON
    Mci-->>SpdmTask: reset_reason
    SpdmTask->>SpdmTask: Classify BootKind::ColdBoot or BootKind::HitlessUpdate
    SpdmTask->>PalStore: init(store, boot_kind, retain_session)
    alt BootKind::ColdBoot
        PalStore->>SramStore: CLEAR(0, 0)
        PalStore->>SramStore: WRITE(0, store_header)
    else BootKind::HitlessUpdate
        PalStore->>SramStore: READ(0, store_header)
        PalStore->>PalStore: Validate magic, version, sizes, and capacity
        SpdmTask->>Stack: restore_retained_sessions()
        Stack->>PalStore: restore_sessions()
        loop Each active slot
            PalStore->>SramStore: READ(slot_offset, record)
            alt Record valid and sequence numbers < u64::MAX
                PalStore-->>Stack: PersistedSession
                Stack->>Stack: Insert into SessionManager as Established
            else Record invalid
                PalStore->>SramStore: CLEAR(slot_offset, 296)
            end
        end
    end
```

On hitless restoration, each valid session is inserted into `SessionManager` in `SessionState::Established` with its negotiated connection parameters (`version`, `asym_algo`, `other_param_sel`, `peer_data_transfer_size`, `peer_max_spdm_msg_size`, and `peer_cap_flags`). Inner SPDM handlers invoked inside a secured session evaluate these parameters from the active `SessionInfo`, while the plaintext `ConnectionState` starts in `Phase::Start`.

The plaintext connection's running `VCA` transcript hash context is not persisted in SRAM across hitless updates. In-session commands that do not sign over `VCA` (`VENDOR_DEFINED_REQUEST`, unsigned `GET_MEASUREMENTS`, `GET_DIGESTS`, `GET_CERTIFICATE`, `CHUNK_SEND`, `CHUNK_GET`, `END_SESSION`) continue to operate normally on a restored session, whereas a signed `GET_MEASUREMENTS` request (`L1`/`L2`) returns an encrypted `ERROR(Unspecified)` response without terminating the session.

### Session lifecycle and termination

1. **Negotiation (`KEY_EXCHANGE`)**: The responder records `TerminationPolicy` (`session_policy` bit 0) and the negotiated connection parameters in `SessionInfo`.
2. **Establishment (`FINISH`)**: Upon verifying `FINISH` and deriving the data secrets, handshake secrets are deleted. If the Requester negotiated `TerminationPolicy == 1` and the Responder's configured `retain_session(session_id)` policy returns `true`, `SpdmStack` persists the session via `save_session()`. Sessions with `TerminationPolicy == 0` or `retain_session(session_id) == false` remain in volatile RAM only and are not written to `PersistentSramStore`. If `save_session()` fails, `termination_policy` is cleared on the in-memory session so it continues operating as a non-retained session.
3. **Secured message processing**: Before dispatching an encrypted request on a session restored across HFU (`restored_from_hfu == true`), `SpdmStack` queries `retain_session(session_id)`. If Responder policy allows retention, the request is processed and `SpdmStack` updates the persisted sequence numbers (16-byte write at offset 0 of the slot) via `update_seq_numbers()`. If `update_seq_numbers()` fails, the outbound response is dropped and the session is evicted from `PersistentSramStore` and destroyed in memory so the peer and persistent store cannot diverge.
4. **Termination**: A retained session is removed from `PersistentSramStore` and its CMKs are deleted (`CMB_DELETE`) on:
   - `END_SESSION` for that `session_id`
   - `GET_VERSION` on the DOE transport (clears all DOE sessions)
   - Responder policy rejection after HFU via `retain_session() == false` (responds with encrypted `ERROR(RequestResynch = 0x43)` on SPDM 1.3 or `ERROR(RequestSessionTerminated = 0x46)` on SPDM 1.4+ before destroying the session)
   - AEAD decryption failure (`DecryptError`) or sequence number exhaustion (`u64::MAX`)
   - Cold reset or non-hitless warm reset
