# SPDM Secure Session Retention

Caliptra Subsystem SPDM responders support retaining established secure sessions across MCU hitless firmware updates (`FW_HITLESS_UPD_RESET`). Session state is preserved in a PMP-protected, kernel-only reserved MCU SRAM region (`_sstorage.._estorage`) that is excluded from startup zeroing across MCU hitless resets and isolated from DMA access.

Session retention is split across three layers:

| Component | Layer | Purpose |
| --- | --- | --- |
| [`SpdmStack` / `SessionManager`](#spdmstack--sessionmanager) | Userspace SPDM stack (`spdm-lib/stack`) | Manages session state and `PersistedSession` records, enforces retention policy, and restores retained sessions across hitless updates. |
| [`McuSpdmSessionStore`](#mcuspdmsessionstore) | Userspace SPDM PAL (`spdm-lib/pal`) | Manages the persistent session store header, Responder retention policy, and storing/retrieving session records in reserved MCU SRAM. |
| [`PersistentSramStore`](#persistentsramstore) | Tock kernel capsule (`SPDM_STATE_STORE_DRIVER_NUM`) | Generic persistent SRAM capsule instantiated for the SPDM session storage subregion in MCU SRAM, providing bounds-checked read, write, and clear access. |

![SPDM session retention architecture](images/spdm_session_retention.svg)

## `SpdmStack` / `SessionManager`

`SpdmStack` and `SessionManager` (`spdm-lib/stack`) coordinate session persistence and restoration with the PAL through the synchronous `SpdmPalSessionStore` trait. Session retention is supported on the **DOE** SPDM responder when enabled by the `spdm-session-retention` feature; the MCTP management responder uses the default no-op `SpdmPalSessionStore` implementation and does not retain sessions across hitless updates.

### Responder startup entry points

| Entry point | Component | Purpose |
| --- | --- | --- |
| `init(boot_kind, min_sessions)` | `McuSpdmSessionStore` | Validates that the assigned SRAM subregion can hold at least `min_sessions` records (`232 + 280 * min_sessions` bytes). Clears and initializes the store on cold or warm boot; validates the store header on hitless update and reinitializes to an empty store if the header is missing, corrupt, or has a mismatched `record_capacity`. |
| `restore_retained_sessions()` | `SpdmStack` | Restores retained sessions into `SessionManager` and restores the connection's negotiated handshake state and `VCA` running hash context via `SpdmPalSessionStore`. |

Session retention also requires that the persistent SRAM layout in `_sstorage.._estorage` is valid (verified during measurement boot initialization via `DpeHandleStore` and `SoftPcrStore`):

- When `spdm-session-retention` is enabled and either the persistent storage layout is invalid or `McuSpdmSessionStore::init` fails (for example, insufficient subregion capacity), the DOE responder logs an error, leaves the persistent SRAM untouched, and continues serving volatile (RAM-only) sessions.
- When `spdm-session-retention` is disabled and the persistent storage layout is valid, startup issues `CLEAR(0, 0)` on `SPDM_STATE_STORE_DRIVER_NUM` to scrub any previously retained session keys and store header.

### `SpdmPalSessionStore` trait

`SpdmPalSessionStore` (`spdm-lib/traits`) defines the boundary between `SpdmStack` (`spdm-lib/stack`) and `McuSpdmSessionStore` (`spdm-lib/pal`):

| Trait method | Caller (`SpdmStack`) | Purpose |
| --- | --- | --- |
| `retain_session(session_id)` | `FINISH` and secured message handlers | Evaluates Responder policy at session establishment and before processing requests on a restored session (`RequestResynch` on SPDM 1.3 or `RequestSessionTerminated` on SPDM 1.4+ if rejected). |
| `save_session(session)` | `FINISH` handler | Persists a newly established session record (`TerminationPolicy == 1`) and returns the assigned persistent slot index. |
| `save_vca(vca)` | `FINISH` handler | Persists the connection's running `VCA` transcript hash context. |
| `update_seq_numbers(slot, req_seq, rsp_seq)` | Secured message handler | Updates `request_seq` and `response_seq` in place at `slot`. |
| `remove_session(slot, session_id)` | `END_SESSION`, `DecryptError`, policy termination | Verifies `session_id` at `slot`, zeroizes the session record, and decrements the stored session count. |
| `clear_sessions()` | `GET_VERSION` handler | Zeroizes all retained session records and connection state for the DOE responder. |
| `restore_sessions(out)` | `restore_retained_sessions()` | Reads valid retained session records into `out` during hitless restoration. |
| `restore_vca()` | `restore_retained_sessions()` | Restores the connection's running `VCA` transcript hash context during hitless restoration. |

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
    SpdmTask->>PalStore: init(boot_kind, min_sessions)
    alt BootKind::ColdBoot
        PalStore->>SramStore: CLEAR(0, 0)
        PalStore->>SramStore: WRITE(0, store_header)
    else BootKind::HitlessUpdate
        PalStore->>SramStore: READ(0, store_header)
        PalStore->>PalStore: Validate magic, version, sizes, and capacity (reinit if invalid)
        SpdmTask->>Stack: restore_retained_sessions()
        Stack->>PalStore: restore_sessions()
        loop Each active slot
            PalStore->>SramStore: READ(slot_offset, record)
            alt Record valid and sequence numbers < u64::MAX
                PalStore-->>Stack: PersistedSession
                Stack->>Stack: Insert into SessionManager as Established
            else Record invalid
                PalStore->>SramStore: CLEAR(slot_offset, 280)
            end
        end
        Stack->>PalStore: restore_vca()
        PalStore->>SramStore: READ(32, vca_context)
        PalStore-->>Stack: Restored VCA HashState
        Stack->>Stack: Restore ConnectionState to Phase::AfterAlgorithms
    end
```

On hitless restoration, each valid session is restored in `SessionManager` as `Established` with its negotiated connection parameters, and `ConnectionState` is restored to `Phase::AfterAlgorithms` together with the running `VCA` transcript hash context so existing sessions and new session handshakes continue to operate without repeating connection negotiation. If `VCA` restoration fails when sessions exist, all restored sessions are cleared.

### Session lifecycle and termination

1. **Negotiation (`KEY_EXCHANGE`)**: The responder records `TerminationPolicy` (`session_policy` bit 0) and the negotiated connection parameters in `SessionInfo`.
2. **Establishment (`FINISH`)**: If the Requester negotiated `TerminationPolicy == 1` and the Responder's `retain_session()` policy returns `true`, `SpdmStack` persists the session and connection `VCA` state (`save_session()`, `save_vca()`) and records the assigned persistent slot index in `SessionInfo`. Otherwise, the session remains in volatile RAM only. If persistence fails, any written session slot is rolled back and the session continues in volatile RAM as non-retained.
3. **Secured message processing**: Before dispatching an encrypted request on a restored session, `SpdmStack` checks `retain_session()`. If allowed, the request is processed and `update_seq_numbers()` updates the persisted sequence numbers in place. If the sequence-number update fails, the response is dropped and the session is evicted from both the persistent store and memory so the peer and persistent store cannot diverge.
4. **Termination**: A retained session is removed from `PersistentSramStore` and its CMKs are deleted on:
   - `END_SESSION` for that `session_id`
   - `GET_VERSION` on the DOE transport (clears all DOE sessions)
   - Responder policy rejection after HFU (`retain_session() == false`), after sending encrypted `RequestResynch` (`0x43`, SPDM 1.3) or `RequestSessionTerminated` (`0x46`, SPDM 1.4+)
   - AEAD decryption failure or sequence number exhaustion
   - Cold reset or non-hitless warm reset

## `McuSpdmSessionStore`

`McuSpdmSessionStore` (`spdm-lib/pal`) implements the persistent session store over [`PersistentSramStore`](#persistentsramstore), managing the store header, connection negotiation parameters, `VCA` running hash context, and per-session records in reserved MCU SRAM.

### Storage and record format

The SPDM session subregion begins with a 232-byte store header (`16 B` store metadata + `16 B` connection negotiation parameters + `200 B` `VCA` SHA-384 context) followed by `record_capacity` 280-byte session record slots (`records[0..record_capacity]`). Retaining `N` concurrent sessions requires `232 + 280 * N` bytes (for example, `512 B` for 1 session, `792 B` for 2 sessions); `McuSpdmSessionStore` derives `record_capacity = (subregion_len - 232) / 280` from the assigned subregion size. All multi-byte integers use little-endian byte order:

```text
offset   0 : magic                     u32 LE     // 0x5350_5353 ("SPSS")
offset   4 : version                   u8         // 1
offset   5 : flags                     u8         // bit 0: conn valid, bit 1: VCA valid
offset   6 : header_size               u16 LE     // 232 bytes
offset   8 : record_size               u16 LE     // 280 bytes
offset  10 : record_capacity           u16 LE     // (subregion_len - 232) / 280
offset  12 : session_count             u16 LE     // Active records across all slots
offset  14 : reserved                  u16 LE     // 0
offset  16 : peer_data_transfer_size   u32 LE     // Negotiated peer DataTransferSize
offset  20 : peer_max_spdm_msg_size    u32 LE     // Negotiated peer MaxSPDMmsgSize
offset  24 : peer_cap_flags            u32 LE     // Negotiated peer capability flags
offset  28 : conn_version              u8         // Negotiated SPDM version
offset  29 : asym_algo                 u8         // Negotiated asymmetric signing algorithm
offset  30 : other_param_sel           u8         // Negotiated OtherParamsSelection bitmap
offset  31 : key_ex_algo               u8         // Negotiated key exchange algorithm
offset  32 : vca_context               [u8; 200]  // Running SHA-384 context for VCA transcript
offset 232 : records[0..record_capacity]          // 280 bytes each
```

Each 280-byte session record slot:

```text
offset   0 : request_seq              u64 LE    // Next expected request sequence number
offset   8 : response_seq             u64 LE    // Next outbound response sequence number
offset  16 : session_id               u32 LE    // (rsp_session_id << 16) | req_session_id
offset  20 : flags                    u8        // bit 0: valid
offset  21 : reserved                 [u8; 3]   // 0
offset  24 : request_data_secret      [u8; 128] // Caliptra CMK handle for request traffic secret
offset 152 : response_data_secret     [u8; 128] // Caliptra CMK handle for response traffic secret
```

### Cryptographic continuity

`request_data_secret` and `response_data_secret` are 128-byte Caliptra Cryptographic Mailbox Keys (`Cmk`). Caliptra Core wraps CMKs with an AES-GCM key (`cbk`) held in DCCM `PersistentData`, which is preserved across hitless updates (`FW_HITLESS_UPD_RESET`) and regenerated on cold resets; any corrupted or stale CMK from a prior cold-boot epoch is rejected by Caliptra Core during cryptographic mailbox operations, and non-hitless MCU boots scrub the session store in SRAM.

## `PersistentSramStore`

The `PersistentSramStore` capsule is a generic kernel `SyscallDriver` that mediates access to a fixed-size byte slice in `_sstorage.._estorage`. It does not interpret the stored bytes; record layout and cryptographic validation belong to userspace. During board initialization, the platform constructs a `PersistentSramStore` instance for the SPDM session subregion under `SPDM_STATE_STORE_DRIVER_NUM`.

For the overall `_sstorage.._estorage` layout, PMP and DMA isolation, `storage_size` configuration, and adding `PersistentSramStore` slices for other modules, see [MCU SRAM Partitioning in the Integrator's Guide](./integrator-guide.md#mcu-sram-partitioning).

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
