// Licensed under the Apache-2.0 license

#[cfg(feature = "ocp-lock")]
use crate::ocp_lock::{HekState, OcpLockState};
use crate::println;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

/// Magic number for the handoff table ("MCUH" in little-endian).
pub const FHT_MARKER: u32 = 0x4855434D;

/// Major version of the handoff table.
pub const FHT_MAJOR_VERSION: u16 = 1;

/// Minor version of the handoff table.
pub const FHT_MINOR_VERSION: u16 = 4;

/// MCU ROM version for Caliptra 2.1, packed as major (8), minor (8), patch (16) bits.
#[cfg(hw_rev = "2.1")]
pub const MCU_ROM_VERSION: u32 = 0x0201_0001;

/// MCU ROM version for Caliptra 2.2, packed as major (8), minor (8), patch (16) bits.
#[cfg(hw_rev = "latest")]
pub const MCU_ROM_VERSION: u32 = 0x0202_0000;

/// Minor version that introduced the MCU ROM version handoff.
pub const MCU_ROM_VERSION_FHT_MINOR_VERSION: u16 = 4;

/// Minor version that introduced the stable owner key handoff.
pub const STABLE_OWNER_KEY_FHT_MINOR_VERSION: u16 = 1;

/// Minor version that introduced the firmware boot type handoff.
pub const FIRMWARE_BOOT_TYPE_FHT_MINOR_VERSION: u16 = 2;

/// Minor version that introduced the MCU ROM capabilities handoff.
pub const MCU_ROM_CAPABILITIES_FHT_MINOR_VERSION: u16 = 3;

/// Size of an encrypted Caliptra Cryptographic Manager key blob.
pub const STABLE_OWNER_KEY_CMK_SIZE: usize = caliptra_api::mailbox::CMK_SIZE_BYTES;

/// Valid marker for a stable owner key handoff ("SOKV" in little-endian).
pub const STABLE_OWNER_KEY_VALID_MARKER: u32 = 0x564B4F53;

bitflags::bitflags! {
    /// Capabilities implemented by the MCU ROM image.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    pub struct McuRomCapabilities: u32 {
        /// MCU ROM supports streaming boot over I3C.
        const STREAMING_BOOT_I3C = 1 << 0;
        /// MCU ROM supports flash boot.
        const FLASH_BOOT = 1 << 1;
        /// MCU ROM supports network boot.
        const NETWORK_BOOT = 1 << 2;
        /// MCU ROM supports OCP LOCK key management.
        const OCP_LOCK = 1 << 3;
        /// MCU ROM supports Device Ownership Transfer firmware manifests.
        const FW_MANIFEST_DOT = 1 << 4;
        /// MCU ROM supports component SVN manifests.
        const COMPONENT_SVN_MANIFEST = 1 << 5;
        /// MCU ROM derives and hands off a stable owner key.
        const STABLE_OWNER_KEY = 1 << 6;
        /// MCU ROM supports DOT blob authentication during boot.
        const DOT_BOOT = 1 << 7;
        /// MCU ROM has a configured DOT locked-state recovery path.
        const DOT_LOCKED_RECOVERY = 1 << 8;
        /// MCU ROM supports the legacy 2.1 I3C DOT command service.
        const I3C_DOT_RECOVERY = 1 << 9;
        /// MCU ROM forwards software-handled USB images into the I3C AXI-bypass FIFO.
        const AXI_STREAMING_USB_BOOT = 1 << 10;
        /// USB hardware handles OCP recovery and Caliptra consumes its FIFO directly.
        const HW_OCP_USB_BOOT = 1 << 11;
    }
}

/// Source used to boot the MCU firmware.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FirmwareBootType {
    /// The firmware source is unavailable or invalid.
    #[default]
    Unknown = 0,
    /// Firmware was loaded from flash by MCU ROM.
    Flash = 1,
    /// Firmware used I3C streaming boot.
    Streaming = 2,
    /// Firmware was loaded over the network.
    Network = 3,
    /// Firmware was loaded through hardware-assisted USB OCP recovery.
    HwOcpUsb = 4,
    /// MCU ROM forwarded USB images through the I3C AXI-bypass recovery FIFO.
    UsbStreaming = 5,
}

impl TryFrom<u8> for FirmwareBootType {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            value if value == Self::Unknown as u8 => Ok(Self::Unknown),
            value if value == Self::Flash as u8 => Ok(Self::Flash),
            value if value == Self::Streaming as u8 => Ok(Self::Streaming),
            value if value == Self::Network as u8 => Ok(Self::Network),
            value if value == Self::HwOcpUsb as u8 => Ok(Self::HwOcpUsb),
            value if value == Self::UsbStreaming as u8 => Ok(Self::UsbStreaming),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareBootTypeReadError {
    Unsupported,
    Invalid,
}

/// Handoff data produced by ROM.
#[derive(Debug, TryFromBytes, IntoBytes, KnownLayout, Immutable, Clone)]
#[repr(C)]
pub struct RomHandoffTable {
    /// Magic Number marking start of table.
    pub fht_marker: u32,

    /// Major version of FHT.
    pub fht_major_ver: u16,

    /// Minor version of FHT.
    pub fht_minor_ver: u16,

    /// OCP LOCK state from fuse population.
    #[cfg(feature = "ocp-lock")]
    pub ocp_lock: OcpLockState,
    #[cfg(not(feature = "ocp-lock"))]
    pub reserved_hek: [u32; 3], // 12 bytes

    /// Source used to boot the MCU firmware.
    firmware_boot_type: u8,

    /// Reserved for alignment and future byte-sized fields.
    pub reserved: [u8; 3],

    /// Capabilities implemented by this MCU ROM image.
    mcu_rom_capabilities: u32,

    /// Packed MCU ROM version.
    mcu_rom_version: u32,

    /// Padding to reach 64 bytes total.
    pub padding: [u8; 32],
}

impl Default for RomHandoffTable {
    fn default() -> Self {
        Self {
            fht_marker: FHT_MARKER,
            fht_major_ver: FHT_MAJOR_VERSION,
            fht_minor_ver: FHT_MINOR_VERSION,
            #[cfg(feature = "ocp-lock")]
            ocp_lock: OcpLockState::default(),
            #[cfg(not(feature = "ocp-lock"))]
            reserved_hek: [0; 3],
            firmware_boot_type: FirmwareBootType::Unknown as u8,
            reserved: [0; 3],
            mcu_rom_capabilities: McuRomCapabilities::empty().bits(),
            mcu_rom_version: MCU_ROM_VERSION,
            padding: [0; 32],
        }
    }
}

/// Handoff data produced or updated by Runtime.
#[derive(Debug, TryFromBytes, IntoBytes, KnownLayout, Immutable, Clone)]
#[repr(C)]
pub struct RuntimeHandoffTable {
    /// Placeholder for runtime data.
    pub reserved: [u8; 64], // 64 bytes
}

impl Default for RuntimeHandoffTable {
    fn default() -> Self {
        Self { reserved: [0; 64] }
    }
}

/// Stable owner key data produced by ROM for Runtime.
#[derive(TryFromBytes, IntoBytes, KnownLayout, Immutable, Clone)]
#[repr(C)]
pub struct StableOwnerKeyHandoff {
    /// Opaque encrypted CMK returned by Caliptra.
    pub cmk: [u8; STABLE_OWNER_KEY_CMK_SIZE],

    /// Written after `cmk` to indicate that the complete blob is available.
    pub valid_marker: u32,
}

impl Default for StableOwnerKeyHandoff {
    fn default() -> Self {
        Self {
            cmk: [0; STABLE_OWNER_KEY_CMK_SIZE],
            valid_marker: 0,
        }
    }
}

impl core::fmt::Debug for StableOwnerKeyHandoff {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("StableOwnerKeyHandoff")
            .field("cmk", &"<redacted>")
            .field("valid", &self.cmk().is_some())
            .finish()
    }
}

impl StableOwnerKeyHandoff {
    /// Return the encrypted CMK when ROM completed the handoff.
    pub fn cmk(&self) -> Option<&[u8; STABLE_OWNER_KEY_CMK_SIZE]> {
        (self.valid_marker == STABLE_OWNER_KEY_VALID_MARKER).then_some(&self.cmk)
    }
}

/// Top-level handoff structure stored in DCCM.
/// Resident at a well-known location in DCCM.
///
/// SAFETY: This structure MUST NOT exceed the reserved memory region size (1 KB)
/// at the end of DCCM defined in the linker scripts. Exceeding this size will cause
/// memory corruption or linker errors.
///
/// ALIGNMENT: This structure is explicitly 4-byte aligned.
#[derive(Debug, TryFromBytes, IntoBytes, KnownLayout, Immutable, Clone, Default)]
#[repr(C, align(4))]
pub struct HandoffData {
    /// ROM handoff table.
    pub rom: RomHandoffTable,

    /// Runtime handoff table.
    pub runtime: RuntimeHandoffTable,

    /// Stable owner key handoff produced by ROM.
    ///
    /// This field is appended after the original 128-byte layout so the ROM and
    /// Runtime table offsets remain compatible with handoff version 1.0.
    pub rom_stable_owner_key: StableOwnerKeyHandoff,
}

// Keep the original tables fixed so append-only extensions do not move either ABI.
const _: () = assert!(core::mem::size_of::<RomHandoffTable>() == 64);
const _: () = assert!(core::mem::offset_of!(RomHandoffTable, firmware_boot_type) == 20);
const _: () = assert!(core::mem::offset_of!(RomHandoffTable, mcu_rom_capabilities) == 24);
const _: () = assert!(core::mem::offset_of!(RomHandoffTable, mcu_rom_version) == 28);
const _: () = assert!(core::mem::size_of::<RuntimeHandoffTable>() == 64);
const _: () = assert!(core::mem::size_of::<StableOwnerKeyHandoff>() == 132);
const _: () = assert!(core::mem::offset_of!(HandoffData, rom) == 0);
const _: () = assert!(core::mem::offset_of!(HandoffData, runtime) == 64);
const _: () = assert!(core::mem::offset_of!(HandoffData, rom_stable_owner_key) == 128);
const _: () = assert!(core::mem::size_of::<HandoffData>() == 260);

// Enforce that the handoff data structure fits within the reserved 1KB region.
const _: () = assert!(core::mem::size_of::<HandoffData>() <= 1024);

// Enforce 4-byte alignment of the data structure.
const _: () = assert!(core::mem::align_of::<HandoffData>() == 4);

/// Arguments for initializing the handoff table.
#[derive(Debug, Default, Clone)]
pub struct HandoffArgs {
    /// Source used to boot the MCU firmware.
    pub firmware_boot_type: FirmwareBootType,

    /// Capabilities implemented by this MCU ROM image.
    pub mcu_rom_capabilities: McuRomCapabilities,

    /// OCP LOCK state from fuse population.
    #[cfg(feature = "ocp-lock")]
    pub ocp_lock: OcpLockState,
}

impl HandoffData {
    /// Size of the handoff data structure.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub fn mcu_rom_version(&self) -> Option<u32> {
        (self.rom.fht_minor_ver >= MCU_ROM_VERSION_FHT_MINOR_VERSION)
            .then_some(self.rom.mcu_rom_version)
    }

    /// Return the source used to boot the MCU firmware.
    pub fn firmware_boot_type(&self) -> Option<FirmwareBootType> {
        self.read_firmware_boot_type().ok()
    }

    /// Read the MCU firmware boot source with version and encoding validation.
    pub fn read_firmware_boot_type(&self) -> Result<FirmwareBootType, FirmwareBootTypeReadError> {
        if self.rom.fht_minor_ver < FIRMWARE_BOOT_TYPE_FHT_MINOR_VERSION {
            return Err(FirmwareBootTypeReadError::Unsupported);
        }
        FirmwareBootType::try_from(self.rom.firmware_boot_type)
            .map_err(|()| FirmwareBootTypeReadError::Invalid)
    }

    /// Return the capabilities implemented by this MCU ROM image.
    pub fn mcu_rom_capabilities(&self) -> Option<McuRomCapabilities> {
        if self.rom.fht_minor_ver < MCU_ROM_CAPABILITIES_FHT_MINOR_VERSION {
            return None;
        }
        Some(McuRomCapabilities::from_bits_truncate(
            self.rom.mcu_rom_capabilities,
        ))
    }

    /// Return the handoff table when its marker and major version are valid.
    pub fn get() -> Option<&'static Self> {
        // SAFETY: Runtime treats ROM-owned handoff data as read-only.
        let handoff = unsafe { &*core::ptr::addr_of!(HANDOFF) };
        // ROM writes this static in another image; volatile prevents LTO from
        // folding these reads to the zero initializer.
        if unsafe { core::ptr::read_volatile(&handoff.rom.fht_marker) } != FHT_MARKER
            || unsafe { core::ptr::read_volatile(&handoff.rom.fht_major_ver) } != FHT_MAJOR_VERSION
        {
            return None;
        }
        Some(handoff)
    }

    /// Return the stable owner CMK when this handoff version supports it.
    pub fn stable_owner_key(&self) -> Option<&[u8; STABLE_OWNER_KEY_CMK_SIZE]> {
        if self.rom.fht_minor_ver < STABLE_OWNER_KEY_FHT_MINOR_VERSION {
            return None;
        }
        self.rom_stable_owner_key.cmk()
    }

    /// Persist handoff data structure from the given arguments.
    pub fn write(_args: HandoffArgs) {
        println!(
            "[mcu-rom] Writing handoff table (size {}) to DCCM at {:p}",
            HandoffData::SIZE as u32,
            &raw const HANDOFF
        );

        // SAFETY: Linker must allocate the HANDOFF struct. This is currently the only code writing
        // to the reserved memory section. Should that invariant change there is risk of data
        // corruption / write contention.
        unsafe {
            HANDOFF = Self {
                rom: RomHandoffTable {
                    firmware_boot_type: _args.firmware_boot_type as u8,
                    mcu_rom_capabilities: _args.mcu_rom_capabilities.bits(),
                    #[cfg(feature = "ocp-lock")]
                    ocp_lock: _args.ocp_lock,
                    #[cfg(not(feature = "ocp-lock"))]
                    reserved_hek: [0; 3],
                    ..Default::default()
                },
                runtime: RuntimeHandoffTable::default(),
                rom_stable_owner_key: StableOwnerKeyHandoff::default(),
            }
        }
    }

    /// Record the source selected to boot the MCU firmware.
    pub fn write_firmware_boot_type(firmware_boot_type: FirmwareBootType) {
        // Safety: ROM owns the handoff table while constructing data for Runtime.
        unsafe {
            let handoff = &raw mut HANDOFF;
            (*handoff).rom.firmware_boot_type = firmware_boot_type as u8;
        }
    }

    /// Persist an encrypted stable owner CMK for Runtime.
    pub fn write_stable_owner_key(cmk: &[u8; STABLE_OWNER_KEY_CMK_SIZE]) {
        // Safety: ROM owns the handoff table while constructing data for Runtime.
        // Invalidate first and publish the marker only after the full CMK is present.
        unsafe {
            let handoff = &raw mut HANDOFF;
            (*handoff).rom_stable_owner_key.valid_marker = 0;
            (*handoff).rom_stable_owner_key.cmk = *cmk;
            (*handoff).rom_stable_owner_key.valid_marker = STABLE_OWNER_KEY_VALID_MARKER;
        }
    }
}

/// Handoff data resident in the .handoff section of DCCM.
/// This section is shared between ROM and Runtime.
#[link_section = ".handoff"]
pub static mut HANDOFF: HandoffData = HandoffData {
    rom: RomHandoffTable {
        fht_marker: 0,
        fht_major_ver: 0,
        fht_minor_ver: 0,
        #[cfg(feature = "ocp-lock")]
        ocp_lock: OcpLockState {
            hek_state: HekState {
                active_state: crate::ocp_lock::HekSeedState::Unused,
                reserved: 0,
                active_slot: 0,
                total_slots: 0,
            },
        },
        #[cfg(not(feature = "ocp-lock"))]
        reserved_hek: [0; 3],
        firmware_boot_type: FirmwareBootType::Unknown as u8,
        reserved: [0; 3],
        mcu_rom_capabilities: McuRomCapabilities::empty().bits(),
        mcu_rom_version: 0,
        padding: [0; 32],
    },
    runtime: RuntimeHandoffTable { reserved: [0; 64] },
    rom_stable_owner_key: StableOwnerKeyHandoff {
        cmk: [0; STABLE_OWNER_KEY_CMK_SIZE],
        valid_marker: 0,
    },
};

/// Return the firmware boot type from a valid handoff table.
pub fn get_firmware_boot_type() -> Result<FirmwareBootType, FirmwareBootTypeReadError> {
    HandoffData::get()
        .ok_or(FirmwareBootTypeReadError::Unsupported)?
        .read_firmware_boot_type()
}

/// Return MCU ROM capabilities from a valid handoff table that supports them.
pub fn get_mcu_rom_capabilities() -> Option<McuRomCapabilities> {
    HandoffData::get()?.mcu_rom_capabilities()
}

/// Return OCP LOCK state when the handoff marker and major version are valid.
/// Available to kernel capsules without requiring unsafe blocks.
#[cfg(feature = "ocp-lock")]
#[allow(clippy::result_unit_err)]
pub fn get_ocp_lock_state() -> Result<&'static OcpLockState, ()> {
    let handoff = HandoffData::get().ok_or(())?;
    Ok(&handoff.rom.ocp_lock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    #[cfg(feature = "ocp-lock")]
    fn ocp_lock_state_requires_valid_handoff_header() {
        // This is the only unit test accessing HANDOFF; the others use local tables.
        let saved = unsafe { core::ptr::read(core::ptr::addr_of!(HANDOFF)) };
        for (marker, major, minor, valid) in [
            (0, 0, 0, false),
            (0, FHT_MAJOR_VERSION, FHT_MINOR_VERSION, false),
            (FHT_MARKER ^ 1, FHT_MAJOR_VERSION, FHT_MINOR_VERSION, false),
            (FHT_MARKER, FHT_MAJOR_VERSION - 1, FHT_MINOR_VERSION, false),
            (FHT_MARKER, FHT_MAJOR_VERSION + 1, FHT_MINOR_VERSION, false),
            (FHT_MARKER, FHT_MAJOR_VERSION, 0, true),
            (FHT_MARKER, FHT_MAJOR_VERSION, FHT_MINOR_VERSION, true),
            (FHT_MARKER, FHT_MAJOR_VERSION, u16::MAX, true),
        ] {
            let mut handoff = HandoffData::default();
            handoff.rom.fht_marker = marker;
            handoff.rom.fht_major_ver = major;
            handoff.rom.fht_minor_ver = minor;
            handoff.rom.ocp_lock.hek_state.active_slot = 2;
            handoff.rom.ocp_lock.hek_state.total_slots = 8;
            handoff.rom.ocp_lock.hek_state.active_state = crate::ocp_lock::HekSeedState::Programmed;
            unsafe { core::ptr::write(core::ptr::addr_of_mut!(HANDOFF), handoff) };

            let result = get_ocp_lock_state();
            assert_eq!(result.is_ok(), valid, "header {marker:#x}, {major}.{minor}");
            if let Ok(state) = result {
                assert_eq!(state.hek_state.active_slot, 2);
                assert_eq!(state.hek_state.total_slots, 8);
                assert_eq!(
                    state.hek_state.active_state,
                    crate::ocp_lock::HekSeedState::Programmed
                );
            }
        }
        unsafe { core::ptr::write(core::ptr::addr_of_mut!(HANDOFF), saved) };
    }

    #[test]
    fn handoff_layout_is_append_only() {
        assert_eq!(size_of::<RomHandoffTable>(), 64);
        assert_eq!(offset_of!(RomHandoffTable, firmware_boot_type), 20);
        assert_eq!(offset_of!(RomHandoffTable, mcu_rom_capabilities), 24);
        assert_eq!(offset_of!(RomHandoffTable, mcu_rom_version), 28);
        assert_eq!(size_of::<RuntimeHandoffTable>(), 64);
        assert_eq!(size_of::<StableOwnerKeyHandoff>(), 132);
        assert_eq!(offset_of!(HandoffData, rom), 0);
        assert_eq!(offset_of!(HandoffData, runtime), 64);
        assert_eq!(offset_of!(HandoffData, rom_stable_owner_key), 128);
        assert_eq!(size_of::<HandoffData>(), 260);
    }

    #[test]
    fn rom_version_requires_supported_handoff() {
        let mut handoff = HandoffData::default();
        #[cfg(hw_rev = "2.1")]
        assert_eq!(handoff.mcu_rom_version(), Some(0x0201_0001));
        #[cfg(hw_rev = "latest")]
        assert_eq!(handoff.mcu_rom_version(), Some(0x0202_0000));
        handoff.rom.fht_minor_ver = MCU_ROM_VERSION_FHT_MINOR_VERSION - 1;
        assert_eq!(handoff.mcu_rom_version(), None);
        handoff.rom.mcu_rom_version = u32::MAX;
        assert_eq!(handoff.mcu_rom_version(), None);
    }

    #[test]
    fn stable_owner_key_requires_valid_marker() {
        let mut handoff = HandoffData::default();
        assert!(handoff.stable_owner_key().is_none());

        handoff.rom_stable_owner_key.cmk = [0x5a; STABLE_OWNER_KEY_CMK_SIZE];
        assert!(handoff.stable_owner_key().is_none());

        handoff.rom_stable_owner_key.valid_marker = STABLE_OWNER_KEY_VALID_MARKER;
        assert_eq!(
            handoff.stable_owner_key(),
            Some(&[0x5a; STABLE_OWNER_KEY_CMK_SIZE])
        );

        handoff.rom.fht_minor_ver = STABLE_OWNER_KEY_FHT_MINOR_VERSION - 1;
        assert!(handoff.stable_owner_key().is_none());
    }

    #[test]
    fn firmware_boot_type_requires_supported_version_and_value() {
        let mut handoff = HandoffData::default();
        handoff.rom.firmware_boot_type = FirmwareBootType::Flash as u8;
        assert_eq!(handoff.firmware_boot_type(), Some(FirmwareBootType::Flash));

        handoff.rom.firmware_boot_type = FirmwareBootType::Streaming as u8;
        assert_eq!(
            handoff.firmware_boot_type(),
            Some(FirmwareBootType::Streaming)
        );

        handoff.rom.firmware_boot_type = FirmwareBootType::Network as u8;
        assert_eq!(
            handoff.firmware_boot_type(),
            Some(FirmwareBootType::Network)
        );

        handoff.rom.firmware_boot_type = 4;
        assert_eq!(
            handoff.firmware_boot_type(),
            Some(FirmwareBootType::HwOcpUsb)
        );

        handoff.rom.firmware_boot_type = 5;
        assert_eq!(
            handoff.firmware_boot_type(),
            Some(FirmwareBootType::UsbStreaming)
        );

        handoff.rom.firmware_boot_type = 6;
        assert_eq!(
            handoff.read_firmware_boot_type(),
            Err(FirmwareBootTypeReadError::Invalid)
        );

        handoff.rom.firmware_boot_type = u8::MAX;
        assert_eq!(handoff.firmware_boot_type(), None);
        assert_eq!(
            handoff.read_firmware_boot_type(),
            Err(FirmwareBootTypeReadError::Invalid)
        );

        handoff.rom.fht_minor_ver = FIRMWARE_BOOT_TYPE_FHT_MINOR_VERSION - 1;
        handoff.rom.firmware_boot_type = FirmwareBootType::Flash as u8;
        assert_eq!(handoff.firmware_boot_type(), None);
        assert_eq!(
            handoff.read_firmware_boot_type(),
            Err(FirmwareBootTypeReadError::Unsupported)
        );
    }

    #[test]
    fn mcu_rom_capabilities_require_supported_version() {
        let mut handoff = HandoffData::default();
        handoff.rom.mcu_rom_capabilities =
            (McuRomCapabilities::STREAMING_BOOT_I3C | McuRomCapabilities::FLASH_BOOT).bits();
        assert_eq!(
            handoff.mcu_rom_capabilities(),
            Some(McuRomCapabilities::STREAMING_BOOT_I3C | McuRomCapabilities::FLASH_BOOT)
        );

        handoff.rom.fht_minor_ver = MCU_ROM_CAPABILITIES_FHT_MINOR_VERSION - 1;
        assert_eq!(handoff.mcu_rom_capabilities(), None);
    }

    #[test]
    fn mcu_rom_capability_assignments_are_stable() {
        assert_eq!(McuRomCapabilities::STREAMING_BOOT_I3C.bits(), 1 << 0);
        assert_eq!(McuRomCapabilities::FLASH_BOOT.bits(), 1 << 1);
        assert_eq!(McuRomCapabilities::NETWORK_BOOT.bits(), 1 << 2);
        assert_eq!(McuRomCapabilities::OCP_LOCK.bits(), 1 << 3);
        assert_eq!(McuRomCapabilities::FW_MANIFEST_DOT.bits(), 1 << 4);
        assert_eq!(McuRomCapabilities::COMPONENT_SVN_MANIFEST.bits(), 1 << 5);
        assert_eq!(McuRomCapabilities::STABLE_OWNER_KEY.bits(), 1 << 6);
        assert_eq!(McuRomCapabilities::DOT_BOOT.bits(), 1 << 7);
        assert_eq!(McuRomCapabilities::DOT_LOCKED_RECOVERY.bits(), 1 << 8);
        assert_eq!(McuRomCapabilities::I3C_DOT_RECOVERY.bits(), 1 << 9);
        assert_eq!(McuRomCapabilities::AXI_STREAMING_USB_BOOT.bits(), 1 << 10);
        assert_eq!(McuRomCapabilities::HW_OCP_USB_BOOT.bits(), 1 << 11);
    }
}
