// Licensed under the Apache-2.0 license

//! Metadata passed to Measurement API for MCU-managed image measurement flows.

use mcu_caliptra_api::image_loader::LoadedImage;
use mcu_caliptra_api::ImageHashSource;

/// SHA-384 digest size used for SoC image measurements.
pub const IMAGE_MEASUREMENT_DIGEST_SIZE: usize = 48;

/// Measurement operation that produced this image metadata.
#[repr(u32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MeasurementOperation {
    /// Boot-time SoC image load.
    InitialLoad = 1,
    /// Hitless SoC component update requested by firmware update logic.
    ComponentUpdate = 2,
}

/// Control flags associated with image metadata.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ImageMetadataFlags(u32);

impl ImageMetadataFlags {
    /// No metadata flags.
    pub const EMPTY: Self = Self(0);
    /// `ImageMetadata::version` holds a packed [`ComponentVersion`].
    pub const VERSION_PRESENT: Self = Self(1);

    /// Return the raw flag bits.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Semantic version (`MAJOR.MINOR.PATCH`) of a SoC image.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ComponentVersion {
    pub major: u8,
    pub minor: u8,
    pub patch: u16,
}

impl ComponentVersion {
    /// Pack as `major[31:24] | minor[23:16] | patch[15:0]`.
    pub const fn to_u32(self) -> u32 {
        (self.major as u32) << 24 | (self.minor as u32) << 16 | self.patch as u32
    }
}

/// Integrator hook that reads a SoC image version from its integrator-defined image header.
#[allow(async_fn_in_trait)]
pub trait ImageVersionReader {
    /// Called after `fw_id` is loaded and before `authorize_and_stash`. Implementations must
    /// read only bytes covered by the image authorization. `None` omits the version claim.
    async fn image_version(&self, fw_id: u32, image: &LoadedImage) -> Option<ComponentVersion>;
}

/// Compact image metadata consumed by Measurement API.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ImageMetadata {
    /// Operation that produced this metadata.
    pub operation: MeasurementOperation,
    /// Source used for Caliptra image authorization.
    pub source: ImageHashSource,
    /// Image size in bytes.
    pub image_size: u32,
    /// SHA-384 image measurement digest from `GET_IMAGE_INFO`.
    pub measurement: [u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
    /// Security version number associated with the image.
    pub svn: u32,
    /// Packed [`ComponentVersion`]; valid only with [`ImageMetadataFlags::VERSION_PRESENT`].
    pub version: u32,
    /// Metadata control flags.
    pub flags: ImageMetadataFlags,
}

impl ImageMetadata {
    /// Build initial-load metadata for the current load-address authorization path.
    pub const fn initial_load_from_load_address(
        image_size: u32,
        measurement: [u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
    ) -> Self {
        Self {
            operation: MeasurementOperation::InitialLoad,
            source: ImageHashSource::LoadAddress,
            image_size,
            measurement,
            // TODO: replace explicit zeroes when svn/version sources are wired.
            svn: 0,
            version: 0,
            flags: ImageMetadataFlags::EMPTY,
        }
    }

    /// Build initial-load metadata when the trusted caller already has the
    /// authenticated image digest and does not need Caliptra to hash memory.
    pub const fn initial_load_from_digest(
        image_size: u32,
        measurement: [u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
    ) -> Self {
        Self {
            operation: MeasurementOperation::InitialLoad,
            source: ImageHashSource::InRequest,
            image_size,
            svn: 0,
            version: 0,
            measurement,
            flags: ImageMetadataFlags::EMPTY,
        }
    }

    /// Build component-update metadata from caller-supplied authorization data.
    pub const fn component_update(
        source: ImageHashSource,
        image_size: u32,
        measurement: [u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
        svn: u32,
        version: u32,
    ) -> Self {
        Self {
            operation: MeasurementOperation::ComponentUpdate,
            source,
            image_size,
            measurement,
            svn,
            version,
            flags: ImageMetadataFlags::EMPTY,
        }
    }

    /// Attach the image version reported by [`ImageVersionReader`].
    pub const fn with_version(mut self, version: Option<ComponentVersion>) -> Self {
        match version {
            Some(version) => {
                self.version = version.to_u32();
                self.flags =
                    ImageMetadataFlags(self.flags.0 | ImageMetadataFlags::VERSION_PRESENT.0);
            }
            None => {
                self.version = 0;
                self.flags =
                    ImageMetadataFlags(self.flags.0 & !ImageMetadataFlags::VERSION_PRESENT.0);
            }
        }
        self
    }

    pub(crate) const fn component_version(&self) -> Option<u32> {
        if self.flags.0 & ImageMetadataFlags::VERSION_PRESENT.0 != 0 {
            Some(self.version)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_load_metadata_uses_load_address_and_explicit_zero_versions() {
        let measurement = [0xa5; IMAGE_MEASUREMENT_DIGEST_SIZE];

        let metadata = ImageMetadata::initial_load_from_load_address(0x1234, measurement);

        assert_eq!(metadata.operation, MeasurementOperation::InitialLoad);
        assert_eq!(metadata.source, ImageHashSource::LoadAddress);
        assert_eq!(metadata.image_size, 0x1234);
        assert_eq!(metadata.measurement, measurement);
        assert_eq!(metadata.svn, 0);
        assert_eq!(metadata.version, 0);
        assert_eq!(metadata.flags.bits(), 0);
    }

    #[test]
    fn component_update_metadata_preserves_caller_supplied_values() {
        let measurement = [0x5a; IMAGE_MEASUREMENT_DIGEST_SIZE];

        let metadata =
            ImageMetadata::component_update(ImageHashSource::InRequest, 0x2345, measurement, 7, 9);

        assert_eq!(metadata.operation, MeasurementOperation::ComponentUpdate);
        assert_eq!(metadata.source, ImageHashSource::InRequest);
        assert_eq!(metadata.image_size, 0x2345);
        assert_eq!(metadata.measurement, measurement);
        assert_eq!(metadata.svn, 7);
        assert_eq!(metadata.version, 9);
        assert_eq!(metadata.flags.bits(), 0);
    }
    #[test]
    fn with_version_packs_semver_and_tracks_presence() {
        let metadata = ImageMetadata::initial_load_from_load_address(0x1234, [0; 48]);
        assert_eq!(metadata.component_version(), None);

        let versioned = metadata.with_version(Some(ComponentVersion {
            major: 1,
            minor: 2,
            patch: 0x0304,
        }));
        assert_eq!(versioned.version, 0x0102_0304);
        assert_eq!(versioned.flags, ImageMetadataFlags::VERSION_PRESENT);
        assert_eq!(versioned.component_version(), Some(0x0102_0304));

        let zero = metadata.with_version(Some(ComponentVersion {
            major: 0,
            minor: 0,
            patch: 0,
        }));
        assert_eq!(zero.component_version(), Some(0));

        let cleared = versioned.with_version(None);
        assert_eq!(cleared.version, 0);
        assert_eq!(cleared.flags, ImageMetadataFlags::EMPTY);
        assert_eq!(cleared.component_version(), None);
    }
}
