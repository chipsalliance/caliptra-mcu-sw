// Licensed under the Apache-2.0 license

//! PCIe DOE (Data Object Exchange) transport for the SPDM stack.
//!
//! Implements [`SpdmPalTransport`] over the MCU DOE syscall driver.
//!
//! # Wire format
//!
//! Each DOE data object has an 8-byte header:
//!
//! ```text
//!  bytes 0..1     byte 2            byte 3     bytes 4..7
//! ┌──────────────┬─────────────────┬──────────┬─────────────────────┐
//! │  vendor_id   │ data_object_type│ reserved │ length (DWORDs)     │
//! │  (LE u16)    │     (u8)        │          │ (18 bits, LE)       │
//! └──────────────┴─────────────────┴──────────┴─────────────────────┘
//! ```
//!
//! * `vendor_id` — `0x0001` (PCI-SIG)
//! * `data_object_type` — `1` = DOE SPDM, `2` = DOE Secure SPDM
//! * `length` — total data object size in DWORDs (including header)
//!
//! SPDM payload follows the header directly. On send, the payload is
//! padded to 4-byte (DWORD) alignment.

extern crate alloc;

use alloc::boxed::Box;

use async_trait::async_trait;
use caliptra_mcu_libsyscall_caliptra::doe::{driver_num, Doe};
use caliptra_mcu_spdm_traits::{McuResult, SpdmPalIoKind, SpdmPalTransport};

use crate::errors::doe as error_code;

/// DOE header size in bytes.
const DOE_HEADER_SIZE: usize = 8;

/// PCI-SIG vendor ID for DOE SPDM objects.
const DOE_PCI_SIG_VENDOR_ID: u16 = 0x0001;

/// Data object type for plain SPDM.
const DOE_TYPE_SPDM: u8 = 1;

/// Data object type for SPDM Secured Messages.
const DOE_TYPE_SECURE_SPDM: u8 = 2;

/// Secured Message bytes around the SPDM message on DOE (DSP0277): session
/// ID (4) + length (2) + application data length (2) + AES-GCM MAC (16). DOE
/// carries no sequence number.
const DOE_SECURED_MSG_OVERHEAD: usize = 4 + 2 + 2 + 16;

/// Default SPDM `DataTransferSize` (payload bytes) when a caller uses
/// [`McuSpdmDoeTransport::new`]. This is a transport convenience default,
/// **not** a profile policy: an integration with a larger transfer-size
/// requirement selects a bigger value (e.g. 4 KiB) via
/// [`McuSpdmDoeTransport::with_transfer_size`] and validates its own profile
/// minimum once at initialization (the transport itself carries no profile
/// rule). The generic default is kept small so a stock integration uses a
/// modest transfer buffer and chunks larger messages.
const DEFAULT_TRANSFER_SIZE: usize = 1024;

/// PCIe DOE-based SPDM PAL transport.
///
/// Wraps a single [`Doe`] syscall handle. Unlike MCTP, DOE supports
/// both plain SPDM and Secured SPDM on the same transport — the
/// `data_object_type` field in the header distinguishes them.
pub struct McuSpdmDoeTransport {
    doe: Doe,
    /// Integrator-configured SPDM `DataTransferSize` in payload bytes,
    /// reported by [`mtu`](SpdmPalTransport::mtu) after bounding by the
    /// driver-reported capacity.
    transfer_size: usize,
}

impl McuSpdmDoeTransport {
    /// Creates a DOE transport bound to the given driver number, using the
    /// [`DEFAULT_TRANSFER_SIZE`] `DataTransferSize`.
    ///
    /// Use [`driver_num::DOE_SPDM`] for the standard DOE SPDM driver.
    pub fn new(driver_num: u32) -> Self {
        Self::with_transfer_size(driver_num, DEFAULT_TRANSFER_SIZE)
    }

    /// Creates a DOE transport with an integrator-chosen `DataTransferSize`.
    ///
    /// `transfer_size` is the SPDM payload size (excluding the DOE header)
    /// this transport advertises; [`mtu`](SpdmPalTransport::mtu) bounds it by
    /// the driver-reported message capacity. Callers that must satisfy a
    /// profile minimum (e.g. a 4 KiB `DataTransferSize`) select it here and
    /// validate the resulting `mtu()` once at initialization.
    pub fn with_transfer_size(driver_num: u32, transfer_size: usize) -> Self {
        Self {
            doe: Doe::new(driver_num),
            transfer_size,
        }
    }

    /// Returns true if the DOE driver is available on this platform.
    pub fn exists(&self) -> bool {
        self.doe.exists()
    }
}

/// Bounds the configured `transfer_size` by the driver-reported message
/// capacity, reserving the DOE header and the secured-message overhead so
/// a full-size Secured Message also fits the mailbox.
///
/// Returns the SPDM payload MTU:
/// `min(transfer_size, driver_max - header - secured_overhead)`.
/// A driver that reports 0 or a too-small `max_message_size` yields a smaller
/// (possibly 0) MTU rather than panicking — the integrator is responsible for
/// enforcing any profile minimum against the reported `mtu()` at init.
pub(crate) fn bound_mtu(driver_max: usize, transfer_size: usize) -> usize {
    transfer_size.min(driver_max.saturating_sub(DOE_HEADER_SIZE + DOE_SECURED_MSG_OVERHEAD))
}

impl Default for McuSpdmDoeTransport {
    fn default() -> Self {
        Self::new(driver_num::DOE_SPDM)
    }
}

#[async_trait]
impl SpdmPalTransport for McuSpdmDoeTransport {
    fn secure_message_supported(&self) -> bool {
        true // DOE carries both plain and secured on same transport
    }

    /// Reports the SPDM payload `DataTransferSize`: the integrator-configured
    /// `transfer_size` bounded by the driver-reported message capacity (less
    /// the DOE header and secured-message overhead). The stack advertises
    /// `MaxSPDMmsgSize` independently and chunks messages larger than this
    /// MTU via CHUNK_SEND/CHUNK_GET, so a
    /// smaller transfer buffer is a valid integration. Any profile minimum
    /// (e.g. a 4 KiB `DataTransferSize`) is enforced by the integrator against
    /// this value at init — the transport never panics on a small driver MTU.
    fn mtu(&self) -> usize {
        let max = self.doe.max_message_size().unwrap_or(0) as usize;
        bound_mtu(max, self.transfer_size)
    }

    fn header_size(&self) -> usize {
        DOE_HEADER_SIZE
    }

    fn secured_message_overhead(&self) -> usize {
        DOE_SECURED_MSG_OVERHEAD
    }

    fn frame_len_alignment(&self) -> usize {
        4 // DOE data objects must be DWORD-aligned
    }

    async fn recv_request(&mut self, buf: &mut [u8]) -> McuResult<(SpdmPalIoKind, usize)> {
        if buf.len() < DOE_HEADER_SIZE {
            return Err(error_code::BUFFER_TOO_SMALL);
        }

        let recv_len = self.doe.receive_message(buf).await? as usize;

        if recv_len < DOE_HEADER_SIZE || recv_len > buf.len() {
            return Err(error_code::INVALID_MESSAGE);
        }

        // Parse DOE header (little-endian)
        let vendor_id = u16::from_le_bytes([buf[0], buf[1]]);
        let data_object_type = buf[2];

        if vendor_id != DOE_PCI_SIG_VENDOR_ID {
            return Err(error_code::INVALID_MESSAGE);
        }

        let kind = match data_object_type {
            DOE_TYPE_SPDM => SpdmPalIoKind::Message,
            DOE_TYPE_SECURE_SPDM => SpdmPalIoKind::SecuredMessage,
            _ => return Err(error_code::UNEXPECTED_OBJECT_TYPE),
        };

        Ok((kind, recv_len))
    }

    async fn send_response(&mut self, kind: SpdmPalIoKind, msg: &mut [u8]) -> McuResult<()> {
        if msg.len() < DOE_HEADER_SIZE {
            return Err(error_code::INVALID_MESSAGE);
        }

        let data_object_type = match kind {
            SpdmPalIoKind::Message => DOE_TYPE_SPDM,
            SpdmPalIoKind::SecuredMessage => DOE_TYPE_SECURE_SPDM,
        };

        // Length in DWORDs — build_response pads to DWORD alignment.
        let length_dw = msg.len() / 4;

        // Write DOE header in-place
        buf_write_doe_header(msg, data_object_type, length_dw as u32);

        self.doe.send_message(msg).await?;
        Ok(())
    }
}

/// Write DOE header into the first 8 bytes of `buf`.
fn buf_write_doe_header(buf: &mut [u8], data_object_type: u8, length_dw: u32) {
    let Some(hdr) = buf.first_chunk_mut::<8>() else {
        return;
    };
    // bytes 0..1: vendor_id (LE)
    hdr[0..2].copy_from_slice(&DOE_PCI_SIG_VENDOR_ID.to_le_bytes());
    // byte 2: data_object_type
    hdr[2] = data_object_type;
    // byte 3: reserved
    hdr[3] = 0;
    // bytes 4..7: length in DWORDs (18 bits, LE) + reserved (14 bits)
    // Low 18 bits = length_dw, upper 14 bits = 0
    let length_field = length_dw & 0x0003_FFFF;
    hdr[4..8].copy_from_slice(&length_field.to_le_bytes());
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec;

    #[test]
    fn small_driver_max_does_not_panic() {
        // A driver reporting far below the configured transfer size must yield
        // a smaller MTU, never a release panic (the regression this fixes).
        assert_eq!(
            bound_mtu(64, 4096),
            64 - DOE_HEADER_SIZE - DOE_SECURED_MSG_OVERHEAD
        );
    }

    #[test]
    fn failed_syscall_max_is_zero() {
        // max_message_size() error -> unwrap_or(0) -> mtu 0, no underflow panic.
        assert_eq!(bound_mtu(0, 4096), 0);
    }

    #[test]
    fn configured_transfer_size_caps_large_driver_max() {
        assert_eq!(bound_mtu(65536, 4096), 4096);
    }

    #[test]
    fn exact_floor_reports_full_transfer_size() {
        assert_eq!(
            bound_mtu(4096 + DOE_HEADER_SIZE + DOE_SECURED_MSG_OVERHEAD, 4096),
            4096
        );
    }

    #[test]
    fn driver_max_reserves_secured_overhead() {
        // A mailbox that only fits a plain full-size frame lowers the MTU so a
        // full-size Secured Message also fits.
        assert_eq!(
            bound_mtu(4096 + DOE_HEADER_SIZE, 4096),
            4096 - DOE_SECURED_MSG_OVERHEAD
        );
    }

    #[test]
    fn plain_and_secured_objects_preserve_payload_and_padding_at_mtu_boundaries() {
        let transport = McuSpdmDoeTransport::default();
        assert!(transport.secure_message_supported());
        assert_eq!(transport.header_size(), 8);
        assert_eq!(transport.frame_len_alignment(), 4);

        for object_type in [DOE_TYPE_SPDM, DOE_TYPE_SECURE_SPDM] {
            for payload_len in [1usize, 2, 3, 4, 1019, 1020, 1021, 1023, 1024] {
                let length = (DOE_HEADER_SIZE + payload_len).next_multiple_of(4);
                let mut frame = vec![0; length];
                frame[DOE_HEADER_SIZE..DOE_HEADER_SIZE + payload_len].fill(0xa5);
                buf_write_doe_header(&mut frame, object_type, (length / 4) as u32);
                assert_eq!(&frame[..4], &[1, 0, object_type, 0]);
                assert_eq!(
                    &frame[4..DOE_HEADER_SIZE],
                    &((length / 4) as u32).to_le_bytes()
                );
                assert!(frame[DOE_HEADER_SIZE..DOE_HEADER_SIZE + payload_len]
                    .iter()
                    .all(|&byte| byte == 0xa5));
                assert!(frame[DOE_HEADER_SIZE + payload_len..]
                    .iter()
                    .all(|&byte| byte == 0));
            }
        }
    }

    #[test]
    fn header_encoder_masks_reserved_length_bits() {
        let mut frame = [0xa5; 12];
        buf_write_doe_header(&mut frame, DOE_TYPE_SECURE_SPDM, 0xfffc_0003);
        assert_eq!(
            &frame[..DOE_HEADER_SIZE],
            &[1, 0, DOE_TYPE_SECURE_SPDM, 0, 3, 0, 0, 0]
        );
    }
}
