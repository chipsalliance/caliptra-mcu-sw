// Licensed under the Apache-2.0 license

//! DSP0283 v1.0 MCTP-over-USB transport binding for Tock.

use core::mem::size_of;

use caliptra_mcu_romtime::println;
use caliptra_mcu_usb_driver::hil::{BulkRxClient, BulkTxClient, UsbBulkTarget};
use caliptra_mcu_usb_driver::MAX_BULK_PACKET_SIZE;
use kernel::utilities::cells::{OptionalCell, TakeCell};
use kernel::ErrorCode;
use zerocopy::byteorder::big_endian::U16 as BeU16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::mctp::base_protocol::MCTP_HDR_SIZE;
use crate::mctp::transport_binding::{MCTPTransportBinding, TransportRxClient, TransportTxClient};

/// DSP0283 v1.0 §6.2.1 DMTF USB Packet Header (4 bytes on the wire).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
#[repr(C)]
pub struct Dsp0283Header {
    /// DMTF ID (`0x1AB4`, big-endian).
    pub dmtf_id: BeU16,
    /// Reserved: 0 on TX, ignored on RX.
    pub reserved: u8,
    /// Length of this packet including the 4-byte header.
    pub length: u8,
}

pub const MCTP_USB_DMTF_ID: u16 = 0x1AB4;
pub const MCTP_USB_HDR_SIZE: usize = size_of::<Dsp0283Header>();

/// Smallest valid packet: USB header plus MCTP header.
pub const MCTP_USB_MIN_PACKET_SIZE: usize = MCTP_USB_HDR_SIZE + MCTP_HDR_SIZE;

/// TX packet size: DSP0236 baseline 64-byte payload plus both headers.
pub const MCTP_USB_TX_PACKET_SIZE: usize = MCTP_USB_MIN_PACKET_SIZE + 64;

/// Largest packet the 8-bit Length field can describe.
pub const MCTP_USB_MAX_PACKET_SIZE: usize = u8::MAX as usize;

/// One High-Speed Bulk OUT transfer, which may batch several DSP0283 packets.
pub const MCTP_USB_MAX_XFER_SIZE: usize = MAX_BULK_PACKET_SIZE;

/// Iterate over the MCTP packets carried in one Bulk OUT transfer, stopping at
/// the first malformed or truncated DSP0283 packet.
pub fn packets(mut rest: &[u8]) -> impl Iterator<Item = &[u8]> {
    core::iter::from_fn(move || {
        let (header, _) = Dsp0283Header::ref_from_prefix(rest).ok()?;
        let end = usize::from(header.length);
        if header.dmtf_id.get() != MCTP_USB_DMTF_ID || end < MCTP_USB_MIN_PACKET_SIZE {
            return None;
        }
        let (frame, tail) = rest.split_at_checked(end)?;
        rest = tail;
        Some(&frame[MCTP_USB_HDR_SIZE..])
    })
}

/// MCTP-over-USB (DSP0283 v1.0) transport binding over a [`UsbBulkTarget`].
pub struct MCTPUsbBinding<'a> {
    usb_device: &'a dyn UsbBulkTarget<'a>,
    tx_client: OptionalCell<&'a dyn TransportTxClient>,
    rx_client: OptionalCell<&'a dyn TransportRxClient>,
    /// RX buffer handed to `usb_device` on the first successful `enable()`.
    rx_buffer: TakeCell<'static, [u8]>,
}

impl<'a> MCTPUsbBinding<'a> {
    pub fn new(usb_device: &'a dyn UsbBulkTarget<'a>, rx_buf: &'static mut [u8]) -> Self {
        Self {
            usb_device,
            tx_client: OptionalCell::empty(),
            rx_client: OptionalCell::empty(),
            rx_buffer: TakeCell::new(rx_buf),
        }
    }
}

impl<'a> MCTPTransportBinding<'a> for MCTPUsbBinding<'a> {
    fn set_tx_client(&self, client: &'a dyn TransportTxClient) {
        self.tx_client.set(client);
    }

    fn set_rx_client(&self, client: &'a dyn TransportRxClient) {
        self.rx_client.set(client);
    }

    fn transmit(
        &self,
        tx_buf: &'static mut [u8],
        len: usize,
    ) -> Result<(), (ErrorCode, &'static mut [u8])> {
        if !(MCTP_USB_MIN_PACKET_SIZE..=MCTP_USB_TX_PACKET_SIZE).contains(&len) {
            return Err((ErrorCode::SIZE, tx_buf));
        }
        let Some(Ok((header, _))) = tx_buf.get_mut(..len).map(Dsp0283Header::mut_from_prefix)
        else {
            return Err((ErrorCode::SIZE, tx_buf));
        };
        *header = Dsp0283Header {
            dmtf_id: BeU16::new(MCTP_USB_DMTF_ID),
            reserved: 0,
            length: len as u8,
        };
        self.usb_device.transmit(tx_buf, len)
    }

    fn get_mtu_size(&self) -> usize {
        MCTP_USB_TX_PACKET_SIZE
    }

    fn get_hdr_size(&self) -> usize {
        MCTP_USB_HDR_SIZE
    }

    fn enable(&self) {
        if let Err(error) = self.usb_device.enable() {
            capsule_error!("MCTP-USB", "USB enable failed: {:?}", error);
            return;
        }
        if let Some(rx_buf) = self.rx_buffer.take() {
            self.usb_device.set_rx_buffer(rx_buf);
        }
    }

    fn disable(&self) {
        self.usb_device.disable();
    }
}

impl BulkTxClient for MCTPUsbBinding<'_> {
    fn send_done(&self, tx_buf: &'static mut [u8], result: Result<(), ErrorCode>) {
        self.tx_client
            .map(|client| client.send_done(tx_buf, result));
    }
}

impl BulkRxClient for MCTPUsbBinding<'_> {
    fn receive_complete(&self, rx_buf: &'static mut [u8], len: usize) {
        if let (Some(client), Some(xfer)) = (self.rx_client.get(), rx_buf.get(..len)) {
            packets(xfer).for_each(|packet| client.receive(packet));
        }
        self.usb_device.set_rx_buffer(rx_buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};

    struct MockUsbTarget {
        last_tx: RefCell<Option<Vec<u8>>>,
        rx_rearmed: Cell<usize>,
    }

    impl MockUsbTarget {
        fn new() -> Self {
            Self {
                last_tx: RefCell::new(None),
                rx_rearmed: Cell::new(0),
            }
        }
    }

    impl<'a> UsbBulkTarget<'a> for MockUsbTarget {
        fn enable(&self) -> Result<(), ErrorCode> {
            Ok(())
        }
        fn disable(&self) {}
        fn set_rx_buffer(&self, _rx_buf: &'static mut [u8]) {
            self.rx_rearmed.set(self.rx_rearmed.get() + 1);
        }
        fn transmit(
            &self,
            tx_buf: &'static mut [u8],
            len: usize,
        ) -> Result<(), (ErrorCode, &'static mut [u8])> {
            *self.last_tx.borrow_mut() = Some(tx_buf[..len].to_vec());
            Ok(())
        }
        fn set_tx_client(&self, _client: &'a dyn BulkTxClient) {}
        fn set_rx_client(&self, _client: &'a dyn BulkRxClient) {}
    }

    struct MockRxClient {
        packets: RefCell<Vec<Vec<u8>>>,
    }

    impl MockRxClient {
        fn new() -> Self {
            Self {
                packets: RefCell::new(Vec::new()),
            }
        }
    }

    impl TransportRxClient for MockRxClient {
        fn receive(&self, packet: &[u8]) {
            self.packets.borrow_mut().push(packet.to_vec());
        }
    }

    fn leak(len: usize) -> &'static mut [u8] {
        Box::leak(vec![0u8; len].into_boxed_slice())
    }

    #[test]
    fn tx_prepends_dsp0283_header_and_enforces_mtu() {
        let usb = MockUsbTarget::new();
        let binding = MCTPUsbBinding::new(&usb, leak(512));

        let buf = leak(256);
        buf[4..10].copy_from_slice(&[0x01, 0x0A, 0x08, 0xC8, 0x00, 0xAA]);
        assert!(binding.transmit(buf, 10).is_ok());
        assert_eq!(
            usb.last_tx.borrow().as_deref(),
            Some(&[0x1A, 0xB4, 0, 10, 0x01, 0x0A, 0x08, 0xC8, 0x00, 0xAA][..])
        );

        let err = binding
            .transmit(leak(256), MCTP_USB_TX_PACKET_SIZE + 1)
            .unwrap_err();
        assert_eq!(err.0, ErrorCode::SIZE);
    }

    #[test]
    fn rx_unpacks_batched_packets_and_ignores_reserved_byte() {
        let usb = MockUsbTarget::new();
        let binding = MCTPUsbBinding::new(&usb, leak(512));
        let client = MockRxClient::new();
        binding.set_rx_client(&client);

        let rx_buf = leak(512);
        rx_buf[0..10].copy_from_slice(&[0x1A, 0xB4, 0x55, 10, 0x01, 0x0A, 0x08, 0x80, 0x11, 0x22]);
        rx_buf[10..19].copy_from_slice(&[0x1A, 0xB4, 0x00, 9, 0x01, 0x0A, 0x08, 0x50, 0x33]);
        binding.receive_complete(rx_buf, 19);

        assert_eq!(
            *client.packets.borrow(),
            vec![
                vec![0x01, 0x0A, 0x08, 0x80, 0x11, 0x22],
                vec![0x01, 0x0A, 0x08, 0x50, 0x33]
            ]
        );
        assert_eq!(usb.rx_rearmed.get(), 1);
    }

    #[test]
    fn rx_drops_zlp_malformed_and_truncated_packets() {
        let usb = MockUsbTarget::new();
        let binding = MCTPUsbBinding::new(&usb, leak(512));
        let client = MockRxClient::new();
        binding.set_rx_client(&client);

        binding.receive_complete(leak(512), 0);
        let bad_id = leak(512);
        bad_id[0..8].copy_from_slice(&[0xDE, 0xAD, 0x00, 8, 1, 2, 3, 4]);
        binding.receive_complete(bad_id, 8);
        assert!(client.packets.borrow().is_empty());

        // The valid first packet is delivered; the truncated second one is dropped.
        let partial = leak(512);
        partial[0..8].copy_from_slice(&[0x1A, 0xB4, 0x00, 8, 0x01, 0x0A, 0x08, 0xC0]);
        partial[8..14].copy_from_slice(&[0x1A, 0xB4, 0x00, 20, 0x01, 0x0A]);
        binding.receive_complete(partial, 14);
        assert_eq!(*client.packets.borrow(), vec![vec![0x01, 0x0A, 0x08, 0xC0]]);
        assert_eq!(usb.rx_rearmed.get(), 3);
    }

    #[test]
    fn enable_arms_once_and_receive_without_client_still_rearms() {
        let usb = MockUsbTarget::new();
        let binding = MCTPUsbBinding::new(&usb, leak(512));

        binding.enable();
        binding.enable();
        assert_eq!(usb.rx_rearmed.get(), 1);

        let rx_buf = leak(512);
        rx_buf[0..8].copy_from_slice(&[0x1A, 0xB4, 0x00, 8, 0x01, 0x0A, 0x08, 0xC0]);
        binding.receive_complete(rx_buf, 8);
        assert_eq!(usb.rx_rearmed.get(), 2);
    }
}
