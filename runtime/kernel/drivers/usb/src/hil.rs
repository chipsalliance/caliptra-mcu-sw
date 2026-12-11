// Licensed under the Apache-2.0 license

//! Minimal Hardware Interface Layer (HIL) for USB Bulk target endpoints.

use kernel::ErrorCode;

/// USB Bulk target controller interface (e.g. for MCTP over USB / DSP0283).
pub trait UsbBulkTarget<'a> {
    /// Initialize hardware, enable interrupts, and connect to the USB host.
    fn enable(&self) -> Result<(), ErrorCode>;

    /// Disconnect from the USB host and disable interrupts.
    ///
    /// Any previously supplied RX buffer is retained by the driver and re-armed
    /// once the device is re-enabled and configured.
    fn disable(&self);

    /// Provide a buffer to receive the next Bulk OUT transfer.
    fn set_rx_buffer(&self, rx_buf: &'static mut [u8]);

    /// Transmit `len` bytes from `tx_buf` on the Bulk IN endpoint.
    fn transmit(
        &self,
        tx_buf: &'static mut [u8],
        len: usize,
    ) -> Result<(), (ErrorCode, &'static mut [u8])>;

    /// Register the Bulk IN completion client.
    fn set_tx_client(&self, client: &'a dyn BulkTxClient);

    /// Register the Bulk OUT receive client.
    fn set_rx_client(&self, client: &'a dyn BulkRxClient);
}

/// Client callback for completed Bulk IN transfers.
pub trait BulkTxClient {
    fn send_done(&self, tx_buf: &'static mut [u8], result: Result<(), ErrorCode>);
}

/// Client callback for completed Bulk OUT transfers.
pub trait BulkRxClient {
    fn receive_complete(&self, rx_buf: &'static mut [u8], len: usize);
}
