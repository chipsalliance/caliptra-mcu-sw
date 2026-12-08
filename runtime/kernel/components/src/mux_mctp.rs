// Licensed under the Apache-2.0 license

//! Component for initializing the MCTP mux.
//!
//! This provides MCTPMuxComponent, which initializes the MCTP mux.
//!
//! Usage
//! -----
//! ```ignore
//! use caliptra_mcu_components::mctp_mux_component_static;
//! use kernel::component::Component;
//! use caliptra_mcu_tock_veer::timers::InternalTimers;
//! let mux_mctp = caliptra_mcu_components::mux_mctp::MCTPMuxComponent::new(
//!    i3c,
//!    mux_alarm)
//! .with_uuid(endpoint_uuid)
//! .finalize(mctp_mux_component_static!(InternalTimers, MCTPI3CBinding));
//! ```
//!

use caliptra_mcu_capsules_runtime::mctp::mux::MuxMCTPDriver;
use caliptra_mcu_capsules_runtime::mctp::transport_binding::{
    MCTPI3CBinding, MCTPTransportBinding,
};
use caliptra_mcu_capsules_runtime::mctp::usb_binding::{
    MCTPUsbBinding, MCTP_USB_MAX_XFER_SIZE, MCTP_USB_TX_PACKET_SIZE,
};
use caliptra_mcu_i3c_driver::core::MAX_READ_WRITE_SIZE;
use caliptra_mcu_usb_driver::hil::UsbBulkTarget;
use capsules_core::virtualizers::virtual_alarm::{MuxAlarm, VirtualMuxAlarm};
use core::mem::MaybeUninit;
use kernel::component::Component;
use kernel::deferred_call::DeferredCallClient;
use kernel::hil::time::Alarm;

// Setup static space for the objects.
#[macro_export]
macro_rules! mctp_mux_component_static {
    ($A:ty, $T:ty $(,)?) => {{
        use caliptra_mcu_capsules_runtime::mctp::mux::MuxMCTPDriver;
        use caliptra_mcu_capsules_runtime::mctp::transport_binding::MCTPI3CBinding;
        use caliptra_mcu_i3c_driver::core::MAX_READ_WRITE_SIZE;
        use capsules_core::virtualizers::virtual_alarm::VirtualMuxAlarm;

        let alarm = kernel::static_buf!(VirtualMuxAlarm<'static, $A>);
        let tx_buffer = kernel::static_buf!([u8; MAX_READ_WRITE_SIZE]);
        let rx_buffer = kernel::static_buf!([u8; MAX_READ_WRITE_SIZE]);
        let mctp_i3c_binding = kernel::static_buf!(MCTPI3CBinding<'static>);
        let mux_mctp_driver =
            kernel::static_buf!(MuxMCTPDriver<'static, VirtualMuxAlarm<'static, $A>, $T>);
        (
            alarm,
            tx_buffer,
            rx_buffer,
            mctp_i3c_binding,
            mux_mctp_driver,
        )
    }};
}

pub struct MCTPMuxComponent<A: Alarm<'static> + 'static> {
    i3c_target: &'static dyn caliptra_mcu_i3c_driver::hil::I3CTarget<'static>,
    mux_alarm: &'static MuxAlarm<'static, A>,
    uuid: [u8; 16],
    pending_read_ibi_len_bytes: usize,
}

impl<A: Alarm<'static>> MCTPMuxComponent<A> {
    pub fn new(
        i3c_target: &'static dyn caliptra_mcu_i3c_driver::hil::I3CTarget,
        mux_alarm: &'static MuxAlarm<'static, A>,
    ) -> Self {
        Self {
            i3c_target,
            mux_alarm,
            uuid: [0; 16],
            pending_read_ibi_len_bytes: 0,
        }
    }

    pub fn with_uuid(mut self, uuid: [u8; 16]) -> Self {
        self.uuid = uuid;
        self
    }

    /// See `MCTPI3CBinding::with_pending_read_ibi_len_bytes`. Defaults to 0 (MDB-only IBI).
    pub fn with_pending_read_ibi_len_bytes(mut self, len_bytes: usize) -> Self {
        self.pending_read_ibi_len_bytes = len_bytes;
        self
    }
}

const DEFAULT_LOCAL_EID: u8 = 0;

#[allow(clippy::too_many_arguments)]
fn finalize_mctp_mux<A: Alarm<'static>, M: MCTPTransportBinding<'static>>(
    mctp_device: &'static M,
    mux_alarm: &'static MuxAlarm<'static, A>,
    uuid: [u8; 16],
    alarm_slot: &'static mut MaybeUninit<VirtualMuxAlarm<'static, A>>,
    tx_pkt_buffer: &'static mut [u8],
    rx_pkt_buffer: &'static mut [u8],
    mux_slot: &'static mut MaybeUninit<MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, M>>,
) -> &'static MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, M> {
    let mtu = mctp_device.get_mtu_size();
    let mux_mctp_alarm = alarm_slot.write(VirtualMuxAlarm::new(mux_alarm));
    mux_mctp_alarm.setup();

    let mux_mctp_driver = mux_slot.write(MuxMCTPDriver::new(
        mctp_device,
        DEFAULT_LOCAL_EID,
        uuid,
        mtu,
        tx_pkt_buffer,
        rx_pkt_buffer,
        mux_mctp_alarm,
    ));

    mctp_device.set_tx_client(mux_mctp_driver);
    mctp_device.set_rx_client(mux_mctp_driver);

    mux_mctp_driver.register();
    mux_mctp_driver
}

impl<A: Alarm<'static>> Component for MCTPMuxComponent<A> {
    type StaticInput = (
        &'static mut MaybeUninit<VirtualMuxAlarm<'static, A>>,
        &'static mut MaybeUninit<[u8; MAX_READ_WRITE_SIZE]>,
        &'static mut MaybeUninit<[u8; MAX_READ_WRITE_SIZE]>,
        &'static mut MaybeUninit<MCTPI3CBinding<'static>>,
        &'static mut MaybeUninit<
            MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, MCTPI3CBinding<'static>>,
        >,
    );
    type Output =
        &'static MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, MCTPI3CBinding<'static>>;

    fn finalize(self, static_buffer: Self::StaticInput) -> Self::Output {
        let mctp_device = static_buffer.3.write(
            MCTPI3CBinding::new(self.i3c_target)
                .with_pending_read_ibi_len_bytes(self.pending_read_ibi_len_bytes),
        );
        mctp_device.setup_mctp_i3c();
        self.i3c_target.set_tx_client(mctp_device);
        self.i3c_target.set_rx_client(mctp_device);

        let tx_pkt_buffer = static_buffer.1.write([0; MAX_READ_WRITE_SIZE]);
        let rx_pkt_buffer = static_buffer.2.write([0; MAX_READ_WRITE_SIZE]);
        finalize_mctp_mux(
            mctp_device,
            self.mux_alarm,
            self.uuid,
            static_buffer.0,
            tx_pkt_buffer,
            rx_pkt_buffer,
            static_buffer.4,
        )
    }
}

#[macro_export]
macro_rules! mctp_usb_mux_component_static {
    ($A:ty $(,)?) => {{
        use caliptra_mcu_capsules_runtime::mctp::mux::MuxMCTPDriver;
        use caliptra_mcu_capsules_runtime::mctp::usb_binding::{
            MCTPUsbBinding, MCTP_USB_MAX_XFER_SIZE, MCTP_USB_TX_PACKET_SIZE,
        };
        use capsules_core::virtualizers::virtual_alarm::VirtualMuxAlarm;

        let alarm = kernel::static_buf!(VirtualMuxAlarm<'static, $A>);
        let tx_buffer = kernel::static_buf!([u8; MCTP_USB_TX_PACKET_SIZE]);
        let rx_buffer = kernel::static_buf!([u8; MCTP_USB_MAX_XFER_SIZE]);
        let mctp_usb_binding = kernel::static_buf!(MCTPUsbBinding<'static>);
        let mux_mctp_driver = kernel::static_buf!(
            MuxMCTPDriver<'static, VirtualMuxAlarm<'static, $A>, MCTPUsbBinding<'static>>
        );
        (
            alarm,
            tx_buffer,
            rx_buffer,
            mctp_usb_binding,
            mux_mctp_driver,
        )
    }};
}

pub struct MCTPUsbMuxComponent<A: Alarm<'static> + 'static> {
    usb_target: &'static dyn UsbBulkTarget<'static>,
    mux_alarm: &'static MuxAlarm<'static, A>,
    uuid: [u8; 16],
}

impl<A: Alarm<'static>> MCTPUsbMuxComponent<A> {
    pub fn new(
        usb_target: &'static dyn UsbBulkTarget<'static>,
        mux_alarm: &'static MuxAlarm<'static, A>,
    ) -> Self {
        Self {
            usb_target,
            mux_alarm,
            uuid: [0; 16],
        }
    }

    pub fn with_uuid(mut self, uuid: [u8; 16]) -> Self {
        self.uuid = uuid;
        self
    }
}

impl<A: Alarm<'static>> Component for MCTPUsbMuxComponent<A> {
    type StaticInput = (
        &'static mut MaybeUninit<VirtualMuxAlarm<'static, A>>,
        &'static mut MaybeUninit<[u8; MCTP_USB_TX_PACKET_SIZE]>,
        &'static mut MaybeUninit<[u8; MCTP_USB_MAX_XFER_SIZE]>,
        &'static mut MaybeUninit<MCTPUsbBinding<'static>>,
        &'static mut MaybeUninit<
            MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, MCTPUsbBinding<'static>>,
        >,
    );
    type Output =
        &'static MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, MCTPUsbBinding<'static>>;

    fn finalize(self, static_buffer: Self::StaticInput) -> Self::Output {
        let mctp_device = static_buffer.3.write(MCTPUsbBinding::new(self.usb_target));
        self.usb_target.set_tx_client(mctp_device);
        self.usb_target.set_rx_client(mctp_device);

        let tx_pkt_buffer = static_buffer.1.write([0; MCTP_USB_TX_PACKET_SIZE]);
        let rx_pkt_buffer = static_buffer.2.write([0; MCTP_USB_MAX_XFER_SIZE]);
        finalize_mctp_mux(
            mctp_device,
            self.mux_alarm,
            self.uuid,
            static_buffer.0,
            tx_pkt_buffer,
            rx_pkt_buffer,
            static_buffer.4,
        )
    }
}
