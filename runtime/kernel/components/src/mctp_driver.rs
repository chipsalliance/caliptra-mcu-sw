// Licensed under the Apache-2.0 license

//! Component for initializing the MCTP driver.
//!
//! This module provides MCTPDriverComponent, which sets up the syscall driver for MCTP,
//! enabling user space applications to send and receive MCTP messages.
//!
//! Each application that handles specific MCTP message types will utilize the MCTP driver
//! instantiated for that particular message type.
//!
//! Usage
//! -----
//! ```ignore
//! use caliptra_mcu_components::mctp_driver_component_static;
//! use caliptra_mcu_components::mctp_driver::MCTPDriverComponent;
//! use kernel::component::Component;
//! use caliptra_mcu_tock_veer::timers::InternalTimers;
//! let spdm_mctp_driver = MCTPDriverComponent::new(
//!     board_kernel,
//!     caliptra_mcu_capsules_runtime::mctp::driver::MCTP_SPDM_DRIVER_NUM,
//!     mux_mctp,
//!     mctp_spdm_msg_types)
//!     .finalize(mctp_driver_component_static!(InternalTimers));
//! ```

use caliptra_mcu_capsules_runtime::mctp::base_protocol::MessageType;
use caliptra_mcu_capsules_runtime::mctp::driver::{MCTPDriver, MCTP_MAX_MESSAGE_SIZE};
use caliptra_mcu_capsules_runtime::mctp::mux::MuxMCTPDriver;
use caliptra_mcu_capsules_runtime::mctp::recv::MCTPRxState;
use caliptra_mcu_capsules_runtime::mctp::send::MCTPSender;
use caliptra_mcu_capsules_runtime::mctp::send::MCTPTxState;
use caliptra_mcu_capsules_runtime::mctp::transport_binding::MCTPI3CBinding;
use capsules_core::virtualizers::virtual_alarm::VirtualMuxAlarm;
use core::mem::MaybeUninit;
use kernel::capabilities;
use kernel::component::Component;
use kernel::deferred_call::DeferredCallClient;
use kernel::hil::time::Alarm;

// Setup static space for the objects.
#[macro_export]
macro_rules! mctp_driver_component_static {
    ($A:ty  $(,)?) => {{
        use caliptra_mcu_capsules_runtime::mctp::driver::MCTPDriver;
        use caliptra_mcu_capsules_runtime::mctp::driver::MCTP_MAX_MESSAGE_SIZE;
        use caliptra_mcu_capsules_runtime::mctp::recv::MCTPRxState;
        use caliptra_mcu_capsules_runtime::mctp::send::MCTPTxState;
        use caliptra_mcu_capsules_runtime::mctp::transport_binding::MCTPI3CBinding;
        use capsules_core::virtualizers::virtual_alarm::VirtualMuxAlarm;

        let tx_state = kernel::static_buf!(
            MCTPTxState<'static, VirtualMuxAlarm<'static, $A>, MCTPI3CBinding<'static>>
        );
        let rx_state = kernel::static_buf!(MCTPRxState<'static>);
        let rx_msg_buf = kernel::static_buf!([u8; MCTP_MAX_MESSAGE_SIZE]);
        let mctp_driver = kernel::static_buf!(MCTPDriver<'static>);
        let buffered_rx_msg = kernel::static_buf!([u8; MCTP_MAX_MESSAGE_SIZE]);
        (tx_state, rx_state, rx_msg_buf, mctp_driver, buffered_rx_msg)
    }};
}

#[macro_export]
macro_rules! mctp_secondary_driver_component_static {
    ($A:ty $(,)?) => {{
        use caliptra_mcu_capsules_runtime::mctp::driver::MCTPDriver;
        use caliptra_mcu_capsules_runtime::mctp::driver::MCTP_MAX_MESSAGE_SIZE;
        use caliptra_mcu_capsules_runtime::mctp::send::MCTPTxState;
        use caliptra_mcu_capsules_runtime::mctp::transport_binding::MCTPI3CBinding;
        use capsules_core::virtualizers::virtual_alarm::VirtualMuxAlarm;

        let tx_state = kernel::static_buf!(
            MCTPTxState<'static, VirtualMuxAlarm<'static, $A>, MCTPI3CBinding<'static>>
        );
        let mctp_driver = kernel::static_buf!(MCTPDriver<'static>);
        let buffered_rx_msg = kernel::static_buf!([u8; MCTP_MAX_MESSAGE_SIZE]);
        (tx_state, mctp_driver, buffered_rx_msg)
    }};
}

pub struct MCTPDriverComponent<A: Alarm<'static> + 'static> {
    board_kernel: &'static kernel::Kernel,
    driver_num: usize,
    mux_mctp: &'static MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, MCTPI3CBinding<'static>>,
    msg_type: MessageType,
    secondary_msg_type: Option<MessageType>,
}

impl<A: Alarm<'static>> MCTPDriverComponent<A> {
    pub fn new(
        board_kernel: &'static kernel::Kernel,
        driver_num: usize,
        mux_mctp: &'static MuxMCTPDriver<
            'static,
            VirtualMuxAlarm<'static, A>,
            MCTPI3CBinding<'static>,
        >,
        msg_type: MessageType,
    ) -> Self {
        Self {
            board_kernel,
            driver_num,
            mux_mctp,
            msg_type,
            secondary_msg_type: None,
        }
    }

    /// Also reassembles `msg_type` for the driver built by `MCTPSecondaryDriverComponent`.
    pub fn with_secondary_msg_type(mut self, msg_type: MessageType) -> Self {
        self.secondary_msg_type = Some(msg_type);
        self
    }
}

impl<A: Alarm<'static>> Component for MCTPDriverComponent<A> {
    type StaticInput = (
        &'static mut MaybeUninit<
            MCTPTxState<'static, VirtualMuxAlarm<'static, A>, MCTPI3CBinding<'static>>,
        >,
        &'static mut MaybeUninit<MCTPRxState<'static>>,
        &'static mut MaybeUninit<[u8; MCTP_MAX_MESSAGE_SIZE]>,
        &'static mut MaybeUninit<MCTPDriver<'static>>,
        &'static mut MaybeUninit<[u8; MCTP_MAX_MESSAGE_SIZE]>,
    );
    type Output = &'static MCTPDriver<'static>;

    fn finalize(self, static_buffer: Self::StaticInput) -> Self::Output {
        let grant_cap = kernel::create_capability!(capabilities::MemoryAllocationCapability);

        let rx_msg_buf = static_buffer.2.write([0; MCTP_MAX_MESSAGE_SIZE]);
        let buffered_rx_msg = static_buffer.4.write([0; MCTP_MAX_MESSAGE_SIZE]);

        let tx_state = static_buffer.0.write(MCTPTxState::new(self.mux_mctp));

        let rx_state = static_buffer
            .1
            .write(MCTPRxState::new(rx_msg_buf, self.msg_type));

        let mctp_driver = static_buffer.3.write(MCTPDriver::new(
            tx_state,
            self.board_kernel.create_grant(self.driver_num, &grant_cap),
            self.msg_type,
            MCTP_MAX_MESSAGE_SIZE,
            buffered_rx_msg,
        ));

        tx_state.set_client(mctp_driver);
        rx_state.set_client(mctp_driver);
        if let Some(msg_type) = self.secondary_msg_type {
            rx_state.set_secondary_msg_type(msg_type);
        }
        self.mux_mctp.add_receiver(rx_state);
        mctp_driver.register();
        mctp_driver
    }
}

/// MCTP driver without an rx state: `primary` reassembles its message type and hands it over.
/// Build `primary` with `with_secondary_msg_type` set to this driver's message type.
pub struct MCTPSecondaryDriverComponent<A: Alarm<'static> + 'static> {
    board_kernel: &'static kernel::Kernel,
    driver_num: usize,
    mux_mctp: &'static MuxMCTPDriver<'static, VirtualMuxAlarm<'static, A>, MCTPI3CBinding<'static>>,
    msg_type: MessageType,
    primary: &'static MCTPDriver<'static>,
}

impl<A: Alarm<'static>> MCTPSecondaryDriverComponent<A> {
    pub fn new(
        board_kernel: &'static kernel::Kernel,
        driver_num: usize,
        mux_mctp: &'static MuxMCTPDriver<
            'static,
            VirtualMuxAlarm<'static, A>,
            MCTPI3CBinding<'static>,
        >,
        msg_type: MessageType,
        primary: &'static MCTPDriver<'static>,
    ) -> Self {
        Self {
            board_kernel,
            driver_num,
            mux_mctp,
            msg_type,
            primary,
        }
    }
}

impl<A: Alarm<'static>> Component for MCTPSecondaryDriverComponent<A> {
    type StaticInput = (
        &'static mut MaybeUninit<
            MCTPTxState<'static, VirtualMuxAlarm<'static, A>, MCTPI3CBinding<'static>>,
        >,
        &'static mut MaybeUninit<MCTPDriver<'static>>,
        &'static mut MaybeUninit<[u8; MCTP_MAX_MESSAGE_SIZE]>,
    );
    type Output = &'static MCTPDriver<'static>;

    fn finalize(self, static_buffer: Self::StaticInput) -> Self::Output {
        let grant_cap = kernel::create_capability!(capabilities::MemoryAllocationCapability);

        let buffered_rx_msg = static_buffer.2.write([0; MCTP_MAX_MESSAGE_SIZE]);
        let tx_state = static_buffer.0.write(MCTPTxState::new(self.mux_mctp));
        let mctp_driver = static_buffer.1.write(MCTPDriver::new(
            tx_state,
            self.board_kernel.create_grant(self.driver_num, &grant_cap),
            self.msg_type,
            MCTP_MAX_MESSAGE_SIZE,
            buffered_rx_msg,
        ));

        tx_state.set_client(mctp_driver);
        self.primary.set_secondary(mctp_driver);
        mctp_driver.register();
        mctp_driver
    }
}
