// Licensed under the Apache-2.0 license

//! MCTP-over-USB loopback: echo every test-type message back to its sender.
//! MCTP Control requests are answered by the mux itself.

use caliptra_mcu_capsules_runtime::mctp::base_protocol::{MessageType, MCTP_TAG_MASK};
use caliptra_mcu_capsules_runtime::mctp::driver::MCTP_MAX_MESSAGE_SIZE;
use caliptra_mcu_capsules_runtime::mctp::mux::MuxMCTPDriver;
use caliptra_mcu_capsules_runtime::mctp::recv::{MCTPRxClient, MCTPRxState};
use caliptra_mcu_capsules_runtime::mctp::send::{MCTPSender, MCTPTxClient, MCTPTxState};
use caliptra_mcu_capsules_runtime::mctp::usb_binding::MCTPUsbBinding;
use caliptra_mcu_tock_veer::timers::InternalTimers;
use capsules_core::virtualizers::virtual_alarm::VirtualMuxAlarm;
use kernel::static_init;
use kernel::utilities::cells::MapCell;
use kernel::utilities::leasable_buffer::SubSliceMut;
use kernel::ErrorCode;

type UsbMux = MuxMCTPDriver<
    'static,
    VirtualMuxAlarm<'static, InternalTimers<'static>>,
    MCTPUsbBinding<'static>,
>;

struct EchoResponder<'a> {
    sender: &'a dyn MCTPSender<'a>,
    tx_buf: MapCell<SubSliceMut<'static, u8>>,
}

impl MCTPRxClient for EchoResponder<'_> {
    fn receive(
        &self,
        src_eid: u8,
        msg_type: u8,
        msg_tag: u8,
        msg_payload: &[u8],
        msg_len: usize,
        _recv_time: u32,
    ) {
        let Some(mut buf) = self.tx_buf.take() else {
            return;
        };
        buf.reset();
        let len = msg_len.min(buf.len()).min(msg_payload.len());
        buf[..len].copy_from_slice(&msg_payload[..len]);
        buf.slice(0..len);
        if let Err(buf) = self
            .sender
            .send_msg(msg_type, src_eid, msg_tag & MCTP_TAG_MASK, buf)
        {
            self.tx_buf.replace(buf);
        }
    }
}

impl MCTPTxClient for EchoResponder<'_> {
    fn send_done(
        &self,
        _dest_eid: u8,
        _msg_type: u8,
        _msg_tag: u8,
        _result: Result<(), ErrorCode>,
        msg_buf: SubSliceMut<'static, u8>,
    ) {
        self.tx_buf.replace(msg_buf);
    }
}

pub fn test_mctp_usb_loopback(mux_mctp: &'static UsbMux) {
    // SAFETY: called once during board initialization.
    unsafe {
        let rx_msg_buf = static_init!([u8; MCTP_MAX_MESSAGE_SIZE], [0; MCTP_MAX_MESSAGE_SIZE]);
        let tx_msg_buf = static_init!([u8; MCTP_MAX_MESSAGE_SIZE], [0; MCTP_MAX_MESSAGE_SIZE]);
        let tx_state = static_init!(
            MCTPTxState<
                'static,
                VirtualMuxAlarm<'static, InternalTimers<'static>>,
                MCTPUsbBinding<'static>,
            >,
            MCTPTxState::new(mux_mctp)
        );
        let rx_state = static_init!(
            MCTPRxState<'static>,
            MCTPRxState::new(rx_msg_buf, MessageType::TestMsgType)
        );
        let responder = static_init!(
            EchoResponder<'static>,
            EchoResponder {
                sender: tx_state,
                tx_buf: MapCell::new(SubSliceMut::new(tx_msg_buf)),
            }
        );
        tx_state.set_client(responder);
        rx_state.set_client(responder);
        mux_mctp.add_receiver(rx_state);
    }
}
