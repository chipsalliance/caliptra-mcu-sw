// Licensed under the Apache-2.0 license

//! Interrupt-driven Tock driver for Caliptra 2.2 LPCIP Device 0.
//!
//! EP0 reuses the ROM's shared handling from `caliptra-mcu-usb-common`. The
//! driver adds a composite configuration (OCP Recovery interface 0 and DSP0283
//! MCTP interface 1) and the MCTP Bulk EP1 OUT/IN pair.

use core::cell::Cell;

use caliptra_mcu_ocp::usb::descriptors::{
    BmAttributes, ConfigurationDescriptor, EndpointDescriptor, InterfaceDescriptor, MaxPower2mA,
    OcpFunctionalDescriptor, OCP_INTERFACE_STRING_INDEX,
};
use caliptra_mcu_registers_generated::usb_combo::bits::{DevcmdstatT, IntstatT};
use caliptra_mcu_usb_common::lpcip::ep0::{self, Action, Ep0, Ep0Event, Reply};
use caliptra_mcu_usb_common::lpcip::hw::{
    remaining, LpcipHw, ACTIVE, DISABLED, EP0_IN_INT, EP0_OUT_INT, STALL, TOGGLE_RESET,
};
pub use caliptra_mcu_usb_common::{UsbError, UsbParams};
use kernel::utilities::cells::{OptionalCell, TakeCell};
use kernel::ErrorCode;
use tock_registers::interfaces::{Readable, Writeable};
use zerocopy::{Immutable, IntoBytes};

use crate::hil::{BulkRxClient, BulkTxClient, UsbBulkTarget};
use crate::MAX_BULK_PACKET_SIZE;

/// DSP0283 v1.0 MCTP interface number and class/subclass/protocol.
const MCTP_INTERFACE: u8 = 1;
const MCTP_INTERFACE_CODES: [u8; 3] = [0x14, 0x00, 0x01];
const EP1_OUT_ADDRESS: u8 = 0x01;
const EP1_IN_ADDRESS: u8 = 0x81;
/// DSP0283 §6.1.4 High-Speed Bulk `bInterval`.
const BULK_INTERVAL: u8 = 1;

const EP1_OUT_WORD: usize = 4;
const EP1_IN_WORD: usize = 6;
const EP1_OUT_INT: u32 = 1 << (EP1_OUT_WORD / 2);
const EP1_IN_INT: u32 = 1 << (EP1_IN_WORD / 2);
const EP1_OUT_OFFSET: usize = 0x200;
const EP1_IN_OFFSET: usize = 0x400;
const SRAM_REQUIRED: usize = EP1_IN_OFFSET + MAX_BULK_PACKET_SIZE;

const DEV_INT: u32 = IntstatT::DevInt::SET.value;
const SETUP: u32 = DevcmdstatT::Setup::SET.value;
const DEVICE_CHANGES: u32 =
    DevcmdstatT::DconC::SET.value | DevcmdstatT::DsusC::SET.value | DevcmdstatT::DresC::SET.value;

#[derive(IntoBytes, Immutable)]
#[repr(C, packed)]
struct ConfigurationTree {
    configuration: ConfigurationDescriptor,
    ocp_interface: InterfaceDescriptor,
    ocp_functional: OcpFunctionalDescriptor,
    mctp_interface: InterfaceDescriptor,
    endpoints: [EndpointDescriptor; 2],
}

impl ConfigurationTree {
    fn new(params: &UsbParams, max_packet: u16) -> Self {
        Self {
            configuration: ConfigurationDescriptor::ocp(
                size_of::<Self>() as u16,
                2,
                BmAttributes::new(params.self_powered, false),
                MaxPower2mA(params.max_power_2ma),
            ),
            ocp_interface: InterfaceDescriptor::ocp(0, OCP_INTERFACE_STRING_INDEX),
            ocp_functional: OcpFunctionalDescriptor::ocp(64, 64),
            mctp_interface: InterfaceDescriptor::new(MCTP_INTERFACE, 2, MCTP_INTERFACE_CODES, 0),
            endpoints: [
                EndpointDescriptor::bulk(EP1_OUT_ADDRESS, max_packet, BULK_INTERVAL),
                EndpointDescriptor::bulk(EP1_IN_ADDRESS, max_packet, BULK_INTERVAL),
            ],
        }
    }
}

struct BulkEndpoint {
    word: usize,
    int: u32,
    offset: usize,
    halted: Cell<bool>,
    toggle_reset: Cell<bool>,
}

impl BulkEndpoint {
    const fn new(word: usize, int: u32, offset: usize) -> Self {
        Self {
            word,
            int,
            offset,
            halted: Cell::new(false),
            toggle_reset: Cell::new(true),
        }
    }
}

type TxBuffer = Option<&'static mut [u8]>;

/// LPCIP Device 0 exposing OCP Recovery and DSP0283 MCTP over Bulk EP1.
pub struct LpcipUsbBulkDriver<'a> {
    hw: LpcipHw,
    ep0: Ep0,
    enabled: Cell<bool>,
    connected: Cell<bool>,
    address: Cell<u8>,
    configuration: Cell<u8>,
    ep1_out: BulkEndpoint,
    ep1_in: BulkEndpoint,
    rx_buffer: TakeCell<'static, [u8]>,
    /// The in-flight Bulk IN buffer; at most one transfer is outstanding.
    tx_buffer: TakeCell<'static, [u8]>,
    tx_client: OptionalCell<&'a dyn BulkTxClient>,
    rx_client: OptionalCell<&'a dyn BulkRxClient>,
}

impl<'a> LpcipUsbBulkDriver<'a> {
    pub const fn new(params: UsbParams) -> Self {
        Self {
            hw: LpcipHw::new(params),
            ep0: Ep0::new(),
            enabled: Cell::new(false),
            connected: Cell::new(false),
            address: Cell::new(0),
            configuration: Cell::new(0),
            ep1_out: BulkEndpoint::new(EP1_OUT_WORD, EP1_OUT_INT, EP1_OUT_OFFSET),
            ep1_in: BulkEndpoint::new(EP1_IN_WORD, EP1_IN_INT, EP1_IN_OFFSET),
            rx_buffer: TakeCell::empty(),
            tx_buffer: TakeCell::empty(),
            tx_client: OptionalCell::empty(),
            rx_client: OptionalCell::empty(),
        }
    }

    fn bulk_endpoint(&self, address: u16) -> Option<&BulkEndpoint> {
        match u8::try_from(address).ok()? {
            EP1_OUT_ADDRESS => Some(&self.ep1_out),
            EP1_IN_ADDRESS => Some(&self.ep1_in),
            _ => None,
        }
    }

    fn finish_tx(&self, buffer: TxBuffer, result: Result<(), ErrorCode>) {
        if let Some(buffer) = buffer {
            self.tx_client
                .map(|client| client.send_done(buffer, result));
        }
    }

    fn arm(&self, ep: &BulkEndpoint, length: usize) -> Result<(), UsbError> {
        let mut word = self
            .hw
            .descriptor(ep.offset, length, MAX_BULK_PACKET_SIZE)?
            | ACTIVE;
        if ep.toggle_reset.take() {
            word |= TOGGLE_RESET;
        }
        self.hw.write_word(ep.word, word)
    }

    fn arm_rx(&self) {
        let ep = &self.ep1_out;
        if self.configuration.get() == 0
            || ep.halted.get()
            || self.hw.is_active(ep.word) != Ok(false)
        {
            return;
        }
        let length = self.rx_buffer.map_or(0, |buffer| buffer.len());
        if length > 0 {
            let _ = self.arm(ep, length.min(MAX_BULK_PACKET_SIZE));
        }
    }

    /// Cancel both bulk endpoints and either idle them (`enable`) or disable
    /// them. Clears halts and data toggles; returns the cancelled TX buffer.
    fn configure_bulk(&self, enable: bool) -> TxBuffer {
        let cancelled = self.tx_buffer.take();
        let _ = self.hw.cancel(EP1_OUT_INT | EP1_IN_INT);
        for ep in [&self.ep1_out, &self.ep1_in] {
            ep.halted.set(false);
            ep.toggle_reset.set(true);
            let word = match enable {
                true => self.hw.descriptor(ep.offset, 0, MAX_BULK_PACKET_SIZE),
                false => Ok(DISABLED),
            };
            let _ = self.hw.write_word(ep.word, word.unwrap_or(DISABLED));
        }
        self.arm_rx();
        cancelled
    }

    fn set_halt(&self, ep: &BulkEndpoint, halt: bool) -> TxBuffer {
        let cancelled = match ep.word {
            EP1_IN_WORD => self.tx_buffer.take(),
            _ => None,
        };
        let _ = self.hw.cancel(ep.int);
        ep.halted.set(halt);
        ep.toggle_reset.set(true);
        let word = self.hw.descriptor(ep.offset, 0, MAX_BULK_PACKET_SIZE);
        let word = word.map_or(DISABLED, |word| if halt { word | STALL } else { word });
        let _ = self.hw.write_word(ep.word, word);
        self.arm_rx();
        cancelled
    }

    /// Return to the Default state after detach, bus reset or disable.
    fn reset_device(&self) -> TxBuffer {
        let _ = self.ep0.cancel(&self.hw);
        self.ep0.reset();
        self.address.set(0);
        self.configuration.set(0);
        self.configure_bulk(false)
    }

    /// Answer a SETUP: EP1 halt and MCTP alternate-setting requests here, the
    /// rest through the shared ROM responder.
    fn respond_setup(&self) -> Result<TxBuffer, UsbError> {
        let setup = self.hw.read_setup()?;
        self.ep0.cancel(&self.hw)?;
        let value = u16::from_le_bytes(setup.w_value);
        let index = u16::from_le_bytes(setup.w_index);
        let length = setup.data_length();
        let configured = self.configuration.get() != 0;
        let mut cancelled = None;
        let reply = match (
            setup.bm_request_type.0,
            setup.b_request,
            self.bulk_endpoint(index),
        ) {
            // GET_STATUS(endpoint) on EP1.
            (0x82, 0, Some(ep)) if configured && value == 0 && length == 2 => {
                Reply::read(&[u8::from(ep.halted.get()), 0], 2)
            }
            // CLEAR_FEATURE / SET_FEATURE(ENDPOINT_HALT) on EP1.
            (0x02, request @ (1 | 3), Some(ep)) if configured && value == 0 && length == 0 => {
                cancelled = self.set_halt(ep, request == 3);
                Ok(Reply::status(Action::None))
            }
            // SET_INTERFACE(MCTP, 0) resets both bulk endpoints.
            (0x01, 11, _)
                if configured
                    && value == 0
                    && index == u16::from(MCTP_INTERFACE)
                    && length == 0 =>
            {
                cancelled = self.configure_bulk(true);
                Ok(Reply::status(Action::None))
            }
            _ => ep0::request(
                &self.hw.params,
                &setup,
                self.address.get(),
                self.configuration.get(),
                2,
                // Other Speed Configuration describes Full-Speed Bulk (64 bytes).
                || {
                    let max_packet = match setup.w_value[1] {
                        7 => 64,
                        _ => MAX_BULK_PACKET_SIZE as u16,
                    };
                    ConfigurationTree::new(&self.hw.params, max_packet)
                },
            ),
        };
        self.ep0.respond(&self.hw, reply)?;
        Ok(cancelled)
    }

    fn handle_setup(&self) {
        let cancelled = self.respond_setup().unwrap_or_else(|_| {
            let _ = self.ep0.stall(&self.hw);
            None
        });
        // Publish the prepared EP0 response before releasing the SETUP hold.
        self.hw.command(self.address.get(), true, SETUP);
        self.finish_tx(cancelled, Err(ErrorCode::CANCEL));
    }

    fn commit(&self, action: Action) {
        match action {
            Action::Address(address) => {
                self.address.set(address);
                self.hw.command(address, true, 0);
            }
            Action::Configuration(configuration) => {
                self.configuration.set(configuration);
                let cancelled = self.configure_bulk(configuration != 0);
                self.finish_tx(cancelled, Err(ErrorCode::CANCEL));
            }
            Action::None => {}
        }
    }

    /// Handle VBUS, connect, suspend and bus-reset changes. Returns `true` if
    /// endpoint events from this interrupt must be ignored.
    fn handle_device_event(&self) -> bool {
        let command = self.hw.params.registers.dev0_csr_devcmdstat.get();
        let changes = command & DEVICE_CHANGES;
        let vbus = command & DevcmdstatT::VbusDebounced::SET.value != 0;
        let was_connected = self.connected.replace(vbus);
        match (was_connected, vbus) {
            (false, false) => {
                self.hw.command(0, true, changes);
                return true;
            }
            (false, true) => {
                self.hw.command(0, true, changes);
                if self.hw.params.enable_hub {
                    let _ = self.hw.configure_hub(true);
                }
                return false;
            }
            (true, true) if command & DevcmdstatT::DresC::SET.value == 0 => {
                self.hw.command(self.address.get(), true, changes);
                return false;
            }
            // VBUS lost or bus reset.
            _ => {}
        }
        let cancelled = self.reset_device();
        // Keep DEV_EN|DCON set so returning VBUS reconnects and raises DevInt.
        self.hw.command(0, true, changes | SETUP);
        if !vbus && self.hw.params.enable_hub {
            let _ = self.hw.configure_hub(false);
        }
        self.finish_tx(cancelled, Err(ErrorCode::CANCEL));
        true
    }

    fn handle_bulk_out_complete(&self) {
        let ep = &self.ep1_out;
        if self.configuration.get() == 0 || ep.halted.get() {
            return;
        }
        let Ok(word) = self.hw.read_word(ep.word) else {
            return;
        };
        if word & ACTIVE != 0 {
            return;
        }
        let Some(buffer) = self.rx_buffer.take() else {
            return;
        };
        let armed = buffer.len().min(MAX_BULK_PACKET_SIZE);
        let received = armed.saturating_sub(remaining(word));
        if let Some(data) = buffer.get_mut(..received) {
            let _ = self.hw.read_bytes(ep.offset, data);
        }
        match self.rx_client.get() {
            Some(client) => client.receive_complete(buffer, received),
            None => {
                self.rx_buffer.replace(buffer);
                self.arm_rx();
            }
        }
    }

    /// Top-half handler for the platform's USB interrupt.
    pub fn handle_interrupt(&self) {
        if !self.enabled.get() {
            return;
        }
        let intstat_register = &self.hw.params.registers.dev0_csr_intstat;
        let intstat = intstat_register.get();
        if intstat & DEV_INT != 0 {
            intstat_register.set(DEV_INT);
            if self.handle_device_event() {
                return;
            }
        }

        // Commit a finished EP0 status stage before handling a new SETUP.
        match self.ep0.service(&self.hw) {
            Ok(Ep0Event::Committed(action)) => self.commit(action),
            // A stray EP0 IN completion, for example after a stall.
            Ok(Ep0Event::Idle) if intstat & EP0_IN_INT != 0 => intstat_register.set(EP0_IN_INT),
            Ok(_) => {}
            Err(_) => {
                let _ = self.ep0.stall(&self.hw);
            }
        }
        // Only EP0 OUT interrupts qualify a SETUP, so OCP SETUPs claimed by
        // hardware are left alone. Re-read DEVCMDSTAT after the acknowledgment
        // so a SETUP arriving in between is not lost.
        if intstat & EP0_OUT_INT != 0 {
            intstat_register.set(EP0_OUT_INT);
            if self.hw.params.registers.dev0_csr_devcmdstat.get() & SETUP != 0 {
                self.handle_setup();
            }
        }

        // EP1 IN before EP1 OUT so TX is free before an RX callback replies.
        if intstat & EP1_IN_INT != 0 {
            intstat_register.set(EP1_IN_INT);
            if self.hw.is_active(EP1_IN_WORD) == Ok(false) {
                self.finish_tx(self.tx_buffer.take(), Ok(()));
            }
        }
        if intstat & EP1_OUT_INT != 0 {
            intstat_register.set(EP1_OUT_INT);
            self.handle_bulk_out_complete();
        }
    }
}

impl<'a> UsbBulkTarget<'a> for LpcipUsbBulkDriver<'a> {
    fn enable(&self) -> Result<(), ErrorCode> {
        self.enabled.set(false);
        self.connected.set(false);
        self.hw.command(0, false, 0);
        let result = self.hw.validate().and_then(|()| {
            if self.hw.params.enable_hub {
                self.hw.configure_hub(false)?;
            }
            self.hw.init(SRAM_REQUIRED)
        });
        if let Err(error) = result {
            caliptra_mcu_romtime::println!("[mcu-runtime-usb] enable failed: {:?}", error);
            return Err(ErrorCode::FAIL);
        }
        let cancelled = self.reset_device();
        self.hw
            .params
            .registers
            .dev0_csr_inten
            .set(DEV_INT | EP0_OUT_INT | EP0_IN_INT | EP1_OUT_INT | EP1_IN_INT);
        self.enabled.set(true);
        // Assert DEV_EN|DCON now so the device connects as soon as VBUS is present.
        self.hw.command(0, true, 0);
        if self.hw.params.registers.dev0_csr_devcmdstat.get()
            & DevcmdstatT::VbusDebounced::SET.value
            != 0
        {
            self.connected.set(true);
            if self.hw.params.enable_hub {
                let _ = self.hw.configure_hub(true);
            }
        }
        self.finish_tx(cancelled, Err(ErrorCode::CANCEL));
        Ok(())
    }

    fn disable(&self) {
        self.enabled.set(false);
        self.connected.set(false);
        self.hw.params.registers.dev0_csr_inten.set(0);
        let cancelled = self.reset_device();
        self.hw.command(0, false, 0);
        if self.hw.params.enable_hub {
            let _ = self.hw.configure_hub(false);
        }
        self.finish_tx(cancelled, Err(ErrorCode::CANCEL));
    }

    fn set_rx_buffer(&self, rx_buf: &'static mut [u8]) {
        self.rx_buffer.replace(rx_buf);
        self.arm_rx();
    }

    /// Send one short Bulk IN packet. `len` must be below the 512-byte maximum
    /// packet size, so no trailing zero-length packet is ever needed.
    fn transmit(
        &self,
        tx_buf: &'static mut [u8],
        len: usize,
    ) -> Result<(), (ErrorCode, &'static mut [u8])> {
        if !self.enabled.get() || self.configuration.get() == 0 {
            return Err((ErrorCode::OFF, tx_buf));
        }
        if self.ep1_in.halted.get() || self.tx_buffer.is_some() {
            return Err((ErrorCode::BUSY, tx_buf));
        }
        let Some(data) = tx_buf.get(..len).filter(|_| len < MAX_BULK_PACKET_SIZE) else {
            return Err((ErrorCode::SIZE, tx_buf));
        };
        if self.hw.write_bytes(EP1_IN_OFFSET, data).is_err() || self.arm(&self.ep1_in, len).is_err()
        {
            return Err((ErrorCode::FAIL, tx_buf));
        }
        self.tx_buffer.replace(tx_buf);
        Ok(())
    }

    fn set_tx_client(&self, client: &'a dyn BulkTxClient) {
        self.tx_client.set(client);
    }

    fn set_rx_client(&self, client: &'a dyn BulkRxClient) {
        self.rx_client.set(client);
    }
}
