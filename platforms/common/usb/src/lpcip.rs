// Licensed under the Apache-2.0 license

pub mod ep0;
pub mod hw;

use caliptra_mcu_ocp::usb::descriptors::*;
use caliptra_mcu_ocp::usb::setup::SetupPacket;
use caliptra_mcu_registers_generated::{usb_combo, usb_dev0_mem};
use caliptra_mcu_romtime::StaticRef;
use tock_registers::interfaces::{ReadWriteable, Readable};
use usb_combo::bits::DevcmdstatT;

#[cfg(feature = "test-stress")]
mod stress;
#[cfg(feature = "test-stress")]
pub use stress::{UsbStressBuffers, UsbStressDriver};

use ep0::{Action, Ep0, Ep0Event, Reply};
use hw::{LpcipHw, EP0_IN_OFFSET, EP0_OUT_INT, EP0_PACKET_SIZE};

/// All caller-supplied USB configuration. No release identity or mapping default.
pub struct UsbParams {
    /// Secondary controllers must not change the shared PHY, hub or recovery path.
    pub shared_phy_owner: bool,
    pub registers: StaticRef<usb_combo::regs::UsbCombo>,
    /// Dedicated Device 0 SRAM; the driver reserves its first 448 bytes.
    pub packet_memory: StaticRef<usb_dev0_mem::regs::UsbDev0Mem>,
    pub vendor_id: u16,
    pub product_id: u16,
    pub device_revision: u16,
    pub self_powered: bool,
    /// Maximum current drawn from USB VBUS, in 2 mA units.
    pub max_power_2ma: u8,
    /// Currently unsupported: initialization rejects `true`.
    pub remote_wakeup: bool,
    /// Currently unsupported: initialization rejects `true` because link speed is hub-owned.
    pub force_full_speed: bool,
    /// Select the hardware-serviced hub with Device 0 on port 1.
    pub enable_hub: bool,
    /// Enable verbose bring-up/link logs without suppressing caller-reported errors.
    pub enable_logs: bool,
    /// Maximum MMIO polls per PHY access, VBUS wait or endpoint cancellation.
    pub poll_limit: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UsbError {
    InvalidParameters,
    InvalidDescriptor,
    InvalidPacketMemory,
    UnsupportedPhyInterface,
    UnsupportedRemoteWakeup,
    PhyAccessTimeout,
    PhyIdentityMismatch,
    PhyConfigurationMismatch,
    HubConfigurationMismatch,
    VbusTimeout,
    CancellationTimeout,
    RecoveryPathEnabled,
    NotInitialized,
    UnsupportedRequest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UsbPoll {
    Idle,
    Progress,
    BusReset,
    Stalled,
    ConfigurationChanged(u8),
    Disconnected,
}

pub struct LpcipUsbDriver {
    hw: LpcipHw,
    ep0: Ep0,
    address: u8,
    configuration: u8,
    initialized: bool,
    connected: bool,
    status_only: bool,
    #[cfg(feature = "test-stress")]
    nak_interrupts: u32,
}

impl LpcipUsbDriver {
    pub const fn new(params: UsbParams) -> Self {
        Self {
            hw: LpcipHw::new(params),
            ep0: Ep0::new(),
            address: 0,
            configuration: 0,
            initialized: false,
            connected: false,
            status_only: false,
            #[cfg(feature = "test-stress")]
            nak_interrupts: 0,
        }
    }

    pub fn configuration(&self) -> u8 {
        self.configuration
    }

    /// Disable hardware OCP claims and serve diagnostic reads through EP0.
    pub fn enter_status_only(&mut self) {
        self.hw.params.registers.recovery_caliptra_ctrl.modify(
            usb_combo::bits::CaliptraCtrl::OcpPathDisable::SET
                + usb_combo::bits::CaliptraCtrl::OcpClaimAbort::SET,
        );
        self.status_only = true;
    }

    /// Disconnect, initialize SRAM/ULPI, validate the reference PHY and wait for VBUS
    /// before asserting DCON. Errors leave Device 0 disconnected with its clock on.
    pub fn initialize(&mut self) -> Result<(), UsbError> {
        #[cfg(feature = "test-stress")]
        {
            self.nak_interrupts = 0;
        }
        let params = &self.hw.params;
        if params.enable_logs {
            caliptra_mcu_romtime::println!(
                "[usb] Initializing Device 0: hub={} force_full_speed={}",
                params.enable_hub,
                params.force_full_speed
            );
        }
        self.initialized = false;
        self.connected = false;
        self.address = 0;
        self.configuration = 0;
        self.ep0.reset();
        self.command(false, 0);
        self.hw.validate()?;
        if self.hw.params.enable_hub {
            self.hw.configure_hub(false)?;
        }
        self.hw.init(EP0_IN_OFFSET + EP0_PACKET_SIZE)?;
        let registers = self.hw.params.registers;
        self.hw.wait(
            || {
                registers
                    .dev0_csr_devcmdstat
                    .is_set(DevcmdstatT::VbusDebounced)
            },
            UsbError::VbusTimeout,
        )?;
        self.command(true, 0);
        if self.hw.params.enable_hub {
            self.hw.configure_hub(true)?;
        }
        self.initialized = true;
        self.connected = true;
        if self.hw.params.enable_logs {
            caliptra_mcu_romtime::println!("[usb] Device 0 connected after PHY/VBUS readiness");
        }
        Ok(())
    }

    fn command(&self, connected: bool, clear: u32) {
        #[cfg(feature = "test-stress")]
        let clear = clear | self.nak_interrupts;
        self.hw.command(self.address, connected, clear);
    }

    fn setup(&mut self) -> Result<UsbPoll, UsbError> {
        let setup = self.hw.read_setup()?;
        self.ep0.cancel(&self.hw)?;
        let reply = if self.status_only && matches!(setup.bm_request_type.0, 0x21 | 0xa1) {
            Self::status_request(self.hw.params.registers, &setup)
        } else {
            request(&self.hw.params, &setup, self.address, self.configuration)
        };
        let result = if self.ep0.respond(&self.hw, reply)? {
            UsbPoll::Stalled
        } else {
            UsbPoll::Progress
        };
        // Publish the prepared response before releasing the SETUP hold.
        self.command(true, DevcmdstatT::Setup::SET.value);
        Ok(result)
    }

    fn status_request(
        registers: StaticRef<usb_combo::regs::UsbCombo>,
        setup: &SetupPacket,
    ) -> Result<Reply, UsbError> {
        if setup.bm_request_type.0 != 0xa1
            || setup.b_request != 0
            || setup.w_value[1] != 0
            || setup.w_index != [0, 0]
        {
            return Err(UsbError::UnsupportedRequest);
        }
        let words = match setup.w_value[0] {
            0x22 => (
                [
                    registers.recovery_prot_cap_0.get(),
                    registers.recovery_prot_cap_1.get(),
                    registers.recovery_prot_cap_2.get(),
                    registers.recovery_prot_cap_3.get(),
                    0,
                    0,
                ],
                15,
            ),
            0x23 => (
                [
                    registers.recovery_device_id_0.get(),
                    registers.recovery_device_id_1.get(),
                    registers.recovery_device_id_2.get(),
                    registers.recovery_device_id_3.get(),
                    registers.recovery_device_id_4.get(),
                    registers.recovery_device_id_5.get(),
                ],
                24,
            ),
            0x24 => (
                [
                    registers.recovery_device_status_0.get(),
                    registers.recovery_device_status_1.get(),
                    0,
                    0,
                    0,
                    0,
                ],
                7,
            ),
            0x27 => ([registers.recovery_recovery_status.get(), 0, 0, 0, 0, 0], 2),
            0x28 => ([registers.recovery_hw_status.get(), 0, 0, 0, 0, 0], 4),
            0x2e => (
                [
                    registers.recovery_indirect_fifo_status_0.get(),
                    registers.recovery_indirect_fifo_status_1.get(),
                    registers.recovery_indirect_fifo_status_2.get(),
                    registers.recovery_indirect_fifo_status_3.get(),
                    registers.recovery_indirect_fifo_status_4.get(),
                    0,
                ],
                20,
            ),
            _ => return Err(UsbError::UnsupportedRequest),
        };
        let mut data = [0; 24];
        for (bytes, word) in data.chunks_exact_mut(4).zip(words.0) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        Reply::read(&data[..words.1], usize::from(setup.data_length()))
    }

    pub fn poll(&mut self) -> Result<UsbPoll, UsbError> {
        if !self.initialized {
            return Err(UsbError::NotInitialized);
        }
        let command = self.hw.params.registers.dev0_csr_devcmdstat.get();
        if command & DevcmdstatT::VbusDebounced::SET.value == 0 {
            if !self.connected {
                return Ok(UsbPoll::Idle);
            }
            self.ep0.cancel(&self.hw)?;
            self.address = 0;
            self.command(false, 0);
            if self.hw.params.enable_hub {
                self.hw.configure_hub(false)?;
            }
            self.connected = false;
            self.configuration = 0;
            self.ep0.reset();
            if self.hw.params.enable_logs {
                caliptra_mcu_romtime::println!("[usb] VBUS lost; Device 0 disconnected");
            }
            return Ok(UsbPoll::Disconnected);
        }
        if !self.connected {
            self.command(true, 0);
            if self.hw.params.enable_hub {
                self.hw.configure_hub(true)?;
            }
            self.connected = true;
            if self.hw.params.enable_logs {
                caliptra_mcu_romtime::println!("[usb] VBUS restored; Device 0 reconnected");
            }
            return Ok(UsbPoll::BusReset);
        }
        if command & DevcmdstatT::DresC::SET.value != 0 {
            self.ep0.cancel(&self.hw)?;
            self.address = 0;
            self.configuration = 0;
            self.ep0.reset();
            self.command(true, DevcmdstatT::DresC::SET.value);
            if self.hw.params.enable_logs {
                caliptra_mcu_romtime::println!(
                    "[usb] Bus reset; address and configuration cleared"
                );
            }
            return Ok(UsbPoll::BusReset);
        }
        // Leave EP0 buffers and SETUP untouched while hardware owns an OCP request.
        // Sample INTSTAT now: servicing a Status-OUT stage acknowledges the same bit.
        let registers = self.hw.params.registers;
        let ep0_out = || registers.dev0_csr_intstat.get() & EP0_OUT_INT != 0;
        let ep0_out_before = ep0_out();
        if command & DevcmdstatT::Setup::SET.value != 0
            && !self.hw.firmware_setup_pending(ep0_out_before)
        {
            return Ok(UsbPoll::Idle);
        }
        // A new SETUP may arrive right after the previous status ACK: commit the
        // acknowledged action, then re-read SETUP so both are handled together.
        let event = match self.ep0.service(&self.hw)? {
            Ep0Event::Committed(Action::Address(address)) => {
                // Selected RTL latches the next SETUP token's address.
                self.address = address;
                self.command(true, 0);
                if self.hw.params.enable_logs {
                    caliptra_mcu_romtime::println!("[usb] Address set to {}", address);
                }
                UsbPoll::Progress
            }
            Ep0Event::Committed(Action::Configuration(configuration)) => {
                self.configuration = configuration;
                if self.hw.params.enable_logs {
                    caliptra_mcu_romtime::println!("[usb] Configuration set to {}", configuration);
                }
                UsbPoll::ConfigurationChanged(configuration)
            }
            Ep0Event::Committed(Action::None) | Ep0Event::Progress => UsbPoll::Progress,
            Ep0Event::Stalled => UsbPoll::Stalled,
            Ep0Event::Idle => UsbPoll::Idle,
        };
        if self.hw.firmware_setup_pending(ep0_out_before || ep0_out()) {
            return self.setup();
        }
        Ok(event)
    }
}

/// Standard requests for the OCP Recovery-only configuration.
fn request(
    params: &UsbParams,
    setup: &SetupPacket,
    address: u8,
    configuration: u8,
) -> Result<Reply, UsbError> {
    ep0::request(params, setup, address, configuration, 1, || {
        ConfigurationTree::ocp(
            BmAttributes::new(params.self_powered, false),
            MaxPower2mA(params.max_power_2ma),
            Some(0),
            64,
            64,
        )
    })
}

#[cfg(test)]
mod tests;
