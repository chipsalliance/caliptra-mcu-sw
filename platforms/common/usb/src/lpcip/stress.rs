// Licensed under the Apache-2.0 license

//! CST1 test-stress personality: alternate 0 is inactive; 1 retains EP1 bulk.
//! Version 5 advertises up to 84 static profiles: adjacent odd-OUT/even-IN
//! pairs, then same-number EP2, EP1, EP3..EP14, each in BB/BI/IB/II order.
//! Only one OUT/IN pair is active; SET_INTERFACE commits after the EP0 status
//! ACK. Limits derive from CONFIG, not a fixed controller endpoint count.
//!
//! Requires chipsalliance/usb2#199 (937d330): TR resets DATA0 regardless of RF.
//! Normal interrupt entries use T=RF=1/TR=0. DATA0 reset uses an inactive
//! periodic T=TR=1/RF=0 entry, decoded as interrupt by the new RTL.
//! Each direction waits for its event and EPTOGGLE=0 before normal rearming.
//! Vendor IN 0x63 reports mapping version, OUT/IN limits, selected endpoint
//! numbers/types and alternate. Capability bit 4 advertises this layout.
//! Optional tracing uses OUT 0x64 (0=start/clear, 1=stop), IN 0x65
//! (wValue=record index) and IN 0x66 (metadata); records freeze at capacity.
//!
//! Capability bit 5 adds a separate trailing EP1 ISO loopback alternate
//! (86 at full limits), leaving the 84 sweep profiles unchanged. ISO uses
//! T=1/RF=TR=0 with no toggle-reset handshake or halt. IN 0x68 returns version,
//! ISO alternate, u16 packet/received sizes, ready/active bytes and u32 OUT/IN
//! counts (16 bytes, little-endian). Schedule OUT, poll ready, then IN; this
//! is a one-packet echo, not streaming/high-bandwidth qualification.

use super::ep0::needs_zlp;
use super::hw::{
    ACTIVE, DISABLED, EP0_IN_OFFSET as IN_OFFSET, EP0_OUT_OFFSET as OUT_OFFSET,
    EP0_PACKET_SIZE as PACKET_SIZE, SETUP_OFFSET, STALL, TOGGLE_RESET,
};
use super::*;
use tock_registers::interfaces::{ReadWriteable, Writeable};
use usb_combo::bits::{CaliptraCtrl, ConfigT};
use zerocopy::IntoBytes;

#[cfg(test)]
const BULK_OUT: usize = 4;
#[cfg(test)]
const BULK_IN: usize = 6;
const BULK_OUT_BUFFER: usize = 0x200;
const BULK_IN_BUFFER: usize = 0x400;
const BULK_MAX: usize = 512;
const CONTROL_MAX: usize = 1024;
const RESPONSE_MAX: usize = 2048;
const TRACE_CAPACITY: usize = 32;
const TRACE_WORDS: usize = 16;
const TOGGLE: u32 = 1 << 27;
const ENDPOINT_TYPE: u32 = 1 << 26;
// Bit 27 selects interrupt behavior when T=1; TR no longer loads it as a toggle.
const INTERRUPT_TYPE: u32 = ENDPOINT_TYPE | (1 << 27);

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
enum TransferType {
    Isochronous = 1,
    Bulk = 2,
    Interrupt = 3,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct EndpointProfile {
    out: u8,
    input: u8,
    out_type: TransferType,
    in_type: TransferType,
}

impl EndpointProfile {
    fn pair_count(physical: u32) -> u32 {
        let out_max = physical.div_ceil(2);
        let in_max = physical / 2;
        out_max.div_ceil(2).min(in_max / 2)
    }

    const DEFAULT: Self = Self {
        out: 1,
        input: 1,
        out_type: TransferType::Bulk,
        in_type: TransferType::Bulk,
    };

    const ISO_LOOPBACK: Self = Self {
        out: 1,
        input: 1,
        out_type: TransferType::Isochronous,
        in_type: TransferType::Isochronous,
    };

    fn iso_alternate(physical: u32) -> u8 {
        (2 + 4 * (Self::pair_count(physical) + physical / 2)) as u8
    }

    fn for_alternate(alternate: u8, physical: u32) -> Option<Self> {
        if alternate <= 1 {
            return Some(Self::DEFAULT);
        }
        if physical >= 2 && alternate == Self::iso_alternate(physical) {
            return Some(Self::ISO_LOOPBACK);
        }
        let in_max = physical / 2;
        let index = u32::from(alternate - 2);
        let different_count = Self::pair_count(physical) * 4;
        if index >= different_count {
            let same_index = index - different_count;
            if same_index >= in_max * 4 {
                return None;
            }
            let mut endpoint = same_index / 4 + 1;
            // Preserve the version 4 EP2 bulk baseline's alternate number.
            if in_max >= 2 && endpoint <= 2 {
                endpoint = 3 - endpoint;
            }
            return Some(Self {
                out: endpoint as u8,
                input: endpoint as u8,
                out_type: if same_index & 2 != 0 {
                    TransferType::Interrupt
                } else {
                    TransferType::Bulk
                },
                in_type: if same_index & 1 != 0 {
                    TransferType::Interrupt
                } else {
                    TransferType::Bulk
                },
            });
        }
        Some(Self {
            out: (index / 4 * 2 + 1) as u8,
            input: (index / 4 * 2 + 2) as u8,
            out_type: if index & 2 != 0 {
                TransferType::Interrupt
            } else {
                TransferType::Bulk
            },
            in_type: if index & 1 != 0 {
                TransferType::Interrupt
            } else {
                TransferType::Bulk
            },
        })
    }
}

#[derive(Clone, Copy)]
enum ControlAction {
    Standard(Action),
    Alternate(u8),
    Mode(u8),
    Halt { input: bool, halted: bool },
    Store(usize),
    SourceLength(usize),
    Trace(bool),
}

enum Response {
    Read(usize),
    Write(usize),
    Status(ControlAction),
}

enum ControlStage {
    Idle,
    Read {
        total: usize,
        sent: usize,
        requested: usize,
        zlp: bool,
    },
    Write {
        total: usize,
        received: usize,
        armed: usize,
    },
    StatusOut,
    StatusIn(ControlAction),
}

/// Caller-owned software buffers. Initialize statically to avoid startup stack temporaries.
pub struct UsbStressBuffers {
    data: [u8; RESPONSE_MAX],
    stored: [u8; CONTROL_MAX],
    sink_data: [u8; BULK_MAX],
    trace: [[u32; TRACE_WORDS]; TRACE_CAPACITY],
}

impl UsbStressBuffers {
    pub const fn new() -> Self {
        Self {
            data: [0; RESPONSE_MAX],
            stored: [0; CONTROL_MAX],
            sink_data: [0; BULK_MAX],
            trace: [[0; TRACE_WORDS]; TRACE_CAPACITY],
        }
    }
}

impl Default for UsbStressBuffers {
    fn default() -> Self {
        Self::new()
    }
}

/// Source/sink and loopback personality, independent of OCP recovery.
pub struct UsbStressDriver {
    driver: LpcipUsbDriver,
    control: ControlStage,
    data: &'static mut [u8; RESPONSE_MAX],
    stored: &'static mut [u8; CONTROL_MAX],
    stored_length: usize,
    alternate: u8,
    mode: u8,
    halted: [bool; 2],
    armed: [bool; 2],
    toggle_reset_pending: [bool; 2],
    nak_reset_events: u32,
    interrupt_test: [u32; 7],
    in_length: usize,
    loopback_pending: bool,
    counters: [u32; 4],
    sink_data: &'static mut [u8; BULK_MAX],
    sink_length: usize,
    source_length: usize,
    profile: EndpointProfile,
    trace: &'static mut [[u32; TRACE_WORDS]; TRACE_CAPACITY],
    trace_count: usize,
    trace_enabled: bool,
}

impl UsbStressDriver {
    pub const fn new(params: UsbParams, buffers: &'static mut UsbStressBuffers) -> Self {
        let UsbStressBuffers {
            data,
            stored,
            sink_data,
            trace,
        } = buffers;
        Self {
            driver: LpcipUsbDriver::new(params),
            control: ControlStage::Idle,
            data,
            stored,
            stored_length: 0,
            alternate: 0,
            mode: 0,
            halted: [false; 2],
            armed: [false; 2],
            toggle_reset_pending: [false; 2],
            nak_reset_events: 0,
            interrupt_test: [0; 7],
            in_length: 0,
            loopback_pending: false,
            counters: [0; 4],
            sink_data,
            sink_length: 0,
            source_length: BULK_MAX,
            profile: EndpointProfile::DEFAULT,
            trace,
            trace_count: 0,
            trace_enabled: false,
        }
    }

    pub fn initialize(&mut self) -> Result<(), UsbError> {
        let params = &self.driver.hw.params;
        if params.packet_memory.usb_dev0_mem.len() * 4 < BULK_IN_BUFFER + BULK_MAX
            || (&*params.packet_memory as *const _ as usize) & 0x1ffff
                > 0x20000 - BULK_IN_BUFFER - BULK_MAX
        {
            return Err(UsbError::InvalidPacketMemory);
        }
        if params.shared_phy_owner {
            params
                .registers
                .recovery_caliptra_ctrl
                .modify(CaliptraCtrl::OcpPathDisable::SET);
            if !params
                .registers
                .recovery_caliptra_ctrl
                .is_set(CaliptraCtrl::OcpPathDisable)
            {
                return Err(UsbError::RecoveryPathEnabled);
            }
        }
        self.driver.initialize()?;
        self.reset_session();
        Ok(())
    }

    fn packet_size(&self) -> usize {
        if !self.driver.hw.params.force_full_speed
            && (self.driver.hw.params.registers.dev0_csr_devcmdstat.get() >> 22) & 3 == 2
        {
            512
        } else {
            64
        }
    }

    fn physical_endpoints(&self) -> u32 {
        // INTSTAT[30:31] are frame/device events, not endpoint completions.
        self.driver
            .hw
            .params
            .registers
            .dev0_csr_config
            .read(ConfigT::Nbphysep)
            .min(28)
    }

    fn endpoint(&self, input: bool) -> u8 {
        if input {
            self.profile.input | 0x80
        } else {
            self.profile.out
        }
    }

    fn descriptor_index(&self, input: bool) -> usize {
        usize::from(self.endpoint(input) & 15) * 4 + usize::from(input) * 2
    }

    fn endpoint_bit(&self, input: bool) -> u32 {
        1 << (u32::from(self.endpoint(input) & 15) * 2 + u32::from(input))
    }

    pub fn interrupt_mask(&self) -> u32 {
        (1 << 31) | 3 | self.endpoint_bit(false) | self.endpoint_bit(true)
    }

    fn trace_event(&mut self, event: u32) -> Result<(), UsbError> {
        if !self.trace_enabled || self.trace_count == TRACE_CAPACITY {
            return Ok(());
        }
        let regs = self.driver.hw.params.registers;
        let record = [
            self.trace_count as u32,
            event,
            u32::from(self.alternate),
            u32::from(self.endpoint(false)) | (u32::from(self.endpoint(true)) << 8),
            regs.dev0_csr_intstat.get(),
            regs.dev0_csr_inten.get(),
            regs.dev0_csr_epskip.get(),
            regs.dev0_csr_eptoggle.get(),
            self.driver.hw.read_word(self.descriptor_index(false))?,
            self.driver.hw.read_word(self.descriptor_index(true))?,
            self.driver.hw.read_word(BULK_OUT_BUFFER / 4)?,
            self.driver.hw.read_word(BULK_OUT_BUFFER / 4 + 1)?,
            self.driver.hw.read_word(BULK_IN_BUFFER / 4)?,
            self.driver.hw.read_word(BULK_IN_BUFFER / 4 + 1)?,
            regs.dev0_csr_devcmdstat.get(),
            caliptra_mcu_romtime::mcycle() as u32,
        ];
        self.trace[self.trace_count] = record;
        self.trace_count += 1;
        Ok(())
    }

    fn alternate_count(&self) -> u8 {
        if self.physical_endpoints() >= 2 {
            EndpointProfile::iso_alternate(self.physical_endpoints()) + 1
        } else {
            2
        }
    }

    fn configuration_descriptor(&mut self, kind: u8) -> usize {
        let length = 18 + usize::from(self.alternate_count() - 1) * 23;
        let [lo, hi] = (length as u16).to_le_bytes();
        self.data[..18].copy_from_slice(&[
            9,
            kind,
            lo,
            hi,
            1,
            1,
            0,
            if self.driver.hw.params.self_powered {
                0xc0
            } else {
                0x80
            },
            self.driver.hw.params.max_power_2ma,
            9,
            4,
            0,
            0,
            0,
            0xff,
            0,
            0,
            1,
        ]);
        let packet = if kind == 7 {
            576 - self.packet_size()
        } else {
            self.packet_size()
        };
        let [lo, hi] = (packet as u16).to_le_bytes();
        for alternate in 1..self.alternate_count() {
            let profile = EndpointProfile::for_alternate(alternate, self.physical_endpoints())
                .expect("validated alternate count");
            let start = 18 + usize::from(alternate - 1) * 23;
            self.data[start..start + 23].copy_from_slice(&[
                9,
                4,
                0,
                alternate,
                2,
                0xff,
                0,
                0,
                1,
                7,
                5,
                profile.out,
                profile.out_type as u8,
                lo,
                hi,
                if profile.out_type != TransferType::Bulk {
                    4
                } else {
                    0
                },
                7,
                5,
                profile.input | 0x80,
                profile.in_type as u8,
                lo,
                hi,
                if profile.in_type != TransferType::Bulk {
                    4
                } else {
                    0
                },
            ]);
        }
        length
    }

    fn reset_session(&mut self) {
        self.control = ControlStage::Idle;
        self.alternate = 0;
        self.profile = EndpointProfile::DEFAULT;
        self.mode = 0;
        self.halted = [false; 2];
        self.armed = [false; 2];
        self.toggle_reset_pending = [false; 2];
        self.nak_reset_events = 0;
        self.interrupt_test = [0; 7];
        self.driver.nak_interrupts = 0;
        self.loopback_pending = false;
        self.counters = [0; 4];
        self.sink_length = 0;
        self.source_length = BULK_MAX;
        self.stored_length = 0;
    }

    fn buffer_write(&self, offset: usize, bytes: &[u8]) -> Result<(), UsbError> {
        for (index, chunk) in bytes.chunks(4).enumerate() {
            let mut word = [0; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.driver
                .hw
                .write_word(offset / 4 + index, u32::from_le_bytes(word))?;
        }
        Ok(())
    }

    fn buffer_read(&self, offset: usize, bytes: &mut [u8]) -> Result<(), UsbError> {
        for (index, chunk) in bytes.chunks_mut(4).enumerate() {
            let word = self.driver.hw.read_word(offset / 4 + index)?.to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }

    fn arm_control_next(&self, input: bool, length: usize) -> Result<(), UsbError> {
        let (descriptor, offset) = if input {
            (2, IN_OFFSET)
        } else {
            (0, OUT_OFFSET)
        };
        self.driver.hw.write_word(
            descriptor,
            self.driver.hw.descriptor(offset, length, PACKET_SIZE)? | ACTIVE,
        )
    }

    fn endpoint_type_bits(&self, input: bool) -> u32 {
        let kind = if input {
            self.profile.in_type
        } else {
            self.profile.out_type
        };
        match kind {
            TransferType::Bulk => 0,
            TransferType::Interrupt => INTERRUPT_TYPE,
            TransferType::Isochronous => ENDPOINT_TYPE,
        }
    }

    fn endpoint_state_bits(&self, input: bool, word: u32) -> u32 {
        let kind = self.endpoint_type_bits(input);
        if kind != 0 {
            kind
        } else if word & ENDPOINT_TYPE != 0 {
            TOGGLE_RESET
        } else {
            word & (TOGGLE | TOGGLE_RESET)
        }
    }

    fn endpoint_reset_bits(&self, input: bool) -> u32 {
        let kind = self.endpoint_type_bits(input);
        if kind != 0 {
            kind
        } else {
            kind | TOGGLE_RESET
        }
    }

    fn update_nak_interrupts(&mut self) {
        self.driver.nak_interrupts = if self.toggle_reset_pending.iter().any(|&pending| pending) {
            DevcmdstatT::IntonnakAo::SET.value | DevcmdstatT::IntonnakAi::SET.value
        } else {
            0
        };
        self.driver.command(self.driver.connected, 0);
    }

    fn start_toggle_reset(&mut self, input: bool) -> Result<(), UsbError> {
        if self.endpoint_type_bits(input) != INTERRUPT_TYPE {
            return Ok(());
        }
        self.cancel_bulk_endpoint(input)?;
        let offset = if input {
            BULK_IN_BUFFER
        } else {
            BULK_OUT_BUFFER
        };
        let base = self.driver.hw.descriptor(offset, 0, BULK_MAX)?;
        // PR199 treats T=1/TR=1/RF=0 as interrupt and resets DATA0.
        // Keep it inactive until NAK/EPTOGGLE confirms reset, then drop TR.
        self.driver.hw.write_word(
            self.descriptor_index(input),
            base | ENDPOINT_TYPE | TOGGLE_RESET,
        )?;
        self.toggle_reset_pending[usize::from(input)] = true;
        self.update_nak_interrupts();
        Ok(())
    }

    fn poll_toggle_resets(&mut self) -> Result<(), UsbError> {
        for input in [false, true] {
            let direction = usize::from(input);
            let bit = self.endpoint_bit(input);
            if self.toggle_reset_pending[direction]
                && self.driver.hw.params.registers.dev0_csr_intstat.get() & bit != 0
                && self.driver.hw.params.registers.dev0_csr_eptoggle.get() & bit == 0
            {
                let offset = if input {
                    BULK_IN_BUFFER
                } else {
                    BULK_OUT_BUFFER
                };
                let base = self.driver.hw.descriptor(offset, 0, BULK_MAX)?;
                self.driver.hw.write_word(
                    self.descriptor_index(input),
                    base | self.endpoint_type_bits(input),
                )?;
                self.driver.hw.params.registers.dev0_csr_intstat.set(bit);
                self.nak_reset_events = self.nak_reset_events.wrapping_add(1);
                self.toggle_reset_pending[direction] = false;
                self.update_nak_interrupts();
            }
        }
        Ok(())
    }

    fn cancel_bulk_endpoint(&mut self, input: bool) -> Result<(), UsbError> {
        let direction = usize::from(input);
        let descriptor = self.descriptor_index(input);
        let bit = self.endpoint_bit(input);
        if self.armed[direction] {
            self.driver.hw.params.registers.dev0_csr_epskip.set(bit);
            self.driver.hw.wait(
                || self.driver.hw.params.registers.dev0_csr_epskip.get() & bit == 0,
                UsbError::CancellationTimeout,
            )?;
        }
        self.driver.hw.params.registers.dev0_csr_intstat.set(bit);
        self.driver
            .hw
            .write_word(descriptor, DISABLED | self.endpoint_reset_bits(input))?;
        self.armed[direction] = false;
        if self.toggle_reset_pending[direction] {
            self.toggle_reset_pending[direction] = false;
            self.update_nak_interrupts();
        }
        Ok(())
    }

    fn reset_bulk(&mut self) -> Result<(), UsbError> {
        self.cancel_bulk_endpoint(false)?;
        self.cancel_bulk_endpoint(true)?;
        self.halted = [false; 2];
        self.loopback_pending = false;
        Ok(())
    }

    fn arm_bulk(&mut self, input: bool, length: usize) -> Result<(), UsbError> {
        let direction = usize::from(input);
        let (descriptor, offset) = if input {
            (self.descriptor_index(true), BULK_IN_BUFFER)
        } else {
            (self.descriptor_index(false), BULK_OUT_BUFFER)
        };
        let base = self.driver.hw.descriptor(offset, length, BULK_MAX)?;
        let state = self.endpoint_state_bits(input, self.driver.hw.read_word(descriptor)?);
        self.driver
            .hw
            .write_word(descriptor, base | ACTIVE | state)?;
        self.armed[direction] = true;
        if input {
            self.in_length = length;
        }
        self.trace_event(if input { 3 } else { 2 })?;
        Ok(())
    }

    fn enable_idle_bulk(&self, input: bool) -> Result<(), UsbError> {
        let (descriptor, offset) = if input {
            (self.descriptor_index(true), BULK_IN_BUFFER)
        } else {
            (self.descriptor_index(false), BULK_OUT_BUFFER)
        };
        let word = self.driver.hw.read_word(descriptor)?;
        if word & DISABLED != 0 {
            let base = self.driver.hw.descriptor(offset, 0, BULK_MAX)?;
            self.driver
                .hw
                .write_word(descriptor, base | self.endpoint_state_bits(input, word))?;
        }
        Ok(())
    }

    fn poll_bulk(&mut self) -> Result<(), UsbError> {
        if self.driver.configuration != 1 || self.alternate == 0 {
            return Ok(());
        }
        let packet = self.packet_size();
        self.poll_toggle_resets()?;
        if self.armed[1]
            && self.driver.hw.params.registers.dev0_csr_intstat.get() & self.endpoint_bit(true) != 0
            && self.driver.hw.read_word(self.descriptor_index(true))? & ACTIVE == 0
        {
            self.trace_event(6)?;
            self.armed[1] = false;
            self.loopback_pending = false;
            self.counters[1] = self.counters[1].wrapping_add(self.in_length as u32);
            self.counters[3] = self.counters[3].wrapping_add(1);
            self.driver
                .hw
                .params
                .registers
                .dev0_csr_intstat
                .set(self.endpoint_bit(true));
        }
        if self.armed[0]
            && self.driver.hw.params.registers.dev0_csr_intstat.get() & self.endpoint_bit(false)
                != 0
            && self.driver.hw.read_word(self.descriptor_index(false))? & ACTIVE == 0
        {
            self.trace_event(4)?;
            self.armed[0] = false;
            let residual = (self.driver.hw.read_word(self.descriptor_index(false))? >> 11) & 0x7fff;
            let received = packet
                .checked_sub(residual as usize)
                .ok_or(UsbError::InvalidPacketMemory)?;
            self.counters[0] = self.counters[0].wrapping_add(received as u32);
            self.counters[2] = self.counters[2].wrapping_add(1);
            for offset in (0..received).step_by(4) {
                let word = self.driver.hw.read_word((BULK_OUT_BUFFER + offset) / 4)?;
                let count = (received - offset).min(4);
                self.sink_data[offset..offset + count]
                    .copy_from_slice(&word.to_le_bytes()[..count]);
            }
            self.sink_length = received;
            self.driver
                .hw
                .params
                .registers
                .dev0_csr_intstat
                .set(self.endpoint_bit(false));
            if self.mode == 1 {
                for index in 0..received.div_ceil(4) {
                    self.driver.hw.write_word(
                        BULK_IN_BUFFER / 4 + index,
                        self.driver.hw.read_word(BULK_OUT_BUFFER / 4 + index)?,
                    )?;
                }
                self.loopback_pending = true;
                self.in_length = received;
                self.trace_event(5)?;
            }
        }
        if !self.halted[1] && !self.armed[1] && !self.toggle_reset_pending[1] {
            if self.mode == 0 {
                for index in 0..packet / 4 {
                    self.driver.hw.write_word(BULK_IN_BUFFER / 4 + index, 0)?;
                }
                self.arm_bulk(true, packet.min(self.source_length))?;
            } else if self.loopback_pending {
                self.arm_bulk(true, self.in_length)?;
            } else {
                self.enable_idle_bulk(true)?;
            }
        }
        if !self.halted[0]
            && !self.armed[0]
            && !self.toggle_reset_pending[0]
            && (self.mode == 0 || (!self.loopback_pending && !self.halted[1]))
        {
            self.arm_bulk(false, packet)?;
        } else if !self.halted[0] && !self.armed[0] && !self.toggle_reset_pending[0] {
            self.enable_idle_bulk(false)?;
        }
        Ok(())
    }

    fn apply(&mut self, action: ControlAction) -> Result<UsbPoll, UsbError> {
        match action {
            ControlAction::Standard(Action::Address(address)) => {
                self.driver.address = address;
                self.driver.command(true, 0);
                if self.driver.hw.params.enable_logs {
                    caliptra_mcu_romtime::println!("[usb-stress] Address set to {}", address);
                }
            }
            ControlAction::Standard(Action::Configuration(configuration)) => {
                self.reset_bulk()?;
                self.driver.configuration = configuration;
                self.alternate = 0;
                self.profile = EndpointProfile::DEFAULT;
                self.mode = 0;
                self.counters = [0; 4];
                return Ok(UsbPoll::ConfigurationChanged(configuration));
            }
            ControlAction::Standard(Action::None) => {}
            ControlAction::Alternate(alternate) => {
                self.reset_bulk()?;
                self.profile = EndpointProfile::for_alternate(alternate, self.physical_endpoints())
                    .ok_or(UsbError::UnsupportedRequest)?;
                self.alternate = alternate;
                if self.profile == EndpointProfile::ISO_LOOPBACK {
                    self.mode = 1;
                    self.counters = [0; 4];
                    self.sink_length = 0;
                }
                if alternate != 0 {
                    self.start_toggle_reset(false)?;
                    self.start_toggle_reset(true)?;
                }
            }
            ControlAction::Mode(mode) => {
                self.reset_bulk()?;
                self.mode = mode;
                self.counters = [0; 4];
            }
            ControlAction::Halt { input, halted } => {
                let direction = usize::from(input);
                let descriptor = self.descriptor_index(input);
                if halted {
                    self.cancel_bulk_endpoint(input)?;
                    self.driver
                        .hw
                        .write_word(descriptor, STALL | self.endpoint_reset_bits(input))?;
                    if input && self.mode == 1 {
                        if !self.toggle_reset_pending[0] {
                            self.cancel_bulk_endpoint(false)?;
                        }
                        self.loopback_pending = false;
                    }
                } else if self.endpoint_type_bits(input) == INTERRUPT_TYPE {
                    self.start_toggle_reset(input)?;
                } else if self.halted[direction] {
                    self.driver
                        .hw
                        .write_word(descriptor, self.endpoint_reset_bits(input))?;
                } else {
                    // Reset DATA0 without abandoning a queued transfer.
                    let word = self.driver.hw.read_word(descriptor)?;
                    self.driver.hw.write_word(
                        descriptor,
                        (word & !(TOGGLE | TOGGLE_RESET)) | self.endpoint_reset_bits(input),
                    )?;
                }
                self.halted[direction] = halted;
            }
            ControlAction::Store(length) => {
                self.stored[..length].copy_from_slice(&self.data[..length]);
                self.stored_length = length;
            }
            ControlAction::SourceLength(length) => {
                self.reset_bulk()?;
                self.source_length = length;
            }
            ControlAction::Trace(enabled) => {
                if !enabled {
                    self.trace_event(7)?;
                }
                self.trace_enabled = enabled;
                if enabled {
                    self.trace_count = 0;
                    self.trace_event(1)?;
                }
            }
        }
        self.poll_bulk()?;
        Ok(UsbPoll::Progress)
    }

    fn request(&mut self, setup: &SetupPacket) -> Result<Response, UsbError> {
        let value = u16::from_le_bytes(setup.w_value);
        let index = u16::from_le_bytes(setup.w_index);
        let length = usize::from(setup.data_length());
        let configured = self.driver.configuration == 1;
        match (setup.bm_request_type.0, setup.b_request) {
            (0x80, 6) => match setup.w_value[1] {
                1 if value == 0x100 && index == 0 => {
                    let descriptor = DeviceDescriptor::ocp(
                        0x200,
                        self.driver.hw.params.vendor_id,
                        self.driver.hw.params.product_id,
                        self.driver.hw.params.device_revision,
                        0,
                        0,
                        0,
                    );
                    self.data[..18].copy_from_slice(descriptor.as_bytes());
                    return Ok(Response::Read(18));
                }
                kind @ (2 | 7)
                    if value & 0xff == 0
                        && index == 0
                        && (kind == 2 || !self.driver.hw.params.force_full_speed) =>
                {
                    let length = self.configuration_descriptor(kind);
                    return Ok(Response::Read(length));
                }
                3 if value == 0x301 && index == LANG_ID_ENGLISH_US => {
                    let text = b"Caliptra USB stress";
                    self.data[0] = (2 + text.len() * 2) as u8;
                    self.data[1] = 3;
                    for (i, byte) in text.iter().enumerate() {
                        self.data[2 + i * 2] = *byte;
                        self.data[3 + i * 2] = 0;
                    }
                    return Ok(Response::Read(2 + text.len() * 2));
                }
                _ => {}
            },
            (0x81, 10) if configured && value == 0 && index == 0 && length == 1 => {
                self.data[0] = self.alternate;
                return Ok(Response::Read(1));
            }
            (1, 11)
                if configured
                    && value < u16::from(self.alternate_count())
                    && index == 0
                    && length == 0 =>
            {
                return Ok(Response::Status(ControlAction::Alternate(value as u8)));
            }
            (0x82, 0)
                if configured
                    && self.alternate != 0
                    && value == 0
                    && (index == u16::from(self.endpoint(false))
                        || index == u16::from(self.endpoint(true)))
                    && length == 2 =>
            {
                let direction = usize::from(index == u16::from(self.endpoint(true)));
                self.data[..2].copy_from_slice(&[u8::from(self.halted[direction]), 0]);
                return Ok(Response::Read(2));
            }
            (2, operation @ (1 | 3))
                if configured
                    && self.alternate != 0
                    && self.profile != EndpointProfile::ISO_LOOPBACK
                    && value == 0
                    && (index == u16::from(self.endpoint(false))
                        || index == u16::from(self.endpoint(true)))
                    && length == 0 =>
            {
                return Ok(Response::Status(ControlAction::Halt {
                    input: index == u16::from(self.endpoint(true)),
                    halted: operation == 3,
                }));
            }
            (0x40, 0x5b) if configured && value == 0 && index == 0 && length <= CONTROL_MAX => {
                return Ok(if length == 0 {
                    Response::Status(ControlAction::Store(0))
                } else {
                    Response::Write(length)
                });
            }
            (0xc0, 0x5c) if configured && value == 0 && index == 0 && length <= CONTROL_MAX => {
                self.data[..self.stored_length].copy_from_slice(&self.stored[..self.stored_length]);
                return Ok(Response::Read(self.stored_length));
            }
            (0xc0, 0x5d) if configured && value == 0 && index == 0 => {
                let packet = self.packet_size() as u16;
                self.data[..16].copy_from_slice(&[
                    b'C',
                    b'S',
                    b'T',
                    b'1',
                    1,
                    self.mode,
                    self.alternate,
                    if packet == 512 { 2 } else { 1 },
                    packet as u8,
                    (packet >> 8) as u8,
                    0,
                    4,
                    0xff,
                    0,
                    0,
                    0,
                ]);
                return Ok(Response::Read(16));
            }
            (0x40, 0x5e) if configured && index == 0 && length == 0 && value <= 1 => {
                return Ok(Response::Status(ControlAction::Mode(value as u8)));
            }
            (0xc0, 0x5f) if configured && value == 0 && index == 0 => {
                for (i, counter) in self.counters.iter().enumerate() {
                    self.data[i * 4..i * 4 + 4].copy_from_slice(&counter.to_le_bytes());
                }
                return Ok(Response::Read(16));
            }
            (0xc0, 0x60) if configured && value == 0 && index == 0 => {
                self.data[..self.sink_length].copy_from_slice(&self.sink_data[..self.sink_length]);
                return Ok(Response::Read(self.sink_length));
            }
            (0xc0, 0x63) if configured && value == 0 && index == 0 => {
                let count = self.physical_endpoints();
                self.data[..8].copy_from_slice(&[
                    5,
                    count.div_ceil(2) as u8,
                    (count / 2) as u8,
                    self.profile.out,
                    self.profile.input,
                    self.profile.out_type as u8,
                    self.profile.in_type as u8,
                    self.alternate,
                ]);
                return Ok(Response::Read(8));
            }
            (0xc0, 0x68) if configured && value == 0 && index == 0 => {
                let active = self.profile == EndpointProfile::ISO_LOOPBACK;
                let packet = self.packet_size() as u16;
                self.data[..16].fill(0);
                self.data[0] = 1;
                self.data[1] = EndpointProfile::iso_alternate(self.physical_endpoints());
                self.data[2..4].copy_from_slice(&packet.to_le_bytes());
                self.data[4..6].copy_from_slice(&(self.sink_length as u16).to_le_bytes());
                self.data[6] = u8::from(active && self.loopback_pending && self.armed[1]);
                self.data[7] = u8::from(active);
                self.data[8..12].copy_from_slice(&self.counters[2].to_le_bytes());
                self.data[12..16].copy_from_slice(&self.counters[3].to_le_bytes());
                return Ok(Response::Read(16));
            }
            (0xc0, 0x69) if configured && value == 0 && index == 0 && length == 32 => {
                // Capability bit 6: at alt0 test each data-endpoint set/read/W1C bit
                // with delivery masked; refuse existing pending events. Other alts
                // read the cached snapshot plus live NAK/DATA0 reset count.
                // LE u32s: version, mask, pending, set_seen, clear_seen, saved/restored
                // enables, NAK resets. Synthetic EP0/frame/device events are excluded.
                if self.alternate == 0 {
                    let regs = self.driver.hw.params.registers;
                    let mask = ((1u32 << self.physical_endpoints()) - 1) << 2;
                    let enabled = regs.dev0_csr_inten.get();
                    regs.dev0_csr_inten.set(0);
                    let pending = regs.dev0_csr_intstat.get() & mask;
                    let mut set_seen = 0;
                    let mut clear_seen = 0;
                    if pending == 0 {
                        // Do not synthesize EP0, frame or device events during EP0 service.
                        for bit in (0..30)
                            .map(|index| 1u32 << index)
                            .filter(|bit| bit & mask != 0)
                        {
                            regs.dev0_csr_intsetstat.set(bit);
                            if regs.dev0_csr_intstat.get() & mask == bit {
                                set_seen |= bit;
                            }
                            regs.dev0_csr_intstat.set(bit);
                            if regs.dev0_csr_intstat.get() & mask == 0 {
                                clear_seen |= bit;
                            }
                            // Also clean up unexpected synthetic bits on a failing controller.
                            regs.dev0_csr_intstat.set(mask);
                        }
                    }
                    regs.dev0_csr_inten.set(enabled);
                    self.interrupt_test = [
                        1,
                        mask,
                        pending,
                        set_seen,
                        clear_seen,
                        enabled,
                        regs.dev0_csr_inten.get(),
                    ];
                }
                for (bytes, word) in self.data[..28].chunks_exact_mut(4).zip(self.interrupt_test) {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
                self.data[28..32].copy_from_slice(&self.nak_reset_events.to_le_bytes());
                return Ok(Response::Read(32));
            }
            (0xc0, 0x6a) if configured && value == 0 && index == 0 && length == 8 => {
                // Capability bit 7: LE u32 version=1 and live 11-bit INFO frame.
                // Observation only; no SOF injection or frame-rate qualification.
                let frame = self
                    .driver
                    .hw
                    .params
                    .registers
                    .dev0_csr_info
                    .read(usb_combo::bits::InfoT::FrameNr);
                self.data[..4].copy_from_slice(&1u32.to_le_bytes());
                self.data[4..8].copy_from_slice(&frame.to_le_bytes());
                return Ok(Response::Read(8));
            }
            (0x40, 0x64) if configured && value <= 1 && index == 0 && length == 0 => {
                return Ok(Response::Status(ControlAction::Trace(value == 0)));
            }
            (0xc0, 0x65) if configured && index == 0 && usize::from(value) < self.trace_count => {
                for (bytes, word) in self.data[..64]
                    .chunks_exact_mut(4)
                    .zip(self.trace[usize::from(value)].iter())
                {
                    bytes.copy_from_slice(&word.to_le_bytes());
                }
                return Ok(Response::Read(64));
            }
            (0xc0, 0x66) if configured && value == 0 && index == 0 => {
                self.data[..8].copy_from_slice(&[
                    1,
                    self.trace_count as u8,
                    TRACE_CAPACITY as u8,
                    TRACE_WORDS as u8,
                    u8::from(self.trace_enabled),
                    0,
                    0,
                    0,
                ]);
                return Ok(Response::Read(8));
            }
            (0x40, 0x61)
                if configured
                    && self.alternate == 0
                    && index == 0
                    && length == 0
                    && value <= BULK_MAX as u16 =>
            {
                return Ok(Response::Status(ControlAction::SourceLength(
                    value as usize,
                )));
            }
            _ => {}
        }
        let reply = request(
            &self.driver.hw.params,
            setup,
            self.driver.address,
            self.driver.configuration,
        )?;
        if let Some(action) = reply.action {
            Ok(Response::Status(ControlAction::Standard(action)))
        } else {
            self.data[..reply.length].copy_from_slice(&reply.data[..reply.length]);
            Ok(Response::Read(reply.length))
        }
    }

    fn stall_ep0(&self) -> Result<UsbPoll, UsbError> {
        self.driver.ep0.stall(&self.driver.hw)?;
        Ok(UsbPoll::Stalled)
    }

    fn setup(&mut self) -> Result<UsbPoll, UsbError> {
        let mut bytes = [0; 8];
        self.buffer_read(SETUP_OFFSET, &mut bytes)?;
        let setup: SetupPacket = zerocopy::transmute!(bytes);
        self.driver.ep0.cancel(&self.driver.hw)?;
        match self.request(&setup) {
            Ok(Response::Status(action)) => {
                self.driver.hw.arm_ep0(true, 0)?;
                self.control = ControlStage::StatusIn(action);
            }
            Ok(Response::Read(total)) => {
                let requested = usize::from(setup.data_length());
                let total = total.min(requested);
                if requested == 0 {
                    self.driver.hw.arm_ep0(true, 0)?;
                    self.control = ControlStage::StatusIn(ControlAction::Standard(Action::None));
                } else {
                    let sent = total.min(PACKET_SIZE);
                    self.buffer_write(IN_OFFSET, &self.data[..sent])?;
                    self.driver.hw.arm_ep0(true, sent)?;
                    self.control = ControlStage::Read {
                        total,
                        sent,
                        requested,
                        zlp: total != 0 && needs_zlp(total, requested),
                    };
                }
            }
            Ok(Response::Write(total)) => {
                let armed = total.min(PACKET_SIZE);
                self.driver.hw.arm_ep0(false, armed)?;
                self.control = ControlStage::Write {
                    total,
                    received: 0,
                    armed,
                };
            }
            Err(UsbError::UnsupportedRequest) => {
                self.control = ControlStage::Idle;
                let result = self.stall_ep0()?;
                self.driver.command(true, DevcmdstatT::Setup::SET.value);
                return Ok(result);
            }
            Err(error) => return Err(error),
        }
        self.driver.command(true, DevcmdstatT::Setup::SET.value);
        Ok(UsbPoll::Progress)
    }

    fn poll_control(&mut self) -> Result<UsbPoll, UsbError> {
        match self.control {
            ControlStage::Read {
                total,
                sent,
                requested,
                zlp,
            } if self.driver.hw.params.registers.dev0_csr_intstat.get() & 2 != 0
                && self.driver.hw.read_word(2)? & ACTIVE == 0 =>
            {
                self.driver.hw.params.registers.dev0_csr_intstat.set(2);
                if sent < total {
                    let next = (total - sent).min(PACKET_SIZE);
                    self.buffer_write(IN_OFFSET, &self.data[sent..sent + next])?;
                    self.arm_control_next(true, next)?;
                    self.control = ControlStage::Read {
                        total,
                        sent: sent + next,
                        requested,
                        zlp,
                    };
                } else if zlp {
                    self.arm_control_next(true, 0)?;
                    self.control = ControlStage::Read {
                        total,
                        sent,
                        requested,
                        zlp: false,
                    };
                } else {
                    self.driver.hw.arm_ep0(false, PACKET_SIZE)?;
                    self.control = ControlStage::StatusOut;
                }
                Ok(UsbPoll::Progress)
            }
            ControlStage::Write {
                total,
                received,
                armed,
            } if self.driver.hw.params.registers.dev0_csr_intstat.get() & 1 != 0
                && self.driver.hw.read_word(0)? & ACTIVE == 0 =>
            {
                self.driver.hw.params.registers.dev0_csr_intstat.set(1);
                let residual = (self.driver.hw.read_word(0)? >> 11) & 0x7fff;
                if residual != 0 {
                    self.control = ControlStage::Idle;
                    return self.stall_ep0();
                }
                let mut packet = [0; PACKET_SIZE];
                self.buffer_read(OUT_OFFSET, &mut packet[..armed])?;
                self.data[received..received + armed].copy_from_slice(&packet[..armed]);
                let received = received + armed;
                if received == total {
                    self.driver.hw.arm_ep0(true, 0)?;
                    self.control = ControlStage::StatusIn(ControlAction::Store(total));
                } else {
                    let armed = (total - received).min(PACKET_SIZE);
                    self.arm_control_next(false, armed)?;
                    self.control = ControlStage::Write {
                        total,
                        received,
                        armed,
                    };
                }
                Ok(UsbPoll::Progress)
            }
            ControlStage::StatusOut
                if self.driver.hw.params.registers.dev0_csr_intstat.get() & 1 != 0
                    && self.driver.hw.read_word(0)? & ACTIVE == 0 =>
            {
                self.driver.hw.params.registers.dev0_csr_intstat.set(1);
                if (self.driver.hw.read_word(0)? >> 11) & 0x7fff != PACKET_SIZE as u32 {
                    self.control = ControlStage::Idle;
                    return self.stall_ep0();
                }
                self.control = ControlStage::Idle;
                Ok(UsbPoll::Progress)
            }
            ControlStage::StatusIn(action)
                if self.driver.hw.params.registers.dev0_csr_intstat.get() & 2 != 0
                    && self.driver.hw.read_word(2)? & ACTIVE == 0 =>
            {
                self.driver.hw.params.registers.dev0_csr_intstat.set(2);
                self.control = ControlStage::Idle;
                self.apply(action)
            }
            _ => Ok(UsbPoll::Idle),
        }
    }

    /// Service latched USB events without discarding endpoint completion evidence.
    pub fn service_interrupt(&mut self) -> Result<UsbPoll, UsbError> {
        if !self.driver.initialized {
            return Err(UsbError::NotInitialized);
        }
        self.driver
            .hw
            .params
            .registers
            .dev0_csr_intstat
            .set(usb_combo::bits::IntstatT::DevInt::SET.value);
        let command = self.driver.hw.params.registers.dev0_csr_devcmdstat.get();
        let changes = command & (DevcmdstatT::DconC::SET.value | DevcmdstatT::DsusC::SET.value);
        if changes != 0 {
            let clear = DevcmdstatT::Setup::SET.value
                | DevcmdstatT::DconC::SET.value
                | DevcmdstatT::DsusC::SET.value
                | DevcmdstatT::DresC::SET.value;
            self.driver
                .hw
                .params
                .registers
                .dev0_csr_devcmdstat
                .set((command & !clear) | changes);
        }
        self.poll()
    }

    pub fn poll(&mut self) -> Result<UsbPoll, UsbError> {
        if !self.driver.initialized {
            return Err(UsbError::NotInitialized);
        }
        let command = self.driver.hw.params.registers.dev0_csr_devcmdstat.get();
        if command & DevcmdstatT::VbusDebounced::SET.value == 0 {
            if !self.driver.connected {
                return Ok(UsbPoll::Idle);
            }
            self.driver.ep0.cancel(&self.driver.hw)?;
            self.reset_bulk()?;
            self.driver.connected = false;
            self.driver.address = 0;
            self.driver.configuration = 0;
            self.reset_session();
            // Retain connection intent so VBUS restoration permits host reset.
            self.driver.command(true, 0);
            return Ok(UsbPoll::Disconnected);
        }
        if command & DevcmdstatT::DresC::SET.value != 0 {
            self.driver.ep0.cancel(&self.driver.hw)?;
            self.reset_bulk()?;
            self.driver.address = 0;
            self.driver.configuration = 0;
            self.reset_session();
            self.driver.connected = true;
            self.driver.command(true, DevcmdstatT::DresC::SET.value);
            if self.driver.hw.params.enable_logs {
                caliptra_mcu_romtime::println!("[usb-stress] Bus reset");
            }
            return Ok(UsbPoll::BusReset);
        }
        if !self.driver.connected {
            return Ok(UsbPoll::Idle);
        }
        let mut event = UsbPoll::Idle;
        if matches!(self.control, ControlStage::StatusIn(_))
            && self.driver.hw.read_word(2)? & ACTIVE == 0
            && self.driver.hw.params.registers.dev0_csr_intstat.get() & 2 != 0
        {
            event = self.poll_control()?;
        }
        self.poll_bulk()?;
        if self.driver.hw.params.registers.dev0_csr_devcmdstat.get() & DevcmdstatT::Setup::SET.value
            != 0
        {
            self.setup()
        } else {
            let control_event = self.poll_control()?;
            Ok(if control_event == UsbPoll::Idle {
                event
            } else {
                control_event
            })
        }
    }
}

#[cfg(test)]
mod tests;
