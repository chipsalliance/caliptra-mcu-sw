// Licensed under the Apache-2.0 license

//! VCK190 Architecture-B stress tests; load the manifest-matched runtime PDI
//! before UIO access. The internal host has 64-byte packet buffers, so these
//! tests do not qualify full HS512 packets, bandwidth or a periodic scheduler.
//! The stress runtime starts through the wrapper handshake, unlike HTG's
//! autostart runtime. Tests serialize access to the shared physical board.

use super::test_fpga_usb_arch_b::recover_runtime;
use crate::test::TEST_LOCK;
use anyhow::{ensure, Context, Result};
use caliptra_mcu_hw_model::fpga_ulpi_usb::{enumerate_hub_port, FpgaUlpiUsbHost, UsbStall};
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel};
use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_romtime::StaticRef;
use std::time::{Duration, Instant};
use tock_registers::interfaces::{Readable, Writeable};

const ADDRESS: u8 = 7;
const START: u32 = 0x4353_5401;
const READY: u32 = 0x4353_5452;
const FAILED: u32 = 0x4353_5446;

struct Fixture {
    hw: DefaultHwModel,
    host: FpgaUlpiUsbHost,
    mci: StaticRef<mci::regs::Mci>,
}

#[derive(Debug)]
struct EndpointProfile {
    alternate: u8,
    out: u8,
    input: u8,
    out_interrupt: bool,
    in_interrupt: bool,
}

fn validate_caps(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() == 16 && &bytes[..4] == b"CST1" && bytes[4] == 1,
        "not a CST1 peer"
    );
    ensure!(
        bytes[7] == 2 && u16::from_le_bytes([bytes[8], bytes[9]]) == 512,
        "CST1 peer is not HS/512"
    );
    ensure!(
        u16::from_le_bytes([bytes[10], bytes[11]]) == 1024,
        "unexpected control limit"
    );
    ensure!(
        u32::from_le_bytes(bytes[12..16].try_into()?) & 0xf == 0xf,
        "missing CST1 features"
    );
    Ok(())
}

fn expect_stall<T>(result: Result<T>) -> Result<()> {
    match result {
        Err(error) if error.downcast_ref::<UsbStall>().is_some() => Ok(()),
        Err(error) => Err(error.context("expected STALL, not a transport failure")),
        Ok(_) => anyhow::bail!("device accepted a request that must STALL"),
    }
}

impl Fixture {
    fn new() -> Result<Self> {
        let hw = recover_runtime(Some("test-usb-stress-dev0"))?;
        ensure!(
            hw.base.devs[0]
                .map_size(0)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?
                >= 0x10000,
            "internal host requires the 64 KiB wrapper mapping"
        );
        let mut host = unsafe { FpgaUlpiUsbHost::from_wrapper_ptr(hw.base.wrapper.ptr) }?;
        host.soft_reset();
        let ptr = hw.base.mmio.mci().context("MCI mapping disabled")?.ptr;
        let mci = unsafe { StaticRef::new(ptr.cast::<mci::regs::Mci>()) };
        hw.base.wrapper.regs().mci_generic_input_wires[0].set(START);
        let mut fixture = Self { hw, host, mci };
        let deadline = Instant::now() + Duration::from_secs(10);
        while fixture.mci.mci_reg_generic_output_wires[1].get() != READY {
            ensure!(
                fixture.mci.mci_reg_generic_output_wires[1].get() != FAILED,
                "kernel stress peer failed; inspect MCU UART"
            );
            ensure!(
                Instant::now() < deadline,
                "kernel stress peer did not become ready"
            );
            fixture.hw.step();
        }
        fixture.enumerate()?;
        validate_caps(&fixture.read(0xc0, 0x5d, 0, 0, 16)?)?;
        Ok(fixture)
    }

    fn read(
        &mut self,
        kind: u8,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> Result<Vec<u8>> {
        self.read_at(ADDRESS, kind, request, value, index, length)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_at(
        &mut self,
        address: u8,
        kind: u8,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> Result<Vec<u8>> {
        let mut data = vec![0; usize::from(length)];
        let hw = &mut self.hw;
        let n = self.host.control_read_raw(
            address,
            kind,
            request,
            value,
            index,
            length,
            &mut data,
            || hw.step(),
            Duration::from_secs(2),
        )?;
        Ok(data[..n].to_vec())
    }

    fn select_bulk(&mut self, mode: u16) -> Result<()> {
        self.write(1, 11, 0, 0, &[])?;
        self.write(0x40, 0x5e, mode, 0, &[])?;
        self.write(1, 11, 1, 0, &[])?;
        let caps = self.read(0xc0, 0x5d, 0, 0, 16)?;
        validate_caps(&caps)?;
        ensure!(
            caps[5] == mode as u8 && caps[6] == 1,
            "bulk mode not committed"
        );
        Ok(())
    }

    fn bulk_out(&mut self, data: &[u8], data1: bool) -> Result<()> {
        self.host.bulk_write_packet(
            ADDRESS,
            1,
            data,
            data1,
            || self.hw.step(),
            Duration::from_secs(2),
        )
    }

    fn bulk_in(&mut self, data1: bool) -> Result<Vec<u8>> {
        let mut data = [0; 64];
        let length = self.host.bulk_read_packet(
            ADDRESS,
            1,
            &mut data,
            data1,
            || self.hw.step(),
            Duration::from_secs(2),
        )?;
        Ok(data[..length].to_vec())
    }

    fn loopback(&mut self, data: &[u8], data1: bool) -> Result<()> {
        self.bulk_out(data, data1)?;
        ensure!(self.bulk_in(data1)? == data, "bulk loopback mismatch");
        Ok(())
    }

    fn select_profile(&mut self, profile: &EndpointProfile) -> Result<()> {
        self.write(1, 11, u16::from(profile.alternate), 0, &[])?;
        let status = self.read(0xc0, 0x63, 0, 0, 8)?;
        ensure!(
            status.len() == 8
                && status[0] == 5
                && status[3..]
                    == [
                        profile.out,
                        profile.input,
                        if profile.out_interrupt { 3 } else { 2 },
                        if profile.in_interrupt { 3 } else { 2 },
                        profile.alternate,
                    ],
            "profile did not commit: {profile:?}, status={status:02x?}"
        );
        Ok(())
    }

    fn profile_loopback(
        &mut self,
        profile: &EndpointProfile,
        packet: &[u8],
        toggles: &mut [bool; 2],
    ) -> Result<()> {
        if profile.out_interrupt {
            self.host.interrupt_write_packet(
                ADDRESS,
                profile.out,
                packet,
                toggles[0],
                || self.hw.step(),
                Duration::from_secs(2),
            )?;
        } else {
            self.host.bulk_write_packet(
                ADDRESS,
                profile.out,
                packet,
                toggles[0],
                || self.hw.step(),
                Duration::from_secs(2),
            )?;
        }
        toggles[0] = !toggles[0];
        let mut data = [0; 64];
        let length = if profile.in_interrupt {
            self.host.interrupt_read_packet(
                ADDRESS,
                profile.input,
                &mut data,
                toggles[1],
                || self.hw.step(),
                Duration::from_secs(2),
            )?
        } else {
            self.host.bulk_read_packet(
                ADDRESS,
                profile.input,
                &mut data,
                toggles[1],
                || self.hw.step(),
                Duration::from_secs(2),
            )?
        };
        ensure!(
            &data[..length] == packet,
            "profile loopback mismatch: {profile:?}"
        );
        toggles[1] = !toggles[1];
        Ok(())
    }

    fn configuration_descriptor(&mut self, kind: u8) -> Result<Vec<u8>> {
        let header = self.read(0x80, 6, u16::from(kind) << 8, 0, 9)?;
        ensure!(
            header.len() == 9 && header[..2] == [9, kind],
            "invalid configuration header"
        );
        let length = u16::from_le_bytes([header[2], header[3]]);
        ensure!(
            (41..=2048).contains(&length),
            "invalid configuration length: {length}"
        );
        let tree = self.read(0x80, 6, u16::from(kind) << 8, 0, length)?;
        ensure!(
            tree.len() == usize::from(length) && tree[..9] == header,
            "incomplete configuration descriptor"
        );
        Ok(tree)
    }

    fn check_counters(&mut self, expected: [u32; 4]) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let bytes = self.read(0xc0, 0x5f, 0, 0, 16)?;
            ensure!(bytes.len() == 16, "invalid CST1 counters: {bytes:02x?}");
            let mut actual = [0; 4];
            for (counter, word) in actual.iter_mut().zip(bytes.chunks_exact(4)) {
                *counter = u32::from_le_bytes(word.try_into()?);
            }
            if actual == expected {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "CST1 counters {actual:?}, expected {expected:?}"
            );
            self.hw.step();
        }
    }

    fn write(&mut self, kind: u8, request: u8, value: u16, index: u16, data: &[u8]) -> Result<()> {
        self.write_at(ADDRESS, kind, request, value, index, data)
    }

    #[allow(clippy::too_many_arguments)]
    fn write_at(
        &mut self,
        address: u8,
        kind: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<()> {
        let hw = &mut self.hw;
        self.host.control_write_raw(
            address,
            kind,
            request,
            value,
            index,
            data,
            || hw.step(),
            Duration::from_secs(2),
        )
    }

    fn enumerate(&mut self) -> Result<()> {
        self.reset_to_default()?;
        self.address_device()?;
        // The inactive interface and legacy EP1 alternate are still the first 41 bytes.
        let configuration = self.read(0x80, 6, 0x200, 0, 41)?;
        ensure!(
            configuration.len() == 41
                && configuration[13] == 0
                && configuration[14] == 0xff
                && configuration[22] == 2
                && configuration[29] == 1
                && configuration[36] == 0x81
                && u16::from_le_bytes([configuration[31], configuration[32]]) == 512
                && u16::from_le_bytes([configuration[38], configuration[39]]) == 512,
            "invalid CST1 configuration: {configuration:02x?}"
        );
        self.write(0, 9, 1, 0, &[])
    }

    fn reset_to_default(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.host.status().dev_connected {
            ensure!(Instant::now() < deadline, "USB upstream did not connect");
            self.hw.step();
        }
        let hw = &mut self.hw;
        self.host.bus_reset_high_speed(|| hw.step())?;
        let host = &self.host;
        enumerate_hub_port(127, Duration::from_secs(10), |address, setup, timeout| {
            let value = u16::from_le_bytes([setup[2], setup[3]]);
            let index = u16::from_le_bytes([setup[4], setup[5]]);
            if setup[0] & 0x80 != 0 {
                let mut data = [0; 64];
                let length = host.control_read_raw(
                    address,
                    setup[0],
                    setup[1],
                    value,
                    index,
                    u16::from_le_bytes([setup[6], setup[7]]),
                    &mut data,
                    || hw.step(),
                    timeout,
                )?;
                Ok(data[..length].to_vec())
            } else {
                host.control_write_raw(
                    address,
                    setup[0],
                    setup[1],
                    value,
                    index,
                    &[],
                    || hw.step(),
                    timeout,
                )?;
                Ok(Vec::new())
            }
        })?;
        // USB reset recovery precedes any request to the downstream device.
        std::thread::sleep(Duration::from_millis(10));
        Ok(())
    }

    fn address_device(&mut self) -> Result<()> {
        let mut descriptor = [0; 18];
        let length = self.host.control_read_raw(
            0,
            0x80,
            6,
            0x100,
            0,
            18,
            &mut descriptor,
            || self.hw.step(),
            Duration::from_secs(2),
        )?;
        ensure!(
            length == 18
                && descriptor[4] == 0
                && descriptor[7] == 64
                && descriptor[8..12] == [0x24, 4, 7, 0],
            "unexpected Device0 descriptor: {descriptor:02x?}"
        );
        self.host.control_write_raw(
            0,
            0,
            5,
            ADDRESS.into(),
            0,
            &[],
            || self.hw.step(),
            Duration::from_secs(2),
        )?;
        std::thread::sleep(Duration::from_millis(2));
        Ok(())
    }

    fn setup(&mut self, setup: [u8; 8]) -> Result<()> {
        self.host
            .control_setup(ADDRESS, setup, || self.hw.step(), Duration::from_secs(2))
    }

    fn ep0_in(&mut self, data1: bool) -> Result<Vec<u8>> {
        let mut data = [0; 64];
        let length = self.host.control_in_packet(
            ADDRESS,
            &mut data,
            data1,
            || self.hw.step(),
            Duration::from_secs(2),
        )?;
        Ok(data[..length].to_vec())
    }

    fn ep0_out(&mut self, data: &[u8], data1: bool) -> Result<()> {
        self.host.control_out_packet(
            ADDRESS,
            data,
            data1,
            || self.hw.step(),
            Duration::from_secs(2),
        )
    }
}

#[test]
fn test_fpga_usb_stress_dev0_control() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    for size in [0, 1, 31, 63, 64, 65, 255, 512, 1024] {
        let data: Vec<u8> = (0..size).map(|n| n as u8 ^ 0xa5).collect();
        fixture
            .write(0x40, 0x5b, 0, 0, &data)
            .with_context(|| format!("control store {size} bytes"))?;
        ensure!(
            fixture
                .read(0xc0, 0x5c, 0, 0, size.max(1) as u16)
                .with_context(|| format!("control echo {size} bytes"))?
                == data,
            "control echo mismatch"
        );
        if size < 1024 {
            ensure!(
                fixture
                    .read(0xc0, 0x5c, 0, 0, size as u16 + 1)
                    .with_context(|| format!("control short response {size} bytes"))?
                    == data,
                "control short/ZLP termination mismatch"
            );
        }
    }
    expect_stall(fixture.write(0x40, 0x5b, 0, 0, &[0; 1025]))?;
    validate_caps(&fixture.read(0xc0, 0x5d, 0, 0, 16)?)?;
    Ok(())
}

#[test]
fn test_fpga_usb_stress_dev0_short_loopback() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    fixture.select_bulk(1)?;
    let caps = fixture.read(0xc0, 0x5d, 0, 0, 16)?;
    validate_caps(&caps)?;
    ensure!(
        caps[5] == 1 && caps[6] == 1,
        "loopback mode/alternate not committed"
    );
    let mut data1 = false;
    let start = Instant::now();
    let mut bytes = 0;
    for iteration in 0..16 {
        for size in [0, 1, 7, 31, 63, 64] {
            let data: Vec<u8> = (0..size)
                .map(|n| (n as u8).wrapping_add(iteration))
                .collect();
            let hw = &mut fixture.hw;
            fixture.host.bulk_write_packet(
                ADDRESS,
                1,
                &data,
                data1,
                || hw.step(),
                Duration::from_secs(2),
            )?;
            let mut output = [0; 64];
            let length = fixture.host.bulk_read_packet(
                ADDRESS,
                1,
                &mut output,
                data1,
                || hw.step(),
                Duration::from_secs(2),
            )?;
            ensure!(
                length == size && output[..length] == data,
                "bulk echo mismatch at {size} bytes"
            );
            data1 = !data1;
            bytes += size;
        }
    }
    println!("CST1 short-packet loopback: {} bytes each direction in {:?}; HS/512 endpoints, host packets <=64", bytes, start.elapsed());
    ensure!(
        fixture.mci.mci_reg_generic_output_wires[1].get() == READY,
        "kernel peer failed"
    );
    fixture.check_counters([bytes.try_into()?, bytes.try_into()?, 96, 96])?;
    Ok(())
}

#[test]
fn test_fpga_usb_stress_dev0_frame_numbers() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    let caps = fixture.read(0xc0, 0x5d, 0, 0, 16)?;
    ensure!(
        caps.len() == 16 && caps[12] & 0x80 != 0,
        "missing frame diagnostics"
    );
    let (mut ones, mut common) = (0u32, 0x7ffu32);
    let (mut samples, mut wraps) = (0, 0);
    let mut previous = None;
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(3) {
        let result = fixture.read(0xc0, 0x6a, 0, 0, 8)?;
        ensure!(
            result.len() == 8 && result[..4] == 1u32.to_le_bytes(),
            "invalid frame result"
        );
        let frame = u32::from_le_bytes(result[4..].try_into()?);
        ensure!(frame <= 0x7ff, "invalid frame {frame}");
        ones |= frame;
        common &= frame;
        if previous.is_some_and(|last| frame < last) {
            wraps += 1;
        }
        previous = Some(frame);
        samples += 1;
        std::thread::sleep(Duration::from_millis(2));
    }
    ensure!(
        ones & 0x7e0 == 0x7e0 && !common & 0x7e0 == 0x7e0 && wraps > 0,
        "insufficient SOF coverage: ones={ones:x}, common={common:x}, wraps={wraps}"
    );
    println!("{samples} live frame samples, {wraps} wraps; no arbitrary SOF/rate-compliance claim");
    Ok(())
}

#[test]
fn test_fpga_usb_stress_dev0_interrupt_registers() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    let caps = fixture.read(0xc0, 0x5d, 0, 0, 16)?;
    ensure!(
        caps.len() == 16 && caps[12] & 0x40 != 0,
        "missing interrupt self-test"
    );
    fixture.select_bulk(1)?;
    fixture.write(1, 11, 0, 0, &[])?;
    let result = fixture.read(0xc0, 0x69, 0, 0, 32)?;
    ensure!(result.len() == 32, "malformed interrupt result");
    let words: Vec<u32> = result
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect();
    let status = fixture.read(0xc0, 0x63, 0, 0, 8)?;
    ensure!(
        status.len() == 8 && status[0] == 5,
        "invalid endpoint limits"
    );
    let count = u32::from(status[1]) + u32::from(status[2]);
    ensure!((2..=28).contains(&count), "invalid endpoint count");
    let mask = ((1u32 << count) - 1) << 2;
    ensure!(
        words[0] == 1
            && words[1] == mask
            && words[2] == 0
            && words[3] == mask
            && words[4] == mask
            && words[5] == words[6],
        "interrupt register self-test failed: {words:x?}"
    );
    let profile = EndpointProfile {
        alternate: 2
            + 4 * usize::from(status[1].div_ceil(2).min(status[2] / 2)) as u8
            + if status[2] >= 2 { 4 } else { 0 }
            + 3,
        out: 1,
        input: 1,
        out_interrupt: true,
        in_interrupt: true,
    };
    let test: Result<()> = (|| {
        fixture.select_profile(&profile)?;
        let mut toggles = [false; 2];
        fixture.profile_loopback(&profile, b"NAK one", &mut toggles)?;
        for endpoint in [1, 0x81] {
            fixture.write(2, 3, 0, endpoint, &[])?;
            fixture.write(2, 1, 0, endpoint, &[])?;
        }
        toggles = [false; 2];
        fixture.profile_loopback(&profile, b"NAK two", &mut toggles)?;
        let after = fixture.read(0xc0, 0x69, 0, 0, 32)?;
        ensure!(
            after.len() == 32 && after[..28] == result[..28],
            "self-test snapshot changed"
        );
        let events = u32::from_le_bytes(after[28..32].try_into()?).wrapping_sub(words[7]);
        ensure!(events == 4, "expected four NAK reset events, got {events}");
        Ok(())
    })();
    let restore = fixture.select_bulk(1);
    test?;
    restore
}

#[test]
fn test_fpga_usb_stress_dev0_length_randomization() -> Result<()> {
    // Workload boundaries span HS512; actual packets are split at the host's 64-byte limit.
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    fixture.select_bulk(1)?;
    let seed = 29u32;
    let mut state = seed;
    let mut lengths = vec![0usize, 1, 63, 64, 65, 511, 512, 513, 2048];
    for _ in 0..32 {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        lengths.push((state % 2049) as usize);
    }
    let mut packets = 0u32;
    let mut bytes = 0u32;
    for (case, length) in lengths.into_iter().enumerate() {
        let payload: Vec<u8> = (0..length)
            .map(|index| {
                (seed as u8)
                    .wrapping_add(case as u8)
                    .wrapping_add(index as u8)
            })
            .collect();
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(64).collect()
        };
        for chunk in chunks {
            fixture
                .loopback(chunk, packets % 2 == 1)
                .with_context(|| format!("seed {seed}, case {case}, workload {length}"))?;
            packets += 1;
        }
        bytes += length as u32;
    }
    fixture.check_counters([bytes, bytes, packets, packets])?;
    println!("seed {seed}: randomized workloads through 2048 bytes; physical packets <=64, not full HS512/ISO/HBW qualification");
    Ok(())
}

#[test]
fn test_fpga_usb_stress_dev0_endpoint_sweep() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    let caps = fixture.read(0xc0, 0x5d, 0, 0, 16)?;
    validate_caps(&caps)?;
    ensure!(
        caps[12] & 0x10 != 0,
        "CST1 peer lacks endpoint-sweep support"
    );
    let status = fixture.read(0xc0, 0x63, 0, 0, 8)?;
    ensure!(
        status.len() == 8
            && status[0] == 5
            && (1..=14).contains(&status[1])
            && (1..=14).contains(&status[2]),
        "invalid v5 sweep limits: {status:02x?}"
    );
    let out_max = usize::from(status[1]);
    let in_max = usize::from(status[2]);
    let different_pairs = out_max.div_ceil(2).min(in_max / 2);
    let expected_profiles = 4 * (different_pairs + in_max);
    let configuration = fixture.configuration_descriptor(2)?;
    ensure!(
        configuration.len() == 18 + (expected_profiles + 2) * 23,
        "configuration does not advertise all supported sweep profiles"
    );
    let mut profiles = Vec::new();
    let mut combinations = [0usize; 4];
    let mut same_number = 0;
    let iso = &configuration[configuration.len() - 23..];
    ensure!(
        iso[3] == u8::try_from(expected_profiles + 2)?
            && iso[11..13] == [1, 1]
            && iso[18..20] == [0x81, 1],
        "missing separate ISO profile"
    );
    for (index, block) in configuration[41..configuration.len() - 23]
        .chunks_exact(23)
        .enumerate()
    {
        let alternate = u8::try_from(index + 2)?;
        ensure!(
            block[..9] == [9, 4, 0, alternate, 2, 255, 0, 0, 1],
            "invalid sweep interface {alternate}"
        );
        for (offset, input, maximum) in [(9, false, out_max), (16, true, in_max)] {
            let ep = &block[offset..offset + 7];
            ensure!(
                ep[..2] == [7, 5]
                    && (ep[2] & 0x80 != 0) == input
                    && ep[2] & 0x70 == 0
                    && (1..=maximum).contains(&usize::from(ep[2] & 15))
                    && matches!(ep[3], 2 | 3)
                    && u16::from_le_bytes([ep[4], ep[5]]) == 512
                    && ep[6] == if ep[3] == 3 { 4 } else { 0 },
                "invalid sweep endpoint in alternate {alternate}: {ep:02x?}"
            );
        }
        let profile = EndpointProfile {
            alternate,
            out: block[11],
            input: block[18] & 15,
            out_interrupt: block[12] == 3,
            in_interrupt: block[19] == 3,
        };
        combinations[usize::from(profile.out_interrupt) * 2 + usize::from(profile.in_interrupt)] +=
            1;
        same_number += usize::from(profile.out == profile.input);
        profiles.push(profile);
    }
    ensure!(
        profiles.len() == expected_profiles
            && combinations == [different_pairs + in_max; 4]
            && same_number == in_max * 4,
        "incomplete same/different or bulk/interrupt profile coverage"
    );

    let result: Result<()> = (|| {
        for profile in &profiles {
            fixture.write(1, 11, 0, 0, &[])?;
            fixture.write(0x40, 0x5e, 1, 0, &[])?;
            fixture.select_profile(profile)?;
            let mut toggles = [false; 2];
            let mut expected_bytes = 0u32;
            let mut expected_packets = 0u32;
            for length in [0usize, 1, 7, 63, 64, 65] {
                let payload: Vec<u8> = (0..length)
                    .map(|index| profile.alternate.wrapping_add(index as u8))
                    .collect();
                let packets: Vec<&[u8]> = if payload.is_empty() {
                    vec![&[]]
                } else {
                    payload.chunks(64).collect()
                };
                for packet in packets {
                    fixture
                        .profile_loopback(profile, packet, &mut toggles)
                        .with_context(|| {
                            format!("profile {profile:?}, workload length {length}")
                        })?;
                }
                expected_bytes += length as u32;
                expected_packets += length.max(1).div_ceil(64) as u32;
            }
            ensure!(
                toggles == [true; 2],
                "halt/clear must exercise a DATA1-to-DATA0 reset"
            );
            for (direction, endpoint) in [profile.out, profile.input | 0x80].into_iter().enumerate()
            {
                fixture.write(2, 3, 0, u16::from(endpoint), &[])?;
                ensure!(
                    fixture.read(0x82, 0, 0, u16::from(endpoint), 2)? == [1, 0],
                    "profile {profile:?}: endpoint {endpoint:02x} did not halt"
                );
                fixture.write(2, 1, 0, u16::from(endpoint), &[])?;
                ensure!(
                    fixture.read(0x82, 0, 0, u16::from(endpoint), 2)? == [0, 0],
                    "profile {profile:?}: endpoint {endpoint:02x} remained halted"
                );
                toggles[direction] = false;
            }
            let marker = b"halt DATA0";
            fixture
                .profile_loopback(profile, marker, &mut toggles)
                .with_context(|| format!("profile {profile:?}: clear-halt DATA0 recovery"))?;
            expected_bytes += marker.len() as u32;
            expected_packets += 1;
            // Confirm firmware retired the last IN before alternate teardown cancels it.
            fixture.check_counters([
                expected_bytes,
                expected_bytes,
                expected_packets,
                expected_packets,
            ])?;
            fixture.write(1, 11, 0, 0, &[])?;
            fixture.select_profile(profile)?;
            toggles = [false; 2];
            let marker = b"alternate DATA0";
            fixture
                .profile_loopback(profile, marker, &mut toggles)
                .with_context(|| format!("profile {profile:?}: alternate DATA0 recovery"))?;
            expected_bytes += marker.len() as u32;
            expected_packets += 1;
            fixture
                .check_counters([
                    expected_bytes,
                    expected_bytes,
                    expected_packets,
                    expected_packets,
                ])
                .with_context(|| format!("profile {profile:?}: byte/packet accounting"))?;
        }
        println!(
            "VCK190 endpoint sweep: {} profiles passed, 64-byte packet limit, software-paced interrupt polling; no HS512/HBW bandwidth qualification",
            profiles.len()
        );
        Ok(())
    })();
    let restore: Result<()> = (|| {
        fixture.write(1, 11, 0, 0, &[])?;
        fixture.write(1, 11, 1, 0, &[])?;
        ensure!(
            fixture.read(0x81, 10, 0, 0, 1)? == [1],
            "legacy alternate not restored"
        );
        Ok(())
    })();
    match (result, restore) {
        (Err(error), Err(cleanup)) => Err(error.context(format!(
            "legacy alternate restoration also failed: {cleanup:#}"
        ))),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error.context("restore legacy alternate after sweep")),
        (Ok(()), Ok(())) => Ok(()),
    }
}

#[test]
fn test_fpga_usb_stress_dev0_chapter9() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    let device = fixture.read(0x80, 6, 0x100, 0, 18)?;
    ensure!(
        device.len() == 18 && device[..2] == [18, 1] && device[7] == 64 && device[17] == 1,
        "invalid device descriptor: {device:02x?}"
    );
    for length in [1, 8, 18, 64] {
        ensure!(
            fixture.read(0x80, 6, 0x100, 0, length)? == device[..usize::from(length).min(18)],
            "truncated descriptor mismatch"
        );
    }
    let tree = fixture.configuration_descriptor(2)?;
    let header = &tree[..9];
    let length = u16::from_le_bytes([header[2], header[3]]);
    ensure!(header[4..6] == [1, 1], "invalid configuration header");
    let profile = fixture.read(0xc0, 0x63, 0, 0, 8)?;
    ensure!(
        profile.len() == 8
            && profile[0] == 5
            && (1..=14).contains(&profile[1])
            && (1..=14).contains(&profile[2]),
        "invalid sweep profile status: {profile:02x?}"
    );
    let out_max = usize::from(profile[1]);
    let in_max = usize::from(profile[2]);
    let different_pairs = out_max.div_ceil(2).min(in_max / 2);
    let alternate_count = 3 + 4 * (different_pairs + in_max);
    ensure!(
        tree.len() == 18 + (alternate_count - 1) * 23,
        "incomplete sweep configuration"
    );
    ensure!(
        tree[9..18] == [9, 4, 0, 0, 0, 255, 0, 0, 1]
            && tree[18..27] == [9, 4, 0, 1, 2, 255, 0, 0, 1],
        "invalid alternate descriptors"
    );
    for (offset, endpoint) in [(27, 1), (34, 0x81)] {
        ensure!(
            tree[offset..offset + 7] == [7, 5, endpoint, 2, 0, 2, 0],
            "invalid HS bulk endpoint descriptor"
        );
    }
    for alternate in 1..alternate_count {
        let start = 18 + (alternate - 1) * 23;
        ensure!(
            tree[start..start + 9] == [9, 4, 0, alternate as u8, 2, 255, 0, 0, 1],
            "invalid interface descriptor for alternate {alternate}"
        );
        for (offset, input, maximum) in [(start + 9, false, out_max), (start + 16, true, in_max)] {
            let endpoint = &tree[offset..offset + 7];
            ensure!(
                endpoint[..2] == [7, 5]
                    && (endpoint[2] & 0x80 != 0) == input
                    && endpoint[2] & 0x70 == 0
                    && (1..=maximum).contains(&usize::from(endpoint[2] & 0x0f))
                    && (matches!(endpoint[3], 2 | 3)
                        || (alternate == alternate_count - 1 && endpoint[3] == 1))
                    && u16::from_le_bytes([endpoint[4], endpoint[5]]) == 512
                    && endpoint[6] == if endpoint[3] != 2 { 4 } else { 0 },
                "invalid data endpoint descriptor in alternate {alternate}: {endpoint:02x?}"
            );
        }
    }
    ensure!(fixture.read(0x80, 8, 0, 0, 1)? == [1], "GET_CONFIGURATION");
    ensure!(
        fixture.read(0x80, 0, 0, 0, 2)? == [u8::from(header[7] & 0x40 != 0), 0],
        "device GET_STATUS"
    );
    for (kind, index) in [(0x81, 0), (0x82, 0), (0x82, 0x80)] {
        ensure!(
            fixture.read(kind, 0, 0, index, 2)? == [0, 0],
            "interface/EP0 GET_STATUS"
        );
    }
    ensure!(
        fixture.read(0x80, 6, 0x300, 0, 255)? == [4, 3, 9, 4],
        "language descriptor"
    );
    let mut text = vec![40, 3];
    for word in "Caliptra USB stress".encode_utf16() {
        text.extend(word.to_le_bytes());
    }
    ensure!(
        fixture.read(0x80, 6, 0x301, 0x409, 255)? == text,
        "interface string"
    );
    ensure!(
        fixture.read(0x80, 6, 0x600, 0, 10)? == [10, 6, 0, 2, 0, 0, 0, 64, 1, 0],
        "device qualifier"
    );
    let mut other = tree;
    other[1] = 7;
    for alternate in 1..alternate_count {
        let start = 18 + (alternate - 1) * 23;
        for offset in [start + 13, start + 20] {
            other[offset..offset + 2].copy_from_slice(&64u16.to_le_bytes());
        }
    }
    ensure!(
        fixture.read(0x80, 6, 0x700, 0, length)? == other,
        "other-speed configuration"
    );
    for alternate in [0, 1, 0, 1] {
        // Set loopback while inactive; never request a 512-byte source packet.
        if alternate == 0 {
            fixture.write(0x40, 0x5e, 1, 0, &[])?;
        }
        fixture.write(1, 11, alternate, 0, &[])?;
        ensure!(
            fixture.read(0x81, 10, 0, 0, 1)? == [alternate as u8],
            "GET_INTERFACE"
        );
    }
    for (value, index, length) in [(0xff00, 0, 8), (0x101, 0, 18), (0x363, 0x409, 8)] {
        expect_stall(fixture.read(0x80, 6, value, index, length))?;
        ensure!(fixture.read(0x80, 8, 0, 0, 1)? == [1], "EP0 STALL recovery");
    }
    fixture.select_bulk(1)?;
    fixture.loopback(b"chapter9 recovery", false)
}

#[test]
fn test_fpga_usb_stress_dev0_sink() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    fixture.select_bulk(0)?;
    let mut data1 = false;
    let mut bytes = 0;
    let mut packets = 0;
    for iteration in 0..16u8 {
        // 64 bytes is a short packet relative to the 512-byte HS endpoint.
        for size in [0, 1, 7, 31, 63, 64] {
            let payload: Vec<u8> = (0..size)
                .map(|index| iteration.wrapping_mul(17).wrapping_add(index as u8))
                .collect();
            fixture.bulk_out(&payload, data1)?;
            data1 = !data1;
            bytes += size as u32;
            packets += 1;
            fixture.check_counters([bytes, 0, packets, 0])?;
            ensure!(
                fixture.read(0xc0, 0x60, 0, 0, 512)? == payload,
                "sink payload mismatch at iteration {iteration}, size {size}"
            );
        }
    }
    fixture.check_counters([bytes, 0, 96, 0])
}

#[test]
fn test_fpga_usb_stress_dev0_source() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    fixture.select_bulk(0)?;
    // Keep HS/512 endpoint descriptors, but request legal short source packets
    // that fit the internal host's 64-byte receive buffer.
    for size in [1, 7, 31, 63, 64] {
        fixture.write(1, 11, 0, 0, &[])?;
        fixture.write(0x40, 0x61, size, 0, &[])?;
        fixture.write(1, 11, 1, 0, &[])?;
        validate_caps(&fixture.read(0xc0, 0x5d, 0, 0, 16)?)?;
        let mut bytes = 0;
        for packet in 0..16 {
            let payload = fixture.bulk_in(packet % 2 != 0)?;
            ensure!(
                payload == vec![0; usize::from(size)],
                "source payload mismatch"
            );
            bytes += u32::from(size);
            fixture.check_counters([0, bytes, 0, packet + 1])?;
        }
        fixture.select_bulk(0)?;
    }
    Ok(())
}

#[test]
fn test_fpga_usb_stress_dev0_vbus_reconnect() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    for _ in 0..2 {
        fixture.host.set_vbus(false)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while fixture.mci.mci_reg_generic_output_wires[1].get() == READY {
            ensure!(
                Instant::now() < deadline,
                "READY stayed asserted after VBUS loss"
            );
            fixture.hw.step();
        }
        ensure!(
            fixture.mci.mci_reg_generic_output_wires[1].get() == 0,
            "disconnect reported failure"
        );
        fixture.host.set_vbus(true)?;
        let settle = Instant::now() + Duration::from_millis(50);
        while Instant::now() < settle {
            fixture.hw.step();
            ensure!(
                fixture.mci.mci_reg_generic_output_wires[1].get() == 0,
                "READY restored before host bus reset"
            );
        }
        // A real host detects attachment and resets the port before enumeration.
        // VBUS restoration itself need not raise a Device 0 interrupt.
        fixture.reset_to_default()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while fixture.mci.mci_reg_generic_output_wires[1].get() != READY {
            ensure!(
                fixture.mci.mci_reg_generic_output_wires[1].get() != FAILED,
                "reconnect failed"
            );
            ensure!(
                Instant::now() < deadline,
                "host reset after VBUS restoration did not reconnect"
            );
            fixture.hw.step();
        }
        fixture.address_device()?;
        fixture.write(0, 9, 1, 0, &[])?;
        fixture.select_bulk(1)?;
        fixture.loopback(b"reconnected", false)?;
    }
    Ok(())
}
#[test]
fn test_fpga_usb_stress_dev0_halt_alternate() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    for endpoint in [1, 0x81] {
        fixture.select_bulk(1)?;
        fixture.write(2, 3, 0, endpoint, &[])?;
        ensure!(
            fixture.read(0x82, 0, 0, endpoint, 2)? == [1, 0],
            "endpoint not halted"
        );
        if endpoint == 1 {
            expect_stall(fixture.bulk_out(b"halt", false))?;
        } else {
            expect_stall(fixture.bulk_in(false))?;
        }
        fixture.write(2, 1, 0, endpoint, &[])?;
        ensure!(
            fixture.read(0x82, 0, 0, endpoint, 2)? == [0, 0],
            "endpoint still halted"
        );
        fixture.loopback(b"clear halt DATA0", false)?;
    }
    fixture.select_bulk(1)?;
    // Clearing an unhalted IN endpoint must preserve a queued loopback packet.
    fixture.bulk_out(b"pending loopback", false)?;
    fixture.write(2, 1, 0, 0x81, &[])?;
    ensure!(
        fixture.bulk_in(false)? == b"pending loopback",
        "clear unhalted IN lost payload"
    );
    for _ in 0..4 {
        for alternate in [0, 1] {
            fixture.write(1, 11, alternate, 0, &[])?;
            ensure!(
                fixture.read(0x81, 10, 0, 0, 1)? == [alternate as u8],
                "alternate not committed"
            );
        }
        fixture.loopback(b"alternate DATA0", false)?;
    }
    Ok(())
}

#[test]
fn test_fpga_usb_stress_dev0_soak() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    fixture.select_bulk(1)?;
    let started = Instant::now();
    let mut packets = 0u32;
    while started.elapsed() < Duration::from_secs(5) {
        let data = [packets as u8; 64];
        fixture.loopback(&data, packets % 2 == 1)?;
        packets += 1;
    }
    ensure!(packets > 0, "soak performed no transfers");
    fixture.check_counters([packets * 64, packets * 64, packets, packets])?;
    println!(
        "CST1 5-second soak: {packets} loopback pairs, {} bytes each direction",
        packets * 64
    );
    ensure!(
        fixture.mci.mci_reg_generic_output_wires[1].get() == READY,
        "kernel peer failed"
    );
    Ok(())
}

#[test]
fn test_fpga_usb_stress_dev0_states_and_reset() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    for cycle in 0..2 {
        fixture.reset_to_default()?;
        // Default state: only exercise requests with defined behavior here.
        ensure!(
            fixture.read_at(0, 0x80, 6, 0x100, 0, 8)? == [18, 1, 0, 2, 0, 0, 0, 64],
            "default-state descriptor"
        );
        fixture.address_device()?;
        ensure!(
            fixture.read(0x80, 8, 0, 0, 1)? == [0],
            "reset retained configuration"
        );
        expect_stall(fixture.write(0, 5, 128, 0, &[]))?;
        ensure!(
            fixture.read(0x80, 8, 0, 0, 1)? == [0],
            "invalid address changed state"
        );
        ensure!(
            fixture.read(0x80, 0, 0, 0, 2)? == [1, 0],
            "addressed device status"
        );
        for endpoint in [0, 0x80] {
            ensure!(
                fixture.read(0x82, 0, 0, endpoint, 2)? == [0, 0],
                "addressed EP0 status"
            );
        }
        fixture.write(0, 9, 1, 0, &[])?;
        ensure!(
            fixture.read(0x80, 8, 0, 0, 1)? == [1],
            "acknowledged SET_CONFIGURATION not committed"
        );
        fixture.select_bulk(1)?;
        fixture.loopback(&[cycle; 31], false)?;
        fixture.write(2, 3, 0, 1, &[])?;
        ensure!(fixture.read(0x82, 0, 0, 1, 2)? == [1, 0], "halt not set");

        // Setting the current configuration again resets alternate/halt/toggles.
        fixture.write(0, 9, 1, 0, &[])?;
        ensure!(
            fixture.read(0x81, 10, 0, 0, 1)? == [0],
            "configuration retained alternate"
        );
        fixture.write(0x40, 0x5e, 1, 0, &[])?;
        fixture.write(1, 11, 1, 0, &[])?;
        ensure!(
            fixture.read(0x82, 0, 0, 1, 2)? == [0, 0],
            "configuration retained halt"
        );
        fixture.loopback(b"reconfigure DATA0", false)?;
        fixture.write(0, 9, 0, 0, &[])?;
        ensure!(
            fixture.read(0x80, 8, 0, 0, 1)? == [0],
            "deconfiguration failed"
        );
        fixture.write(0, 5, 126, 0, &[])?;
        std::thread::sleep(Duration::from_millis(2));
        ensure!(
            fixture.read_at(126, 0x80, 8, 0, 0, 1)? == [0],
            "addressed-state address change failed"
        );
        fixture.write_at(126, 0, 5, 0, 0, &[])?;
        std::thread::sleep(Duration::from_millis(2));
        fixture.address_device()?;
        fixture.write(0, 9, 1, 0, &[])?;
        fixture.select_bulk(1)?;
        ensure!(
            fixture.read(0xc0, 0x5c, 0, 0, 1)?.is_empty(),
            "bus reset retained control store"
        );
        fixture.loopback(b"deconfigure DATA0", false)?;
        // Leave non-default state for the next physical bus reset.
        fixture.write(0x40, 0x5b, 0, 0, b"reset marker")?;
        fixture.write(2, 3, 0, 0x81, &[])?;
        ensure!(
            fixture.read(0x82, 0, 0, 0x81, 2)? == [1, 0],
            "IN halt not set"
        );
    }
    fixture.reset_to_default()?;
    fixture.address_device()?;
    fixture.write(0, 9, 1, 0, &[])?;
    fixture.select_bulk(1)?;
    ensure!(
        fixture.read(0xc0, 0x5c, 0, 0, 1)?.is_empty(),
        "reset retained marker"
    );
    fixture.loopback(b"bus reset DATA0", false)
}

#[test]
fn test_fpga_usb_stress_dev0_request_validation() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    fixture.select_bulk(1)?;
    // Defined errors with the legacy EP1 bulk alternate selected.
    for (kind, request, value, index, length) in [
        (0x81, 6, 0x100, 0, 18), // Wrong descriptor recipient.
        (0x80, 6, 0x100, 1, 18),
        (0x80, 6, 0x201, 0, 41),
        (0x80, 6, 0x601, 0, 10),
        (0x80, 6, 0x701, 0, 41),
        (0x80, 6, 0x300, 1, 4),
        (0x80, 6, 0x301, 0x411, 40),
        (0x80, 8, 1, 0, 1),
        (0x80, 8, 0, 1, 1),
        (0x80, 8, 0, 0, 2),
        (0x80, 0, 1, 0, 2),
        (0x80, 0, 0, 1, 2),
        (0x80, 0, 0, 0, 1),
        (0x81, 0, 0, 1, 2),
        (0x81, 10, 1, 0, 1),
        (0x81, 10, 0, 1, 1),
        (0x82, 0, 0, 2, 2),
        (0x82, 0, 0, 0x82, 2),
        (0x82, 0, 0, 0x101, 2),
        (0x82, 12, 0, 1, 2),    // SYNCH_FRAME is not supported on bulk endpoints.
        (0x80, 6, 0xf00, 0, 8), // No BOS advertised by this USB 2.0 personality.
    ] {
        expect_stall(fixture.read(kind, request, value, index, length)).with_context(|| {
            format!("invalid read {kind:02x}/{request:02x}/{value:04x}/{index:04x}/{length}")
        })?;
        ensure!(
            fixture.read(0x80, 8, 0, 0, 1)? == [1],
            "recovery after invalid read"
        );
    }
    for (kind, request, value, index, data) in [
        (0, 5, 128, 0, &[][..]),
        (0, 9, 2, 0, &[][..]),
        (0, 9, 1, 1, &[][..]),
        (0, 9, 1, 0, &[0][..]),
        (1, 11, 255, 0, &[][..]),
        (1, 11, 1, 1, &[][..]),
        (1, 11, 1, 0, &[0][..]),
        (0, 3, 1, 0, &[][..]), // Remote wakeup is not advertised.
        (0, 1, 1, 0, &[][..]),
        (2, 3, 0, 2, &[][..]),
        (2, 1, 0, 0x82, &[][..]),
        (2, 3, 1, 1, &[][..]),
        (0, 7, 0x100, 0, &[0][..]), // Optional SET_DESCRIPTOR unsupported.
    ] {
        expect_stall(fixture.write(kind, request, value, index, data)).with_context(|| {
            format!("invalid write {kind:02x}/{request:02x}/{value:04x}/{index:04x}")
        })?;
        ensure!(
            fixture.read(0x80, 8, 0, 0, 1)? == [1],
            "recovery after invalid write"
        );
    }
    fixture.loopback(b"validation recovery", false)
}

#[test]
fn test_fpga_usb_stress_dev0_control_sequencing() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    let original = [0x39; 128];
    fixture.write(0x40, 0x5b, 0, 0, &original)?;

    // Abort a prepared no-data state change before its IN status ACK.
    fixture.setup([0, 9, 0, 0, 0, 0, 0, 0])?;
    std::thread::sleep(Duration::from_millis(1));
    ensure!(
        fixture.read(0x80, 8, 0, 0, 1)? == [1],
        "unacknowledged deconfiguration committed"
    );

    // Abort a partially received OUT transfer with a new SETUP.
    fixture.setup([0x40, 0x5b, 0, 0, 0, 0, 65, 0])?;
    fixture.ep0_out(&[0xa6; 64], true)?;
    ensure!(
        fixture.read(0xc0, 0x5c, 0, 0, 128)? == original,
        "partial control OUT changed committed store"
    );

    // Receive DATA, but abort before acknowledging the write status packet.
    fixture.setup([0x40, 0x5b, 0, 0, 0, 0, 1, 0])?;
    fixture.ep0_out(&[0xa7], true)?;
    ensure!(
        fixture.read(0xc0, 0x5c, 0, 0, 128)? == original,
        "unacknowledged control write committed"
    );

    // Abort an IN transfer after the first packet; the next SETUP resets DATA1.
    fixture.setup([0xc0, 0x5c, 0, 0, 0, 0, 128, 0])?;
    ensure!(fixture.ep0_in(true)? == original[..64], "initial IN packet");
    ensure!(
        fixture.read(0x80, 8, 0, 0, 1)? == [1],
        "SETUP did not abort partial IN"
    );
    ensure!(
        fixture.read(0xc0, 0x5c, 0, 0, 128)? == original,
        "IN toggle restart"
    );

    // Complete a control write manually, then immediately issue the next SETUP.
    fixture.setup([0x40, 0x5b, 0, 0, 0, 0, 1, 0])?;
    fixture.ep0_out(&[0xb8], true)?;
    ensure!(
        fixture.ep0_in(true)?.is_empty(),
        "write status is not a ZLP"
    );
    ensure!(
        fixture.read(0xc0, 0x5c, 0, 0, 1)? == [0xb8],
        "acknowledged control write lost to following SETUP"
    );
    fixture.select_bulk(1)?;
    fixture.loopback(b"control sequence recovery", false)
}

#[test]
fn test_fpga_usb_stress_dev0_hub_framework() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut fixture = Fixture::new()?;
    let device = fixture.read_at(127, 0x80, 6, 0x100, 0, 18)?;
    ensure!(
        device.len() == 18
            && device[0..2] == [18, 1]
            && device[4] == 9
            && device[7] == 64
            && device[17] == 1,
        "invalid hub device descriptor: {device:02x?}"
    );
    for length in [1, 8, 64] {
        ensure!(
            fixture.read_at(127, 0x80, 6, 0x100, 0, length)?
                == device[..usize::from(length).min(18)],
            "truncated hub descriptor"
        );
    }
    let configuration = fixture.read_at(127, 0x80, 6, 0x200, 0, 64)?;
    ensure!(
        configuration.len() >= 18
            && configuration[..2] == [9, 2]
            && usize::from(u16::from_le_bytes([configuration[2], configuration[3]]))
                == configuration.len()
            && configuration[14] == 9,
        "invalid hub configuration"
    );
    ensure!(
        fixture.read_at(127, 0x80, 8, 0, 0, 1)? == [configuration[5]],
        "hub GET_CONFIGURATION"
    );
    ensure!(
        fixture.read_at(127, 0x80, 0, 0, 0, 2)? == [u8::from(configuration[7] & 0x40 != 0), 0],
        "hub device GET_STATUS"
    );
    let hub = fixture.read_at(127, 0xa0, 6, 0x2900, 0, 9)?;
    ensure!(
        hub.len() == 9 && hub[..3] == [9, 0x29, 2],
        "invalid two-port hub descriptor"
    );
    for port in [1, 2] {
        let bytes = fixture.read_at(127, 0xa3, 0, 0, port, 4)?;
        ensure!(bytes.len() == 4, "invalid hub port status");
        let status = u32::from_le_bytes(bytes.as_slice().try_into()?);
        if port == 1 {
            ensure!(
                status & 3 == 3 && status & (1 << 10) != 0,
                "Device0 port not HS/enabled"
            );
        } else {
            ensure!(
                status & 3 == 0,
                "Device1 port unexpectedly connected/enabled"
            );
        }
    }
    expect_stall(fixture.read_at(127, 0x80, 6, 0xff00, 0, 8))?;
    ensure!(
        fixture.read_at(127, 0x80, 8, 0, 0, 1)? == [configuration[5]],
        "hub EP0 STALL recovery"
    );
    // Hub control traffic must not disrupt the already configured child.
    fixture.select_bulk(1)?;
    fixture.loopback(b"hub framework recovery", false)
}

#[test]
fn cst1_caps_reject_ordinary_recovery_and_wrong_packet_sizes() {
    assert!(validate_caps(&[0; 16]).is_err());
    assert!(validate_caps(b"CST1").is_err());
    let mut caps = *b"CST1\x01\x00\x00\x02\x00\x02\x00\x04\x0f\x00\x00\x00";
    assert!(validate_caps(&caps).is_ok());
    caps[8] = 64;
    caps[9] = 0;
    assert!(validate_caps(&caps).is_err());
}
