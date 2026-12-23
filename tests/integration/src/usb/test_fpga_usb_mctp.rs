// Licensed under the Apache-2.0 license

//! VCK190 MCTP over USB through the internal ULPI host. The device sends and
//! receives High-Speed Bulk packets, so the bitstream must support 512 bytes.

use super::mctp_loopback::{echo, exercise_loopback, MctpBulkHost, EP1_IN, EP1_OUT};
use super::test_fpga_usb_arch_b::recover_runtime;
use crate::test::TEST_LOCK;
use anyhow::{ensure, Result};
use caliptra_mcu_hw_model::fpga_ulpi_usb::{FpgaUlpiUsbHost, UsbStall};
use caliptra_mcu_hw_model::{DefaultHwModel, McuHwModel};
use std::time::{Duration, Instant};

const EP1: u8 = 1;
const TIMEOUT: Duration = Duration::from_secs(5);

struct FpgaHost {
    hw: DefaultHwModel,
    host: FpgaUlpiUsbHost,
    /// Next data toggle of EP1 OUT and EP1 IN; `true` is DATA1.
    out_data1: bool,
    in_data1: bool,
}

impl MctpBulkHost for FpgaHost {
    fn bulk_out(&mut self, transfer: &[u8]) -> Result<()> {
        self.host.bulk_write_packet(
            self.host.device_address(),
            EP1,
            transfer,
            self.out_data1,
            || self.hw.step(),
            TIMEOUT,
        )?;
        self.out_data1 = !self.out_data1;
        Ok(())
    }

    fn bulk_in(&mut self) -> Result<Vec<u8>> {
        let mut data = vec![0; self.host.max_bulk_packet_size()];
        let length = self.host.bulk_read_packet(
            self.host.device_address(),
            EP1,
            &mut data,
            self.in_data1,
            || self.hw.step(),
            TIMEOUT,
        )?;
        self.in_data1 = !self.in_data1;
        data.truncate(length);
        Ok(data)
    }
}

impl FpgaHost {
    /// Recover the runtime over USB, as a product does, and wait for its driver.
    fn new() -> Result<Self> {
        let mut hw = recover_runtime(Some("test-mctp-usb-loopback"))?;
        let deadline = Instant::now() + Duration::from_secs(30);
        while !hw.output().peek().contains("MCTP over USB enabled") {
            ensure!(Instant::now() < deadline, "runtime did not enable USB");
            hw.step();
        }
        // SAFETY: the model keeps the wrapper mapped and TEST_LOCK serializes the host.
        let host = unsafe { FpgaUlpiUsbHost::from_wrapper_ptr(hw.base.wrapper.ptr) }?;
        ensure!(
            host.max_bulk_packet_size() == 512,
            "bitstream limits Bulk packets to {} bytes",
            host.max_bulk_packet_size()
        );
        Ok(Self {
            hw,
            host,
            out_data1: false,
            in_data1: false,
        })
    }

    fn enumerate(&mut self, address: u8) -> Result<()> {
        let hw = &mut self.hw;
        let device =
            self.host
                .wait_and_enumerate(address, || hw.step(), Duration::from_secs(30))?;
        let configuration = &device.config_descriptor;
        ensure!(
            configuration.len() == 51 && configuration[4] == 2,
            "not the OCP Recovery and MCTP composite: {configuration:02x?}"
        );
        // The next SETUP is answered only after SET_CONFIGURATION took effect.
        let mut current = [0];
        let hw = &mut self.hw;
        self.host.control_read_raw(
            address,
            0x80,
            8,
            0,
            0,
            1,
            &mut current,
            || hw.step(),
            TIMEOUT,
        )?;
        ensure!(current == [1], "device is not configured");
        self.out_data1 = false;
        self.in_data1 = false;
        Ok(())
    }

    fn request(&mut self, kind: u8, request: u8, value: u16, index: u16) -> Result<()> {
        let hw = &mut self.hw;
        self.host.control_write_raw(
            self.host.device_address(),
            kind,
            request,
            value,
            index,
            &[],
            || hw.step(),
            TIMEOUT,
        )
    }

    fn run_for(&mut self, duration: Duration) {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            self.hw.step();
        }
    }
}

fn ensure_stalled<T>(result: Result<T>) -> Result<()> {
    match result {
        Err(error) if error.is::<UsbStall>() => Ok(()),
        Err(error) => Err(error.context("expected STALL")),
        Ok(_) => anyhow::bail!("halted endpoint accepted a transfer"),
    }
}

#[test]
fn test_fpga_usb_mctp_loopback() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut host = FpgaHost::new()?;
    host.enumerate(7)?;
    exercise_loopback(&mut host)?;

    // Both ways out of a halt restart at DATA0. Halt each endpoint with DATA1
    // next, so that a missed toggle reset loses the following packet.
    if !host.out_data1 {
        echo(&mut host, 1, b"odd OUT")?;
    }
    host.request(0x02, 3, 0, EP1_OUT.into())?;
    ensure_stalled(host.bulk_out(&[0]))?;
    host.request(0x02, 1, 0, EP1_OUT.into())?;
    host.out_data1 = false;
    echo(&mut host, 2, b"CLEAR_FEATURE")?;

    if !host.in_data1 {
        echo(&mut host, 3, b"odd IN")?;
    }
    host.request(0x02, 3, 0, EP1_IN.into())?;
    ensure_stalled(host.bulk_in())?;
    host.request(0x01, 11, 0, 1)?;
    host.out_data1 = false;
    host.in_data1 = false;
    echo(&mut host, 4, b"SET_INTERFACE")?;

    host.host.set_vbus(false)?;
    host.run_for(Duration::from_millis(50));
    host.host.set_vbus(true)?;
    host.run_for(Duration::from_millis(50));
    host.enumerate(9)?;
    echo(&mut host, 5, b"reconnected")
}
