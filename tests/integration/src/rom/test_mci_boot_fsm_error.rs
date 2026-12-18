// Licensed under the Apache-2.0 license

use crate::test::{build_test_binaries, TestParams, TEST_LOCK};
use anyhow::{anyhow, ensure, Result};
use caliptra_emu_bus::Bus;
use caliptra_emu_types::RvSize;
use caliptra_mcu_config_emulator::EMULATOR_MEMORY_MAP;
use caliptra_mcu_hw_model::{InitParams, McuHwModel, ModelEmulated};
use caliptra_mcu_ocp::protocol::{
    device_status::{DeviceStatusValue, ProtocolError, RecoveryReasonCode},
    recovery_status::DeviceRecoveryStatus,
};
use caliptra_mcu_registers_generated::{
    i3c::bits::{DeviceStatus0, ProtCap2, RecoveryStatus},
    i3c::regs::I3c as I3cRegs,
    mci::bits::{HwErrorFatal, ResetReason, WdtTimer1En},
    mci::regs::Mci as MciRegs,
};
use caliptra_mcu_romtime::McuBootMilestones;
use std::mem::offset_of;
use std::time::{Duration, Instant};
use tock_registers::interfaces::Readable;
use tock_registers::registers::InMemoryRegister;

const OCP_RECOVERY_VERSION_1_1: u32 = 0x0101;
const AGENT_CAPS_DEVICE_STATUS_BIT: u32 = 1 << 4;

fn read_word(model: &mut ModelEmulated, addr: u32) -> Result<u32> {
    model
        .mcu_bus_for_test()
        .read(RvSize::Word, addr)
        .map_err(|err| anyhow!("MCU bus read at {addr:#x} failed: {err:?}"))
}

fn write_word(model: &mut ModelEmulated, addr: u32, val: u32) -> Result<()> {
    model
        .mcu_bus_for_test()
        .write(RvSize::Word, addr, val)
        .map_err(|err| anyhow!("MCU bus write at {addr:#x} failed: {err:?}"))
}

fn mci_read(model: &mut ModelEmulated, offset: usize) -> Result<u32> {
    read_word(model, EMULATOR_MEMORY_MAP.mci_offset + offset as u32)
}

fn i3c_read(model: &mut ModelEmulated, offset: usize) -> Result<u32> {
    read_word(model, EMULATOR_MEMORY_MAP.i3c_offset + offset as u32)
}

fn i3c_write(model: &mut ModelEmulated, offset: usize, val: u32) -> Result<()> {
    write_word(model, EMULATOR_MEMORY_MAP.i3c_offset + offset as u32, val)
}

fn step_until_uart(model: &mut ModelEmulated, needle: &str, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while !model.output().peek().contains(needle) {
        for _ in 0..1000 {
            model.step();
        }
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for UART {needle:?}; output:\n{}",
            model.output().peek()
        );
    }
    Ok(())
}

fn assert_i3c_boot_failure_state(model: &mut ModelEmulated) -> Result<()> {
    let uart = model.output().peek().to_owned();
    ensure!(
        uart.contains("[mcu-rom] MCI boot FSM error"),
        "expected MCI boot FSM error banner in UART:\n{uart}"
    );
    ensure!(
        uart.contains("Setting virtual device static address to"),
        "expected I3C recovery virtual target configuration in UART:\n{uart}"
    );
    ensure!(
        uart.contains("Enable PHY to the bus"),
        "expected I3C PHY enable in UART:\n{uart}"
    );

    let prot_cap_2 = InMemoryRegister::<u32, ProtCap2::Register>::new(i3c_read(
        model,
        offset_of!(I3cRegs, sec_fw_recovery_if_prot_cap_2),
    )?);
    assert_eq!(
        prot_cap_2.read(ProtCap2::RecProtVersion),
        OCP_RECOVERY_VERSION_1_1,
        "PROT_CAP_2 must advertise OCP Recovery v1.1"
    );
    assert_ne!(
        prot_cap_2.read(ProtCap2::AgentCaps) & AGENT_CAPS_DEVICE_STATUS_BIT,
        0,
        "PROT_CAP_2.AGENT_CAPS must advertise DEVICE_STATUS"
    );

    let device_status_0 = InMemoryRegister::<u32, DeviceStatus0::Register>::new(i3c_read(
        model,
        offset_of!(I3cRegs, sec_fw_recovery_if_device_status_0),
    )?);
    assert_eq!(
        device_status_0.read(DeviceStatus0::DevStatus),
        DeviceStatusValue::BootFailure as u32,
        "DEVICE_STATUS_0.DEV_STATUS must be BootFailure (0x0E)"
    );
    assert_eq!(
        device_status_0.read(DeviceStatus0::ProtError),
        ProtocolError::NoError as u32,
        "DEVICE_STATUS_0.PROT_ERROR must be NoError (0x00)"
    );
    assert_eq!(
        device_status_0.read(DeviceStatus0::RecReasonCode),
        u32::from(RecoveryReasonCode::GenericHardwareError.to_u16()),
        "DEVICE_STATUS_0.REC_REASON_CODE must be GenericHardwareError (0x0001)"
    );

    let recovery_status = InMemoryRegister::<u32, RecoveryStatus::Register>::new(i3c_read(
        model,
        offset_of!(I3cRegs, sec_fw_recovery_if_recovery_status),
    )?);
    assert_eq!(
        recovery_status.read(RecoveryStatus::DevRecStatus),
        DeviceRecoveryStatus::Failed as u32,
        "RECOVERY_STATUS.DEV_REC_STATUS must be Failed (0x0C)"
    );

    let reset_reason = InMemoryRegister::<u32, ResetReason::Register>::new(mci_read(
        model,
        offset_of!(MciRegs, mci_reg_reset_reason),
    )?);
    assert!(
        reset_reason.is_set(ResetReason::WarmReset),
        "RESET_REASON.WARM_RESET must be set"
    );

    let wdt_en = InMemoryRegister::<u32, WdtTimer1En::Register>::new(mci_read(
        model,
        offset_of!(MciRegs, mci_reg_wdt_timer1_en),
    )?);
    assert!(
        !wdt_en.is_set(WdtTimer1En::Timer1En),
        "MCU watchdog must be disabled before halting"
    );

    let hw_error_fatal = InMemoryRegister::<u32, HwErrorFatal::Register>::new(mci_read(
        model,
        offset_of!(MciRegs, mci_reg_hw_error_fatal),
    )?);
    assert!(
        hw_error_fatal.is_set(HwErrorFatal::FsmError),
        "ROM must leave sticky HW_ERROR_FATAL.fsm_error set until cold reset"
    );

    assert_eq!(
        mci_read(model, offset_of!(MciRegs, mci_reg_fw_error_fatal))?,
        0,
        "ROM must not write FW_ERROR_FATAL when halting on MCI boot FSM error"
    );
    assert_eq!(
        mci_read(model, offset_of!(MciRegs, mci_reg_cptra_boot_go))?,
        0,
        "ROM must not release Caliptra Core via CPTRA_BOOT_GO"
    );

    let milestones = model.mci_boot_milestones();
    assert!(
        !milestones.contains(McuBootMilestones::WARM_RESET_FLOW_COMPLETE),
        "warm reset flow must not complete"
    );
    assert!(
        !milestones.contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE),
        "firmware boot flow must not complete"
    );
    Ok(())
}

#[test]
fn test_warm_reset_reports_mci_boot_fsm_error_over_i3c() -> Result<()> {
    let _lock = TEST_LOCK.lock().unwrap();
    let binaries = build_test_binaries(&TestParams::default());
    let mut model = ModelEmulated::new_unbooted(InitParams {
        caliptra_rom: &binaries.caliptra_rom,
        mcu_rom: &binaries.mcu_rom,
        vendor_pk_hash: Some(binaries.vendor_pk_hash_u8.as_slice().try_into()?),
        check_booted_to_runtime: false,
        ..Default::default()
    })?;
    model.boot()?;
    step_until_uart(&mut model, "[mcu-rom]", Duration::from_secs(10))?;

    model.inject_mci_hw_fatal_error(HwErrorFatal::FsmError::SET.value)?;
    let _ = model.output().take(usize::MAX);
    model.warm_reset();

    step_until_uart(&mut model, "Enable PHY to the bus", Duration::from_secs(10))?;
    // Give ROM cycles after the log line to enter the halt loop.
    for _ in 0..10_000 {
        model.step();
    }
    assert_i3c_boot_failure_state(&mut model)?;

    // Verify ROM remains halted with the same state across additional cycles.
    for _ in 0..100_000 {
        model.step();
    }
    assert_i3c_boot_failure_state(&mut model)?;

    // Because HW_ERROR_FATAL.fsm_error is sticky across warm resets, a second
    // warm reset must re-publish the OCP boot failure status and halt again.
    // Clear the emulated I3C OCP CSRs first to prove ROM re-writes them.
    i3c_write(
        &mut model,
        offset_of!(I3cRegs, sec_fw_recovery_if_prot_cap_2),
        0,
    )?;
    i3c_write(
        &mut model,
        offset_of!(I3cRegs, sec_fw_recovery_if_device_status_0),
        0,
    )?;
    i3c_write(
        &mut model,
        offset_of!(I3cRegs, sec_fw_recovery_if_recovery_status),
        0,
    )?;
    let _ = model.output().take(usize::MAX);
    model.warm_reset();

    step_until_uart(&mut model, "Enable PHY to the bus", Duration::from_secs(10))?;
    for _ in 0..10_000 {
        model.step();
    }
    assert_i3c_boot_failure_state(&mut model)?;
    Ok(())
}
