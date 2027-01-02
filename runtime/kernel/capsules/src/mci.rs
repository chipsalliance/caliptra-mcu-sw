// Licensed under the Apache-2.0 license

//! This provides the MCI capsule that calls the underlying MCI driver

use kernel::grant::{AllowRoCount, AllowRwCount, Grant, UpcallCount};
use kernel::processbuffer::ReadableProcessBuffer;
use kernel::syscall::{CommandReturn, SyscallDriver};
use kernel::{ErrorCode, ProcessId};

use caliptra_mcu_registers_generated::fuses::{
    OtpPartitionInfo, SECRET_MANUF_PARTITION, SECRET_PROD_PARTITION_0, SECRET_PROD_PARTITION_1,
    SECRET_PROD_PARTITION_2, SECRET_PROD_PARTITION_3,
};
use caliptra_mcu_romtime::{
    lc_status_is_idle, transition_token, LcTransitionError, LifecycleControllerState,
    LifecycleToken, TransitionToken,
};

const RMA_SECRET_PARTITIONS: [&OtpPartitionInfo; 5] = [
    SECRET_MANUF_PARTITION,
    SECRET_PROD_PARTITION_0,
    SECRET_PROD_PARTITION_1,
    SECRET_PROD_PARTITION_2,
    SECRET_PROD_PARTITION_3,
];

fn uds_and_field_entropy_are_zeroized(
    mut read_dword: impl FnMut(usize) -> Result<u64, ErrorCode>,
) -> Result<bool, ErrorCode> {
    for partition in RMA_SECRET_PARTITIONS {
        if !partition.zeroizable
            || !partition.byte_offset.is_multiple_of(8)
            || !partition.byte_size.is_multiple_of(8)
        {
            return Err(ErrorCode::FAIL);
        }

        let first_dword = partition.byte_offset / 8;
        let dword_count = partition.byte_size / 8;
        for dword in first_dword..first_dword + dword_count {
            if read_dword(dword)? != u64::MAX {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// The controller takes a transition below this count, or to SCRAP at it.
const LC_TRANSITION_COUNT_MAX: u32 = 24;
/// Bounds the STATUS poll so a controller that never reports a result cannot hang the kernel.
const LC_TRANSITION_MAX_POLLS: u32 = 4_000_000;

/// Checks a transition request against the controller before anything is written. The
/// controller spends a count before it checks the edge or the token, so it must not see a
/// request it would reject.
fn check_lc_transition(
    target: u32,
    token: &LifecycleToken,
    status: u32,
    lc_state: u32,
    count: u32,
) -> Result<LifecycleControllerState, ErrorCode> {
    let target = LifecycleControllerState::from_id(target).ok_or(ErrorCode::INVAL)?;
    // An attempt this reset, or an error, leaves the controller no longer idle.
    if !lc_status_is_idle(status) {
        return Err(ErrorCode::ALREADY);
    }
    let from = LifecycleControllerState::from_state_register(lc_state).ok_or(ErrorCode::ALREADY)?;
    let needed = transition_token(from, target).ok_or(ErrorCode::INVAL)?;
    if (needed == TransitionToken::Zero) != token.0.iter().all(|&byte| byte == 0) {
        return Err(ErrorCode::INVAL);
    }
    if target != LifecycleControllerState::Scrap && count >= LC_TRANSITION_COUNT_MAX {
        return Err(ErrorCode::ALREADY);
    }
    Ok(target)
}

/// The driver number for Caliptra MCI commands.
pub const DRIVER_NUM: usize = 0xB000_0000;

mod cmd {
    pub const MCI_READ: u32 = 1;
    pub const MCI_WRITE: u32 = 2;
    pub const MCI_SET_REGISTER: u32 = 3;
    pub const MCI_TRIGGER_WARM_RESET: u32 = 4;
    pub const MCI_SET_MAILBOX_READY: u32 = 5;
    pub const MCI_SET_SPDM_MCTP_RESPONDER_READY: u32 = 6;
    pub const MCI_SET_SPDM_DOE_RESPONDER_READY: u32 = 7;
    pub const MCI_ENTER_RMA: u32 = 8;
    pub const MCI_SET_PLDM_READY: u32 = 9;
    pub const MCI_LC_TRANSITION: u32 = 10;
    pub const MCI_LC_STATUS: u32 = 11;
}

mod ro_allow {
    /// Unhashed token for `MCI_ENTER_RMA` and `MCI_LC_TRANSITION`.
    pub const LC_TOKEN: usize = 0;
    pub const COUNT: u8 = 1;
}

mod mci_reg {
    pub const RESET_REASON: u32 = 0x38;
    pub const SECURITY_STATE: u32 = 0x40;
    pub const WDT_TIMER1_EN: u32 = 0xb0;
    pub const NOTIF0_INTR_TRIG_R: u32 = 0x1034;
}

#[derive(Default)]
pub struct App {
    pub reg_offset: u32,
    pub reg_index: u32,
}

pub struct Mci {
    driver: &'static caliptra_mcu_romtime::Mci,
    lifecycle: &'static caliptra_mcu_romtime::Lifecycle,
    otp: &'static caliptra_mcu_romtime::Otp,
    // Per-app state.
    apps: Grant<App, UpcallCount<0>, AllowRoCount<{ ro_allow::COUNT }>, AllowRwCount<0>>,
}

impl Mci {
    pub fn new(
        driver: &'static caliptra_mcu_romtime::Mci,
        lifecycle: &'static caliptra_mcu_romtime::Lifecycle,
        otp: &'static caliptra_mcu_romtime::Otp,
        grant: Grant<App, UpcallCount<0>, AllowRoCount<{ ro_allow::COUNT }>, AllowRwCount<0>>,
    ) -> Mci {
        Mci {
            driver,
            lifecycle,
            otp,
            apps: grant,
        }
    }

    fn uds_and_field_entropy_are_zeroized(&self) -> Result<bool, ErrorCode> {
        uds_and_field_entropy_are_zeroized(|dword| {
            self.otp.read_dword(dword).map_err(|_| ErrorCode::FAIL)
        })
    }

    fn read_reg(&self, processid: ProcessId) -> CommandReturn {
        match self.apps.enter(processid, |app, _| match app.reg_offset {
            mci_reg::RESET_REASON => CommandReturn::success_u32(self.driver.reset_reason()),
            mci_reg::SECURITY_STATE => CommandReturn::success_u32(self.driver.security_state()),
            mci_reg::WDT_TIMER1_EN => CommandReturn::success_u32(self.driver.read_wdt_timer1_en()),
            mci_reg::NOTIF0_INTR_TRIG_R => {
                CommandReturn::success_u32(self.driver.read_notif0_intr_trig_r())
            }
            _ => CommandReturn::failure(ErrorCode::NOSUPPORT),
        }) {
            Ok(ret) => ret,
            Err(_) => CommandReturn::failure(ErrorCode::FAIL),
        }
    }

    fn write_reg(&self, value: u32, processid: ProcessId) -> CommandReturn {
        match self.apps.enter(processid, |app, _| match app.reg_offset {
            mci_reg::WDT_TIMER1_EN => {
                self.driver.write_wdt_timer1_en(value);
                CommandReturn::success()
            }
            mci_reg::NOTIF0_INTR_TRIG_R => {
                self.driver.write_notif0_intr_trig_r(value);
                CommandReturn::success()
            }
            _ => CommandReturn::failure(ErrorCode::NOSUPPORT),
        }) {
            Ok(ret) => ret,
            Err(_) => CommandReturn::failure(ErrorCode::FAIL),
        }
    }

    fn set_reg(&self, reg: u32, index: u32, processid: ProcessId) -> CommandReturn {
        if self
            .apps
            .enter(processid, |app, _| {
                app.reg_offset = reg;
                app.reg_index = index;
            })
            .is_err()
        {
            return CommandReturn::failure(ErrorCode::FAIL);
        }
        CommandReturn::success()
    }

    /// `MCI_LC_TRANSITION`, and `MCI_ENTER_RMA` with target RMA.
    fn lc_transition(&self, target: u32, processid: ProcessId) -> CommandReturn {
        let result = self.apps.enter(processid, |_, kernel_data| {
            let token_buffer = kernel_data
                .get_readonly_processbuffer(ro_allow::LC_TOKEN)
                .map_err(|_| ErrorCode::INVAL)?;
            let mut token = LifecycleToken([0; 16]);
            token_buffer
                .enter(|buffer| {
                    if buffer.len() != token.0.len() {
                        return Err(ErrorCode::INVAL);
                    }
                    buffer.copy_to_slice(&mut token.0);
                    Ok(())
                })
                .map_err(|_| ErrorCode::FAIL)??;
            self.run_lc_transition(target, &token)
        });

        match result {
            Ok(Ok(())) => CommandReturn::success(),
            Ok(Err(error)) => CommandReturn::failure(error),
            Err(error) => CommandReturn::failure(error.into()),
        }
    }

    fn run_lc_transition(&self, target: u32, token: &LifecycleToken) -> Result<(), ErrorCode> {
        let lifecycle = self.lifecycle;
        let target = check_lc_transition(
            target,
            token,
            lifecycle.status(),
            lifecycle.lc_state(),
            lifecycle.transition_count(),
        )?;
        if target == LifecycleControllerState::Rma
            && !matches!(self.uds_and_field_entropy_are_zeroized(), Ok(true))
        {
            return Err(ErrorCode::ALREADY);
        }
        if !lifecycle.claim_transition_interface() {
            return Err(ErrorCode::BUSY);
        }
        // The LC TAP may have run an attempt since the check; ours would then be ignored.
        if !lc_status_is_idle(lifecycle.status()) {
            lifecycle.release_transition_interface();
            return Err(ErrorCode::BUSY);
        }
        lifecycle.start_transition(target, token);
        match lifecycle.wait_for_transition(LC_TRANSITION_MAX_POLLS) {
            Ok(()) => Ok(()),
            Err(LcTransitionError::Rejected) => Err(ErrorCode::FAIL),
            Err(LcTransitionError::Timeout) => Err(ErrorCode::NOACK),
        }
    }
}

/// Provide an interface for userland.
impl SyscallDriver for Mci {
    fn command(
        &self,
        mci_cmd: usize,
        arg1: usize,
        arg2: usize,
        processid: ProcessId,
    ) -> CommandReturn {
        match mci_cmd as u32 {
            cmd::MCI_READ => self.read_reg(processid),
            cmd::MCI_WRITE => self.write_reg(arg1 as u32, processid),
            cmd::MCI_SET_REGISTER => self.set_reg(arg1 as u32, arg2 as u32, processid),
            cmd::MCI_TRIGGER_WARM_RESET => {
                self.driver.trigger_warm_reset();
                CommandReturn::success()
            }
            cmd::MCI_SET_MAILBOX_READY => {
                self.driver.set_flow_milestone(
                    caliptra_mcu_romtime::McuBootMilestones::FIRMWARE_MAILBOX_READY.into(),
                );
                CommandReturn::success()
            }
            cmd::MCI_SET_SPDM_MCTP_RESPONDER_READY => {
                self.driver.set_flow_milestone(
                    caliptra_mcu_romtime::McuBootMilestones::FIRMWARE_SPDM_MCTP_READY.into(),
                );
                CommandReturn::success()
            }
            cmd::MCI_SET_SPDM_DOE_RESPONDER_READY => {
                self.driver.set_flow_milestone(
                    caliptra_mcu_romtime::McuBootMilestones::FIRMWARE_SPDM_DOE_READY.into(),
                );
                CommandReturn::success()
            }
            cmd::MCI_ENTER_RMA => {
                self.lc_transition(LifecycleControllerState::Rma as u32, processid)
            }
            cmd::MCI_SET_PLDM_READY => {
                self.driver.set_flow_milestone(
                    caliptra_mcu_romtime::McuBootMilestones::FIRMWARE_PLDM_READY.into(),
                );
                CommandReturn::success()
            }
            cmd::MCI_LC_TRANSITION => self.lc_transition(arg1 as u32, processid),
            cmd::MCI_LC_STATUS => CommandReturn::success_u32_u32_u32(
                self.lifecycle.status(),
                self.lifecycle.lc_state(),
                self.lifecycle.transition_count(),
            ),
            _ => CommandReturn::failure(ErrorCode::NOSUPPORT),
        }
    }

    fn allocate_grant(&self, processid: ProcessId) -> Result<(), kernel::process::Error> {
        self.apps.enter(processid, |_, _| {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_mcu_registers_generated::lc_ctrl::bits::Status;

    #[test]
    fn rma_requires_every_uds_and_field_entropy_partition_to_be_zeroized() {
        for nonzeroized_partition in RMA_SECRET_PARTITIONS {
            let nonzeroized_dword = nonzeroized_partition.byte_offset / 8;
            assert!(!uds_and_field_entropy_are_zeroized(|dword| {
                Ok(if dword == nonzeroized_dword {
                    0
                } else {
                    u64::MAX
                })
            })
            .unwrap());
        }
    }

    #[test]
    fn rma_accepts_fully_zeroized_uds_and_field_entropy_partitions() {
        assert!(uds_and_field_entropy_are_zeroized(|_| Ok(u64::MAX)).unwrap());
    }

    #[test]
    fn rma_fails_closed_when_otp_cannot_be_read() {
        assert!(uds_and_field_entropy_are_zeroized(|_| Err(ErrorCode::FAIL)).is_err());
    }

    const IDLE: u32 = Status::Initialized::SET.value | Status::Ready::SET.value;
    const NO_TOKEN: LifecycleToken = LifecycleToken([0; 16]);
    const TOKEN: LifecycleToken = LifecycleToken([0x5a; 16]);

    #[test]
    fn lc_transition_accepts_edges_the_controller_takes() {
        use LifecycleControllerState::*;
        let dev = Dev.mnemonic();
        let check = |target: LifecycleControllerState, token| {
            check_lc_transition(target as u32, token, IDLE, dev, 1)
        };
        assert_eq!(check(Prod, &TOKEN), Ok(Prod));
        assert_eq!(check(ProdEnd, &TOKEN), Ok(ProdEnd));
        assert_eq!(check(Rma, &TOKEN), Ok(Rma));
        assert_eq!(check(Scrap, &NO_TOKEN), Ok(Scrap));
        // The controller takes SCRAP at the maximum count.
        assert_eq!(
            check_lc_transition(Scrap as u32, &NO_TOKEN, IDLE, dev, 24),
            Ok(Scrap)
        );
    }

    #[test]
    fn lc_transition_refuses_what_the_controller_would_reject() {
        use LifecycleControllerState::*;
        let dev = Dev.mnemonic();
        let check = check_lc_transition;
        let prod = Prod as u32;

        // Not a target state; `From<u32>` would turn 0x33 into RMA.
        assert_eq!(check(21, &NO_TOKEN, IDLE, dev, 1), Err(ErrorCode::INVAL));
        assert_eq!(check(0x33, &TOKEN, IDLE, dev, 1), Err(ErrorCode::INVAL));

        // Only an idle controller in a persistent state takes an attempt.
        let token_error = IDLE | Status::TokenError::SET.value;
        let successful = IDLE | Status::TransitionSuccessful::SET.value;
        let not_ready = Status::Initialized::SET.value;
        for status in [token_error, successful, not_ready] {
            assert_eq!(check(prod, &TOKEN, status, dev, 1), Err(ErrorCode::ALREADY));
        }
        let post = PostTransition.mnemonic();
        assert_eq!(check(prod, &TOKEN, IDLE, post, 1), Err(ErrorCode::ALREADY));
        assert_eq!(
            check(prod, &TOKEN, IDLE, dev ^ 1, 1),
            Err(ErrorCode::ALREADY)
        );

        // The edge and the token kind, then the count.
        let to_tu0 = TestUnlocked0 as u32;
        assert_eq!(
            check(to_tu0, &NO_TOKEN, IDLE, dev, 1),
            Err(ErrorCode::INVAL)
        );
        let from_prod = Prod.mnemonic();
        assert_eq!(
            check(Dev as u32, &TOKEN, IDLE, from_prod, 1),
            Err(ErrorCode::INVAL)
        );
        assert_eq!(check(prod, &NO_TOKEN, IDLE, dev, 1), Err(ErrorCode::INVAL));
        assert_eq!(
            check(Scrap as u32, &TOKEN, IDLE, dev, 1),
            Err(ErrorCode::INVAL)
        );
        assert_eq!(check(prod, &TOKEN, IDLE, dev, 24), Err(ErrorCode::ALREADY));
    }
}
