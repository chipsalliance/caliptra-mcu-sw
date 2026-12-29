// Licensed under the Apache-2.0 license

//! # MCI: An Interface for accessing the Manufacturer Controller Interface (MCI)

use crate::DefaultSyscalls;
use caliptra_mcu_libtock_platform::allow_ro::AllowRo;
use caliptra_mcu_libtock_platform::share;
use caliptra_mcu_libtock_platform::{DefaultConfig, ErrorCode, Syscalls};
use core::marker::PhantomData;

pub struct Mci<S: Syscalls = DefaultSyscalls> {
    syscall: PhantomData<S>,
    driver_num: u32,
}

impl<S: Syscalls> Default for Mci<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Syscalls> Mci<S> {
    pub fn new() -> Self {
        Self {
            syscall: PhantomData,
            driver_num: MCI_DRIVER_NUM,
        }
    }

    pub fn read(&self, reg_offset: u32, index: u32) -> Result<u32, ErrorCode> {
        S::command(self.driver_num, cmd::MCI_SET_REGISTER, reg_offset, index)
            .to_result::<(), ErrorCode>()?;

        S::command(self.driver_num, cmd::MCI_READ, reg_offset, index).to_result::<u32, ErrorCode>()
    }

    pub fn write(&self, reg_offset: u32, index: u32, value: u32) -> Result<(), ErrorCode> {
        S::command(self.driver_num, cmd::MCI_SET_REGISTER, reg_offset, index)
            .to_result::<(), ErrorCode>()?;

        S::command(self.driver_num, cmd::MCI_WRITE, value, 0).to_result::<(), ErrorCode>()
    }

    pub fn trigger_warm_reset(&self) -> Result<(), ErrorCode> {
        S::command(self.driver_num, cmd::MCI_TRIGGER_WARM_RESET, 0, 0).to_result::<(), ErrorCode>()
    }

    pub fn set_mailbox_ready(&self) -> Result<(), ErrorCode> {
        S::command(self.driver_num, cmd::MCI_SET_MAILBOX_READY, 0, 0).to_result::<(), ErrorCode>()
    }

    pub fn set_spdm_mctp_responder_ready(&self) -> Result<(), ErrorCode> {
        S::command(
            self.driver_num,
            cmd::MCI_SET_SPDM_MCTP_RESPONDER_READY,
            0,
            0,
        )
        .to_result::<(), ErrorCode>()
    }

    pub fn set_spdm_doe_responder_ready(&self) -> Result<(), ErrorCode> {
        S::command(self.driver_num, cmd::MCI_SET_SPDM_DOE_RESPONDER_READY, 0, 0)
            .to_result::<(), ErrorCode>()
    }

    /// Same as [`Self::lc_transition`] with target RMA.
    pub fn enter_rma(&self, token: &[u8; 16]) -> Result<(), ErrorCode> {
        share::scope::<AllowRo<S, MCI_DRIVER_NUM, { ro_allow::LC_TOKEN }>, _, _>(|allow_ro| {
            S::allow_ro::<DefaultConfig, MCI_DRIVER_NUM, { ro_allow::LC_TOKEN }>(allow_ro, token)?;
            S::command(self.driver_num, cmd::MCI_ENTER_RMA, 0, 0).to_result::<(), ErrorCode>()
        })
    }

    /// Asks the lifecycle controller to move to `target` (a state id) with the unhashed `token`.
    pub fn lc_transition(&self, target: u32, token: &[u8; 16]) -> Result<(), ErrorCode> {
        share::scope::<AllowRo<S, MCI_DRIVER_NUM, { ro_allow::LC_TOKEN }>, _, _>(|allow_ro| {
            S::allow_ro::<DefaultConfig, MCI_DRIVER_NUM, { ro_allow::LC_TOKEN }>(allow_ro, token)?;
            S::command(self.driver_num, cmd::MCI_LC_TRANSITION, target, 0)
                .to_result::<(), ErrorCode>()
        })
    }

    /// Returns the raw lc_ctrl STATUS, LC_STATE and LC_TRANSITION_CNT registers.
    pub fn lc_status(&self) -> Result<(u32, u32, u32), ErrorCode> {
        S::command(self.driver_num, cmd::MCI_LC_STATUS, 0, 0)
            .to_result::<(u32, u32, u32), ErrorCode>()
    }

    /// Signal (via the `FIRMWARE_PLDM_READY` boot milestone) that the PLDM
    /// responder is about to start servicing requests.
    pub fn set_pldm_ready(&self) -> Result<(), ErrorCode> {
        S::command(self.driver_num, cmd::MCI_SET_PLDM_READY, 0, 0).to_result::<(), ErrorCode>()
    }
}

// -----------------------------------------------------------------------------
// Command IDs and MCI-specific constants
// -----------------------------------------------------------------------------

// Driver number for the MCI interface
pub const MCI_DRIVER_NUM: u32 = 0xB000_0000;

pub mod cmd {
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
    pub const LC_TOKEN: u32 = 0;
}

pub mod mci_reg {
    pub const RESET_REASON: u32 = 0x38;
    pub const SECURITY_STATE: u32 = 0x40;
    pub const WDT_TIMER1_EN: u32 = 0xb0;
    pub const NOTIF0_INTR_TRIG_R: u32 = 0x1034;
}
