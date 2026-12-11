// Licensed under the Apache-2.0 license

use caliptra_mcu_emulator_consts::MCU_MAILBOX0_SRAM_SIZE;
use caliptra_mcu_emulator_periph::McuMailbox0External;
use caliptra_mcu_registers_generated::mci::bits::MboxExecute;
use std::sync::{Arc, Mutex};
use tock_registers::interfaces::Readable;

#[derive(Clone)]
pub struct McuMailboxTransport {
    mbox: McuMailbox0External,
    step_lock: Arc<Mutex<()>>,
}

impl McuMailboxTransport {
    /// Use the same lock that the emulator holds while stepping the CPU clocks.
    pub fn new(mbox: McuMailbox0External, step_lock: Arc<Mutex<()>>) -> Self {
        McuMailboxTransport { mbox, step_lock }
    }

    pub fn execute(&self, cmd: u32, payload: &[u8]) -> Result<(), McuMailboxError> {
        if payload.len() > MCU_MAILBOX0_SRAM_SIZE as usize {
            return Err(McuMailboxError::Overflow);
        }

        // EXECUTE schedules a timer action; the CPU must not advance its clock
        // between reading the current time and inserting that action.
        let _step_guard = self.step_lock.lock().unwrap();

        // Sender attempts to lock mailbox by reading MBOX_LOCK register
        {
            let mut regs = self.mbox.regs.lock().unwrap();
            if regs.is_locked() {
                return Err(McuMailboxError::Locked);
            }
            let prev_requester = regs.requester;
            regs.set_requester(self.mbox.soc_agent);
            regs.read_mcu_mbox0_csr_mbox_lock();
            regs.set_requester(prev_requester);
        }

        // Sender writes data to MBOX_SRAM
        for (index, chunk) in payload.chunks(4).enumerate() {
            let mut padded = [0u8; 4];
            padded[..chunk.len()].copy_from_slice(chunk);
            let val = u32::from_le_bytes(padded);
            self.mbox
                .regs
                .lock()
                .unwrap()
                .write_mcu_mbox0_csr_mbox_sram(val, index);
        }

        // Sender writes data length in bytes to MBOX_DLEN
        self.mbox
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_dlen(payload.len() as u32);

        // Sender writes command to MBOX_CMD register
        self.mbox
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_cmd(cmd);

        // Sender writes 1 to MBOX_EXECUTE register
        // This generates MBOX*_CMD_AVAIL interrupt to MCU
        self.mbox
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_execute(caliptra_emu_bus::ReadWriteRegister::new(
                MboxExecute::Execute::SET.value,
            ));

        Ok(())
    }

    pub fn get_execute_response(&self) -> Result<McuMailboxResponse, McuMailboxError> {
        if !self.is_response_available() {
            return Err(McuMailboxError::Busy);
        }

        // Read the status code
        let status_code = self
            .mbox
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_cmd_status();

        let status_val = status_code
            .reg
            .read(caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Status);
        let mut data = Vec::new();

        if status_val
            == caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Status::CmdComplete.value
        {
            // Read the data from MBOX_SRAM only if command is completed
            let len = self
                .mbox
                .regs
                .lock()
                .unwrap()
                .read_mcu_mbox0_csr_mbox_dlen();

            let dw_len = len.div_ceil(4) as usize;
            for i in 0..dw_len {
                let val = self
                    .mbox
                    .regs
                    .lock()
                    .unwrap()
                    .read_mcu_mbox0_csr_mbox_sram(i);
                data.extend_from_slice(&val.to_le_bytes());
            }
            data.truncate(len as usize);
        }

        self.finalize();

        Ok(McuMailboxResponse {
            status_code: status_val,
            data,
        })
        /*
        if status_val == caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Status::CmdComplete.value {
            Ok(McuMailboxResponse {
                status_code: status_val,
                data,
            })
        } else {
            Err(McuMailboxError::StatusCode(status_val))
        } */
    }

    pub fn is_response_available(&self) -> bool {
        self.mbox
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_cmd_status()
            .reg
            .read(caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Status)
            != caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Status::CmdBusy.value
    }

    pub fn finalize(&self) {
        // Sender writes 0 to MBOX_EXECUTE to release the MBOX
        self.mbox
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_execute(caliptra_emu_bus::ReadWriteRegister::new(
                MboxExecute::Execute::CLEAR.value,
            ));
    }
}

pub struct McuMailboxResponse {
    pub status_code: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum McuMailboxError {
    Busy,
    Locked,
    Timeout,
    Underflow,
    Overflow,
    NotInitialized,
    StatusCode(u32),
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_emu_bus::Clock;
    use caliptra_mcu_emulator_periph::{MciMailboxRequester, McuMailbox0Internal};

    #[test]
    fn execute_latches_soc_agent_and_restores_mcu_requester() {
        let clock = Clock::new();
        let internal = McuMailbox0Internal::new(&clock);
        internal.regs.lock().unwrap().reset();

        let soc_user = 0xcccc_cccc;
        let transport = McuMailboxTransport::new(
            internal.as_external(MciMailboxRequester::SocAgent(soc_user)),
            Arc::new(Mutex::new(())),
        );

        transport.execute(0x4D44_5353, &[1, 2, 3, 4]).unwrap();
        {
            let mut regs = internal.regs.lock().unwrap();
            assert_eq!(regs.read_mcu_mbox0_csr_mbox_user(), soc_user);
            assert_eq!(regs.requester, MciMailboxRequester::Mcu);
        }

        // After releasing the transaction, a subsequent MCU lock acquisition must
        // latch the MCU requester ID (0xFFFF_FFFF) rather than the previous host ID.
        transport.finalize();
        {
            let mut regs = internal.regs.lock().unwrap();
            regs.read_mcu_mbox0_csr_mbox_lock();
            assert_eq!(
                regs.read_mcu_mbox0_csr_mbox_user(),
                u32::from(MciMailboxRequester::Mcu)
            );
        }
    }

    #[test]
    fn execute_can_schedule_while_another_thread_advances_the_clock() {
        let clock = Arc::new(Clock::new());
        let step_lock = Arc::new(Mutex::new(()));
        let internal = McuMailbox0Internal::new(&clock);
        internal.regs.lock().unwrap().reset();
        let transport = McuMailboxTransport::new(
            internal.as_external(MciMailboxRequester::SocAgent(1)),
            step_lock.clone(),
        );
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..10_000 {
                    let _guard = step_lock.lock().unwrap();
                    clock.increment(100);
                }
            });
            for _ in 0..10_000 {
                transport.execute(1, &[1, 2, 3, 4]).unwrap();
                transport.finalize();
            }
        });
    }
}
