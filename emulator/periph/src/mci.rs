// Licensed under the Apache-2.0 license

use crate::mcu_mbox0::McuMailbox0Internal;
use crate::reset_reason::ResetReasonEmulator;
#[cfg(hw_rev = "latest")]
use caliptra_emu_bus::BusError;
use caliptra_emu_bus::{ActionHandle, BusMmio, Clock, ReadWriteRegister, Timer, TimerAction};
use caliptra_emu_cpu::Irq;
use caliptra_emu_periph::SocToCaliptraBus;
use caliptra_emu_types::RvData;
#[cfg(hw_rev = "latest")]
use caliptra_emu_types::{RvAddr, RvSize};
use caliptra_mcu_emulator_registers_generated::mci::{MciGenerated, MciPeripheral};
use caliptra_mcu_registers_generated::mci::bits::{
    Error0IntrT, Error0IntrTrigT, FwSramExecRegionSize, HwErrorFatal, Notif0IntrEnT, Notif0IntrT,
    ResetReason, ResetRequest, SecurityState, WdtStatus, WdtTimer1Ctrl, WdtTimer1En, WdtTimer2Ctrl,
    WdtTimer2En,
};
use caliptra_registers::soc_ifc::RegisterBlock;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use tock_registers::interfaces::{ReadWriteable, Readable};

const RESET_STATUS_MCU_RESET_MASK: u32 = 0x2;

/// Pure helper computing whether the MCI IRQ line should be asserted.
///
/// `GlobalIntrEnT` bit 0 (`ErrorEn`) gates error0 events, bit 1 (`NotifEn`)
/// gates notif0 events. A category is only "pending" if its global enable bit
/// is set AND it has at least one enabled status bit set.
fn compute_mci_irq_level(
    global_intr_en: u32,
    error0_intr: u32,
    error0_en: u32,
    notif0_intr: u32,
    notif0_en: u32,
) -> bool {
    let error_global_en = (global_intr_en & 0x1) != 0;
    let notif_global_en = (global_intr_en & 0x2) != 0;

    let error0_pending = error_global_en && (error0_intr & error0_en) != 0;
    let notif0_pending = notif_global_en && (notif0_intr & notif0_en) != 0;

    error0_pending || notif0_pending
}

/// Returns the word index of a patch SRAM address, or `None` for an address outside it.
/// `addr` is relative to the MCI block.
#[cfg(hw_rev = "latest")]
fn rom_patch_sram_index(addr: RvAddr) -> Option<usize> {
    const MCU_ROM_PATCH_SRAM: core::ops::Range<RvAddr> = 0x20_0000..0x40_0000;
    MCU_ROM_PATCH_SRAM
        .contains(&addr)
        .then(|| (addr - MCU_ROM_PATCH_SRAM.start) as usize / 4)
}

/// Clamp a timer period to below i64::MAX to avoid overflow in the timer scheduler.
/// This can happen when software writes timer registers in two halves,
/// creating a temporary very large value.
fn clamp_timer_period(period: u64) -> u64 {
    period.min((i64::MAX as u64) - 1)
}

pub struct Mci {
    ext_mci_regs: caliptra_emu_periph::mci::Mci,
    generated: MciGenerated,

    timer: Timer,
    op_wdt_timer1_expired_action: Option<ActionHandle>,
    op_wdt_timer2_expired_action: Option<ActionHandle>,

    // emulates the RESET_REASON register
    reset_reason: ResetReasonEmulator,
    /// Tracks whether the last reset cycle has completed, so we can
    /// distinguish fresh FW update bits (written by Caliptra via DMA
    /// for the current reset) from stale bits left over from a previous cycle.
    reset_cycle_complete: bool,
    /// Snapshot of reset_reason at the time reset_cycle_complete was set.
    /// Used to detect when Caliptra writes new FW update bits via DMA
    /// (which bypasses write_mci_reg_reset_reason).
    reason_at_cycle_complete: u32,
    irq: Rc<RefCell<Irq>>,
    mcu_mailbox0: Option<McuMailbox0Internal>,

    // machine timer compare
    mtimecmp: u64,
    op_mtimecmp_due_action: Option<ActionHandle>,
    mcu_mailbox1: Option<McuMailbox0Internal>,
    soc_regs: Option<RegisterBlock<BusMmio<SocToCaliptraBus>>>,
    #[allow(dead_code)]
    generic_input_wires: [u32; 2],
    reset_requested: bool,
    fips_zeroization: bool,
    fips_zeroization_cmd: Rc<Cell<bool>>,

    /// Shared flag: Caliptra CPU is held until MCU ROM writes CPTRA_BOOT_GO
    cptra_boot_go: Rc<Cell<bool>>,

    /// The MCU ROM Patch SRAM write pointer: the index of the next word to write.
    ///
    /// Models the RTL (`mci_mcu_rom_patch_ctrl`): words are written in order from index 0, only
    /// words below the pointer are readable (as words, halfwords or bytes), and
    /// `HW_FLOW_STATUS.mcu_rom_patch_active` is set while the pointer is non-zero. The pointer
    /// clears only on a cold reset (`mci_pwrgood`), so `warm_reset` leaves it alone. Lifecycle and
    /// Caliptra-reset gating of writes, and the release of an unused patch SRAM as data memory to
    /// MCU RT FW, are not modelled.
    #[cfg(hw_rev = "latest")]
    rom_patch_sram_write_ptr: usize,

    /// Latched MCI HW_ERROR_FATAL register value (`mci_pwrgood` domain, RW1C).
    hw_error_fatal: Rc<Cell<u32>>,
}

impl Mci {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        clock: &Clock,
        ext_mci_regs: caliptra_emu_periph::mci::Mci,
        irq: Rc<RefCell<Irq>>,
        mcu_mailbox0: Option<McuMailbox0Internal>,
        mcu_mailbox1: Option<McuMailbox0Internal>,
        soc_regs: Option<RegisterBlock<BusMmio<SocToCaliptraBus>>>,
        generic_input_wires: [u32; 2],
        fips_zeroization: bool,
        cptra_boot_go: Rc<Cell<bool>>,
    ) -> Self {
        // Clear the reset status, MCU and Caiptra are out of reset
        ext_mci_regs.regs.borrow_mut().reset_status = 0;
        ext_mci_regs.regs.borrow_mut().generic_input_wires = generic_input_wires;

        let mut reset_reason = ResetReasonEmulator::new(ext_mci_regs.clone());
        reset_reason.handle_power_up();

        let timer = Timer::new(clock);

        // Reasonable default: ~4B ticks in the future (within scheduling horizon).
        let default_mtimecmp = timer.now().wrapping_add(1u64 << 32);

        let generated = MciGenerated::default();

        Self {
            ext_mci_regs,
            generated,

            timer: Timer::new(clock),
            op_wdt_timer1_expired_action: None,
            op_wdt_timer2_expired_action: None,
            reset_reason,
            reset_cycle_complete: false,
            reason_at_cycle_complete: 0,
            irq,
            mcu_mailbox0,
            generic_input_wires,
            reset_requested: false,
            fips_zeroization,
            fips_zeroization_cmd: Rc::new(Cell::new(false)),

            // --- init mtimecmp ---
            mtimecmp: default_mtimecmp,
            op_mtimecmp_due_action: None,
            mcu_mailbox1,
            soc_regs,

            cptra_boot_go,
            #[cfg(hw_rev = "latest")]
            rom_patch_sram_write_ptr: 0,
            hw_error_fatal: Rc::new(Cell::new(0)),
        }
    }

    pub fn set_fips_zeroization_cmd(&mut self, cmd: Rc<Cell<bool>>) {
        self.fips_zeroization_cmd = cmd;
    }

    pub fn hw_error_fatal_handle(&self) -> Rc<Cell<u32>> {
        self.hw_error_fatal.clone()
    }

    #[inline]
    fn reschedule_poll(timer: &mut Timer, slot: &mut Option<ActionHandle>, period: u64) {
        if let Some(old) = slot.take() {
            timer.cancel(old);
        }
        *slot = Some(timer.schedule_poll_in(clamp_timer_period(period)));
    }

    #[inline]
    fn cancel_poll(timer: &mut Timer, slot: &mut Option<ActionHandle>) {
        if let Some(old) = slot.take() {
            timer.cancel(old);
        }
    }

    fn arm_mtime_interrupt(&mut self) {
        // clean up previous pending timers

        if let Some(old) = self.op_mtimecmp_due_action.take() {
            self.timer.cancel(old);
        }

        //If we’re already past  (now >= mtimecmp), set a minimal positive delay of 1
        // tick so the event fires on the next clock increment.

        //Otherwise, schedule exactly the difference (mtimecmp - now).
        let now = self.timer.now();
        let delay = if now >= self.mtimecmp {
            1
        } else {
            // MTIP is the level mtime >= mtimecmp, so it drops while mtimecmp is ahead.
            self.timer
                .schedule_action_in(1, TimerAction::MachineTimerInterruptClear);
            // Clamp to below i64::MAX to avoid overflow in the timer scheduler.
            // This can happen when software writes mtimecmp in two halves,
            // creating a temporary very large value.
            (self.mtimecmp - now).min((i64::MAX as u64) - 1)
        };

        // Directly schedule the machine timer interrupt
        self.op_mtimecmp_due_action = Some(
            self.timer
                .schedule_action_in(delay, TimerAction::MachineTimerInterrupt),
        );
    }

    fn update_mci_irq(&mut self) {
        let regs = self.ext_mci_regs.regs.borrow();

        let level = compute_mci_irq_level(
            regs.intr_block_rf_global_intr_en_r,
            regs.intr_block_rf_error0_internal_intr_r,
            regs.intr_block_rf_error0_intr_en_r,
            regs.intr_block_rf_notif0_internal_intr_r,
            regs.intr_block_rf_notif0_intr_en_r,
        );

        self.irq.borrow_mut().set_level(level);
    }
}

impl MciPeripheral for Mci {
    fn warm_reset(&mut self) {
        self.reset_reason.handle_warm_reset();
        self.reset_requested = false;
        self.reset_cycle_complete = false;
        self.reason_at_cycle_complete = 0;
        Self::cancel_poll(&mut self.timer, &mut self.op_wdt_timer1_expired_action);
        Self::cancel_poll(&mut self.timer, &mut self.op_wdt_timer2_expired_action);
        Self::cancel_poll(&mut self.timer, &mut self.op_mtimecmp_due_action);

        // Reset the mci_rst_b domain, retaining mci_pwrgood state (including errors).
        #[cfg(hw_rev = "2.1")]
        self.generated.write_mci_reg_hw_capabilities(0);
        #[cfg(hw_rev = "latest")]
        self.generated.write_mci_reg_hw_capabilities(0.into());
        self.generated.write_mci_reg_fw_capabilities(0);
        self.generated.write_mci_reg_cap_lock(0.into());
        self.generated.write_mci_reg_ss_config_done(0.into());
        self.generated.write_mci_reg_cptra_boot_go(0.into());
        self.generated.write_mci_reg_mcu_nmi_vector(0);
        self.generated.write_mci_reg_mcu_reset_vector(0);
        for index in 0..2 {
            self.generated.write_mci_reg_fw_rev_id(0, index);
        }
        for index in 0..5 {
            self.generated
                .write_mci_reg_mbox0_valid_axi_user(u32::MAX, index);
            self.generated
                .write_mci_reg_mbox0_axi_user_lock(0.into(), index);
            self.generated
                .write_mci_reg_mbox1_valid_axi_user(u32::MAX, index);
            self.generated
                .write_mci_reg_mbox1_axi_user_lock(0.into(), index);
        }
        {
            let mut regs = self.ext_mci_regs.regs.borrow_mut();
            regs.fw_sram_exec_region_size = 0;
            regs.flow_status = 0;
            regs.reset_request = 0;
            regs.reset_status = 0;
            regs.wdt_timer1_en = 0;
            regs.wdt_timer1_ctrl = 0;
            regs.wdt_timer1_timeout_period = [u32::MAX; 2];
            regs.wdt_timer2_en = 0;
            regs.wdt_timer2_ctrl = 0;
            regs.wdt_timer2_timeout_period = [u32::MAX; 2];
            regs.wdt_status = 0;
            regs.intr_block_rf_global_intr_en_r = 0;
            regs.intr_block_rf_error0_intr_en_r = 0;
            regs.intr_block_rf_notif0_intr_en_r = 0;
            regs.intr_block_rf_error0_internal_intr_r = 0;
            regs.intr_block_rf_notif0_internal_intr_r = 0;
            regs.intr_block_rf_error0_intr_trig_r = 0;
            regs.intr_block_rf_notif0_intr_trig_r = 0;
        }
        for mailbox in [&mut self.mcu_mailbox0, &mut self.mcu_mailbox1]
            .into_iter()
            .flatten()
        {
            mailbox.regs.lock().unwrap().warm_reset();
        }
        self.cptra_boot_go.set(false);
        self.update_mci_irq();
    }

    fn update_reset(&mut self) {
        // Like the CPU's internal timers, a compare armed before an MCU reset must not fire after it.
        Self::cancel_poll(&mut self.timer, &mut self.op_mtimecmp_due_action);
    }

    fn generated(&mut self) -> Option<&mut MciGenerated> {
        Some(&mut self.generated)
    }

    /// Fails reads of patch SRAM words at or above the write pointer.
    #[cfg(hw_rev = "latest")]
    fn filter_read(&mut self, addr: RvAddr) -> Result<(), BusError> {
        match rom_patch_sram_index(addr) {
            Some(index) if index >= self.rom_patch_sram_write_ptr => Err(BusError::LoadAccessFault),
            _ => Ok(()),
        }
    }

    /// Serves byte reads, and halfword reads at an even offset, of the patch SRAM, gated like
    /// word reads. Writes stay word-only.
    #[cfg(hw_rev = "latest")]
    fn read_sub_word(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        let Some(index) = rom_patch_sram_index(addr) else {
            return Err(BusError::LoadAddrMisaligned);
        };
        let mask = match size {
            RvSize::Byte => 0xff,
            RvSize::HalfWord if addr & 1 == 0 => 0xffff,
            _ => return Err(BusError::LoadAddrMisaligned),
        };
        self.filter_read(addr)?;
        let word = MciPeripheral::read_mcu_rom_patch_sram(self, index);
        Ok((word >> ((addr & 3) * 8)) & mask)
    }

    /// Fails patch SRAM writes to any word but the one at the write pointer.
    #[cfg(hw_rev = "latest")]
    fn filter_write(&mut self, addr: RvAddr) -> Result<(), BusError> {
        match rom_patch_sram_index(addr) {
            Some(index) if index != self.rom_patch_sram_write_ptr => {
                Err(BusError::StoreAccessFault)
            }
            _ => Ok(()),
        }
    }

    /// Stores the word at the write pointer (`filter_write` rejects any other), then advances it.
    #[cfg(hw_rev = "latest")]
    fn write_mcu_rom_patch_sram(&mut self, val: RvData, index: usize) {
        debug_assert_eq!(index, self.rom_patch_sram_write_ptr);
        self.generated.write_mcu_rom_patch_sram(val, index);
        self.rom_patch_sram_write_ptr += 1;
    }

    /// Reports `mcu_rom_patch_active` as set once the patch SRAM has taken a write.
    #[cfg(hw_rev = "latest")]
    fn read_mci_reg_hw_flow_status(
        &mut self,
    ) -> ReadWriteRegister<u32, caliptra_mcu_registers_generated::mci::bits::HwFlowStatus::Register>
    {
        use caliptra_mcu_registers_generated::mci::bits::HwFlowStatus;
        let reg = self.generated.read_mci_reg_hw_flow_status();
        let active = self.rom_patch_sram_write_ptr != 0;
        reg.reg
            .modify(HwFlowStatus::McuRomPatchActive.val(u32::from(active)));
        reg
    }

    fn write_mci_reg_cptra_boot_go(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::Go::Register,
        >,
    ) {
        if let Some(generated) = self.generated() {
            generated.write_mci_reg_cptra_boot_go(val);
        }
        self.cptra_boot_go.set(true);
    }

    fn read_mci_reg_generic_input_wires(&mut self, index: usize) -> caliptra_emu_types::RvData {
        self.ext_mci_regs.regs.borrow().generic_input_wires[index]
    }

    fn write_mci_reg_mcu_nmi_vector(&mut self, val: RvData) {
        self.generated.write_mci_reg_mcu_nmi_vector(val);
        self.timer
            .schedule_action_in(0, TimerAction::SetNmiVec { addr: val });
    }

    // Bridge prod_debug_unlock_pk_hash_reg reads/writes to the Caliptra-side MCI
    // so that ROM writes are visible to Caliptra RT's DMA reads.
    fn read_mci_reg_prod_debug_unlock_pk_hash_reg(
        &mut self,
        index: usize,
    ) -> caliptra_emu_types::RvData {
        self.ext_mci_regs
            .regs
            .borrow()
            .prod_debug_unlock_pk_hash_reg[index]
    }

    fn write_mci_reg_prod_debug_unlock_pk_hash_reg(
        &mut self,
        val: caliptra_emu_types::RvData,
        index: usize,
    ) {
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .prod_debug_unlock_pk_hash_reg[index] = val;
    }

    fn read_mci_reg_fw_flow_status(&mut self) -> caliptra_emu_types::RvData {
        self.ext_mci_regs.regs.borrow().flow_status
    }

    fn write_mci_reg_fw_flow_status(&mut self, val: caliptra_emu_types::RvData) {
        self.ext_mci_regs.regs.borrow_mut().flow_status = val;
    }

    fn read_mci_reg_hw_error_fatal(&mut self) -> ReadWriteRegister<u32, HwErrorFatal::Register> {
        ReadWriteRegister::new(self.hw_error_fatal.get())
    }

    fn write_mci_reg_hw_error_fatal(
        &mut self,
        val: ReadWriteRegister<u32, HwErrorFatal::Register>,
    ) {
        // RW1C: software writes of 1 clear latched bits and cannot set bits.
        self.hw_error_fatal
            .set(self.hw_error_fatal.get() & !val.reg.get());
    }

    fn read_mci_reg_wdt_timer1_en(&mut self) -> ReadWriteRegister<u32, WdtTimer1En::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().wdt_timer1_en)
    }

    fn read_mci_reg_wdt_timer1_ctrl(&mut self) -> ReadWriteRegister<u32, WdtTimer1Ctrl::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().wdt_timer1_ctrl)
    }

    fn read_mci_reg_wdt_timer1_timeout_period(&mut self, index: usize) -> RvData {
        self.ext_mci_regs.regs.borrow().wdt_timer1_timeout_period[index]
    }

    fn read_mci_reg_wdt_timer2_en(&mut self) -> ReadWriteRegister<u32, WdtTimer2En::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().wdt_timer2_en)
    }

    fn read_mci_reg_wdt_timer2_ctrl(&mut self) -> ReadWriteRegister<u32, WdtTimer2Ctrl::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().wdt_timer2_ctrl)
    }

    fn read_mci_reg_wdt_timer2_timeout_period(&mut self, index: usize) -> RvData {
        self.ext_mci_regs.regs.borrow().wdt_timer2_timeout_period[index]
    }

    fn read_mci_reg_wdt_status(&mut self) -> ReadWriteRegister<u32, WdtStatus::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().wdt_status)
    }

    fn read_mci_reg_wdt_cfg(&mut self, index: usize) -> RvData {
        self.ext_mci_regs.regs.borrow().wdt_cfg[index]
    }

    //  mtime mcu_rv_mtime_l and cu_rv_mtime_h
    fn read_mci_reg_mcu_rv_mtime_l(&mut self) -> caliptra_emu_types::RvData {
        self.timer.now() as u32
    }

    fn write_mci_reg_mcu_rv_mtime_l(&mut self, _val: caliptra_emu_types::RvData) {}

    fn read_mci_reg_mcu_rv_mtime_h(&mut self) -> caliptra_emu_types::RvData {
        (self.timer.now() >> 32) as u32
    }

    fn write_mci_reg_mcu_rv_mtime_h(&mut self, _val: caliptra_emu_types::RvData) {}

    //  mtime mcu_rv_mtimecmp_l and cu_rv_mtimecmp_h
    fn read_mci_reg_mcu_rv_mtimecmp_l(&mut self) -> caliptra_emu_types::RvData {
        (self.mtimecmp) as u32
    }

    fn write_mci_reg_mcu_rv_mtimecmp_l(&mut self, val: caliptra_emu_types::RvData) {
        self.mtimecmp = (self.mtimecmp & 0xffff_ffff_0000_0000) | val as u64;
        self.arm_mtime_interrupt();
    }

    fn read_mci_reg_mcu_rv_mtimecmp_h(&mut self) -> caliptra_emu_types::RvData {
        (self.mtimecmp >> 32) as u32
    }

    fn write_mci_reg_mcu_rv_mtimecmp_h(&mut self, val: caliptra_emu_types::RvData) {
        self.mtimecmp = (self.mtimecmp & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
        self.arm_mtime_interrupt();
    }

    fn read_mci_reg_reset_reason(&mut self) -> ReadWriteRegister<u32, ResetReason::Register> {
        ReadWriteRegister::new(self.reset_reason.get())
    }

    fn write_mci_reg_reset_reason(&mut self, val: ReadWriteRegister<u32, ResetReason::Register>) {
        self.reset_reason.set(val.reg.get());
    }

    fn read_mci_reg_security_state(&mut self) -> ReadWriteRegister<u32, SecurityState::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().security_state)
    }

    fn read_mci_reg_reset_request(&mut self) -> ReadWriteRegister<u32, ResetRequest::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().reset_request)
    }

    fn read_mci_reg_fw_sram_exec_region_size(
        &mut self,
    ) -> ReadWriteRegister<u32, FwSramExecRegionSize::Register> {
        ReadWriteRegister::new(self.ext_mci_regs.regs.borrow().fw_sram_exec_region_size)
    }

    fn write_mci_reg_fw_sram_exec_region_size(
        &mut self,
        val: ReadWriteRegister<u32, FwSramExecRegionSize::Register>,
    ) {
        self.ext_mci_regs.regs.borrow_mut().fw_sram_exec_region_size = val.reg.get();
    }

    fn write_mci_reg_wdt_timer1_en(&mut self, val: ReadWriteRegister<u32, WdtTimer1En::Register>) {
        self.ext_mci_regs.regs.borrow_mut().wdt_timer1_en = val.reg.get();

        let wdt_status = ReadWriteRegister::<u32, WdtStatus::Register>::new(
            self.ext_mci_regs.regs.borrow_mut().wdt_status,
        );

        wdt_status.reg.modify(WdtStatus::T1Timeout::CLEAR);

        self.ext_mci_regs.regs.borrow_mut().wdt_status = wdt_status.reg.get();

        // If timer is enabled, schedule a callback on expiry.
        let en = ReadWriteRegister::<u32, WdtTimer1En::Register>::new(val.reg.get());
        if en.reg.is_set(WdtTimer1En::Timer1En) {
            let timer_period: u64 =
                ((self.ext_mci_regs.regs.borrow().wdt_timer1_timeout_period[1] as u64) << 32)
                    | self.ext_mci_regs.regs.borrow().wdt_timer1_timeout_period[0] as u64;

            Mci::reschedule_poll(
                &mut self.timer,
                &mut self.op_wdt_timer1_expired_action,
                timer_period,
            );
        } else {
            Mci::cancel_poll(&mut self.timer, &mut self.op_wdt_timer1_expired_action);
        }
    }

    fn write_mci_reg_wdt_timer1_ctrl(
        &mut self,
        val: ReadWriteRegister<u32, WdtTimer1Ctrl::Register>,
    ) {
        self.ext_mci_regs.regs.borrow_mut().wdt_timer1_ctrl = val.reg.get();

        let en = ReadWriteRegister::<u32, WdtTimer1En::Register>::new(
            self.ext_mci_regs.regs.borrow_mut().wdt_timer1_en,
        );
        if en.reg.is_set(WdtTimer1En::Timer1En) && val.reg.is_set(WdtTimer1Ctrl::Timer1Restart) {
            let wdt_status = ReadWriteRegister::<u32, WdtStatus::Register>::new(
                self.ext_mci_regs.regs.borrow_mut().wdt_status,
            );

            wdt_status.reg.modify(WdtStatus::T1Timeout::CLEAR);

            self.ext_mci_regs.regs.borrow_mut().wdt_status = wdt_status.reg.get();

            let timer_period: u64 =
                ((self.ext_mci_regs.regs.borrow().wdt_timer1_timeout_period[1] as u64) << 32)
                    | self.ext_mci_regs.regs.borrow().wdt_timer1_timeout_period[0] as u64;

            Mci::reschedule_poll(
                &mut self.timer,
                &mut self.op_wdt_timer1_expired_action,
                timer_period,
            );
        }
    }

    fn write_mci_reg_wdt_timer1_timeout_period(&mut self, val: RvData, index: usize) {
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .wdt_timer1_timeout_period[index] = val;
    }

    fn write_mci_reg_wdt_timer2_en(&mut self, val: ReadWriteRegister<u32, WdtTimer2En::Register>) {
        self.ext_mci_regs.regs.borrow_mut().wdt_timer2_en = val.reg.get();

        let wdt_status = ReadWriteRegister::<u32, WdtStatus::Register>::new(
            self.ext_mci_regs.regs.borrow_mut().wdt_status,
        );
        wdt_status.reg.modify(WdtStatus::T2Timeout::CLEAR);
        self.ext_mci_regs.regs.borrow_mut().wdt_status = wdt_status.reg.get();

        // If timer is enabled, schedule a callback on expiry.
        let en = ReadWriteRegister::<u32, WdtTimer2En::Register>::new(
            self.ext_mci_regs.regs.borrow().wdt_timer2_en,
        );
        if en.reg.is_set(WdtTimer2En::Timer2En) {
            let timer_period: u64 =
                ((self.ext_mci_regs.regs.borrow().wdt_timer2_timeout_period[1] as u64) << 32)
                    | self.ext_mci_regs.regs.borrow().wdt_timer2_timeout_period[0] as u64;

            Mci::reschedule_poll(
                &mut self.timer,
                &mut self.op_wdt_timer2_expired_action,
                timer_period,
            );
        } else {
            Mci::cancel_poll(&mut self.timer, &mut self.op_wdt_timer2_expired_action);
        }
    }

    fn write_mci_reg_wdt_timer2_ctrl(
        &mut self,
        val: ReadWriteRegister<u32, WdtTimer2Ctrl::Register>,
    ) {
        self.ext_mci_regs.regs.borrow_mut().wdt_timer2_ctrl = val.reg.get();

        let en = ReadWriteRegister::<u32, WdtTimer2En::Register>::new(
            self.ext_mci_regs.regs.borrow().wdt_timer2_en,
        );
        if en.reg.is_set(WdtTimer2En::Timer2En) && val.reg.is_set(WdtTimer2Ctrl::Timer2Restart) {
            let wdt_status = ReadWriteRegister::<u32, WdtStatus::Register>::new(
                self.ext_mci_regs.regs.borrow().wdt_status,
            );
            wdt_status.reg.modify(WdtStatus::T2Timeout::CLEAR);
            self.ext_mci_regs.regs.borrow_mut().wdt_status = wdt_status.reg.get();

            let timer_period: u64 =
                ((self.ext_mci_regs.regs.borrow().wdt_timer2_timeout_period[1] as u64) << 32)
                    | self.ext_mci_regs.regs.borrow().wdt_timer2_timeout_period[0] as u64;

            Mci::reschedule_poll(
                &mut self.timer,
                &mut self.op_wdt_timer2_expired_action,
                timer_period,
            );
        }
    }

    fn write_mci_reg_wdt_timer2_timeout_period(&mut self, val: RvData, index: usize) {
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .wdt_timer2_timeout_period[index] = val;
    }

    fn read_mci_reg_intr_block_rf_error0_intr_trig_r(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<u32, Error0IntrTrigT::Register> {
        self.ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_error0_intr_trig_r
            .into()
    }

    fn write_mci_reg_intr_block_rf_error0_intr_trig_r(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::Error0IntrTrigT::Register,
        >,
    ) {
        // 1) Pulse behavior: clear trigger bits after write
        let cur_trig = self
            .read_mci_reg_intr_block_rf_error0_intr_trig_r()
            .reg
            .get();
        let new_trig = cur_trig & !val.reg.get();

        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_error0_intr_trig_r = new_trig;

        // 2) Trigger sets corresponding ERROR0 status bit(s)
        let cur_status = self
            .ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_error0_internal_intr_r;
        let new_status = cur_status | val.reg.get();

        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_error0_internal_intr_r = new_status;

        self.update_mci_irq();
    }

    fn read_mci_reg_intr_block_rf_error0_internal_intr_r(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::Error0IntrT::Register,
    > {
        self.ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_error0_internal_intr_r
            .into()
    }

    fn write_mci_reg_intr_block_rf_error0_internal_intr_r(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::Error0IntrT::Register,
        >,
    ) {
        // W1C clear
        let cur = self
            .ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_error0_internal_intr_r;
        let clear_mask = val.reg.get();
        let new_val = cur & !clear_mask;

        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_error0_internal_intr_r = new_val;

        self.update_mci_irq();
    }

    fn read_mci_reg_intr_block_rf_error0_intr_en_r(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::Error0IntrEnT::Register,
    > {
        self.ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_error0_intr_en_r
            .into()
    }

    fn write_mci_reg_intr_block_rf_error0_intr_en_r(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::Error0IntrEnT::Register,
        >,
    ) {
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_error0_intr_en_r = val.reg.get();

        self.update_mci_irq();
    }

    fn write_mci_reg_intr_block_rf_global_intr_en_r(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::GlobalIntrEnT::Register,
        >,
    ) {
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_global_intr_en_r = val.reg.get();

        self.update_mci_irq();
    }

    fn read_mci_reg_intr_block_rf_global_intr_en_r(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::GlobalIntrEnT::Register,
    > {
        self.ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_global_intr_en_r
            .into()
    }

    fn read_mci_reg_intr_block_rf_notif0_intr_trig_r(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::Notif0IntrTrigT::Register,
    > {
        self.ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_notif0_intr_trig_r
            .into()
    }
    fn write_mci_reg_intr_block_rf_notif0_intr_trig_r(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::Notif0IntrTrigT::Register,
        >,
    ) {
        let cur_value = self
            .read_mci_reg_intr_block_rf_notif0_intr_trig_r()
            .reg
            .get();
        let new_val = cur_value & !val.reg.get();

        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_notif0_intr_trig_r = new_val;

        let cur_value = self
            .read_mci_reg_intr_block_rf_notif0_internal_intr_r()
            .reg
            .get();
        let new_val = cur_value | val.reg.get();
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_notif0_internal_intr_r = new_val;

        self.update_mci_irq();
    }

    fn write_mci_reg_reset_request(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::ResetRequest::Register,
        >,
    ) {
        // Store value in shared ext_mci register (will be consumed by emulator)
        self.ext_mci_regs.regs.borrow_mut().reset_request = val.reg.get();

        if val.reg.is_set(ResetRequest::McuReq) {
            let reason = self.reset_reason.get();
            let has_fw_update_bits = {
                let reg = ReadWriteRegister::<u32, ResetReason::Register>::new(reason);
                reg.reg.is_set(ResetReason::FwBootUpdReset)
                    || reg.reg.is_set(ResetReason::FwHitlessUpdReset)
            };

            // Detect whether FW update bits are fresh: either this is the
            // first reset cycle (!reset_cycle_complete), or Caliptra wrote
            // new FW bits via DMA since the last cycle completed (the value
            // changed from what we saved at cycle completion).
            let fw_bits_are_fresh = has_fw_update_bits
                && (!self.reset_cycle_complete || reason != self.reason_at_cycle_complete);

            if fw_bits_are_fresh {
                // Caliptra wrote FW update bits for this reset cycle.
                // Preserve them and reset the cycle tracker.
                self.reset_cycle_complete = false;
            } else {
                // Either no FW update bits (plain warm reset), or
                // FW bits are stale from the previous reset cycle.
                // Per hardware spec: mci_rst_b toggle sets WARM_RESET
                // and clears FW update bits.
                self.reset_reason.handle_warm_reset();
            }

            // Schedule the reset status assertion
            println!("MCI: MCU reset requested");
            self.reset_requested = true;
            // poll() carries out the reset.
            self.timer.schedule_poll_in(1);
        }
    }

    fn read_mci_reg_intr_block_rf_notif0_internal_intr_r(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::Notif0IntrT::Register,
    > {
        self.ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_notif0_internal_intr_r
            .into()
    }

    fn write_mci_reg_intr_block_rf_notif0_internal_intr_r(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::Notif0IntrT::Register,
        >,
    ) {
        let cur = self
            .ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_notif0_internal_intr_r;
        let clear_mask = val.reg.get();
        let new_val = cur & !clear_mask;
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_notif0_internal_intr_r = new_val;
        // If all bits are cleared, lower the IRQ
        self.update_mci_irq();
    }

    fn read_mci_reg_intr_block_rf_notif0_intr_en_r(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::Notif0IntrEnT::Register,
    > {
        self.ext_mci_regs
            .regs
            .borrow()
            .intr_block_rf_notif0_intr_en_r
            .into()
    }

    fn write_mci_reg_intr_block_rf_notif0_intr_en_r(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::Notif0IntrEnT::Register,
        >,
    ) {
        self.ext_mci_regs
            .regs
            .borrow_mut()
            .intr_block_rf_notif0_intr_en_r = val.reg.get();
        self.update_mci_irq();
    }

    fn read_mcu_mbox0_csr_mbox_sram(&mut self, index: usize) -> caliptra_emu_types::RvData {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_sram(index)
    }

    fn write_mcu_mbox0_csr_mbox_sram(&mut self, val: caliptra_emu_types::RvData, index: usize) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_sram(val, index)
    }

    fn read_mcu_mbox0_csr_mbox_lock(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxLock::Register,
    > {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_lock()
    }

    fn read_mcu_mbox0_csr_mbox_user(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_user()
    }

    fn read_mcu_mbox0_csr_mbox_target_user(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_target_user()
    }

    fn write_mcu_mbox0_csr_mbox_target_user(&mut self, val: caliptra_emu_types::RvData) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_target_user(val);
    }

    fn read_mcu_mbox0_csr_mbox_target_user_valid(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxTargetUserValid::Register,
    > {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_target_user_valid()
    }

    fn write_mcu_mbox0_csr_mbox_target_user_valid(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxTargetUserValid::Register,
        >,
    ) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_target_user_valid(val);
    }

    fn read_mcu_mbox0_csr_mbox_cmd(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_cmd()
    }

    fn write_mcu_mbox0_csr_mbox_cmd(&mut self, val: caliptra_emu_types::RvData) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_cmd(val);
    }

    fn read_mcu_mbox0_csr_mbox_dlen(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_dlen()
    }

    fn write_mcu_mbox0_csr_mbox_dlen(&mut self, val: caliptra_emu_types::RvData) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_dlen(val);
    }

    fn read_mcu_mbox0_csr_mbox_execute(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxExecute::Register,
    > {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_execute()
    }

    fn write_mcu_mbox0_csr_mbox_execute(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxExecute::Register,
        >,
    ) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_execute(val);
    }

    fn read_mcu_mbox0_csr_mbox_target_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxTargetStatus::Register,
    > {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_target_status()
    }

    fn write_mcu_mbox0_csr_mbox_target_status(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxTargetStatus::Register,
        >,
    ) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_target_status(val);
    }

    fn read_mcu_mbox0_csr_mbox_cmd_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Register,
    > {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_cmd_status()
    }

    fn write_mcu_mbox0_csr_mbox_cmd_status(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Register,
        >,
    ) {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_cmd_status(val);
    }

    fn read_mcu_mbox0_csr_mbox_hw_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxHwStatus::Register,
    > {
        self.mcu_mailbox0
            .as_mut()
            .expect("mcu_mbox0 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_hw_status()
    }

    fn read_mcu_mbox1_csr_mbox_sram(&mut self, index: usize) -> caliptra_emu_types::RvData {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_sram(index)
    }

    fn write_mcu_mbox1_csr_mbox_sram(&mut self, val: caliptra_emu_types::RvData, index: usize) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_sram(val, index)
    }

    fn read_mcu_mbox1_csr_mbox_lock(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxLock::Register,
    > {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_lock()
    }

    fn read_mcu_mbox1_csr_mbox_user(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_user()
    }

    fn read_mcu_mbox1_csr_mbox_target_user(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_target_user()
    }

    fn write_mcu_mbox1_csr_mbox_target_user(&mut self, val: caliptra_emu_types::RvData) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_target_user(val);
    }

    fn read_mcu_mbox1_csr_mbox_target_user_valid(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxTargetUserValid::Register,
    > {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_target_user_valid()
    }

    fn write_mcu_mbox1_csr_mbox_target_user_valid(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxTargetUserValid::Register,
        >,
    ) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_target_user_valid(val);
    }

    fn read_mcu_mbox1_csr_mbox_cmd(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_cmd()
    }

    fn write_mcu_mbox1_csr_mbox_cmd(&mut self, val: caliptra_emu_types::RvData) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_cmd(val);
    }

    fn read_mcu_mbox1_csr_mbox_dlen(&mut self) -> caliptra_emu_types::RvData {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_dlen()
    }

    fn write_mcu_mbox1_csr_mbox_dlen(&mut self, val: caliptra_emu_types::RvData) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_dlen(val);
    }

    fn read_mcu_mbox1_csr_mbox_execute(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxExecute::Register,
    > {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_execute()
    }

    fn write_mcu_mbox1_csr_mbox_execute(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxExecute::Register,
        >,
    ) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_execute(val);
    }

    fn read_mcu_mbox1_csr_mbox_target_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxTargetStatus::Register,
    > {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_target_status()
    }

    fn write_mcu_mbox1_csr_mbox_target_status(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxTargetStatus::Register,
        >,
    ) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_target_status(val);
    }

    fn read_mcu_mbox1_csr_mbox_cmd_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Register,
    > {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_cmd_status()
    }

    fn write_mcu_mbox1_csr_mbox_cmd_status(
        &mut self,
        val: caliptra_emu_bus::ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::mci::bits::MboxCmdStatus::Register,
        >,
    ) {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .write_mcu_mbox0_csr_mbox_cmd_status(val);
    }

    fn read_mcu_mbox1_csr_mbox_hw_status(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::MboxHwStatus::Register,
    > {
        self.mcu_mailbox1
            .as_mut()
            .expect("mcu_mbox1 is not initialized")
            .regs
            .lock()
            .unwrap()
            .read_mcu_mbox0_csr_mbox_hw_status()
    }

    fn read_mci_reg_fc_fips_zerozation_sts(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::FcFipsZerozationSts::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(if self.fips_zeroization { 1 } else { 0 })
    }

    fn write_mci_reg_fc_fips_zerozation(&mut self, val: caliptra_emu_types::RvData) {
        if let Some(generated) = self.generated() {
            generated.write_mci_reg_fc_fips_zerozation(val);
        }
        let mask = if let Some(generated) = self.generated() {
            generated.read_mci_reg_fc_fips_zerozation()
        } else {
            0
        };
        let cmd = (mask == 0xFFFF_FFFF) && self.fips_zeroization;
        self.fips_zeroization_cmd.set(cmd);
        if cmd {
            // The OTP controller zeroizes in its poll().
            self.timer.schedule_poll_in(1);
        }
    }

    fn read_mci_reg_hw_rev_id(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::mci::bits::HwRevId::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(0x1000)
    }

    fn read_mci_reg_fw_error_fatal(&mut self) -> caliptra_emu_types::RvData {
        self.ext_mci_regs.regs.borrow().fw_error_fatal
    }

    fn write_mci_reg_fw_error_fatal(&mut self, val: caliptra_emu_types::RvData) {
        self.ext_mci_regs.regs.borrow_mut().fw_error_fatal = val;
    }

    fn read_mci_reg_fw_error_non_fatal(&mut self) -> caliptra_emu_types::RvData {
        self.ext_mci_regs.regs.borrow().fw_error_non_fatal
    }

    fn write_mci_reg_fw_error_non_fatal(&mut self, val: caliptra_emu_types::RvData) {
        self.ext_mci_regs.regs.borrow_mut().fw_error_non_fatal = val;
    }

    fn poll(&mut self) {
        if self.timer.fired(&mut self.op_wdt_timer1_expired_action) {
            // Set T1Timeout in WDT status register
            let wdt_status = ReadWriteRegister::<u32, WdtStatus::Register>::new(
                self.ext_mci_regs.regs.borrow().wdt_status,
            );
            wdt_status.reg.modify(WdtStatus::T1Timeout::SET);
            self.ext_mci_regs.regs.borrow_mut().wdt_status = wdt_status.reg.get();

            // Set ERROR0 status bit for Timer1 timeout (MMIO-visible)
            let cur = self
                .ext_mci_regs
                .regs
                .borrow()
                .intr_block_rf_error0_internal_intr_r;
            let new_val = cur | Error0IntrT::ErrorWdtTimer1TimeoutSts::SET.value;
            self.ext_mci_regs
                .regs
                .borrow_mut()
                .intr_block_rf_error0_internal_intr_r = new_val;

            // Now recompute IRQ (uses global_en + enables + pending)
            self.update_mci_irq();

            // If WDT2 is disabled, schedule a callback on its expiry.
            let wdt2_en = ReadWriteRegister::<u32, WdtTimer2En::Register>::new(
                self.ext_mci_regs.regs.borrow().wdt_timer2_en,
            );
            if !wdt2_en.reg.is_set(WdtTimer2En::Timer2En) {
                // Clear T2Timeout in WDT status register
                let wdt_status = ReadWriteRegister::<u32, WdtStatus::Register>::new(
                    self.ext_mci_regs.regs.borrow().wdt_status,
                );
                wdt_status.reg.modify(WdtStatus::T2Timeout::CLEAR);
                self.ext_mci_regs.regs.borrow_mut().wdt_status = wdt_status.reg.get();

                let cur = self
                    .ext_mci_regs
                    .regs
                    .borrow()
                    .intr_block_rf_error0_internal_intr_r;

                let cleared = cur & !Error0IntrT::ErrorWdtTimer2TimeoutSts::SET.value;

                self.ext_mci_regs
                    .regs
                    .borrow_mut()
                    .intr_block_rf_error0_internal_intr_r = cleared;
                self.update_mci_irq();

                let timer_period: u64 =
                    ((self.ext_mci_regs.regs.borrow().wdt_timer2_timeout_period[1] as u64) << 32)
                        | self.ext_mci_regs.regs.borrow().wdt_timer2_timeout_period[0] as u64;

                Mci::reschedule_poll(
                    &mut self.timer,
                    &mut self.op_wdt_timer2_expired_action,
                    timer_period,
                );
            }
        }
        if self.timer.fired(&mut self.op_wdt_timer2_expired_action) {
            let wdt_status = ReadWriteRegister::<u32, WdtStatus::Register>::new(
                self.ext_mci_regs.regs.borrow().wdt_status,
            );
            wdt_status.reg.modify(WdtStatus::T2Timeout::SET);
            self.ext_mci_regs.regs.borrow_mut().wdt_status = wdt_status.reg.get();

            // Independent mode: Timer2 timeout generates ERROR0 interrupt
            let wdt2_en = ReadWriteRegister::<u32, WdtTimer2En::Register>::new(
                self.ext_mci_regs.regs.borrow().wdt_timer2_en,
            );
            if wdt2_en.reg.is_set(WdtTimer2En::Timer2En) {
                // Set ERROR0 status bit for Timer2 timeout (MMIO-visible)
                let cur = self
                    .ext_mci_regs
                    .regs
                    .borrow()
                    .intr_block_rf_error0_internal_intr_r;
                let new_val = cur | Error0IntrT::ErrorWdtTimer2TimeoutSts::SET.value;
                self.ext_mci_regs
                    .regs
                    .borrow_mut()
                    .intr_block_rf_error0_internal_intr_r = new_val;

                self.update_mci_irq();
                return;
            }

            // Cascaded mode: Timer2 timeout -> NMI
            const NMI_DELAY: u64 = 2;
            const NMI_CAUSE_WDT_TIMEOUT: u32 = 0x0000_0000; // TODO correct mcause value

            self.timer.schedule_action_in(
                NMI_DELAY,
                TimerAction::Nmi {
                    mcause: NMI_CAUSE_WDT_TIMEOUT,
                },
            );
        }

        if self.reset_requested {
            // Handle MCU reset request
            let reset_reason = self.reset_reason.get();
            // Only check MCU go bit for hitless updates (reset_reason bit 0 = hitless update)
            // For other resets, proceed without waiting for Caliptra
            let is_hitless_update = reset_reason & 0x1 != 0;
            let mut proceed_with_reboot = true;

            if is_hitless_update {
                // For hitless updates: read ss_generic_fw_exec_ctrl to coordinate
                // with Caliptra. MCU halts when FW_EXEC_CTRL[2] is cleared,
                // sets reset_status, and waits for FW_EXEC_CTRL[2] to be set again.
                let mcu_fw_exec_ctrl = self
                    .soc_regs
                    .as_ref()
                    .map(|regs| regs.ss_generic_fw_exec_ctrl().get(0).unwrap().read());

                if let Some(val) = mcu_fw_exec_ctrl {
                    if (val & (1 << 2)) == 0 {
                        // FW_EXEC_CTRL bit is cleared
                        if self.ext_mci_regs.regs.borrow().reset_status
                            & RESET_STATUS_MCU_RESET_MASK
                            == 0
                        {
                            println!("MCI: Halting MCU");
                            // Not yet in reset - schedule halt and assert reset status
                            self.timer
                                .schedule_action_in(0, TimerAction::SetGlobalIntEn { en: false });
                            self.timer.schedule_action_in(0, TimerAction::Halt);
                            // Assert reset status to indicate MCU is in reset
                            self.ext_mci_regs.regs.borrow_mut().reset_status |=
                                RESET_STATUS_MCU_RESET_MASK;
                        }
                        // The MCU CPU is halted, so it no longer executes instructions that
                        // would otherwise keep the bus polled. Keep polling ourselves so we
                        // observe Caliptra setting FW_EXEC_CTRL[2] and can resume the MCU.
                        self.timer.schedule_poll_in(1);
                        proceed_with_reboot = false;
                    } else {
                        println!("MCI: Resuming MCU");
                        // FW_EXEC_CTRL bit is now set - MCU can proceed with reboot
                        // Deassert reset status as MCU is coming out of reset
                        self.ext_mci_regs.regs.borrow_mut().reset_status &=
                            !RESET_STATUS_MCU_RESET_MASK;
                        self.irq.borrow_mut().set_level(false);
                        proceed_with_reboot = true;
                    }
                }
            }

            if proceed_with_reboot {
                println!("MCI: MCU proceeding with reboot");
                self.reset_requested = false;
                self.reset_cycle_complete = true;
                self.reason_at_cycle_complete = self.reset_reason.get();
                self.timer.schedule_action_in(0, TimerAction::UpdateReset);
                self.op_wdt_timer2_expired_action = None;
            }
        }

        // Check if there are any mcu_mbox0 IRQ events to process.
        if let Some(event) = self.mcu_mailbox0.as_mut().and_then(|mb| mb.get_notif_irq()) {
            let mut notif_reg = self
                .ext_mci_regs
                .regs
                .borrow()
                .intr_block_rf_notif0_internal_intr_r;

            let notif_en = self
                .ext_mci_regs
                .regs
                .borrow()
                .intr_block_rf_notif0_intr_en_r;

            // Set the corresponding bit for the event if enabled
            match event {
                crate::mcu_mbox0::IrqEventToMcu::Mbox0CmdAvailable
                    if notif_en & Notif0IntrEnT::NotifMbox0CmdAvailEn::SET.value != 0 =>
                {
                    notif_reg |= Notif0IntrT::NotifMbox0CmdAvailSts::SET.value;
                }
                crate::mcu_mbox0::IrqEventToMcu::Mbox0TargetDone
                    if notif_en & Notif0IntrEnT::NotifMbox0TargetDoneEn::SET.value != 0 =>
                {
                    notif_reg |= Notif0IntrT::NotifMbox0TargetDoneSts::SET.value;
                }
                // mbox1 events should never originate from mailbox0
                _ => {}
            }
            self.ext_mci_regs
                .regs
                .borrow_mut()
                .intr_block_rf_notif0_internal_intr_r = notif_reg;
            // Raise IRQ level directly (do not use update_mci_irq which gates on
            // global_intr_en – the mailbox test runs before global interrupts are enabled).
            self.irq.borrow_mut().set_level(true);
        }

        // Check if there are any mcu_mbox1 IRQ events to process.
        if let Some(event) = self.mcu_mailbox1.as_mut().and_then(|mb| mb.get_notif_irq()) {
            let mut notif_reg = self
                .ext_mci_regs
                .regs
                .borrow()
                .intr_block_rf_notif0_internal_intr_r;

            let notif_en = self
                .ext_mci_regs
                .regs
                .borrow()
                .intr_block_rf_notif0_intr_en_r;

            match event {
                crate::mcu_mbox0::IrqEventToMcu::Mbox1CmdAvailable
                    if notif_en & Notif0IntrEnT::NotifMbox1CmdAvailEn::SET.value != 0 =>
                {
                    notif_reg |= Notif0IntrT::NotifMbox1CmdAvailSts::SET.value;
                }
                crate::mcu_mbox0::IrqEventToMcu::Mbox1TargetDone
                    if notif_en & Notif0IntrEnT::NotifMbox1TargetDoneEn::SET.value != 0 =>
                {
                    notif_reg |= Notif0IntrT::NotifMbox1TargetDoneSts::SET.value;
                }
                // mbox0 events should never originate from mailbox1
                _ => {}
            }
            self.ext_mci_regs
                .regs
                .borrow_mut()
                .intr_block_rf_notif0_internal_intr_r = notif_reg;
            self.update_mci_irq();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcu_mbox0::IrqEventToMcu;
    use caliptra_emu_bus::Bus;
    use caliptra_emu_types::RvSize;
    use caliptra_mcu_emulator_registers_generated::mci::MciBus;
    use tock_registers::registers::InMemoryRegister;

    #[test]
    fn test_subsystem_warm_reset_domains() {
        let clock = Clock::new();
        let ext = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let mailbox = McuMailbox0Internal::new(&clock);
        let mut mci = Mci::new(
            &clock,
            ext.clone(),
            Rc::new(RefCell::new(pic.register_irq(1))),
            Some(mailbox.clone()),
            None,
            None,
            [0x1234, 0x5678],
            false,
            Rc::new(Cell::new(true)),
        );
        mci.generated.write_mci_reg_ss_config_done_sticky(1.into());
        mci.generated.write_mci_reg_ss_config_done(1.into());
        mci.generated.write_mci_reg_mbox0_axi_user_lock(1.into(), 0);
        mci.generated.write_mci_reg_mbox0_valid_axi_user(7, 0);
        #[cfg(hw_rev = "2.1")]
        mci.generated.write_mci_reg_hw_capabilities(u32::MAX);
        #[cfg(hw_rev = "latest")]
        mci.generated.write_mci_reg_hw_capabilities(u32::MAX.into());
        ext.regs.borrow_mut().fw_error_non_fatal = 0x1234;
        ext.regs.borrow_mut().flow_status = u32::MAX;
        mci.write_mci_reg_fw_sram_exec_region_size(0x7f.into());
        assert_eq!(ext.regs.borrow().fw_sram_exec_region_size, 0x7f);
        mci.write_mci_reg_wdt_timer1_en(1.into());
        assert!(mci.op_wdt_timer1_expired_action.is_some());
        let mtimecmp = mci.mtimecmp;
        {
            let mut regs = mailbox.regs.lock().unwrap();
            regs.write_mcu_mbox0_csr_mbox_sram(0xdead_beef, 0);
            regs.write_mcu_mbox0_csr_mbox_cmd(0x1234);
        }

        mci.warm_reset();

        assert_eq!(mci.reset_reason.get(), 4);
        assert_eq!(ext.regs.borrow().flow_status, 0);
        assert_eq!(ext.regs.borrow().fw_sram_exec_region_size, 0);
        assert_eq!(ext.regs.borrow().fw_error_non_fatal, 0x1234);
        assert_eq!(ext.regs.borrow().generic_input_wires, [0x1234, 0x5678]);
        assert_eq!(
            mci.generated.read_mci_reg_ss_config_done_sticky().reg.get(),
            1
        );
        assert_eq!(mci.generated.read_mci_reg_ss_config_done().reg.get(), 0);
        #[cfg(hw_rev = "2.1")]
        assert_eq!(mci.generated.read_mci_reg_hw_capabilities(), 0);
        #[cfg(hw_rev = "latest")]
        assert_eq!(mci.generated.read_mci_reg_hw_capabilities().reg.get(), 0);
        assert_eq!(
            mci.generated.read_mci_reg_mbox0_axi_user_lock(0).reg.get(),
            0
        );
        assert_eq!(mci.generated.read_mci_reg_mbox0_valid_axi_user(0), u32::MAX);
        assert!(mci.op_wdt_timer1_expired_action.is_none());
        assert_eq!(mci.mtimecmp, mtimecmp);
        let mut regs = mailbox.regs.lock().unwrap();
        assert!(regs.is_locked());
        assert_eq!(regs.read_mcu_mbox0_csr_mbox_user(), u32::MAX);
        assert_eq!(regs.read_mcu_mbox0_csr_mbox_cmd(), 0);
        assert_eq!(regs.read_mcu_mbox0_csr_mbox_sram(0), 0xdead_beef);
    }

    #[test]
    fn test_hw_error_fatal_injection_w1c_and_warm_reset() {
        let clock = Clock::new();
        let ext = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let mut mci = Mci::new(
            &clock,
            ext,
            Rc::new(RefCell::new(pic.register_irq(1))),
            None,
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );
        let hw_error_fatal = mci.hw_error_fatal_handle();

        // Software bus writes cannot set RW1C bits.
        mci.write_mci_reg_hw_error_fatal(0b1010.into());
        assert_eq!(mci.read_mci_reg_hw_error_fatal().reg.get(), 0);

        // Fault injection latches bits and survives warm reset (mci_pwrgood domain).
        hw_error_fatal.set(hw_error_fatal.get() | 0b1010);
        assert_eq!(mci.read_mci_reg_hw_error_fatal().reg.get(), 0b1010);
        mci.warm_reset();
        assert_eq!(mci.read_mci_reg_hw_error_fatal().reg.get(), 0b1010);

        // Software W1C clears only written bits.
        mci.write_mci_reg_hw_error_fatal(0b0010.into());
        assert_eq!(mci.read_mci_reg_hw_error_fatal().reg.get(), 0b1000);
        mci.write_mci_reg_hw_error_fatal(0b1000.into());
        assert_eq!(mci.read_mci_reg_hw_error_fatal().reg.get(), 0);
    }

    pub const CPTRA_WDT_TIMER1_EN_START: u32 = 0xb0;
    pub const CPTRA_WDT_TIMER1_TIMEOUT_PERIOD_START: u32 = 0xb8;
    pub const CPTRA_WDT_TIMER2_TIMEOUT_PERIOD_START: u32 = 0xc8;
    pub const CPTRA_WDT_STATUS_START: u32 = 0xd0;
    pub const NOTIF0_INTR_EN_OFFSET: u32 = 0x100c;
    pub const NOTIF0_INTERNAL_INTR_R_OFFSET: u32 = 0x1024;

    fn next_action(clock: &Clock) -> Option<TimerAction> {
        let mut actions = clock.increment(4);
        match actions.len() {
            0 => None,
            1 => actions.drain().next(),
            _ => panic!("More than one action scheduled; unexpected"),
        }
    }

    #[cfg(hw_rev = "latest")]
    #[test]
    fn test_mcu_rom_patch_active_flag() {
        const HW_FLOW_STATUS_OFFSET: u32 = 0x34;
        const MCU_ROM_PATCH_SRAM_OFFSET: u32 = 0x20_0000;
        const MCU_ROM_PATCH_ACTIVE: u32 = 1 << 4;
        let clock = Clock::new();
        let ext = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let mci = Mci::new(
            &clock,
            ext,
            Rc::new(RefCell::new(pic.register_irq(1))),
            None,
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );
        let mut bus = MciBus {
            periph: Box::new(mci),
        };
        let flow = |bus: &mut MciBus| bus.read(RvSize::Word, HW_FLOW_STATUS_OFFSET).unwrap();

        // Clear at power-up, and no word is readable.
        assert_eq!(flow(&mut bus) & MCU_ROM_PATCH_ACTIVE, 0);
        assert_eq!(
            bus.read(RvSize::Word, MCU_ROM_PATCH_SRAM_OFFSET),
            Err(BusError::LoadAccessFault)
        );

        // Words are written in order from the base.
        assert_eq!(
            bus.write(RvSize::Word, MCU_ROM_PATCH_SRAM_OFFSET + 4, 0),
            Err(BusError::StoreAccessFault)
        );
        assert_eq!(flow(&mut bus) & MCU_ROM_PATCH_ACTIVE, 0);

        // The first write sets it, and the word reads back.
        bus.write(RvSize::Word, MCU_ROM_PATCH_SRAM_OFFSET, 0x1234_5678)
            .unwrap();
        assert_eq!(
            bus.read(RvSize::Word, MCU_ROM_PATCH_SRAM_OFFSET).unwrap(),
            0x1234_5678
        );
        assert_eq!(flow(&mut bus) & MCU_ROM_PATCH_ACTIVE, MCU_ROM_PATCH_ACTIVE);

        // Words at or above the write pointer are not readable.
        assert_eq!(
            bus.read(RvSize::Word, MCU_ROM_PATCH_SRAM_OFFSET + 4),
            Err(BusError::LoadAccessFault)
        );

        // A warm reset keeps it: only a cold reset clears the write pointer.
        bus.periph.warm_reset();
        assert_eq!(flow(&mut bus) & MCU_ROM_PATCH_ACTIVE, MCU_ROM_PATCH_ACTIVE);
        assert_eq!(
            bus.read(RvSize::Word, MCU_ROM_PATCH_SRAM_OFFSET).unwrap(),
            0x1234_5678
        );
        assert_eq!(
            bus.read(RvSize::Word, MCU_ROM_PATCH_SRAM_OFFSET + 4),
            Err(BusError::LoadAccessFault)
        );
    }

    #[cfg(hw_rev = "latest")]
    #[test]
    fn test_mcu_rom_patch_sram_sub_word_reads() {
        const HW_FLOW_STATUS_OFFSET: u32 = 0x34;
        const MCU_ROM_PATCH_SRAM_OFFSET: u32 = 0x20_0000;
        let clock = Clock::new();
        let ext = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let mci = Mci::new(
            &clock,
            ext,
            Rc::new(RefCell::new(pic.register_irq(1))),
            None,
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );
        let mut bus = MciBus {
            periph: Box::new(mci),
        };
        let base = MCU_ROM_PATCH_SRAM_OFFSET;
        bus.write(RvSize::Word, base, 0x4433_2211).unwrap();
        bus.write(RvSize::Word, base + 4, 0x8877_6655).unwrap();

        // Bytes and even halfwords below the write pointer read back zero-extended.
        for (offset, val) in [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
            .into_iter()
            .enumerate()
        {
            assert_eq!(bus.read(RvSize::Byte, base + offset as u32), Ok(val));
        }
        assert_eq!(bus.read(RvSize::HalfWord, base), Ok(0x2211));
        assert_eq!(bus.read(RvSize::HalfWord, base + 2), Ok(0x4433));
        assert_eq!(bus.read(RvSize::HalfWord, base + 6), Ok(0x8877));

        // Sub-word reads at or above the write pointer fault like word reads.
        assert_eq!(
            bus.read(RvSize::Byte, base + 8),
            Err(BusError::LoadAccessFault)
        );
        assert_eq!(
            bus.read(RvSize::HalfWord, base + 10),
            Err(BusError::LoadAccessFault)
        );

        // Misaligned halfwords and words still fault.
        assert_eq!(
            bus.read(RvSize::HalfWord, base + 1),
            Err(BusError::LoadAddrMisaligned)
        );
        assert_eq!(
            bus.read(RvSize::HalfWord, base + 3),
            Err(BusError::LoadAddrMisaligned)
        );
        assert_eq!(
            bus.read(RvSize::Word, base + 2),
            Err(BusError::LoadAddrMisaligned)
        );

        // Sub-word writes still fail, and do not move the write pointer.
        assert_eq!(
            bus.write(RvSize::Byte, base + 8, 0x99),
            Err(BusError::StoreAddrMisaligned)
        );
        assert_eq!(
            bus.write(RvSize::HalfWord, base + 8, 0x99),
            Err(BusError::StoreAddrMisaligned)
        );
        assert_eq!(
            bus.read(RvSize::Byte, base + 8),
            Err(BusError::LoadAccessFault)
        );

        // Sub-word reads outside the patch SRAM are still rejected.
        assert_eq!(
            bus.read(RvSize::Byte, HW_FLOW_STATUS_OFFSET),
            Err(BusError::LoadAddrMisaligned)
        );
    }

    #[test]
    fn test_nmi_vector_updates_cpu_target() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            None,
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );
        mci.write_mci_reg_mcu_nmi_vector(0x8000_0000);
        assert_eq!(mci.read_mci_reg_mcu_nmi_vector(), 0x8000_0000);
        assert_eq!(
            next_action(&clock),
            Some(TimerAction::SetNmiVec { addr: 0x8000_0000 })
        );
    }

    #[test]
    fn test_wdt() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mci_reg: Mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            None,
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );
        let mut mci_bus = MciBus {
            periph: Box::new(mci_reg),
        };
        mci_bus
            .write(RvSize::Word, CPTRA_WDT_TIMER1_TIMEOUT_PERIOD_START, 4)
            .unwrap();
        // Read back to verify
        mci_bus
            .read(RvSize::Word, CPTRA_WDT_TIMER1_TIMEOUT_PERIOD_START)
            .unwrap();
        mci_bus
            .write(RvSize::Word, CPTRA_WDT_TIMER1_TIMEOUT_PERIOD_START + 4, 0)
            .unwrap();
        mci_bus
            .write(RvSize::Word, CPTRA_WDT_TIMER2_TIMEOUT_PERIOD_START, 1)
            .unwrap();
        mci_bus
            .write(RvSize::Word, CPTRA_WDT_TIMER2_TIMEOUT_PERIOD_START + 4, 0)
            .unwrap();
        mci_bus
            .write(RvSize::Word, CPTRA_WDT_TIMER1_EN_START, 1)
            .unwrap();

        loop {
            let status = InMemoryRegister::<u32, WdtStatus::Register>::new(
                mci_bus.read(RvSize::Word, CPTRA_WDT_STATUS_START).unwrap(),
            );
            if status.is_set(WdtStatus::T2Timeout) {
                break;
            }

            clock.increment_and_process_timer_actions(1, &mut mci_bus);
        }

        assert_eq!(
            next_action(&clock),
            Some(TimerAction::Nmi {
                mcause: 0x0000_0000
            })
        );
    }

    fn check_mcu_mailbox0_interrupt(
        clock: &Clock,
        mci_bus: &mut MciBus,
        mcu_mailbox: &mut McuMailbox0Internal,
        irq_event: IrqEventToMcu,
        en_bit: u32,
        sts_bit: u32,
    ) {
        // Enable the interrupt
        mci_bus
            .write(RvSize::Word, NOTIF0_INTR_EN_OFFSET, en_bit)
            .unwrap();
        let notif_en = mci_bus.read(RvSize::Word, NOTIF0_INTR_EN_OFFSET).unwrap();
        assert_eq!(notif_en & en_bit, en_bit);

        // Simulate mailbox event
        mcu_mailbox.set_notif_irq(irq_event);
        for _ in 0..1000 {
            clock.increment_and_process_timer_actions(1, mci_bus);
        }
        mci_bus.periph.poll();

        // Check that the status bit is set
        let notif_status = mci_bus
            .read(RvSize::Word, NOTIF0_INTERNAL_INTR_R_OFFSET)
            .unwrap();
        assert_eq!(notif_status & sts_bit, sts_bit);
        // Write 1 to status bit to clear
        mci_bus
            .write(RvSize::Word, NOTIF0_INTERNAL_INTR_R_OFFSET, sts_bit)
            .unwrap();
        // read back and check if it is cleared
        let notif_status = mci_bus
            .read(RvSize::Word, NOTIF0_INTERNAL_INTR_R_OFFSET)
            .unwrap();
        assert_eq!(notif_status & sts_bit, 0);
    }

    #[test]
    fn test_mailbox_interrupt_handling() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mci_reg = Mci::new(
            &clock,
            ext_mci_regs.clone(),
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );
        let mut mcu_mailbox = mci_reg.mcu_mailbox0.clone().unwrap();
        let mut mci_bus = MciBus {
            periph: Box::new(mci_reg),
        };
        // Test CMD_AVAILABLE
        check_mcu_mailbox0_interrupt(
            &clock,
            &mut mci_bus,
            &mut mcu_mailbox,
            IrqEventToMcu::Mbox0CmdAvailable,
            Notif0IntrEnT::NotifMbox0CmdAvailEn::SET.value,
            Notif0IntrT::NotifMbox0CmdAvailSts::SET.value,
        );
        // Test TARGET_DONE
        check_mcu_mailbox0_interrupt(
            &clock,
            &mut mci_bus,
            &mut mcu_mailbox,
            IrqEventToMcu::Mbox0TargetDone,
            Notif0IntrEnT::NotifMbox0TargetDoneEn::SET.value,
            Notif0IntrT::NotifMbox0TargetDoneSts::SET.value,
        );
    }

    /// Helper mirroring `check_mcu_mailbox0_interrupt` but for mailbox1.
    /// Also asserts that the corresponding mailbox0 status bit is NOT set
    /// so we catch regressions where mbox1 events get routed to mbox0.
    fn check_mcu_mailbox1_interrupt(
        clock: &Clock,
        mci_bus: &mut MciBus,
        mcu_mailbox1: &mut McuMailbox0Internal,
        irq_event: IrqEventToMcu,
        en_bit: u32,
        sts_bit: u32,
        mbox0_sts_bit_should_stay_clear: u32,
    ) {
        // Enable the global notif gate plus the mbox1-specific enable
        let global_en =
            caliptra_mcu_registers_generated::mci::bits::GlobalIntrEnT::NotifEn::SET.value;
        const GLOBAL_INTR_EN_R_OFFSET: u32 = 0x1000;
        mci_bus
            .write(RvSize::Word, GLOBAL_INTR_EN_R_OFFSET, global_en)
            .unwrap();
        mci_bus
            .write(RvSize::Word, NOTIF0_INTR_EN_OFFSET, en_bit)
            .unwrap();
        let notif_en = mci_bus.read(RvSize::Word, NOTIF0_INTR_EN_OFFSET).unwrap();
        assert_eq!(notif_en & en_bit, en_bit);

        // Simulate mailbox event on mbox1
        mcu_mailbox1.set_notif_irq(irq_event);
        for _ in 0..1000 {
            clock.increment_and_process_timer_actions(1, mci_bus);
        }
        mci_bus.periph.poll();

        // Check the mbox1 status bit is set
        let notif_status = mci_bus
            .read(RvSize::Word, NOTIF0_INTERNAL_INTR_R_OFFSET)
            .unwrap();
        assert_eq!(
            notif_status & sts_bit,
            sts_bit,
            "expected mbox1 status bit 0x{sts_bit:x} to be set, got 0x{notif_status:x}"
        );

        // Regression: the matching mbox0 status bit must NOT be set
        assert_eq!(
            notif_status & mbox0_sts_bit_should_stay_clear,
            0,
            "mbox1 event leaked into mbox0 status bit 0x{mbox0_sts_bit_should_stay_clear:x}",
        );

        // Clear and verify
        mci_bus
            .write(RvSize::Word, NOTIF0_INTERNAL_INTR_R_OFFSET, sts_bit)
            .unwrap();
        let notif_status = mci_bus
            .read(RvSize::Word, NOTIF0_INTERNAL_INTR_R_OFFSET)
            .unwrap();
        assert_eq!(notif_status & sts_bit, 0);
    }

    #[test]
    fn test_mailbox1_interrupt_handling() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mci_reg = Mci::new(
            &clock,
            ext_mci_regs.clone(),
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new_with_mbox_index(&clock, 0)),
            Some(McuMailbox0Internal::new_with_mbox_index(&clock, 1)),
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );
        // Sanity: mailbox1 is constructed with index 1 so its IRQ events get
        // routed to the Mbox1 notification bits.
        assert_eq!(
            mci_reg
                .mcu_mailbox1
                .as_ref()
                .unwrap()
                .regs
                .lock()
                .unwrap()
                .mbox_index,
            1,
        );

        let mut mcu_mailbox1 = mci_reg.mcu_mailbox1.clone().unwrap();
        let mut mci_bus = MciBus {
            periph: Box::new(mci_reg),
        };

        check_mcu_mailbox1_interrupt(
            &clock,
            &mut mci_bus,
            &mut mcu_mailbox1,
            IrqEventToMcu::Mbox1CmdAvailable,
            Notif0IntrEnT::NotifMbox1CmdAvailEn::SET.value,
            Notif0IntrT::NotifMbox1CmdAvailSts::SET.value,
            Notif0IntrT::NotifMbox0CmdAvailSts::SET.value,
        );
        check_mcu_mailbox1_interrupt(
            &clock,
            &mut mci_bus,
            &mut mcu_mailbox1,
            IrqEventToMcu::Mbox1TargetDone,
            Notif0IntrEnT::NotifMbox1TargetDoneEn::SET.value,
            Notif0IntrT::NotifMbox1TargetDoneSts::SET.value,
            Notif0IntrT::NotifMbox0TargetDoneSts::SET.value,
        );
    }

    #[test]
    fn test_compute_mci_irq_level_gating() {
        // GlobalIntrEnT: bit 0 = ErrorEn, bit 1 = NotifEn.
        const ERR_EN: u32 = 0x1;
        const NOTIF_EN: u32 = 0x2;

        // Nothing enabled, nothing pending: line low.
        assert!(!compute_mci_irq_level(0, 0, 0, 0, 0));

        // Notif pending+enabled but NotifEn (bit 1) NOT in global → line low.
        // This is the specific regression: a previous implementation gated
        // notifications on bit 0 (ErrorEn), so enabling only ErrorEn would
        // incorrectly let notifications fire.
        assert!(
            !compute_mci_irq_level(ERR_EN, 0, 0, 0x4, 0x4),
            "notif must require NotifEn (bit 1), not ErrorEn (bit 0)",
        );

        // Notif pending+enabled with NotifEn → line high.
        assert!(compute_mci_irq_level(NOTIF_EN, 0, 0, 0x4, 0x4));

        // Error pending+enabled with ErrorEn → line high.
        assert!(compute_mci_irq_level(ERR_EN, 0x1, 0x1, 0, 0));

        // Error pending+enabled but only NotifEn → line low (symmetric check).
        assert!(!compute_mci_irq_level(NOTIF_EN, 0x1, 0x1, 0, 0));

        // Both categories pending+enabled, both globals on → line high.
        assert!(compute_mci_irq_level(ERR_EN | NOTIF_EN, 0x1, 0x1, 0x4, 0x4));

        // Both pending but neither global enable bit set → line low.
        assert!(!compute_mci_irq_level(0, 0x1, 0x1, 0x4, 0x4));

        // Status set but enable mask zero → line low (per-bit enable still required).
        assert!(!compute_mci_irq_level(NOTIF_EN, 0, 0, 0x4, 0x0));
    }

    #[test]
    fn test_mtimecmp_ahead_of_mtime_clears_mtip() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // mtimecmp <= mtime: MTIP asserts.
        mci.write_mci_reg_mcu_rv_mtimecmp_h(0);
        mci.write_mci_reg_mcu_rv_mtimecmp_l(0);
        assert_eq!(
            next_action(&clock),
            Some(TimerAction::MachineTimerInterrupt)
        );

        // mtimecmp moved past mtime: MTIP drops.
        mci.write_mci_reg_mcu_rv_mtimecmp_h(1);
        assert_eq!(
            next_action(&clock),
            Some(TimerAction::MachineTimerInterruptClear)
        );

        // An MCU reset drops a compare armed before it.
        mci.write_mci_reg_mcu_rv_mtimecmp_h(0);
        mci.update_reset();
        assert_eq!(next_action(&clock), None);
    }

    #[test]
    fn test_mtimecmp_write_high_then_low() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        let hi: u32 = 0x0022_3344;
        let lo: u32 = 0x5566_7788;

        mci.write_mci_reg_mcu_rv_mtimecmp_h(hi);
        mci.write_mci_reg_mcu_rv_mtimecmp_l(lo);

        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_h(), hi);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_l(), lo);

        let combined: u64 = ((mci.read_mci_reg_mcu_rv_mtimecmp_h() as u64) << 32)
            | (mci.read_mci_reg_mcu_rv_mtimecmp_l() as u64);
        assert_eq!(combined, 0x0022_3344_5566_7788u64);
    }

    #[test]
    fn test_mtimecmp_write_low_then_high() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        let lo: u32 = 0x0000_FFFF;
        let hi: u32 = 0x0000_5678;

        mci.write_mci_reg_mcu_rv_mtimecmp_l(lo);
        mci.write_mci_reg_mcu_rv_mtimecmp_h(hi);

        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_l(), lo);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_h(), hi);

        let combined: u64 = ((mci.read_mci_reg_mcu_rv_mtimecmp_h() as u64) << 32)
            | (mci.read_mci_reg_mcu_rv_mtimecmp_l() as u64);
        assert_eq!(combined, 0x0000_5678_0000_FFFFu64);
    }

    #[test]
    fn test_mtimecmp_write_low_multiple_times() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // Seed a known value.
        mci.write_mci_reg_mcu_rv_mtimecmp_h(0x00BB_CCDD);
        mci.write_mci_reg_mcu_rv_mtimecmp_l(0x0123_4567);

        // Change only the low half.
        mci.write_mci_reg_mcu_rv_mtimecmp_l(0x89AB_CDEF);

        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_h(), 0x00BB_CCDD);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_l(), 0x89AB_CDEF);
    }

    #[test]

    fn test_mtimecmp_write_high_multiple_times() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // use a safe 48-bit range: 0x0000_DEAD_FFFF_FFFE
        mci.write_mci_reg_mcu_rv_mtimecmp_h(0x0000_DEAD);
        mci.write_mci_reg_mcu_rv_mtimecmp_l(0xFFFF_FFFE);

        // Change only the high half; low must remain unchanged.
        mci.write_mci_reg_mcu_rv_mtimecmp_h(0x0000_BEEF);

        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_l(), 0xFFFF_FFFE);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtimecmp_h(), 0x0000_BEEF);

        let combined = ((mci.read_mci_reg_mcu_rv_mtimecmp_h() as u64) << 32)
            | (mci.read_mci_reg_mcu_rv_mtimecmp_l() as u64);
        assert_eq!(combined, 0x0000_BEEF_FFFF_FFFEu64);
    }

    const RESET_REASON_OFFSET: u32 = 0x38;
    const RESET_REQUEST_OFFSET: u32 = 0x100;

    /// Bit masks for ResetReason register (from HW spec)
    const FW_HITLESS_UPD_RESET_MASK: u32 = 1 << 0; // bit 0
    const FW_BOOT_UPD_RESET_MASK: u32 = 1 << 1; // bit 1
    const WARM_RESET_MASK: u32 = 1 << 2; // bit 2

    /// Simulate the bug scenario:
    /// 1. Cold boot: reset_reason = 0x0
    /// 2. Caliptra writes FW_BOOT_UPD_RESET (0x2) via DMA before MCU_REQ
    /// 3. First MCU_REQ: MCU should read reset_reason = 0x2
    /// 4. Second MCU_REQ: MCU should read reset_reason = 0x4 (WARM_RESET)
    #[test]
    fn test_reset_reason_fw_boot_then_warm() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs.clone(),
            Rc::new(RefCell::new(irq)),
            None,
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // Step 1: Cold boot - reset_reason should be 0x0
        assert_eq!(mci.read_mci_reg_reset_reason().reg.get(), 0x0);

        // Step 2: Caliptra writes FW_BOOT_UPD_RESET via DMA (directly to shared regs)
        ext_mci_regs.regs.borrow_mut().reset_reason = FW_BOOT_UPD_RESET_MASK;

        // Verify it's visible through the MCI
        assert_eq!(
            mci.read_mci_reg_reset_reason().reg.get(),
            FW_BOOT_UPD_RESET_MASK
        );

        // Step 3: MCU writes MCU_REQ - should preserve FW_BOOT_UPD_RESET
        let mut reset_req = ReadWriteRegister::<u32, ResetRequest::Register>::new(0);
        reset_req.reg.modify(ResetRequest::McuReq::SET);
        mci.write_mci_reg_reset_request(reset_req);

        assert!(mci.reset_requested);
        // FW_BOOT_UPD_RESET should be preserved (Caliptra set it for this cycle)
        assert_eq!(
            mci.read_mci_reg_reset_reason().reg.get(),
            FW_BOOT_UPD_RESET_MASK,
            "First reset: FW_BOOT_UPD_RESET should be preserved"
        );

        // Simulate poll() completing the reset
        mci.reset_requested = false;
        mci.reset_cycle_complete = true;
        mci.reason_at_cycle_complete = mci.reset_reason.get();

        // Step 4: Second MCU_REQ (no new FW update bits written by Caliptra)
        // The stale FW_BOOT_UPD_RESET should be cleared and WARM_RESET set
        let mut reset_req2 = ReadWriteRegister::<u32, ResetRequest::Register>::new(0);
        reset_req2.reg.modify(ResetRequest::McuReq::SET);
        mci.write_mci_reg_reset_request(reset_req2);

        assert_eq!(
            mci.read_mci_reg_reset_reason().reg.get(),
            WARM_RESET_MASK,
            "Second reset: should be WARM_RESET (stale FW bits cleared)"
        );
    }

    /// Test that plain warm resets (no FW update bits) always produce WARM_RESET
    #[test]
    fn test_reset_reason_plain_warm_reset() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs.clone(),
            Rc::new(RefCell::new(irq)),
            None,
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // Cold boot: reset_reason = 0x0
        assert_eq!(mci.read_mci_reg_reset_reason().reg.get(), 0x0);

        // MCU_REQ without any FW update bits → should produce WARM_RESET
        let mut reset_req = ReadWriteRegister::<u32, ResetRequest::Register>::new(0);
        reset_req.reg.modify(ResetRequest::McuReq::SET);
        mci.write_mci_reg_reset_request(reset_req);

        assert_eq!(
            mci.read_mci_reg_reset_reason().reg.get(),
            WARM_RESET_MASK,
            "Plain warm reset should produce WARM_RESET"
        );
    }

    #[test]
    fn test_mtime_reads() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // Initial time is 0
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_l(), 0);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_h(), 0);

        // Advance to an arbitrary large timestamp and check split
        clock.increment(0x1234_5678_0000_0000);
        let now = clock.now();
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_l(), now as u32);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_h(), (now >> 32) as u32);
    }

    #[test]
    fn test_mtime_writes() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // Move time to a known value.
        clock.increment(1234);
        let now = clock.now();
        assert_eq!(now, 1234);

        // Writes should be ignored (no-ops).
        mci.write_mci_reg_mcu_rv_mtime_l(0xDEAD_BEEF);
        mci.write_mci_reg_mcu_rv_mtime_h(0xFEED_FACE);

        // Reads still reflect clock time, not the written values.
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_l(), now as u32);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_h(), (now >> 32) as u32);

        // Advance time again and ensure reads keep tracking time.
        clock.increment(1);
        let now2 = clock.now();
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_l(), now2 as u32);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_h(), (now2 >> 32) as u32);
    }

    #[test]
    fn test_mtime_after_clock_advance_32bit() {
        let clock = Clock::new();
        let ext_mci_regs = caliptra_emu_periph::mci::Mci::new(vec![]);
        let pic = caliptra_emu_cpu::Pic::new();
        let irq = pic.register_irq(1);
        let mut mci = Mci::new(
            &clock,
            ext_mci_regs,
            Rc::new(RefCell::new(irq)),
            Some(McuMailbox0Internal::new(&clock)),
            None,
            None,
            [0, 0],
            false,
            Rc::new(Cell::new(true)),
        );

        // Advance by 2^32 + 1 -> high = 1, low = 1, as clock start at 0
        clock.increment(0x1_0000_0001);
        let now = clock.now();
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_l(), now as u32);
        assert_eq!(mci.read_mci_reg_mcu_rv_mtime_h(), (now >> 32) as u32);
    }
}
