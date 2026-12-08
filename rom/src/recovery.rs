// Licensed under the Apache-2.0 license

pub mod flash;
#[cfg(feature = "network-boot")]
pub mod network;
pub mod ocp;
#[cfg(all(hw_rev = "latest", feature = "usb-recovery"))]
pub mod usb;

use core::num::NonZeroU8;

use bitfield::bitfield;
use caliptra_mcu_registers_generated::i3c;
use caliptra_mcu_registers_generated::i3c::bits::{
    DeviceReset, IndirectFifoStatus0, RecIntfCfg, RecIntfRegW1cAccess,
};
use caliptra_mcu_romtime::handoff::FirmwareBootType;
use caliptra_mcu_romtime::StaticRef;
use smlang::statemachine;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};
use zerocopy::IntoBytes;

const ACTIVATE_RECOVERY_IMAGE_CMD: u32 = 0xF;

/// A trait defining how an image can be provided to the i3c recovery interface.  This allows
/// multiple providers (e.g. flash, usb, etc.) to independently provide images while utilizing the
/// same i3c bypass recovery load logic.
pub trait ImageProvider {
    /// A blocking call which waits until the image is ready to be loaded into the recovery
    /// interface.  It will return the size of the image being loaded in bytes.  This must be called
    /// prior to `next_bytes`.
    ///
    /// This could return an error if the underlying provider encounters an error waiting for the
    /// image or processing any header related data.
    #[allow(clippy::result_unit_err)]
    fn image_ready(&mut self, image_index: u32) -> Result<usize, ()>;

    /// Fill `data` completely with the next image bytes, or return an error.
    /// The caller must not request more than the remaining image size.
    ///
    /// This call blocks until all requested bytes are available. Providers must
    /// coalesce underlying short reads and fail if the image ends prematurely.
    /// The contents of `data` are unspecified on error.
    ///
    /// This could return an error if the underlying provider encounters an error reading the
    /// image.
    #[allow(clippy::result_unit_err)]
    fn next_bytes(&mut self, data: &mut [u8]) -> Result<(), ()>;

    /// Return the number of image bytes which have been loaded by the given provider.
    fn bytes_loaded(&self) -> usize;
}

/// Policy for handling errors from an [`ImageProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorPolicy {
    /// On error, skip this provider and try the next one.
    Continue,
    /// Retry up to N times, then fall through to the next provider.
    Retry(NonZeroU8),
    /// Retry indefinitely.
    RetryForever,
}

/// An [`ImageProvider`] paired with its error-handling policy.
pub struct ImageProviderEntry<'a> {
    pub provider: &'a mut dyn ImageProvider,
    pub policy: ErrorPolicy,
    /// Boot source to report if this provider completes the recovery flow.
    pub boot_type: FirmwareBootType,
}

/// Manages a sequence of [`ImageProviderEntry`]s, tracking the active provider
/// and retry count.
pub struct ImageProviderManager<'a> {
    pub(crate) entries: &'a mut [ImageProviderEntry<'a>],
    current: usize,
    retries: u8,
}

impl<'a> ImageProviderManager<'a> {
    pub fn new(entries: &'a mut [ImageProviderEntry<'a>]) -> Self {
        Self {
            entries,
            current: 0,
            retries: 0,
        }
    }

    /// Returns the current provider, incrementing the retry counter.
    /// Uses the retry policy to determine whether to stay on the current
    /// provider or advance.
    ///
    /// - First call for a provider: returns it (retries = 0).
    /// - `Continue`: immediately advances to the next provider on next call.
    /// - `Retry(n)`: stays on current while retries < n, then advances.
    /// - `RetryForever`: stays on current indefinitely.
    ///
    /// Returns `None` if all providers are exhausted.
    fn provider(&mut self) -> Option<(FirmwareBootType, &mut (dyn ImageProvider + 'a))> {
        if self.retries == 0 {
            self.retries += 1;
        } else if let Some(policy) = self.entries.get(self.current).map(|c| c.policy) {
            match policy {
                ErrorPolicy::Continue => {
                    self.current += 1;
                    self.retries = 1;
                }
                ErrorPolicy::Retry(n) => {
                    if self.retries < n.get() {
                        self.retries += 1;
                    } else {
                        self.current += 1;
                        self.retries = 1;
                    }
                }
                ErrorPolicy::RetryForever => {
                    self.retries = self.retries.saturating_add(1);
                }
            }
        }

        // Explicit reborrow (`&mut *`) is required because the closure
        // boundary prevents the implicit reborrow the compiler would
        // insert at a normal coercion site (e.g. `return Some(c.provider)`).
        // The `+ 'a` on the return type is also necessary: without it the
        // default trait-object bound ties to the `&mut self` borrow, which
        // is shorter than `'a` and causes a lifetime mismatch.
        self.entries
            .get_mut(self.current)
            .map(|entry| (entry.boot_type, &mut *entry.provider))
    }
}

/// DEVICE_STATUS_0 value used when MCU ROM reports DOT blob recovery failure.
pub const DOT_RECOVERY_DEVICE_STATUS: u32 = 0x0094_000E;
/// DEVICE_RESET.RESET_CTRL value requesting fused-owner recovery on next boot.
pub const DEVICE_RESET_CTRL_PREVIOUS_DOT_FAILED: u32 = 0x10;
/// DEVICE_RESET.RESET_CTRL value requesting regular DOT verification on next boot.
pub const DEVICE_RESET_CTRL_PREVIOUS_DOT_SUCCEEDED: u32 = 0x11;

/// Reads I3C OCP recovery DEVICE_RESET.RESET_CTRL.
pub fn device_reset_ctrl(i3c_periph: StaticRef<i3c::regs::I3c>) -> u32 {
    i3c_periph
        .sec_fw_recovery_if_device_reset
        .read(DeviceReset::ResetCtrl)
}

/// Waits until BMC writes a DOT recovery result to DEVICE_RESET.RESET_CTRL.
pub fn wait_for_dot_recovery_reset_result(i3c_periph: StaticRef<i3c::regs::I3c>) -> u32 {
    loop {
        let reset_ctrl = device_reset_ctrl(i3c_periph);
        if reset_ctrl == DEVICE_RESET_CTRL_PREVIOUS_DOT_FAILED
            || reset_ctrl == DEVICE_RESET_CTRL_PREVIOUS_DOT_SUCCEEDED
        {
            return reset_ctrl;
        }
    }
}

/// Publishes the MCU ROM DOT recovery failure status through DEVICE_STATUS_0.
pub fn set_dot_recovery_device_status(i3c_periph: StaticRef<i3c::regs::I3c>) {
    i3c_periph
        .sec_fw_recovery_if_device_status_0
        .set(DOT_RECOVERY_DEVICE_STATUS);
}

statemachine! {
    derive_states: [Clone, Copy],
    transitions: {
        // syntax: CurrentState Event [guard] / action = NextState

        // start by reading ProtCap to see if the device supports recovery
        *ReadProtCap + ProtCap(ProtCap2) [check_device_status_support] = ReadDeviceStatus,

        // read the device status to see if it needs recovery
        ReadDeviceStatus + DeviceStatus(DeviceStatus0) [check_device_status_healthy] = Done,

        // if the device needs recovery, send the recovery control message
        ReadDeviceStatus + DeviceStatus(DeviceStatus0) [check_device_status_recovery]
             = WaitForRecoveryStatus,

        // send the requested recovery image
        WaitForRecoveryStatus + RecoveryStatus(RecoveryStatus) [check_recovery_status_awaiting]
             = TransferringImage,

        TransferringImage + TransferComplete  = WaitForRecoveryPending,

        // activate the recovery image after it has been processed
        WaitForRecoveryPending + DeviceStatus(DeviceStatus0) [check_device_status_recovery_pending]
             = Activate,

        // check if we need to send another recovery image (if awaiting image is set and running recovery)
        Activate + CheckFwActivation = CheckFwActivation,

        // Use device_status to detect when Caliptra has processed the activation
        // and is ready for the next image. This avoids acting on a stale
        // recovery_status that still shows AWAITING_IMAGE from the previous
        // request_image call.
        CheckFwActivation + DeviceStatus(DeviceStatus0) [check_device_status_recovery]
             = WaitForRecoveryStatus,

        CheckFwActivation + RecoveryStatus(RecoveryStatus) [check_recovery_status_booting_mcu_img]
             = Done,

    }
}

bitfield! {
    pub struct ProtCap2(u32);
    impl Debug;
    pub identification, set_identification: 16;
    pub forced_recovery, set_forced_recovery: 17;
    pub mgmt_reset, set_mgmt_reset: 18;
    pub device_reset, set_device_reset: 19;
    pub device_status, set_device_status: 20;
    pub recovery_memory_access, set_recovery_memory_access: 21;
    pub local_c_image_support, set_local_c_image_support: 22;
    pub push_c_image_support, set_push_c_image_support: 23;
    pub interface_isolation, set_interface_isolation: 24;
    pub hardware_status, set_hardware_status: 25;
    pub vendors_command, set_vendors_command: 26;
}

bitfield! {
    pub struct DeviceStatus0(u32);
    impl Debug;
    pub device_status, set_device_status: 7,0;
    pub protocol_error, set_protocol_error: 15,8;
    pub recovery_reason, set_recovery_reason: 31,16;

}

bitfield! {
    pub struct RecoveryCtrl0(u32);
    impl Debug;
    pub cms, set_cms: 7,0;
    pub rec_img_sel, set_rec_img_sel: 15,8;
    pub activate_rec_image, set_activate_rec_image: 23,16;

}

// Device status codes (Byte 0)
pub mod device_status_code {
    pub const DEVICE_HEALTHY: u8 = 0x1;
    pub const RECOVERY_MODE: u8 = 0x3;
    pub const RECOVERY_PENDING: u8 = 0x4;
}

// RECOVERY_STATUS register (32 bits)
bitfield! {
    #[derive(Clone, Copy)]
    pub struct RecoveryStatus(u32);
    impl Debug;

    // Bits 3:0 - Device recovery status
    pub dev_rec_status, set_dev_rec_status: 3, 0;
    // Bits 7:4 - Recovery image index
    pub rec_img_index, set_rec_img_index: 7, 4;
    // Bits 15:8 - Vendor specific status
    pub vendor_specific_status, set_vendor_specific_status: 15, 8;
    // Bits 31:16 - Reserved (not used, can be added if needed)
}

/// Device Recovery Status codes (Bits 3:0)
pub mod dev_rec_status_code {
    pub const AWAITING_IMAGE: u8 = 0x1;
    pub const BOOTING_IMAGE: u8 = 0x2;
    #[allow(dead_code)]
    pub const RECOVERY_SUCCESS: u8 = 0x3;
    // 0x4-0xB: Reserved
}

pub mod rec_img_index {
    pub const MCU_IMG_INDEX: u8 = 0x2;
}

/// State machine extended variables.
pub(crate) struct Context {
    image_size: usize,
}

impl Context {
    pub(crate) fn new() -> Context {
        Context { image_size: 0 }
    }
}

impl StateMachineContext for Context {
    /// Check that the the protcap supports device status
    fn check_device_status_support(&self, prot_cap: &ProtCap2) -> Result<bool, ()> {
        if prot_cap.device_status() {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Chjeck that the device status is healthy
    fn check_device_status_healthy(&self, status: &DeviceStatus0) -> Result<bool, ()> {
        if status.device_status() == device_status_code::DEVICE_HEALTHY as u32 {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Check that the device status is recovery mode
    fn check_device_status_recovery(&self, status: &DeviceStatus0) -> Result<bool, ()> {
        if status.device_status() == device_status_code::RECOVERY_MODE as u32 {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Check that the recovery status is awaiting a recovery image
    fn check_recovery_status_awaiting(&self, status: &RecoveryStatus) -> Result<bool, ()> {
        if status.dev_rec_status() == dev_rec_status_code::AWAITING_IMAGE as u32 {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Check that the device status is recovery pending
    fn check_device_status_recovery_pending(&self, status: &DeviceStatus0) -> Result<bool, ()> {
        if status.device_status() == device_status_code::RECOVERY_PENDING as u32 {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn check_recovery_status_booting_mcu_img(&self, status: &RecoveryStatus) -> Result<bool, ()> {
        if status.dev_rec_status() == dev_rec_status_code::BOOTING_IMAGE as u32
            && status.rec_img_index() == rec_img_index::MCU_IMG_INDEX as u32
        {
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Attempt to load an image using the [`ImageProviderManager`], retrying with
/// subsequent providers according to each entry's [`ErrorPolicy`].
///
/// Returns the successful provider's boot type, or `Err(())` if all providers are exhausted.
pub(crate) fn load_image_with_retry(
    i3c_periph: StaticRef<i3c::regs::I3c>,
    manager: &mut ImageProviderManager<'_>,
) -> Result<FirmwareBootType, ()> {
    while let Some((boot_type, provider)) = manager.provider() {
        match load_image_to_recovery(i3c_periph, provider) {
            Ok(()) => return Ok(boot_type),
            Err(()) => {
                caliptra_mcu_romtime::println!("[mcu-rom] Image provider failed, trying next");
                continue;
            }
        }
    }
    caliptra_mcu_romtime::println!("[mcu-rom] All image providers exhausted");
    Err(())
}

pub(crate) fn load_image_to_recovery(
    i3c_periph: StaticRef<i3c::regs::I3c>,
    image_provider: &mut dyn ImageProvider,
) -> Result<(), ()> {
    let context = Context::new();
    let mut state_machine = StateMachine::new(context);

    let mut next_print_checkpoint = 0;
    let mut start_cycle = None;
    // Bytes pushed into the recovery FIFO for the current image. Tracked here
    // rather than read from INDIRECT_FIFO_STATUS_1: that is a FIFO write
    // pointer which wraps at the FIFO depth on hardware.
    let mut bytes_written = 0;

    while *state_machine.state() != States::Done {
        match *state_machine.state() {
            States::ReadProtCap => {
                // Read the ProtCap2 register
                let prot_cap = i3c_periph.sec_fw_recovery_if_prot_cap_2.get();
                let _ = state_machine.process_event(Events::ProtCap(ProtCap2(prot_cap)));
            }

            States::ReadDeviceStatus => {
                // Read the Device Status register
                let device_status = i3c_periph.sec_fw_recovery_if_device_status_0.get();
                let _ =
                    state_machine.process_event(Events::DeviceStatus(DeviceStatus0(device_status)));
            }

            States::WaitForRecoveryStatus => {
                // Read the Recovery Status register
                let recovery_status =
                    RecoveryStatus(i3c_periph.sec_fw_recovery_if_recovery_status.get());
                let res = state_machine.process_event(Events::RecoveryStatus(recovery_status));
                if res.is_ok() {
                    next_print_checkpoint = 0;
                    bytes_written = 0;
                    let recovery_image_index = recovery_status.rec_img_index();
                    caliptra_mcu_romtime::println!(
                        "[mcu-rom] Starting recovery with image index {}",
                        recovery_image_index
                    );
                    // Clear REC_INTF_CFG.REC_PAYLOAD_DONE bit to indicate image is not available
                    i3c_periph
                        .soc_mgmt_if_rec_intf_cfg
                        .modify(RecIntfCfg::RecPayloadDone.val(0));
                    let image_size = image_provider.image_ready(recovery_image_index)?;
                    state_machine.context_mut().image_size = image_size;
                    i3c_periph
                        .sec_fw_recovery_if_indirect_fifo_ctrl_1
                        .set(image_size.div_ceil(4) as u32);
                }
            }

            States::TransferringImage => {
                if start_cycle.is_none() {
                    start_cycle = Some(caliptra_mcu_romtime::mcycle());
                }

                if bytes_written >= next_print_checkpoint {
                    caliptra_mcu_romtime::println!(
                        "[mcu-rom] Transferring image data at offset {} out of {}",
                        bytes_written,
                        state_machine.context().image_size
                    );
                    next_print_checkpoint = bytes_written + state_machine.context().image_size / 10;
                }

                if bytes_written >= state_machine.context().image_size {
                    // Set REC_INTF_CFG.REC_PAYLOAD_DONE bit to indicate transfer complete
                    i3c_periph
                        .soc_mgmt_if_rec_intf_cfg
                        .modify(RecIntfCfg::RecPayloadDone.val(1));

                    // If the transfer is complete, we can move to the next state
                    let _ = state_machine.process_event(Events::TransferComplete);
                    let end_cycle = caliptra_mcu_romtime::mcycle();
                    let cycles = ((end_cycle - start_cycle.unwrap_or_default()) as usize).max(1);
                    caliptra_mcu_romtime::println!(
                        "[mcu-rom] Image transfer complete after {} cycles (≈{} bytes per 1,000 cycles)",
                        cycles,
                        (state_machine.context().image_size / cycles) * 1000
                    );
                } else {
                    // wait for fifo empty before transferring up to 256 bytes
                    // this is necessary to work around some hardware quirks where
                    // being not full does not mean it is safe to write
                    if i3c_periph
                        .sec_fw_recovery_if_indirect_fifo_status_0
                        .is_set(IndirectFifoStatus0::Empty)
                    {
                        let remaining = state_machine.context().image_size - bytes_written;
                        bytes_written +=
                            transfer_recovery_chunk(image_provider, remaining, |word| {
                                i3c_periph.tti_tx_data_port.set(word);
                            })?;
                    }
                }
            }

            States::WaitForRecoveryPending => {
                let device_status = i3c_periph.sec_fw_recovery_if_device_status_0.get();
                let _ =
                    state_machine.process_event(Events::DeviceStatus(DeviceStatus0(device_status)));
            }

            States::Activate => {
                // Activate the recovery image
                i3c_periph.soc_mgmt_if_rec_intf_reg_w1_c_access.modify(
                    RecIntfRegW1cAccess::RecoveryCtrlActivateRecImg
                        .val(ACTIVATE_RECOVERY_IMAGE_CMD),
                );
                let _ = state_machine.process_event(Events::CheckFwActivation);
            }

            States::CheckFwActivation => {
                let device_status = i3c_periph.sec_fw_recovery_if_device_status_0.get();
                let result =
                    state_machine.process_event(Events::DeviceStatus(DeviceStatus0(device_status)));
                if result.is_err() {
                    let recovery_status =
                        RecoveryStatus(i3c_periph.sec_fw_recovery_if_recovery_status.get());
                    let _ = state_machine.process_event(Events::RecoveryStatus(recovery_status));
                }
            }
            _ => {}
        }
    }

    Ok(())
}

fn transfer_recovery_chunk(
    provider: &mut dyn ImageProvider,
    remaining: usize,
    mut write_dword: impl FnMut(u32),
) -> Result<usize, ()> {
    let mut buf = [0u32; 64];
    let data = buf.as_mut_bytes();
    let len = remaining.min(data.len());
    provider.next_bytes(&mut data[..len])?;
    for word in buf.iter().take(len.div_ceil(4)) {
        write_dword(*word);
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    struct ChunkedImageProvider {
        size: usize,
        available: usize,
        offset: usize,
    }

    impl ImageProvider for ChunkedImageProvider {
        fn image_ready(&mut self, _image_index: u32) -> Result<usize, ()> {
            self.offset = 0;
            Ok(self.size)
        }

        fn next_bytes(&mut self, data: &mut [u8]) -> Result<(), ()> {
            if data.len() > self.available - self.offset {
                return Err(());
            }
            for byte in data {
                *byte = (self.offset % 251 + 1) as u8;
                self.offset += 1;
            }
            Ok(())
        }

        fn bytes_loaded(&self) -> usize {
            self.offset
        }
    }

    #[test]
    fn recovery_chunks_preserve_bytes_and_pad_only_the_final_dword() {
        for size in [1, 3, 4, 252, 255, 256, 257, 260] {
            let mut provider = ChunkedImageProvider {
                size,
                available: size,
                offset: 0,
            };
            for image_index in 0..2 {
                assert_eq!(provider.image_ready(image_index), Ok(size));
                let mut wire = Vec::new();
                let mut transferred = 0;
                while transferred < size {
                    let count =
                        transfer_recovery_chunk(&mut provider, size - transferred, |word| {
                            wire.extend_from_slice(&word.to_le_bytes())
                        })
                        .unwrap();
                    assert_eq!(count, (size - transferred).min(256));
                    transferred += count;
                }
                assert_eq!(transferred, size);
                assert_eq!(provider.bytes_loaded(), size);
                assert_eq!(wire.len(), size.div_ceil(4) * 4);
                for (index, byte) in wire.iter().take(size).enumerate() {
                    assert_eq!(*byte, (index % 251 + 1) as u8);
                }
                assert!(wire[size..].iter().all(|byte| *byte == 0));
            }
        }
    }

    #[test]
    fn truncated_provider_falls_back_without_emitting_partial_data() {
        let mut truncated = ChunkedImageProvider {
            size: 4,
            available: 3,
            offset: 0,
        };
        let mut complete = ChunkedImageProvider {
            size: 4,
            available: 4,
            offset: 0,
        };
        let mut entries = [
            ImageProviderEntry {
                provider: &mut truncated,
                policy: ErrorPolicy::Continue,
                boot_type: FirmwareBootType::Flash,
            },
            ImageProviderEntry {
                provider: &mut complete,
                policy: ErrorPolicy::Continue,
                boot_type: FirmwareBootType::Network,
            },
        ];
        let mut manager = ImageProviderManager::new(&mut entries);
        let mut wire = Vec::new();
        let (_, provider) = manager.provider().unwrap();
        let size = provider.image_ready(0).unwrap();
        assert!(transfer_recovery_chunk(provider, size, |word| wire.push(word)).is_err());
        assert!(wire.is_empty());

        let (boot_type, provider) = manager.provider().unwrap();
        assert_eq!(boot_type, FirmwareBootType::Network);
        let size = provider.image_ready(0).unwrap();
        assert_eq!(
            transfer_recovery_chunk(provider, size, |word| wire.push(word)),
            Ok(4)
        );
        assert_eq!(wire, [u32::from_le_bytes([1, 2, 3, 4])]);
    }

    struct TestImageProvider;

    impl ImageProvider for TestImageProvider {
        fn image_ready(&mut self, _image_index: u32) -> Result<usize, ()> {
            Ok(0)
        }

        fn next_bytes(&mut self, _data: &mut [u8]) -> Result<(), ()> {
            Ok(())
        }

        fn bytes_loaded(&self) -> usize {
            0
        }
    }

    #[test]
    fn dot_recovery_reset_ctrl_values_match_protocol() {
        assert_eq!(DOT_RECOVERY_DEVICE_STATUS, 0x0094_000E);
        assert_eq!(DEVICE_RESET_CTRL_PREVIOUS_DOT_FAILED, 0x10);
        assert_eq!(DEVICE_RESET_CTRL_PREVIOUS_DOT_SUCCEEDED, 0x11);
    }

    #[test]
    fn provider_reports_source_after_fallback() {
        let mut flash_provider = TestImageProvider;
        let mut network_provider = TestImageProvider;
        let mut entries = [
            ImageProviderEntry {
                provider: &mut flash_provider,
                policy: ErrorPolicy::Continue,
                boot_type: FirmwareBootType::Flash,
            },
            ImageProviderEntry {
                provider: &mut network_provider,
                policy: ErrorPolicy::Continue,
                boot_type: FirmwareBootType::Network,
            },
        ];
        let mut manager = ImageProviderManager::new(&mut entries);

        assert_eq!(
            manager.provider().map(|(boot_type, _)| boot_type),
            Some(FirmwareBootType::Flash)
        );
        assert_eq!(
            manager.provider().map(|(boot_type, _)| boot_type),
            Some(FirmwareBootType::Network)
        );
        assert!(manager.provider().is_none());
    }
}
