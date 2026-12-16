// Licensed under the Apache-2.0 license

#[cfg(feature = "test-defmt-logging-panic")]
const BEFORE_PANIC: &[u8] = b"append before panic";

#[cfg(feature = "test-defmt-logging-panic")]
fn complete<T>(
    future: impl core::future::Future<Output = Result<T, caliptra_mcu_libtock_platform::ErrorCode>>,
) -> Result<T, caliptra_mcu_libtock_platform::ErrorCode> {
    use caliptra_mcu_libtock_platform::Syscalls;
    let mut future = core::pin::pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    loop {
        if let core::task::Poll::Ready(result) = future.as_mut().poll(&mut context) {
            return result;
        }
        caliptra_mcu_libsyscall_caliptra::DefaultSyscalls::yield_wait();
    }
}

#[cfg(feature = "test-defmt-logging-panic")]
pub(crate) fn trigger_panic_with_suspended_append() -> ! {
    use caliptra_mcu_libsyscall_caliptra::logging::LoggingSyscall;
    use caliptra_mcu_libtock_platform::ErrorCode;
    use core::future::Future;

    let log: LoggingSyscall = LoggingSyscall::default();
    complete(log.clear()).expect("clear before panic regression");
    let mut pending = core::pin::pin!(log.append_entry(BEFORE_PANIC));
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(pending.as_mut().poll(&mut context).is_pending());
    assert_eq!(log.append_entry_sync(b"normal"), Err(ErrorCode::Busy));
    panic!("panic logging regression");
}

#[cfg(feature = "test-defmt-logging-panic")]
pub(crate) fn report_panic_frames() {
    use caliptra_mcu_libsyscall_caliptra::{logging::LoggingSyscall, DefaultSyscalls};
    use caliptra_mcu_libtock_console::Console;
    use core::fmt::Write;

    let log: LoggingSyscall = LoggingSyscall::default();
    let mut writer = Console::<DefaultSyscalls>::writer();
    if let Err(error) = complete(log.seek_beginning()) {
        let _ = writeln!(writer, "[panic-log] seek failed: {:?}", error);
        return;
    }
    let mut frame = [0u8; 256];
    match complete(log.read_entry(&mut frame)) {
        Ok(length) if &frame[..length] == BEFORE_PANIC => {}
        result => {
            let _ = writeln!(writer, "[panic-log] previous append missing: {:?}", result);
            return;
        }
    }
    for _ in 0..16 {
        match complete(log.read_entry(&mut frame)) {
            Ok(length) => {
                let _ = write!(writer, "[panic-log] frame=");
                for byte in &frame[..length] {
                    let _ = write!(writer, "{:02x}", byte);
                }
                let _ = writeln!(writer);
            }
            Err(caliptra_mcu_libtock_platform::ErrorCode::Fail) => {
                let _ = writeln!(writer, "[panic-log] done");
                return;
            }
            Err(error) => {
                let _ = writeln!(writer, "[panic-log] read failed: {:?}", error);
                return;
            }
        }
    }
    let _ = writeln!(writer, "[panic-log] too many frames");
}

#[cfg(any(
    feature = "test-defmt-logging-mailbox",
    feature = "test-defmt-logging-release",
    feature = "test-defmt-logging-vdm"
))]
pub(crate) fn emit_test_frames() {
    #[cfg(target_arch = "riscv32")]
    {
        defmt::info!("defmt userspace logging round-trip {=u32}", 0x00C0_FFEE_u32);
        defmt::warn!("defmt second frame value={=u16}", 0xBEEF_u16);
        defmt::error!("defmt third frame label={=str}", "caliptra");
        defmt::trace!("defmt trace frame byte={=u8}", 0x2A_u8);
        defmt::debug!("defmt debug frame flag={=bool}", true);
        defmt::info!("defmt signed frame delta={=i32}", -12345_i32);
        defmt::info!("defmt small signed frame s={=i8}", -7_i8);
        defmt::info!("defmt hex frame addr={=u32:08x}", 0xDEAD_BEEF_u32);
        defmt::info!("defmt char frame c={=char}", 'C');
        defmt::info!("defmt multi frame a={=u8} b={=u16}", 1_u8, 513_u16);
        defmt::info!(
            "defmt slice frame data={=[u8]}",
            &[0xDE_u8, 0xAD, 0xBE, 0xEF][..]
        );

        // Oversized: encoded form exceeds STAGE_LEN (256 B); the logger must
        // drop it whole without desyncing the frames after it.
        const OVERSIZED: [u8; 320] = [0xA5; 320];
        defmt::info!("defmt oversized frame data={=[u8]}", &OVERSIZED[..]);

        // Last, so the decoded count proves the oversized frame was dropped once.
        defmt::info!(
            "defmt dropped count={=usize}",
            caliptra_mcu_userlog::dropped()
        );
    }
}
