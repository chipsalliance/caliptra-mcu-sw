// Licensed under the Apache-2.0 license

use caliptra_mcu_libsyscall_caliptra::DefaultSyscalls;
use caliptra_mcu_libtock_alarm::{Convert, Hz, Milliseconds};
use caliptra_mcu_libtock_platform::{self as platform};
use caliptra_mcu_libtock_platform::{DefaultConfig, ErrorCode, Syscalls};
use caliptra_mcu_libtockasync::TockSubscribe;
use core::pin::pin;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;

pub struct AsyncAlarm<S: Syscalls = DefaultSyscalls, C: platform::subscribe::Config = DefaultConfig>(
    S,
    C,
);

static ALARM_MUTEX: Mutex<CriticalSectionRawMutex, ()> = Mutex::new(());

impl<S: Syscalls, C: platform::subscribe::Config> AsyncAlarm<S, C> {
    /// Run a check against the console capsule to ensure it is present.
    #[inline(always)]
    #[allow(dead_code)]
    pub fn exists() -> Result<(), ErrorCode> {
        S::command(DRIVER_NUM, command::EXISTS, 0, 0).to_result()
    }

    pub fn get_frequency() -> Result<Hz, ErrorCode> {
        S::command(DRIVER_NUM, command::FREQUENCY, 0, 0)
            .to_result()
            .map(Hz)
    }

    #[allow(dead_code)]
    pub fn get_ticks() -> Result<u32, ErrorCode> {
        S::command(DRIVER_NUM, command::TIME, 0, 0).to_result()
    }

    pub fn get_milliseconds() -> Result<u64, ErrorCode> {
        let ticks = Self::get_ticks()? as u64;
        let freq = (Self::get_frequency()?).0 as u64;

        ticks.checked_div(freq / 1000).ok_or(ErrorCode::Invalid)
    }

    pub async fn sleep_for<T: Convert>(time: T) -> Result<(), ErrorCode> {
        let freq = Self::get_frequency()?;
        let ticks = time.to_ticks(freq).0;
        Self::sleep_ticks(ticks).await
    }

    pub async fn sleep_ticks(ticks: u32) -> Result<(), ErrorCode> {
        // bad things happen if multiple tasks try to use the alarm at once
        let guard = ALARM_MUTEX.lock().await;
        let sub = pin!(TockSubscribe::new());
        unsafe {
            sub.as_ref().subscribe::<S>(DRIVER_NUM, 0);
        }
        S::command(DRIVER_NUM, command::SET_RELATIVE, ticks, 0)
            .to_result()
            .map(|_when: u32| ())?;
        let result = sub.await.map(|_| ());
        drop(guard);
        result
    }

    pub async fn sleep(time: Milliseconds) {
        // sleep_ticks handles mutex acquisition internally
        let _ = AsyncAlarm::<DefaultSyscalls>::sleep_for(time).await;
    }
}

// -----------------------------------------------------------------------------
// Driver number and command IDs
// -----------------------------------------------------------------------------

const DRIVER_NUM: u32 = 0;

// Command IDs
#[allow(unused)]
mod command {
    pub const EXISTS: u32 = 0;
    pub const FREQUENCY: u32 = 1;
    pub const TIME: u32 = 2;
    pub const STOP: u32 = 3;

    pub const SET_RELATIVE: u32 = 5;
    pub const SET_ABSOLUTE: u32 = 6;
}

#[allow(unused)]
mod subscribe {
    pub const CALLBACK: u32 = 0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_mcu_libtock_unittest::{command_return, fake, ExpectedSyscall};

    #[test]
    fn milliseconds_rejects_unusable_frequency_and_preserves_rounding() {
        for (frequency, expected) in [
            (0, Err(ErrorCode::Invalid)),
            (999, Err(ErrorCode::Invalid)),
            (1000, Ok(12345)),
            (1001, Ok(12345)),
            (2000, Ok(6172)),
            (1_000_000, Ok(12)),
        ] {
            let kernel = fake::Kernel::new();
            let alarm = fake::Alarm::new(frequency);
            kernel.add_driver(&alarm);
            kernel.add_expected_syscall(ExpectedSyscall::Command {
                driver_id: DRIVER_NUM,
                command_id: command::TIME,
                argument0: 0,
                argument1: 0,
                override_return: Some(command_return::success_u32(12345)),
            });

            assert_eq!(AsyncAlarm::<fake::Syscalls>::get_milliseconds(), expected);
        }
    }

    #[test]
    fn milliseconds_preserves_syscall_errors() {
        let kernel = fake::Kernel::new();
        let alarm = fake::Alarm::new(1_000_000);
        kernel.add_driver(&alarm);

        assert_eq!(
            AsyncAlarm::<fake::Syscalls>::get_milliseconds(),
            Err(ErrorCode::NoSupport)
        );

        kernel.add_expected_syscall(ExpectedSyscall::Command {
            driver_id: DRIVER_NUM,
            command_id: command::TIME,
            argument0: 0,
            argument1: 0,
            override_return: Some(command_return::success_u32(12345)),
        });
        kernel.add_expected_syscall(ExpectedSyscall::Command {
            driver_id: DRIVER_NUM,
            command_id: command::FREQUENCY,
            argument0: 0,
            argument1: 0,
            override_return: Some(command_return::failure(ErrorCode::Busy)),
        });
        assert_eq!(
            AsyncAlarm::<fake::Syscalls>::get_milliseconds(),
            Err(ErrorCode::Busy)
        );
    }

    #[test]
    fn sleep_ticks_returns_set_relative_error() {
        let kernel = fake::Kernel::new();
        let alarm = fake::Alarm::new(1_000_000);
        kernel.add_driver(&alarm);
        kernel.add_expected_syscall(ExpectedSyscall::Subscribe {
            driver_num: DRIVER_NUM,
            subscribe_num: subscribe::CALLBACK,
            skip_with_error: None,
        });
        kernel.add_expected_syscall(ExpectedSyscall::Command {
            driver_id: DRIVER_NUM,
            command_id: command::SET_RELATIVE,
            argument0: 5,
            argument1: 0,
            override_return: Some(command_return::failure(ErrorCode::Busy)),
        });

        // SET_RELATIVE fails, so sleep_ticks returns before the upcall; that used to panic.
        assert_eq!(
            futures::executor::block_on(AsyncAlarm::<fake::Syscalls>::sleep_ticks(5)),
            Err(ErrorCode::Busy)
        );
    }
}
