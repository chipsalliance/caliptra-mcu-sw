// Licensed under the Apache-2.0 license

extern crate std;
use super::*;
use caliptra_mcu_libtock_platform::{CommandReturn, RawSyscalls};
use caliptra_mcu_libtock_unittest::{
    command_return, fake, DriverInfo, DriverShareRef, RoAllowBuffer, RwAllowBuffer,
};
use core::cell::RefCell;
use core::future::Future;
use std::rc::Rc;
use std::sync::Mutex;
use std::vec::Vec;

const TEST_DRIVER: u32 = driver_num::LOGGING_FLASH + 1;
static TEST_LOCK: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct Driver {
    driver_num: u32,
    allowed: RefCell<RoAllowBuffer>,
    output: RefCell<RwAllowBuffer>,
    share: DriverShareRef,
    records: RefCell<Vec<Vec<u8>>>,
    error: Cell<Option<ErrorCode>>,
    completion_error: Cell<Option<ErrorCode>>,
    hold_append: Cell<bool>,
    pending_append: RefCell<Option<(Vec<u8>, u32)>>,
    append_commands: Cell<usize>,
    allow_error: Cell<Option<ErrorCode>>,
}

impl Driver {
    fn new(driver_num: u32) -> Self {
        Self {
            driver_num,
            ..Self::default()
        }
    }

    fn complete_append(&self) {
        let (bytes, error) = self.pending_append.borrow_mut().take().unwrap();
        let length = bytes.len() as u32;
        if error == 0 {
            self.records.borrow_mut().push(bytes);
        }
        self.share
            .schedule_upcall(subscribe::APPEND_DONE, (length, 0, error))
            .unwrap();
    }
}

impl fake::SyscallDriver for Driver {
    fn info(&self) -> DriverInfo {
        DriverInfo::new(self.driver_num).upcall_count(5)
    }

    fn register(&self, share: DriverShareRef) {
        self.share.replace(share);
    }

    fn allow_readonly(
        &self,
        number: u32,
        buffer: RoAllowBuffer,
    ) -> Result<RoAllowBuffer, (RoAllowBuffer, ErrorCode)> {
        assert_eq!(number, ro_allow::APPEND);
        if !buffer.is_empty() {
            if let Some(error) = self.allow_error.take() {
                return Err((buffer, error));
            }
        }
        Ok(self.allowed.replace(buffer))
    }

    fn allow_readwrite(
        &self,
        number: u32,
        buffer: RwAllowBuffer,
    ) -> Result<RwAllowBuffer, (RwAllowBuffer, ErrorCode)> {
        assert_eq!(number, rw_allow::READ);
        Ok(self.output.replace(buffer))
    }

    fn command(&self, number: u32, arg1: u32, _arg2: u32) -> CommandReturn {
        if let Some(error) = self.error.take() {
            return command_return::failure(error);
        }
        match number {
            logging_cmd::APPEND => {
                self.append_commands.set(self.append_commands.get() + 1);
                if self.pending_append.borrow().is_some() {
                    return command_return::failure(ErrorCode::Reserve);
                }
                let error = self.completion_error.take().map_or(0, |error| error as u32);
                if self.hold_append.replace(false) {
                    self.pending_append.replace(Some((
                        self.allowed.borrow()[..arg1 as usize].to_vec(),
                        error,
                    )));
                    return command_return::success();
                }
                if error == 0 {
                    self.records
                        .borrow_mut()
                        .push(self.allowed.borrow()[..arg1 as usize].to_vec());
                }
                self.share
                    .schedule_upcall(subscribe::APPEND_DONE, (arg1, 0, error))
                    .unwrap();
                command_return::success()
            }
            logging_cmd::READ => {
                let error = self.completion_error.take().map_or(0, |error| error as u32);
                let length = if error == 0 {
                    self.output.borrow_mut()[..4].copy_from_slice(b"data");
                    4
                } else {
                    0
                };
                self.share
                    .schedule_upcall(subscribe::READ_DONE, (length, error, 0))
                    .unwrap();
                command_return::success()
            }
            logging_cmd::SYNC | logging_cmd::ERASE | logging_cmd::SEEK => {
                let upcall = match number {
                    logging_cmd::SYNC => subscribe::SYNC_DONE,
                    logging_cmd::ERASE => subscribe::ERASE_DONE,
                    _ => subscribe::SEEK_DONE,
                };
                self.share.schedule_upcall(upcall, (0, 0, 0)).unwrap();
                command_return::success()
            }
            _ => command_return::failure(ErrorCode::NoSupport),
        }
    }
}

fn run_ready<F: core::future::Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    for _ in 0..4 {
        if let core::task::Poll::Ready(result) = future.as_mut().poll(&mut context) {
            return result;
        }
        let _ = fake::Syscalls::yield_no_wait();
    }
    panic!("logging future did not complete");
}

fn assert_unsubscribed(driver: &Driver, upcall: u32) {
    assert!(!fake::Kernel::is_upcall_pending());
    driver.share.schedule_upcall(upcall, (0, 0, 0)).unwrap();
    assert!(
        !fake::Kernel::is_upcall_pending(),
        "subscription still registered"
    );
}

#[test]
fn synchronous_append_registers_and_cleans_up_selected_driver() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    log.append_entry_sync(b"first").unwrap();
    assert!(driver.allowed.borrow().is_empty());
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
    driver.error.set(Some(ErrorCode::Busy));
    assert_eq!(log.append_entry_sync(b"rejected"), Err(ErrorCode::Busy));
    assert!(driver.allowed.borrow().is_empty());
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
    log.append_entry_sync(b"second").unwrap();
    assert_eq!(
        *driver.records.borrow(),
        [b"first".to_vec(), b"second".to_vec()]
    );
}

#[test]
fn asynchronous_append_releases_allow_and_subscription_on_all_completion_paths() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    for (immediate, completion, expected) in [
        (Some(ErrorCode::Busy), None, Err(ErrorCode::Busy)),
        (None, Some(ErrorCode::Fail), Err(ErrorCode::Fail)),
        (None, None, Ok(())),
    ] {
        driver.error.set(immediate);
        driver.completion_error.set(completion);
        assert_eq!(run_ready(log.append_entry(b"record")), expected);
        assert!(driver.allowed.borrow().is_empty());
        assert_unsubscribed(&driver, subscribe::APPEND_DONE);
    }
    assert_eq!(*driver.records.borrow(), [b"record".to_vec()]);
}

#[test]
fn asynchronous_read_releases_allow_and_subscription_on_all_completion_paths() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    let mut output = [0; 8];
    for (immediate, completion, expected) in [
        (Some(ErrorCode::Busy), None, Err(ErrorCode::Busy)),
        (None, Some(ErrorCode::Fail), Err(ErrorCode::Fail)),
        (None, None, Ok(4)),
    ] {
        driver.error.set(immediate);
        driver.completion_error.set(completion);
        assert_eq!(run_ready(log.read_entry(&mut output)), expected);
        assert!(driver.output.borrow().is_empty());
        assert_unsubscribed(&driver, subscribe::READ_DONE);
    }
    assert_eq!(&output[..4], b"data");
}

#[test]
fn asynchronous_control_rejections_return_errors_and_allow_later_commands() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    driver.error.set(Some(ErrorCode::NoSupport));
    assert_eq!(run_ready(log.sync()), Err(ErrorCode::NoSupport));
    for error in [ErrorCode::Busy, ErrorCode::Fail] {
        driver.error.set(Some(error));
        assert_eq!(run_ready(log.clear()), Err(error));
        driver.error.set(Some(error));
        assert_eq!(run_ready(log.seek_beginning()), Err(error));
    }
    assert_eq!(run_ready(log.sync()), Ok(()));
    assert_eq!(run_ready(log.clear()), Ok(()));
    assert_eq!(run_ready(log.seek_beginning()), Ok(()));
    log.append_entry_sync(b"still-usable").unwrap();
}

#[test]
fn default_routes_appends_to_configured_driver_and_explicit_selection_is_independent() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let selected = Rc::new(Driver::new(caliptra_mcu_config::DEFAULT_LOGGING_DRIVER_NUM));
    let explicit = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&selected);
    kernel.add_driver(&explicit);

    let log = LoggingSyscall::<fake::Syscalls>::default();
    log.append_entry_sync(b"default sync").unwrap();
    run_ready(log.append_entry(b"default async")).unwrap();
    LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER)
        .append_entry_sync(b"explicit partition")
        .unwrap();

    assert_eq!(
        *selected.records.borrow(),
        [b"default sync".to_vec(), b"default async".to_vec()]
    );
    assert_eq!(*explicit.records.borrow(), [b"explicit partition".to_vec()]);
    assert!(selected.allowed.borrow().is_empty());
    assert_unsubscribed(&selected, subscribe::APPEND_DONE);
}

#[test]
fn unavailable_default_returns_error_without_using_another_partition() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let other_num = if caliptra_mcu_config::DEFAULT_LOGGING_DRIVER_NUM
        == caliptra_mcu_config::LOGGING_FLASH_DRIVER_NUM
    {
        caliptra_mcu_config::LOGGING_RAM_DRIVER_NUM
    } else {
        caliptra_mcu_config::LOGGING_FLASH_DRIVER_NUM
    };
    let other = Rc::new(Driver::new(other_num));
    kernel.add_driver(&other);
    let log = LoggingSyscall::<fake::Syscalls>::default();
    assert_eq!(log.append_entry_sync(b"missing"), Err(ErrorCode::NoDevice));
    assert_eq!(
        run_ready(log.append_entry(b"missing")),
        Err(ErrorCode::NoDevice)
    );
    assert!(other.records.borrow().is_empty());
    LoggingSyscall::<fake::Syscalls>::new(other_num)
        .append_entry_sync(b"explicit")
        .unwrap();
    assert_eq!(*other.records.borrow(), [b"explicit".to_vec()]);
}

#[test]
fn clear_owns_its_slot_until_cleanup_even_after_the_upcall() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let first = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    let second = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    let mut pending = core::pin::pin!(first.clear());
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());

    assert!(pending.as_mut().poll(&mut context).is_pending());
    assert_eq!(run_ready(second.clear()), Err(ErrorCode::Busy));
    assert!(fake::Kernel::is_upcall_pending());
    let _ = fake::Syscalls::yield_no_wait();
    assert!(!fake::Kernel::is_upcall_pending());

    // A's callback ran, but A has not resumed to clean up its registration.
    assert_eq!(run_ready(second.clear()), Err(ErrorCode::Busy));
    assert_eq!(
        pending.as_mut().poll(&mut context),
        core::task::Poll::Ready(Ok(()))
    );
    assert_eq!(run_ready(second.clear()), Ok(()));
    assert_unsubscribed(&driver, subscribe::ERASE_DONE);
}

#[test]
fn terminal_append_can_flush_after_an_async_owner_stops_running() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    let mut pending = core::pin::pin!(log.append_entry(b"before panic"));
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());

    assert!(pending.as_mut().poll(&mut context).is_pending());
    let _ = fake::Syscalls::yield_no_wait();
    assert!(!fake::Kernel::is_upcall_pending());
    assert_eq!(log.append_entry_sync(b"normal"), Err(ErrorCode::Busy));

    // The suspended future is never polled again; dropping it only tears down the test.
    unsafe {
        log.append_entry_sync_on_exit(b"panic").unwrap();
        log.append_entry_sync_on_exit(b"remaining frame").unwrap();
    }
    assert_eq!(
        *driver.records.borrow(),
        [
            b"before panic".to_vec(),
            b"panic".to_vec(),
            b"remaining frame".to_vec()
        ]
    );
    assert!(driver.allowed.borrow().is_empty());
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
}

extern "C" fn finish_held_append(_a: u32, _b: u32, _c: u32, data: *const Driver) {
    // The test keeps the driver alive until this callback is unregistered.
    let driver = unsafe { &*data };
    assert_eq!(driver.append_commands.get(), 1);
    assert_eq!(&**driver.allowed.borrow(), b"before panic");
    driver.complete_append();
}

#[test]
fn terminal_append_waits_for_the_original_in_flight_callback() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    driver.hold_append.set(true);
    driver.completion_error.set(Some(ErrorCode::Fail));
    // Keep an incomplete future alive even if a regression fails the assertion.
    let mut pending =
        core::mem::ManuallyDrop::new(std::boxed::Box::pin(log.append_entry(b"before panic")));
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(pending.as_mut().poll(&mut context).is_pending());
    assert!(!fake::Kernel::is_upcall_pending());
    unsafe {
        fake::Syscalls::syscall4::<{ caliptra_mcu_libtock_platform::syscall_class::SUBSCRIBE }>([
            TEST_DRIVER.into(),
            subscribe::SEEK_DONE.into(),
            (finish_held_append as *const ()).into(),
            Rc::as_ptr(&driver).into(),
        ]);
    }
    driver
        .share
        .schedule_upcall(subscribe::SEEK_DONE, (0, 0, 0))
        .unwrap();
    assert_eq!(unsafe { log.append_entry_sync_on_exit(b"panic") }, Ok(()));
    assert_eq!(driver.append_commands.get(), 2);
    assert_eq!(*driver.records.borrow(), [b"panic".to_vec()]);
    assert_eq!(log.append_entry_sync(b"normal"), Err(ErrorCode::Busy));
    assert!(driver.allowed.borrow().is_empty());
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
    fake::Syscalls::unsubscribe(TEST_DRIVER, subscribe::SEEK_DONE);
    // The original callback ran, but its future was never polled again.
    unsafe { core::mem::ManuallyDrop::drop(&mut pending) };
}

#[test]
fn terminal_append_does_not_consume_a_queued_previous_error() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    driver.completion_error.set(Some(ErrorCode::Fail));
    let mut pending =
        core::mem::ManuallyDrop::new(std::boxed::Box::pin(log.append_entry(b"before panic")));
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(pending.as_mut().poll(&mut context).is_pending());
    assert!(fake::Kernel::is_upcall_pending());
    assert_eq!(unsafe { log.append_entry_sync_on_exit(b"panic") }, Ok(()));
    assert_eq!(*driver.records.borrow(), [b"panic".to_vec()]);
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
    unsafe { core::mem::ManuallyDrop::drop(&mut pending) };
}

#[test]
fn terminal_wait_limit_leaves_the_original_registration_intact() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    driver.hold_append.set(true);
    let mut pending = core::pin::pin!(log.append_entry(b"before panic"));
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(pending.as_mut().poll(&mut context).is_pending());
    for _ in 0..MAX_APPEND_SYNC_YIELDS {
        kernel.add_expected_syscall(caliptra_mcu_libtock_unittest::ExpectedSyscall::YieldWait {
            skip_upcall: true,
        });
    }
    assert_eq!(
        unsafe { log.append_entry_sync_on_exit(b"panic") },
        Err(ErrorCode::Busy)
    );
    assert_eq!(driver.append_commands.get(), 1);
    assert_eq!(&**driver.allowed.borrow(), b"before panic");
    driver.complete_append();
    fake::Syscalls::yield_wait();
    assert_eq!(unsafe { log.append_entry_sync_on_exit(b"panic") }, Ok(()));
    assert_eq!(
        *driver.records.borrow(),
        [b"before panic".to_vec(), b"panic".to_vec()]
    );
}

#[test]
fn terminal_append_timeout_rejects_reuse_and_discards_late_callbacks() {
    use caliptra_mcu_libtock_unittest::ExpectedSyscall;
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    driver.hold_append.set(true);
    kernel.add_expected_syscall(ExpectedSyscall::AllowRo {
        driver_num: TEST_DRIVER,
        buffer_num: ro_allow::APPEND,
        return_error: None,
    });
    kernel.add_expected_syscall(ExpectedSyscall::Subscribe {
        driver_num: TEST_DRIVER,
        subscribe_num: subscribe::APPEND_DONE,
        skip_with_error: None,
    });
    kernel.add_expected_syscall(ExpectedSyscall::Command {
        driver_id: TEST_DRIVER,
        command_id: logging_cmd::APPEND,
        argument0: 5,
        argument1: 0,
        override_return: None,
    });
    for _ in 0..MAX_APPEND_SYNC_YIELDS {
        kernel.add_expected_syscall(ExpectedSyscall::YieldWait { skip_upcall: true });
    }
    assert_eq!(
        unsafe { log.append_entry_sync_on_exit(b"panic") },
        Err(ErrorCode::Busy)
    );
    assert!(driver.allowed.borrow().is_empty());
    driver.complete_append();
    assert!(!fake::Kernel::is_upcall_pending());
    assert_eq!(
        unsafe { log.append_entry_sync_on_exit(b"later") },
        Err(ErrorCode::Busy)
    );
    assert_eq!(log.append_entry_sync(b"normal"), Err(ErrorCode::Busy));
    assert_eq!(driver.append_commands.get(), 1);
    LOGGING_SLOTS.lock(|slots| {
        slots
            .borrow_mut()
            .retain(|slot| slot.key != (TEST_DRIVER, subscribe::APPEND_DONE));
    });
}

#[test]
fn asynchronous_append_does_not_submit_after_registration_failure() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    driver.allow_error.set(Some(ErrorCode::NoMem));
    assert_eq!(
        run_ready(log.append_entry(b"rejected")),
        Err(ErrorCode::NoMem)
    );
    assert_eq!(driver.append_commands.get(), 0);
    assert!(driver.allowed.borrow().is_empty());
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
    assert_eq!(unsafe { log.append_entry_sync_on_exit(b"panic") }, Ok(()));
}

#[test]
fn completion_hook_can_drop_its_future_before_waking() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    std::thread_local! {
        static OWNER: RefCell<Option<core::pin::Pin<std::boxed::Box<TockSubscribe>>>> =
            const { RefCell::new(None) };
    }
    fn drop_owner(driver: u32) {
        fake::Syscalls::unsubscribe(driver, subscribe::APPEND_DONE);
        OWNER.with(|owner| drop(owner.borrow_mut().take()));
    }
    struct WakeFlag(AtomicBool);
    impl std::task::Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            OWNER.with(|owner| assert!(owner.borrow().is_none()));
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
    let waker = core::task::Waker::from(flag.clone());
    let mut context = core::task::Context::from_waker(&waker);
    let mut future = std::boxed::Box::pin(TockSubscribe::new());
    unsafe {
        future
            .as_ref()
            .subscribe::<fake::Syscalls>(TEST_DRIVER, subscribe::APPEND_DONE);
    }
    future.set_completion_hook(TEST_DRIVER, drop_owner);
    assert!(future.as_mut().poll(&mut context).is_pending());
    OWNER.with(|owner| owner.replace(Some(future)));
    driver
        .share
        .schedule_upcall(subscribe::APPEND_DONE, (0, 0, 0))
        .unwrap();
    fake::Syscalls::yield_wait();
    assert!(flag.0.load(Ordering::SeqCst));
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
}

#[test]
fn terminal_append_preserves_driver_errors_and_cleans_up() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    kernel.add_driver(&driver);
    let log = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    let mut pending = core::pin::pin!(log.append_entry(b"before panic"));
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(pending.as_mut().poll(&mut context).is_pending());
    let _ = fake::Syscalls::yield_no_wait();

    for (immediate, completion, expected) in [
        (Some(ErrorCode::Reserve), None, ErrorCode::Reserve),
        (None, Some(ErrorCode::Fail), ErrorCode::Fail),
    ] {
        driver.error.set(immediate);
        driver.completion_error.set(completion);
        // No suspended operation resumes during this terminal sequence.
        assert_eq!(
            unsafe { log.append_entry_sync_on_exit(b"failed frame") },
            Err(expected)
        );
        assert!(driver.allowed.borrow().is_empty());
        assert_unsubscribed(&driver, subscribe::APPEND_DONE);
    }
    // No suspended operation resumes during this terminal sequence.
    unsafe { log.append_entry_sync_on_exit(b"remaining frame") }.unwrap();
    assert_eq!(
        *driver.records.borrow(),
        [b"before panic".to_vec(), b"remaining frame".to_vec()]
    );
    assert!(driver.allowed.borrow().is_empty());
    assert_unsubscribed(&driver, subscribe::APPEND_DONE);
}

#[test]
fn append_ownership_covers_async_and_sync_callers_but_not_other_drivers() {
    let _lock = TEST_LOCK.lock().unwrap();
    let kernel = fake::Kernel::new();
    let driver = Rc::new(Driver::new(TEST_DRIVER));
    let other = Rc::new(Driver::new(TEST_DRIVER + 1));
    kernel.add_driver(&driver);
    kernel.add_driver(&other);
    let first = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    let second = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER);
    let independent = LoggingSyscall::<fake::Syscalls>::new(TEST_DRIVER + 1);
    let mut pending = core::pin::pin!(first.append_entry(b"owner"));
    let mut context = core::task::Context::from_waker(core::task::Waker::noop());

    assert!(pending.as_mut().poll(&mut context).is_pending());
    assert_eq!(second.append_entry_sync(b"sync"), Err(ErrorCode::Busy));
    assert_eq!(
        run_ready(second.append_entry(b"async")),
        Err(ErrorCode::Busy)
    );
    assert_eq!(&driver.allowed.borrow()[..], b"owner");
    run_ready(independent.append_entry(b"independent")).unwrap();
    // Completing a different driver also delivered the first driver's upcall.
    assert_eq!(
        second.append_entry_sync(b"still busy"),
        Err(ErrorCode::Busy)
    );
    assert_eq!(
        pending.as_mut().poll(&mut context),
        core::task::Poll::Ready(Ok(()))
    );
    second.append_entry_sync(b"after cleanup").unwrap();
    assert_eq!(
        *driver.records.borrow(),
        [b"owner".to_vec(), b"after cleanup".to_vec()]
    );
    assert_eq!(*other.records.borrow(), [b"independent".to_vec()]);
}
