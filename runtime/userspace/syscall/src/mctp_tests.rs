// Licensed under the Apache-2.0 license

extern crate std;
use super::*;
use caliptra_mcu_libtock_platform::{CommandReturn, ErrorCode, YieldNoWaitReturn};
use caliptra_mcu_libtock_unittest::{
    command_return, fake, DriverInfo, DriverShareRef, RoAllowBuffer, SyscallLogEntry,
};
use core::cell::{Cell, RefCell};
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::boxed::Box;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::vec::Vec;

// The send locks are shared by every test in this binary.
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const REQUEST: [u8; 6] = [0x01, 0x80, 0x05, 0x15, 0xaa, 0xaa];
const RESPONSE: [u8; 6] = [0x01, 0x07, 0x05, 0x1b, 0x00, 0x55];
const RESPONSE_INFO: MessageInfo = MessageInfo { eid: 8, tag: 2 };

struct InFlight {
    ptr: usize,
    len: usize,
    eid: u32,
    tag: u32,
}

/// Models the capsule's tx side: one pending send per process, read from allow 0.
struct FakeMctp {
    driver_num: u32,
    share: DriverShareRef,
    tx: RefCell<RoAllowBuffer>,
    pending: RefCell<Option<InFlight>>,
    next_tag: Cell<u32>,
    allows_in_flight: Cell<usize>,
    sent: RefCell<Vec<Vec<u8>>>,
}

impl FakeMctp {
    fn new(driver_num: u32) -> Rc<Self> {
        Rc::new(Self {
            driver_num,
            share: Default::default(),
            tx: Default::default(),
            pending: RefCell::new(None),
            next_tag: Cell::new(0),
            allows_in_flight: Cell::new(0),
            sent: RefCell::new(Vec::new()),
        })
    }

    /// The transport sent the message: read it from the allow, as `read_tx` does, and upcall.
    fn finish(&self, result: Result<(), ErrorCode>) {
        let send = self.pending.take().expect("no send in flight");
        let tx = self.tx.borrow();
        let status = if tx.as_ptr() as usize != send.ptr || tx.len() != send.len {
            ErrorCode::Fail as u32
        } else {
            self.sent.borrow_mut().push(tx.to_vec());
            result.map_or_else(|e| e as u32, |()| 0)
        };
        self.share
            .schedule_upcall(subscribe::MESSAGE_TRANSMITTED, (status, send.eid, send.tag))
            .unwrap();
    }
}

impl fake::SyscallDriver for FakeMctp {
    fn info(&self) -> DriverInfo {
        DriverInfo::new(self.driver_num).upcall_count(3)
    }

    fn register(&self, share: DriverShareRef) {
        self.share.replace(share);
    }

    fn allow_readonly(
        &self,
        number: u32,
        buffer: RoAllowBuffer,
    ) -> Result<RoAllowBuffer, (RoAllowBuffer, ErrorCode)> {
        assert_eq!(number, allow_ro::MESSAGE_WRITE);
        if self.pending.borrow().is_some() && !buffer.is_empty() {
            self.allows_in_flight.set(self.allows_in_flight.get() + 1);
        }
        Ok(self.tx.replace(buffer))
    }

    fn command(&self, number: u32, eid: u32, tag: u32) -> CommandReturn {
        match number {
            command::GET_MAX_MESSAGE_SIZE => command_return::success_u32(1024),
            command::SEND_REQUEST | command::SEND_RESPONSE => {
                if self.pending.borrow().is_some() {
                    return command_return::failure(ErrorCode::Busy);
                }
                let tag = if number == command::SEND_REQUEST {
                    self.next_tag.replace((self.next_tag.get() + 1) % 8)
                } else {
                    tag
                };
                let tx = self.tx.borrow();
                self.pending.replace(Some(InFlight {
                    ptr: tx.as_ptr() as usize,
                    len: tx.len(),
                    eid,
                    tag: (1 << 8) | tag,
                }));
                command_return::success()
            }
            _ => panic!("unexpected command {number}"),
        }
    }
}

fn setup() -> (fake::Kernel, Rc<FakeMctp>) {
    let kernel = fake::Kernel::new();
    let driver = FakeMctp::new(driver_num::MCTP_PLDM);
    kernel.add_driver(&driver);
    (kernel, driver)
}

/// Allows, subscribes and commands on the PLDM driver, in order, apart from the size query.
fn pldm_calls(kernel: &fake::Kernel) -> Vec<SyscallLogEntry> {
    kernel
        .take_syscall_log()
        .into_iter()
        .filter(|entry| match entry {
            SyscallLogEntry::Subscribe { driver_num: d, .. }
            | SyscallLogEntry::AllowRo { driver_num: d, .. }
            | SyscallLogEntry::AllowRw { driver_num: d, .. } => *d == driver_num::MCTP_PLDM,
            SyscallLogEntry::Command {
                driver_id,
                command_id,
                ..
            } => {
                *driver_id == driver_num::MCTP_PLDM && *command_id != command::GET_MAX_MESSAGE_SIZE
            }
            _ => false,
        })
        .collect()
}

type SendFuture<'a> = Pin<Box<dyn Future<Output = Result<(), ErrorCode>> + 'a>>;

fn second_sender_waits_for_the_first(initiator_first: bool) {
    let _guard = TEST_LOCK.lock().unwrap();
    let (kernel, driver) = setup();
    let initiator = Mctp::<fake::Syscalls>::new(driver_num::MCTP_PLDM);
    let responder = Mctp::<fake::Syscalls>::new(driver_num::MCTP_PLDM);
    let mut cx = Context::from_waker(Waker::noop());
    let request: SendFuture =
        Box::pin(async { initiator.send_request(8, &REQUEST).await.map(|_| ()) });
    let response: SendFuture = Box::pin(responder.send_response(&RESPONSE, RESPONSE_INFO));
    let ((mut first, first_bytes), (mut second, second_bytes)) = if initiator_first {
        ((request, REQUEST), (response, RESPONSE))
    } else {
        ((response, RESPONSE), (request, REQUEST))
    };

    assert!(first.as_mut().poll(&mut cx).is_pending());
    let _ = pldm_calls(&kernel);
    let second_poll = second.as_mut().poll(&mut cx);
    assert_eq!(
        pldm_calls(&kernel),
        [],
        "the second sender touched the driver while the first send was in flight"
    );
    assert!(second_poll.is_pending());

    // The first send completes, then the second one takes the driver.
    driver.finish(Ok(()));
    assert_eq!(fake::Syscalls::yield_no_wait(), YieldNoWaitReturn::Upcall);
    assert_eq!(first.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    assert!(second.as_mut().poll(&mut cx).is_pending());
    driver.finish(Err(ErrorCode::Fail));
    assert_eq!(fake::Syscalls::yield_no_wait(), YieldNoWaitReturn::Upcall);
    assert_eq!(
        second.as_mut().poll(&mut cx),
        Poll::Ready(Err(ErrorCode::Fail))
    );

    assert_eq!(driver.allows_in_flight.get(), 0);
    assert_eq!(
        *driver.sent.borrow(),
        [first_bytes.to_vec(), second_bytes.to_vec()]
    );
}

#[test]
fn pldm_responder_waits_for_the_initiator_send() {
    second_sender_waits_for_the_first(true);
}

#[test]
fn pldm_initiator_waits_for_the_responder_send() {
    second_sender_waits_for_the_first(false);
}

#[test]
fn a_send_waiting_for_the_driver_can_be_dropped() {
    let _guard = TEST_LOCK.lock().unwrap();
    let (kernel, driver) = setup();
    let initiator = Mctp::<fake::Syscalls>::new(driver_num::MCTP_PLDM);
    let responder = Mctp::<fake::Syscalls>::new(driver_num::MCTP_PLDM);
    let mut cx = Context::from_waker(Waker::noop());

    let mut request = Box::pin(initiator.send_request(8, &REQUEST));
    assert!(request.as_mut().poll(&mut cx).is_pending());
    let _ = pldm_calls(&kernel);
    let mut response = Box::pin(responder.send_response(&RESPONSE, RESPONSE_INFO));
    let response_poll = response.as_mut().poll(&mut cx);
    drop(response);
    assert_eq!(
        pldm_calls(&kernel),
        [],
        "the waiting send or its drop touched the driver"
    );
    assert!(response_poll.is_pending());

    driver.finish(Ok(()));
    fake::Syscalls::yield_no_wait();
    assert_eq!(request.as_mut().poll(&mut cx), Poll::Ready(Ok(0)));
}

#[test]
fn dropping_an_in_flight_send_panics() {
    let _guard = TEST_LOCK.lock().unwrap();
    let (_kernel, _driver) = setup();
    let initiator = Mctp::<fake::Syscalls>::new(driver_num::MCTP_PLDM);
    let mut cx = Context::from_waker(Waker::noop());

    let mut request = Box::pin(initiator.send_request(8, &REQUEST));
    assert!(request.as_mut().poll(&mut cx).is_pending());
    // On the device the panic ends the app (panic=abort) and the kernel stops reading its buffer.
    assert!(catch_unwind(AssertUnwindSafe(move || drop(request))).is_err());
}

#[test]
fn sends_on_different_drivers_do_not_wait_for_each_other() {
    let _guard = TEST_LOCK.lock().unwrap();
    let (kernel, pldm) = setup();
    let spdm = FakeMctp::new(driver_num::MCTP_SPDM);
    kernel.add_driver(&spdm);
    let pldm_sender = Mctp::<fake::Syscalls>::new(driver_num::MCTP_PLDM);
    let spdm_sender = Mctp::<fake::Syscalls>::new(driver_num::MCTP_SPDM);
    let mut cx = Context::from_waker(Waker::noop());

    let mut pldm_send = Box::pin(pldm_sender.send_request(8, &REQUEST));
    let mut spdm_send = Box::pin(spdm_sender.send_response(&RESPONSE, RESPONSE_INFO));
    assert!(pldm_send.as_mut().poll(&mut cx).is_pending());
    assert!(spdm_send.as_mut().poll(&mut cx).is_pending());
    assert!(spdm.pending.borrow().is_some());

    spdm.finish(Ok(()));
    pldm.finish(Ok(()));
    fake::Syscalls::yield_no_wait();
    fake::Syscalls::yield_no_wait();
    assert_eq!(spdm_send.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    assert_eq!(pldm_send.as_mut().poll(&mut cx), Poll::Ready(Ok(0)));
}
