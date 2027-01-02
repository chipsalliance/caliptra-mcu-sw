// Licensed under the Apache-2.0 license

use caliptra_mcu_libtock_platform::exit_on_drop::ExitOnDrop;
use caliptra_mcu_libtock_platform::*;
use core::cell::Cell;
use core::future::Future;
use core::marker::PhantomPinned;
use core::mem::ManuallyDrop;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

type CompletionHook = (u32, fn(u32));

/// TockSubscribe is a future implementation that performs a Tock subscribe call and
/// is ready when the subscribe upcall happens.
///
/// When the future is ready, it will contain arguments the upcall was called with.
///
/// Pin it in the awaiting future, subscribe, issue the driver command, then await it:
/// `let sub = pin!(TockSubscribe::new()); unsafe { sub.as_ref().subscribe::<S>(driver, num) };`
/// The kernel keeps a pointer to it and nothing unsubscribes on drop, so it must stay alive
/// until the upcall arrives, the command that triggers it fails, or the caller unsubscribes.
pub struct TockSubscribe {
    result: Cell<Option<(u32, u32, u32)>>,
    // ManuallyDrop keeps this type free of drop glue. Embassy wakers own nothing; other
    // wakers leak the clones stored here.
    waker: Cell<Option<ManuallyDrop<Waker>>>,
    error: Cell<Option<ErrorCode>>,
    completion_hook: Cell<Option<CompletionHook>>,
    _pin: PhantomPinned,
}

impl Default for TockSubscribe {
    fn default() -> Self {
        Self::new()
    }
}

impl TockSubscribe {
    pub const fn new() -> TockSubscribe {
        TockSubscribe {
            result: Cell::new(None),
            waker: Cell::new(None),
            error: Cell::new(None),
            completion_hook: Cell::new(None),
            _pin: PhantomPinned,
        }
    }

    fn set_err(&self, err: ErrorCode) {
        self.error.set(Some(err));
    }

    /// Returns any error from allow/subscription registration.
    pub fn registration_result(&self) -> Result<(), ErrorCode> {
        self.error.get().map_or(Ok(()), Err)
    }

    /// Runs on upcall delivery, before waking the future. The hook must not yield.
    pub fn set_completion_hook(&self, context: u32, hook: fn(u32)) {
        self.completion_hook.set(Some((context, hook)));
    }

    /// # Safety
    /// `self` must stay alive as long as the upcall can arrive; see [`TockSubscribe`].
    pub unsafe fn subscribe_allow_rw<S: Syscalls, C: allow_rw::Config>(
        self: Pin<&Self>,
        driver_num: u32,
        subscribe_num: u32,
        buffer_num: u32,
        buffer: &mut [u8],
    ) {
        let upcall_fcn = (kernel_upcall::<S> as *const ()) as usize;
        let upcall_data = (&*self as *const TockSubscribe) as usize;

        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        let [r0, r1, r2, _] = unsafe {
            S::syscall4::<{ syscall_class::ALLOW_RW }>([
                driver_num.into(),
                buffer_num.into(),
                buffer.as_mut_ptr().into(),
                buffer.len().into(),
            ])
        };

        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }

        let returned_buffer: (usize, usize) = (r1.into(), r2.into());
        if returned_buffer != (0, 0) {
            C::returned_nonzero_buffer(driver_num, buffer_num);
        }

        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        // The caller upholds this function's safety contract.
        let [r0, r1, _, _] = unsafe {
            S::syscall4::<{ syscall_class::SUBSCRIBE }>([
                driver_num.into(),
                subscribe_num.into(),
                upcall_fcn.into(),
                upcall_data.into(),
            ])
        };
        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }
    }

    /// # Safety
    /// `self` must stay alive as long as the upcall can arrive; see [`TockSubscribe`].
    pub unsafe fn subscribe_allow_ro<S: Syscalls, C: allow_ro::Config>(
        self: Pin<&Self>,
        driver_num: u32,
        subscribe_num: u32,
        buffer_num: u32,
        buffer: &[u8],
    ) {
        let upcall_fcn = (kernel_upcall::<S> as *const ()) as usize;
        let upcall_data = (&*self as *const TockSubscribe) as usize;

        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        let [r0, r1, r2, _] = unsafe {
            S::syscall4::<{ syscall_class::ALLOW_RO }>([
                driver_num.into(),
                buffer_num.into(),
                buffer.as_ptr().into(),
                buffer.len().into(),
            ])
        };

        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }

        let returned_buffer: (usize, usize) = (r1.into(), r2.into());
        if returned_buffer != (0, 0) {
            C::returned_nonzero_buffer(driver_num, buffer_num);
        }

        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        // The caller upholds this function's safety contract.
        let [r0, r1, _, _] = unsafe {
            S::syscall4::<{ syscall_class::SUBSCRIBE }>([
                driver_num.into(),
                subscribe_num.into(),
                upcall_fcn.into(),
                upcall_data.into(),
            ])
        };
        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }
    }

    /// # Safety
    /// `self` must stay alive as long as the upcall can arrive; see [`TockSubscribe`].
    pub unsafe fn subscribe_allow_ro_rw<S: Syscalls, C: allow_rw::Config>(
        self: Pin<&Self>,
        driver_num: u32,
        subscribe_num: u32,
        buffer_ro_num: u32,
        buffer_ro: &[u8],
        buffer_rw_num: u32,
        buffer_rw: &mut [u8],
    ) {
        let upcall_fcn = (kernel_upcall::<S> as *const ()) as usize;
        let upcall_data = (&*self as *const TockSubscribe) as usize;

        // Allow RO
        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        let [r0, r1, r2, _] = unsafe {
            S::syscall4::<{ syscall_class::ALLOW_RO }>([
                driver_num.into(),
                buffer_ro_num.into(),
                buffer_ro.as_ptr().into(),
                buffer_ro.len().into(),
            ])
        };

        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }

        let returned_buffer: (usize, usize) = (r1.into(), r2.into());
        if returned_buffer != (0, 0) {
            C::returned_nonzero_buffer(driver_num, buffer_ro_num);
        }

        // Allow RW
        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        let [r0, r1, r2, _] = unsafe {
            S::syscall4::<{ syscall_class::ALLOW_RW }>([
                driver_num.into(),
                buffer_rw_num.into(),
                buffer_rw.as_mut_ptr().into(),
                buffer_rw.len().into(),
            ])
        };

        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }

        let returned_buffer: (usize, usize) = (r1.into(), r2.into());
        if returned_buffer != (0, 0) {
            C::returned_nonzero_buffer(driver_num, buffer_rw_num);
        }

        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        // The caller upholds this function's safety contract.
        let [r0, r1, _, _] = unsafe {
            S::syscall4::<{ syscall_class::SUBSCRIBE }>([
                driver_num.into(),
                subscribe_num.into(),
                upcall_fcn.into(),
                upcall_data.into(),
            ])
        };
        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }
    }

    /// # Safety
    /// `self` must stay alive as long as the upcall can arrive; see [`TockSubscribe`].
    pub unsafe fn subscribe<S: Syscalls>(self: Pin<&Self>, driver_num: u32, subscribe_num: u32) {
        let upcall_fcn = (kernel_upcall::<S> as *const ()) as usize;
        let upcall_data = (&*self as *const TockSubscribe) as usize;

        // Safety: we are passing in a fixed (safe) function pointer and a pointer to a pinned instance.
        // The caller upholds this function's safety contract.
        let [r0, r1, _, _] = unsafe {
            S::syscall4::<{ syscall_class::SUBSCRIBE }>([
                driver_num.into(),
                subscribe_num.into(),
                upcall_fcn.into(),
                upcall_data.into(),
            ])
        };
        let return_variant: ReturnVariant = r0.as_u32().into();
        match return_variant {
            return_variant::SUCCESS_2_U32 => {}
            return_variant::FAILURE_2_U32 => {
                self.set_err(r1.as_u32().try_into().unwrap_or(ErrorCode::Fail));
            }
            _ => {
                self.set_err(ErrorCode::Fail);
            }
        }
    }
}

extern "C" fn kernel_upcall<S: Syscalls>(arg0: u32, arg1: u32, arg2: u32, data: Register) {
    let exit: ExitOnDrop<S> = Default::default();
    let upcall: *mut TockSubscribe = data.into();
    // Safety: we set the pointer to a pinned TockSubscribe instance in the subscribe.
    // If the subscribe call had failed, then the error would have been set this upcall
    // will never be called.
    // The subscribe caller keeps it alive until this upcall arrives.
    unsafe { (*upcall).result.set(Some((arg0, arg1, arg2))) };
    let hook = unsafe { (*upcall).completion_hook.get() };
    let waker = unsafe { (*upcall).waker.take() };
    // The hook or waker may drop the future; do not dereference it afterward.
    if let Some((context, hook)) = hook {
        hook(context);
    }
    if let Some(waker) = waker {
        ManuallyDrop::into_inner(waker).wake();
    }
    core::mem::forget(exit);
}

impl Future for TockSubscribe {
    type Output = Result<(u32, u32, u32), ErrorCode>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(err) = self.error.get() {
            return Poll::Ready(Err(err));
        }
        if let Some(ret) = self.result.get() {
            Poll::Ready(Ok(ret))
        } else {
            // set ourselves to wake when the upcall happens
            self.waker.set(Some(ManuallyDrop::new(cx.waker().clone())));
            // we don't call yield ourself, but let the executor call yield
            Poll::Pending
        }
    }
}
