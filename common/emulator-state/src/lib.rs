// Licensed under the Apache-2.0 license

//! Per-instance emulator coordination state.
//!
//! Lives in its own crate so both the test-harness crate
//! (`caliptra-mcu-testing-common`) and the PLDM user-agent crate
//! (`caliptra-mcu-pldm-ua`) can depend on it without creating a Cargo
//! dependency cycle.

use std::cell::{Cell, RefCell};
use std::panic::Location;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Tick-notify quantum. Producers (emulator step loops) call
/// `update_ticks()` every `TICK_NOTIFY_TICKS` cycles to wake consumers.
pub const TICK_NOTIFY_TICKS: u64 = 1000;

const RESPONDER_READINESS_PREFIX: &str = "[emulator] responder readiness: ";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpdmResponderTransport {
    Mctp,
    Doe,
}

impl SpdmResponderTransport {
    const fn ready_mask(self) -> u8 {
        match self {
            Self::Mctp => 1 << 0,
            Self::Doe => 1 << 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Per-instance emulator state
// ---------------------------------------------------------------------------

/// Per-instance emulator coordination state. Each emulator instance owns
/// one `Arc<EmulatorState>` and stores its clone in the current thread's
/// thread-local via `init_emulator_state()`. Worker threads must be spawned
/// via `spawn_with_emulator_state()` so the parent's state is propagated.
///
/// There is no process-wide fallback: free functions like
/// `is_emulator_running()` panic if called from a thread without an
/// initialized state, so ordering bugs surface immediately instead of as
/// silent deadlocks.
pub struct EmulatorState {
    pub running: AtomicBool,
    pub runtime_started: AtomicBool,
    pub ticks: AtomicU64,
    pub tick_lock: Mutex<()>,
    pub tick_cond: Condvar,
    spdm_responder_ready: AtomicU8,
    pldm_ready: AtomicBool,
    /// Threads started by `spawn_with_emulator_state` that have not finished.
    spawned: Mutex<SpawnedThreads>,
    spawned_cond: Condvar,
}

#[derive(Default)]
struct SpawnedThreads {
    live: Vec<(u64, &'static Location<'static>)>,
}

/// Source of thread ids. They are unique across instances, so a thread of one instance is
/// never mistaken for a thread of another.
static NEXT_SPAWN_ID: AtomicU64 = AtomicU64::new(0);

/// Removes a thread from its instance's list of live threads when the thread ends,
/// also when it ends by a panic.
struct SpawnedThreadGuard {
    state: Arc<EmulatorState>,
    id: u64,
}

impl Drop for SpawnedThreadGuard {
    fn drop(&mut self) {
        let mut spawned = self.state.spawned.lock().unwrap_or_else(|e| e.into_inner());
        spawned.live.retain(|(id, _)| *id != self.id);
        self.state.spawned_cond.notify_all();
    }
}

impl EmulatorState {
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(true),
            runtime_started: AtomicBool::new(false),
            ticks: AtomicU64::new(0),
            tick_lock: Mutex::new(()),
            tick_cond: Condvar::new(),
            spdm_responder_ready: AtomicU8::new(0),
            pldm_ready: AtomicBool::new(false),
            spawned: Mutex::new(SpawnedThreads::default()),
            spawned_cond: Condvar::new(),
        }
    }

    /// Clears the running flag and wakes threads that sleep in the tick functions.
    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        // A sleeper checks the flag while it holds the lock, so it either sees the cleared
        // flag or is already waiting when this notification is sent.
        let _lock = self.tick_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.tick_cond.notify_all();
    }

    /// Blocks until the next tick notification or `stop()`, for at most one second.
    /// Returns at once if the instance is stopped.
    fn wait_for_tick(&self) {
        let lock = self.tick_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.running.load(Ordering::Relaxed) {
            let _ = self.tick_cond.wait_timeout(lock, Duration::from_secs(1));
        }
    }

    /// Waits until every thread started by `spawn_with_emulator_state` for this instance
    /// has finished, or until `timeout` has passed. The calling thread is not waited for.
    ///
    /// Returns the spawn locations of the threads that are still running; an empty list
    /// means all of them finished. This does not ask the threads to stop: call `stop()`
    /// first for threads that poll the running flag.
    pub fn wait_for_spawned_threads(&self, timeout: Duration) -> Vec<&'static Location<'static>> {
        let own_id = CURRENT_SPAWN_ID.with(|id| id.get());
        let deadline = Instant::now() + timeout;
        let mut spawned = self.spawned.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let others: Vec<_> = spawned
                .live
                .iter()
                .filter(|(id, _)| Some(*id) != own_id)
                .map(|(_, location)| *location)
                .collect();
            let now = Instant::now();
            if others.is_empty() || now >= deadline {
                return others;
            }
            spawned = self
                .spawned_cond
                .wait_timeout(spawned, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    pub fn new_arc() -> Arc<Self> {
        Arc::new(Self::new())
    }

    pub fn set_spdm_responder_ready(&self, transport: SpdmResponderTransport, ready: bool) {
        let mask = transport.ready_mask();
        let previous = if ready {
            self.spdm_responder_ready.fetch_or(mask, Ordering::Release)
        } else {
            self.spdm_responder_ready
                .fetch_and(!mask, Ordering::Release)
        };
        if (previous & mask != 0) != ready {
            self.tick_cond.notify_all();
        }
    }

    pub fn is_spdm_responder_ready(&self, transport: SpdmResponderTransport) -> bool {
        self.spdm_responder_ready.load(Ordering::Acquire) & transport.ready_mask() != 0
    }

    /// Mirror of the firmware's `FIRMWARE_PLDM_READY` boot milestone.
    pub fn set_pldm_ready(&self, ready: bool) {
        if self.pldm_ready.swap(ready, Ordering::Release) != ready {
            self.tick_cond.notify_all();
        }
    }

    pub fn is_pldm_ready(&self) -> bool {
        self.pldm_ready.load(Ordering::Acquire)
    }

    /// Report MCTP, DOE, and PLDM readiness to a subprocess parent.
    pub fn responder_readiness_report(&self) -> String {
        format!(
            "{RESPONDER_READINESS_PREFIX}{} {} {}",
            self.is_spdm_responder_ready(SpdmResponderTransport::Mctp),
            self.is_spdm_responder_ready(SpdmResponderTransport::Doe),
            self.is_pldm_ready(),
        )
    }

    /// Apply a complete readiness report, ignoring unrelated or malformed output.
    pub fn apply_responder_readiness_report(&self, line: &str) -> bool {
        let Some(report) = line.trim_end().strip_prefix(RESPONDER_READINESS_PREFIX) else {
            return false;
        };
        let mut values = report.split_whitespace().map(str::parse::<bool>);
        let (Some(Ok(mctp)), Some(Ok(doe)), Some(Ok(pldm)), None) =
            (values.next(), values.next(), values.next(), values.next())
        else {
            return false;
        };
        self.set_spdm_responder_ready(SpdmResponderTransport::Mctp, mctp);
        self.set_spdm_responder_ready(SpdmResponderTransport::Doe, doe);
        self.set_pldm_ready(pldm);
        true
    }
}

impl Default for EmulatorState {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Thread-local per-instance state
// ---------------------------------------------------------------------------

thread_local! {
    static CURRENT_EMULATOR_STATE: RefCell<Option<Arc<EmulatorState>>> = const { RefCell::new(None) };
    /// Identifies the current thread in its instance's list of live threads.
    static CURRENT_SPAWN_ID: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Set the per-instance emulator state for the current thread. Call this at
/// thread startup for any thread that belongs to a specific emulator instance.
/// After this call, the free functions (`sleep_emulator_ticks`, etc.) read
/// and write this instance's state.
pub fn init_emulator_state(state: Arc<EmulatorState>) {
    CURRENT_EMULATOR_STATE.with(|cell| {
        *cell.borrow_mut() = Some(state);
    });
}

/// Returns a clone of the current thread's per-instance state, if set.
/// Use this to propagate state to spawned child threads.
pub fn get_emulator_state() -> Option<Arc<EmulatorState>> {
    CURRENT_EMULATOR_STATE.with(|cell| cell.borrow().clone())
}

/// Spawn a thread that inherits the current thread's per-instance emulator
/// state. The child thread's thread-local is set before `f` runs.
///
/// Panics if the calling thread has not called `init_emulator_state()`.
/// This catches ordering bugs at the spawn site rather than letting the
/// child silently desync from the parent.
#[track_caller]
pub fn spawn_with_emulator_state<F, T>(f: F) -> std::thread::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let state = get_emulator_state().expect(
        "spawn_with_emulator_state called from a thread without per-instance \
         emulator state. Call init_emulator_state(...) on this thread first \
         (typically inside Emulator::from_args or McuHwModel::new_unbooted).",
    );
    let location = Location::caller();
    let id = NEXT_SPAWN_ID.fetch_add(1, Ordering::Relaxed);
    state
        .spawned
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .live
        .push((id, location));
    let guard = SpawnedThreadGuard {
        state: state.clone(),
        id,
    };
    std::thread::spawn(move || {
        let _guard = guard;
        CURRENT_SPAWN_ID.with(|current| current.set(Some(id)));
        init_emulator_state(state);
        f()
    })
}

/// Execute `f` with the current thread's per-instance state. Panics if no
/// state has been initialized on this thread.
fn with_state<F, R>(f: F) -> R
where
    F: FnOnce(&EmulatorState) -> R,
{
    CURRENT_EMULATOR_STATE.with(|cell| {
        let borrow = cell.borrow();
        let state = borrow.as_ref().expect(
            "EmulatorState not initialized on this thread. Call \
             init_emulator_state(...) on the main thread before any \
             spawn_with_emulator_state(...), or use spawn_with_emulator_state \
             so workers inherit state.",
        );
        f(state)
    })
}

// ---------------------------------------------------------------------------
// Free functions (per-instance only; no process-wide fallback)
// ---------------------------------------------------------------------------

pub fn wait_for_runtime_start() {
    with_state(|state| {
        while state.running.load(Ordering::Relaxed)
            && !state.runtime_started.load(Ordering::Relaxed)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    });
}

pub fn wait_for_spdm_responder_ready(transport: SpdmResponderTransport) {
    with_state(|state| {
        while state.running.load(Ordering::Relaxed) && !state.is_spdm_responder_ready(transport) {
            state.wait_for_tick();
        }
    });
}

/// Wait until the firmware reports the `FIRMWARE_PLDM_READY` milestone, the
/// emulator stops, or `max_ticks` emulator ticks elapse.
///
/// Returns `true` only if the PLDM responder reported ready. The timeout
/// keeps callers working against firmware that never sets the milestone.
pub fn wait_for_pldm_ready(max_ticks: u64) -> bool {
    with_state(|state| {
        let start = state.ticks.load(Ordering::Relaxed);
        while state.running.load(Ordering::Relaxed) {
            if state.is_pldm_ready() {
                return true;
            }
            let now = state.ticks.load(Ordering::Relaxed);
            if now.saturating_sub(start) >= max_ticks {
                return false;
            }
            state.wait_for_tick();
        }
        false
    })
}

/// Sleep for the specified number of emulator ticks.
/// This is deterministic and exact if ticks is a multiple of 1,000, unless
/// the emulator is very slow (<1,000 ticks per second), in which case
/// the exact number of ticks slept may vary by up to 1,000.
pub fn sleep_emulator_ticks(ticks: u32) {
    with_state(|state| {
        let wait = ticks as u64;
        let start = state.ticks.load(Ordering::Relaxed);
        while state.running.load(Ordering::Relaxed) {
            let now = state.ticks.load(Ordering::Relaxed);
            if now - start >= wait {
                break;
            }
            state.wait_for_tick();
        }
    });
}

/// Wait for the specified number of emulator ticks, or until the emulator stops.
/// Returns true if the wait completed successfully, false if the emulator stopped.
pub fn wait_emulator_ticks(ticks: u64) -> bool {
    with_state(|state| {
        let start = state.ticks.load(Ordering::Relaxed);
        while state.running.load(Ordering::Relaxed) {
            let now = state.ticks.load(Ordering::Relaxed);
            if now.saturating_sub(start) >= ticks {
                return true;
            }
            state.wait_for_tick();
        }
        false
    })
}

/// Get the current emulator tick count.
pub fn get_emulator_ticks() -> u64 {
    with_state(|state| state.ticks.load(Ordering::Relaxed))
}

/// Check if the emulator is still running.
pub fn is_emulator_running() -> bool {
    with_state(|state| state.running.load(Ordering::Relaxed))
}

/// Signal the current thread's emulator to stop.
pub fn stop_emulator() {
    with_state(|state| state.stop());
}

/// Set the emulator running flag. Typically called with `true` to reset state
/// between tests.
pub fn set_emulator_running(val: bool) {
    with_state(|state| state.running.store(val, Ordering::Relaxed));
}

/// Set the runtime-started flag.
pub fn set_runtime_started(val: bool) {
    with_state(|state| state.runtime_started.store(val, Ordering::Relaxed));
}

/// Check if a timeout has elapsed based on emulator ticks.
/// Returns true if the timeout has elapsed.
pub fn emulator_ticks_elapsed(start_ticks: u64, timeout_ticks: u64) -> bool {
    with_state(|state| {
        let now = state.ticks.load(Ordering::Relaxed);
        now.saturating_sub(start_ticks) >= timeout_ticks
    })
}

pub fn update_ticks(ticks: u64) {
    with_state(|state| {
        state.ticks.store(ticks, Ordering::Relaxed);
        state.tick_cond.notify_all();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responder_readiness_reports_forward_boot_and_reset_without_inference() {
        let child = EmulatorState::new();
        let parent = EmulatorState::new();
        assert!(!parent.apply_responder_readiness_report("ATTESTATION_EVIDENCE_READY\n"));
        assert!(!parent.is_spdm_responder_ready(SpdmResponderTransport::Mctp));

        child.set_spdm_responder_ready(SpdmResponderTransport::Mctp, true);
        child.set_pldm_ready(true);
        assert!(parent.apply_responder_readiness_report(&child.responder_readiness_report()));
        assert!(parent.is_spdm_responder_ready(SpdmResponderTransport::Mctp));
        assert!(!parent.is_spdm_responder_ready(SpdmResponderTransport::Doe));
        assert!(parent.is_pldm_ready());
        assert!(!parent.runtime_started.load(Ordering::Relaxed));

        for report in [
            "[emulator] responder readiness: false true invalid",
            "[emulator] responder readiness: false true",
            "[emulator] responder readiness: false true false extra",
        ] {
            assert!(!parent.apply_responder_readiness_report(report));
            assert!(parent.is_spdm_responder_ready(SpdmResponderTransport::Mctp));
            assert!(!parent.is_spdm_responder_ready(SpdmResponderTransport::Doe));
            assert!(parent.is_pldm_ready());
        }

        child.set_spdm_responder_ready(SpdmResponderTransport::Mctp, false);
        child.set_spdm_responder_ready(SpdmResponderTransport::Doe, true);
        child.set_pldm_ready(false);
        assert!(parent.apply_responder_readiness_report(&child.responder_readiness_report()));
        assert!(!parent.is_spdm_responder_ready(SpdmResponderTransport::Mctp));
        assert!(parent.is_spdm_responder_ready(SpdmResponderTransport::Doe));
        assert!(!parent.is_pldm_ready());
    }

    #[test]
    fn spdm_responder_readiness_is_transport_specific() {
        let state = EmulatorState::new();

        state.set_spdm_responder_ready(SpdmResponderTransport::Mctp, true);
        assert!(state.is_spdm_responder_ready(SpdmResponderTransport::Mctp));
        assert!(!state.is_spdm_responder_ready(SpdmResponderTransport::Doe));

        state.set_spdm_responder_ready(SpdmResponderTransport::Doe, true);
        state.set_spdm_responder_ready(SpdmResponderTransport::Mctp, false);
        assert!(!state.is_spdm_responder_ready(SpdmResponderTransport::Mctp));
        assert!(state.is_spdm_responder_ready(SpdmResponderTransport::Doe));
    }

    #[test]
    fn wait_for_spawned_threads_returns_when_threads_finish() {
        let state = EmulatorState::new_arc();
        init_emulator_state(state.clone());
        let handle = spawn_with_emulator_state(|| {
            while is_emulator_running() {
                sleep_emulator_ticks(1_000);
            }
        });
        let still_running = state.wait_for_spawned_threads(Duration::from_millis(20));
        assert_eq!(still_running.len(), 1);
        assert!(still_running[0].file().ends_with("lib.rs"));

        state.stop();
        assert!(state
            .wait_for_spawned_threads(Duration::from_secs(10))
            .is_empty());
        handle.join().unwrap();
    }

    #[test]
    fn wait_for_spawned_threads_counts_a_panicked_thread_as_finished() {
        let state = EmulatorState::new_arc();
        init_emulator_state(state.clone());
        let handle = spawn_with_emulator_state(|| panic!("expected panic"));
        assert!(handle.join().is_err());
        assert!(state
            .wait_for_spawned_threads(Duration::from_secs(10))
            .is_empty());
    }

    #[test]
    fn wait_for_spawned_threads_skips_the_calling_thread() {
        let state = EmulatorState::new_arc();
        init_emulator_state(state.clone());
        let handle = spawn_with_emulator_state(|| {
            get_emulator_state()
                .unwrap()
                .wait_for_spawned_threads(Duration::from_secs(10))
                .len()
        });
        assert_eq!(handle.join().unwrap(), 0);
    }

    #[test]
    fn pldm_ready_flag_round_trips() {
        let state = EmulatorState::new();
        assert!(!state.is_pldm_ready());
        state.set_pldm_ready(true);
        assert!(state.is_pldm_ready());
        state.set_pldm_ready(false);
        assert!(!state.is_pldm_ready());
    }

    #[test]
    fn wait_for_pldm_ready_returns_true_when_ready() {
        let state = EmulatorState::new_arc();
        init_emulator_state(state.clone());
        state.set_pldm_ready(true);
        assert!(wait_for_pldm_ready(1_000_000));
    }

    #[test]
    fn wait_for_pldm_ready_times_out_on_ticks() {
        let state = EmulatorState::new_arc();
        init_emulator_state(state.clone());
        let producer = state.clone();
        let handle = std::thread::spawn(move || {
            // Advance emulated time past the budget without ever going ready.
            for t in (0..=10_000u64).step_by(TICK_NOTIFY_TICKS as usize) {
                producer.ticks.store(t, Ordering::Relaxed);
                producer.tick_cond.notify_all();
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        assert!(!wait_for_pldm_ready(5_000));
        handle.join().unwrap();
    }

    #[test]
    fn wait_for_pldm_ready_wakes_when_set() {
        let state = EmulatorState::new_arc();
        init_emulator_state(state.clone());
        let producer = state.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            producer.set_pldm_ready(true);
        });
        assert!(wait_for_pldm_ready(u64::MAX));
        handle.join().unwrap();
    }
}
