// Licensed under the Apache-2.0 license

#![cfg_attr(target_arch = "riscv32", no_std)]
#![cfg_attr(target_arch = "riscv32", no_main)]
#![allow(static_mut_refs)]

use core::fmt::Write;

use caliptra_mcu_libtockasync::TockExecutor;
#[allow(unused)]
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
#[allow(unused)]
use embassy_sync::{lazy_lock::LazyLock, signal::Signal};

// Re-export the unified logging macros from userlog so
// `crate::log_*!(...)` call sites in this crate resolve. Dev builds write
// console text; release builds emit defmt frames.
#[allow(unused_imports)]
pub use caliptra_mcu_userlog::{log_debug, log_error, log_info, log_trace, log_warn};
#[allow(unused_imports)]
pub(crate) use caliptra_mcu_userlog::{Bytes, Dbg, Hex32};

#[allow(unused_imports)]
pub use caliptra_mcu_libsyscall_caliptra::console_writeln;

// Certificate-store boot is the only borrower, so this shares its gate.
#[cfg(any(feature = "spdm", feature = "mcu-mbox-service"))]
mod boot_scratch;
// Only the feature-gated command services below construct
// `CaliptraCmdBackend`; without them the whole module is unused.
#[cfg_attr(
    not(any(feature = "mcu-mbox-service", feature = "mctp-vdm-service")),
    allow(dead_code)
)]
mod caliptra_cmd_handler;
#[cfg(any(feature = "spdm", feature = "mcu-mbox-service"))]
mod cert_store;
#[cfg(any(
    feature = "test-defmt-logging-mailbox",
    feature = "test-defmt-logging-release",
    feature = "test-defmt-logging-panic",
    feature = "test-defmt-logging-vdm"
))]
mod defmt_test;
#[cfg(any(
    feature = "firmware-update",
    feature = "test-firmware-update-streaming"
))]
mod firmware_update;
mod image_loader;
mod mcu_mbox;
mod measurement;
pub(crate) mod soc_image_descriptors {
    include!(concat!(env!("OUT_DIR"), "/soc_image_descriptors.rs"));
}
#[cfg(target_arch = "riscv32")]
mod panic;
#[cfg(feature = "spdm")]
mod spdm;
#[cfg(feature = "mctp-vdm-service")]
mod vdm;

// One copy of the small memcpy and memmove serves the kernel and this app.
#[cfg(target_arch = "riscv32")]
#[path = "../../../../../../common/src/mem.rs"]
mod mem;
#[cfg(target_arch = "riscv32")]
mod riscv;

struct EmulatorWriter {}
static mut EMULATOR_WRITER: EmulatorWriter = EmulatorWriter {};

impl Write for EmulatorWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        print_to_console(s);
        Ok(())
    }
}

fn print_to_console(buf: &str) {
    for b in buf.bytes() {
        // Print to this address for emulator output
        unsafe {
            core::ptr::write_volatile(0x1000_1041 as *mut u8, b);
        }
    }
}

fn log_spawn_error() {
    #[cfg(target_arch = "riscv32")]
    print_to_console("[spawn error]\n");
}

pub static EXECUTOR: LazyLock<TockExecutor> = LazyLock::new(TockExecutor::new);

#[cfg(not(target_arch = "riscv32"))]
pub(crate) fn kernel() -> caliptra_mcu_libtock_unittest::fake::Kernel {
    use caliptra_mcu_libtock_unittest::fake;
    let kernel = fake::Kernel::new();
    let console = fake::Console::new();
    kernel.add_driver(&console);
    kernel
}

#[cfg(not(target_arch = "riscv32"))]
fn main() {
    if cfg!(feature = "test-do-nothing") {
        #[allow(clippy::empty_loop)]
        loop {}
    }
    // build a fake kernel so that the app will at least start without Tock
    let _kernel = kernel();
    // call the main function
    caliptra_mcu_libtockasync::start_async(start());
}

#[embassy_executor::task]
async fn start() {
    unsafe {
        #[allow(static_mut_refs)]
        caliptra_mcu_romtime::set_printer(&mut EMULATOR_WRITER);
    }
    async_main().await;
}

pub(crate) async fn async_main() {
    #[cfg(feature = "test-logging-driver")]
    {
        use caliptra_mcu_libtock_platform::{
            share, AllowRo, AllowRw, DefaultConfig, ErrorCode, Syscalls,
        };
        use caliptra_mcu_libtock_runtime::TockSyscalls as S;

        // Two independent held requests outlive this real Tock process.
        // Driver numbers match tests::logging_driver_test in the emulator board.
        let mut read = [0; 16];
        let append = [0x5a; 16];
        share::scope::<(AllowRw<S, 0x9001_f000, 0>, AllowRo<S, 0x9001_f002, 0>), _, _>(|allows| {
            let (read_allow, append_allow) = allows.split();
            S::allow_rw::<DefaultConfig, 0x9001_f000, 0>(read_allow, &mut read).unwrap();
            S::allow_ro::<DefaultConfig, 0x9001_f002, 0>(append_allow, &append).unwrap();
            for control in [0x9001_f001, 0x9001_f003] {
                S::command(control, 4, 0, 0)
                    .to_result::<(), ErrorCode>()
                    .unwrap();
            }
            S::command(0x9001_f000, 1, 16, 0)
                .to_result::<(), ErrorCode>()
                .unwrap();
            S::command(0x9001_f002, 2, 16, 0)
                .to_result::<(), ErrorCode>()
                .unwrap();
            S::exit_terminate(0);
        });
    }

    #[cfg(any(
        feature = "test-defmt-logging-vdm-ram",
        feature = "test-mctp-vdm-cmds-ram",
        feature = "test-mcu-mbox-cmds-ram",
        feature = "test-defmt-logging-release-ram",
        feature = "test-defmt-logging-release-ram-roundtrip"
    ))]
    assert_eq!(
        caliptra_mcu_config::DEFAULT_LOGGING_DRIVER_NUM,
        caliptra_mcu_config::LOGGING_RAM_DRIVER_NUM
    );

    #[cfg(feature = "test-log-ram-seed")]
    {
        let log: caliptra_mcu_libsyscall_caliptra::logging::LoggingSyscall =
            caliptra_mcu_libsyscall_caliptra::logging::LoggingSyscall::new(
                caliptra_mcu_config::LOGGING_RAM_DRIVER_NUM,
            );
        for entry in caliptra_mcu_mbox_common::config::TEST_DEBUG_LOG_ENTRIES {
            log.append_entry(entry).await.expect("seed RAM debug log");
        }
    }

    // Initialize measurement state before spawning any task that could consume
    // it (image loading, firmware update, SPDM/evidence, MCU mailbox).
    //
    // A successful boot_init validates DpeHandleStore and SoftPcrStore in
    // `_sstorage.._estorage`, proving the persistent storage layout is intact.
    let soc_image_load_list = soc_image_descriptors::SOC_IMAGE_LOAD_LIST;
    let storage_layout_valid = match measurement::boot_init(
        measurement::attestation_manifest_bytes(),
        soc_image_load_list,
    )
    .await
    {
        Ok(()) => true,
        Err(err) => {
            measurement::log_boot_init_error(err);
            caliptra_mcu_measurement_api::disable_attestation().await;
            false
        }
    };

    // When session retention is disabled, scrub any retained SPDM session state
    // (CMKs and header) if the persistent storage layout is valid.
    #[cfg(not(feature = "spdm-session-retention"))]
    if storage_layout_valid {
        let _ = caliptra_mcu_libsyscall_caliptra::persistent_sram_store::PersistentSramStore::<
            caliptra_mcu_libsyscall_caliptra::DefaultSyscalls,
        >::new(
            caliptra_mcu_libsyscall_caliptra::persistent_sram_store::SPDM_STATE_STORE_DRIVER_NUM,
        )
        .clear(0, 0);
    }

    EXECUTOR
        .get()
        .spawner()
        .spawn(image_loader::image_loading_task(soc_image_load_list))
        .map_err(|_| log_spawn_error())
        .ok();

    #[cfg(feature = "spdm")]
    {
        // SPDM's MCTP task pool is idle until its responder starts.
        // SAFETY: the responder is not running, and ownership is moved into
        // `spawn_spdm_tasks` after certificate-store initialization.
        let scratch = unsafe { spdm::borrow_boot_scratch() };
        match cert_store::init(&scratch).await {
            Ok(()) => {
                spdm::spawn_spdm_tasks(&EXECUTOR.get().spawner(), scratch, storage_layout_valid);
            }
            Err(e) => {
                let mut cw = caliptra_mcu_libtock_console::Console::<
                    caliptra_mcu_libsyscall_caliptra::DefaultSyscalls,
                >::writer();
                crate::log_error!(
                    cw,
                    "CERT_STORE: boot initialization failed: 0x{}",
                    crate::Hex32(u32::from(e))
                );
            }
        }
    }

    #[cfg(all(feature = "mcu-mbox-service", not(feature = "spdm")))]
    {
        // SAFETY: `mcu_mbox_task` has not been spawned yet, and `scratch` is
        // dropped before spawning it.
        let scratch = unsafe { mcu_mbox::borrow_boot_scratch() };
        if let Err(e) = cert_store::init(&scratch).await {
            let mut cw = caliptra_mcu_libtock_console::Console::<
                caliptra_mcu_libsyscall_caliptra::DefaultSyscalls,
            >::writer();
            crate::log_error!(
                cw,
                "CERT_STORE: boot initialization failed: 0x{}",
                crate::Hex32(u32::from(e))
            );
        }
        drop(scratch);
    }

    EXECUTOR
        .get()
        .spawner()
        .spawn(mcu_mbox::mcu_mbox_task())
        .map_err(|_| log_spawn_error())
        .ok();

    #[cfg(feature = "test-mcu-mbox-fips-periodic")]
    EXECUTOR
        .get()
        .spawner()
        .spawn(caliptra_mcu_mbox_lib::fips_periodic::fips_periodic_task())
        .map_err(|_| log_spawn_error())
        .ok();

    #[cfg(feature = "mctp-vdm-service")]
    EXECUTOR
        .get()
        .spawner()
        .spawn(vdm::vdm_task())
        .map_err(|_| log_spawn_error())
        .ok();

    // Production userspace defmt logging: drain staged frames to the selected log
    // capsule for host-side decoding. Device-only (defmt's linker section).
    #[cfg(all(feature = "userspace-log", target_arch = "riscv32"))]
    EXECUTOR
        .get()
        .spawner()
        .spawn(caliptra_mcu_userlog::drain_task())
        .map_err(|_| log_spawn_error())
        .ok();

    #[cfg(any(
        feature = "test-defmt-logging-mailbox",
        feature = "test-defmt-logging-release",
        feature = "test-defmt-logging-vdm"
    ))]
    defmt_test::emit_test_frames();

    #[cfg(feature = "test-defmt-logging-panic")]
    defmt_test::trigger_panic_with_suspended_append();

    loop {
        EXECUTOR.get().poll();
    }
}

#[cfg(feature = "ocp-lock")]
pub mod ocp_lock_config {
    pub struct AppRuntimeConfig;

    impl mcu_caliptra_api::ocp_lock::RuntimeConfig for AppRuntimeConfig {
        fn endorsement_cert_serial_number(&self) -> &[u8; 20] {
            &[0x7F; 20]
        }
    }

    pub static APP_RUNTIME_CONFIG: AppRuntimeConfig = AppRuntimeConfig;
}
