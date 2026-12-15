// Licensed under the Apache-2.0 license

//! Component for the Persistent SRAM Store capsule.
//!
//! Instantiates a [`PersistentSramStore`] capsule from a reserved SRAM subregion
//! and registers it with the board kernel.

use core::mem::MaybeUninit;
use kernel::capabilities;
use kernel::component::Component;
use kernel::create_capability;

/// Allocate static storage for a `PersistentSramStore` capsule.
#[macro_export]
macro_rules! persistent_sram_store_component_static {
    () => {{
        kernel::static_buf!(
            caliptra_mcu_capsules_runtime::persistent_sram_store::PersistentSramStore
        )
    }};
}

pub struct PersistentSramStoreComponent {
    board_kernel: &'static kernel::Kernel,
    driver_num: usize,
    mem: &'static mut [u8],
}

impl PersistentSramStoreComponent {
    pub fn new(
        board_kernel: &'static kernel::Kernel,
        driver_num: usize,
        mem: &'static mut [u8],
    ) -> Self {
        Self {
            board_kernel,
            driver_num,
            mem,
        }
    }
}

impl Component for PersistentSramStoreComponent {
    type StaticInput = &'static mut MaybeUninit<
        caliptra_mcu_capsules_runtime::persistent_sram_store::PersistentSramStore,
    >;

    type Output =
        &'static caliptra_mcu_capsules_runtime::persistent_sram_store::PersistentSramStore;

    fn finalize(self, static_buffer: Self::StaticInput) -> Self::Output {
        let grant_cap = create_capability!(capabilities::MemoryAllocationCapability);
        static_buffer.write(
            caliptra_mcu_capsules_runtime::persistent_sram_store::PersistentSramStore::new(
                self.driver_num,
                self.mem,
                self.board_kernel.create_grant(self.driver_num, &grant_cap),
            ),
        )
    }
}
