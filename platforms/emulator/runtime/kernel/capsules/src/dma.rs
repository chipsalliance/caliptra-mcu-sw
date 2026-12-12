// Licensed under the Apache-2.0 license

//! This provides the dma syscall driver

use caliptra_mcu_capsules_runtime::dma::hil::{
    Dma as DmaHal, DmaClient, DmaError, DmaRoute, DmaStatus,
};
use kernel::grant::{AllowRoCount, AllowRwCount, Grant, UpcallCount};
use kernel::syscall::{CommandReturn, SyscallDriver};
use kernel::utilities::cells::OptionalCell;
use kernel::{ErrorCode, ProcessId};

/// Each partition is presented to userspace as a separate driver number.
/// Below is the temporary driver number for each partition.
pub const DMA_CTRL_DRIVER_NUM: usize = 0x9000_0000;

pub const BUF_LEN: usize = 512;

pub const BLOCK_SIZE: usize = 1; // Currently supported block size is 1 byte (byte transfer)

/// Maximum MCU SRAM aperture size (1 MiB) in the MCU local and Caliptra AXI maps.
const MAX_MCU_SRAM_APERTURE_SIZE: u32 = 1024 * 1024;

/// Subscription IDs for asynchronous notifications.
mod dma_subscribe {
    pub const XFER_DONE: u32 = 0;
}

mod dma_cmd {
    pub const SET_BYTE_XFER_COUNT: u32 = 0;
    pub const SET_SRC_ADDR: u32 = 1;
    pub const SET_DEST_ADDR: u32 = 2;
    pub const XFER_AXI_TO_AXI: u32 = 3;
    pub const TRANSLATE_LOCAL_TO_CPTRA_AXI: u32 = 5;
}

#[derive(Default)]
pub struct App {
    pub source_address: Option<u64>,
    pub dest_address: Option<u64>,
    pub length: usize,
}

pub struct Dma<'a> {
    // The underlying dma storage driver.
    driver: &'a dyn DmaHal,
    // Per-app state.
    apps: Grant<App, UpcallCount<1>, AllowRoCount<0>, AllowRwCount<0>>,
    current_app: OptionalCell<ProcessId>,
    sram_local_base: u32,
    sram_size: u32,
    cptra_sram_axi_base: u32,
}

impl<'a> Dma<'a> {
    pub fn new(
        driver: &'a dyn DmaHal,
        grant: Grant<App, UpcallCount<1>, AllowRoCount<0>, AllowRwCount<0>>,
        sram_local_base: u32,
        sram_size: u32,
        cptra_sram_axi_base: u32,
    ) -> Dma<'a> {
        Dma {
            driver,
            apps: grant,
            current_app: OptionalCell::empty(),
            sram_local_base,
            sram_size,
            cptra_sram_axi_base,
        }
    }

    fn set_source_address(
        &self,
        address: u64,
        processid: Option<ProcessId>,
    ) -> Result<(), ErrorCode> {
        processid.map_or(Err(ErrorCode::FAIL), |processid| {
            self.apps
                .enter(processid, |app, _| {
                    app.source_address = Some(address);
                    Ok(())
                })
                .unwrap_or_else(|err| Err(err.into()))
        })
    }

    fn set_destination_address(
        &self,
        address: u64,
        processid: Option<ProcessId>,
    ) -> Result<(), ErrorCode> {
        processid.map_or(Err(ErrorCode::FAIL), |processid| {
            self.apps
                .enter(processid, |app, _| {
                    app.dest_address = Some(address);
                    Ok(())
                })
                .unwrap_or_else(|err| Err(err.into()))
        })
    }

    fn set_transfer_size(
        &self,
        size: usize,
        processid: Option<ProcessId>,
    ) -> Result<(), ErrorCode> {
        processid.map_or(Err(ErrorCode::FAIL), |processid| {
            self.apps
                .enter(processid, |app, _| {
                    app.length = size;
                    Ok(())
                })
                .unwrap_or_else(|err| Err(err.into()))
        })
    }

    fn validate_axi_endpoint(
        sram_local_base: u32,
        sram_size: u32,
        cptra_sram_axi_base: u32,
        addr: Option<u64>,
        len: usize,
    ) -> Result<(), ErrorCode> {
        let addr = addr.ok_or(ErrorCode::INVAL)?;
        let len_u64 = u64::try_from(len).map_err(|_| ErrorCode::INVAL)?;
        if len_u64 == 0 {
            return Err(ErrorCode::INVAL);
        }
        let end = addr.checked_add(len_u64).ok_or(ErrorCode::SIZE)?;
        let aperture = u64::from(sram_size.max(MAX_MCU_SRAM_APERTURE_SIZE));
        let allowed = u64::from(sram_size);

        for base in [u64::from(sram_local_base), u64::from(cptra_sram_axi_base)] {
            let aperture_end = base.saturating_add(aperture);
            if addr < aperture_end && end > base {
                let allowed_end = base.checked_add(allowed).ok_or(ErrorCode::SIZE)?;
                if addr < base || end > allowed_end {
                    return Err(ErrorCode::SIZE);
                }
            }
        }

        Ok(())
    }

    fn translate_local_to_cptra_axi(
        sram_local_base: u32,
        sram_size: u32,
        cptra_sram_axi_base: u32,
        r2: usize,
        r3: usize,
    ) -> Result<u32, ErrorCode> {
        let local_addr = u32::try_from(r2).map_err(|_| ErrorCode::INVAL)?;
        let len = u32::try_from(r3).map_err(|_| ErrorCode::INVAL)?;

        if len == 0 || !local_addr.is_multiple_of(4) || !len.is_multiple_of(4) {
            return Err(ErrorCode::INVAL);
        }

        if local_addr < sram_local_base {
            return Err(ErrorCode::INVAL);
        }

        let offset = local_addr - sram_local_base;
        let end = offset.checked_add(len).ok_or(ErrorCode::SIZE)?;
        if end > sram_size {
            return Err(ErrorCode::SIZE);
        }

        Ok(cptra_sram_axi_base.wrapping_add(offset))
    }

    fn start_transfer(&self, processid: Option<ProcessId>) -> Result<(), ErrorCode> {
        processid.map_or(Err(ErrorCode::FAIL), |processid| {
            self.apps
                .enter(processid, |app, _| {
                    Self::validate_axi_endpoint(
                        self.sram_local_base,
                        self.sram_size,
                        self.cptra_sram_axi_base,
                        app.source_address,
                        app.length,
                    )?;
                    Self::validate_axi_endpoint(
                        self.sram_local_base,
                        self.sram_size,
                        self.cptra_sram_axi_base,
                        app.dest_address,
                        app.length,
                    )?;
                    self.driver.configure_transfer(
                        app.length,
                        BLOCK_SIZE,
                        app.source_address,
                        app.dest_address,
                    )?;
                    let set_current_app = self.current_app.is_none();
                    if set_current_app {
                        self.current_app.set(processid);
                    }
                    let res =
                        self.driver
                            .start_transfer(DmaRoute::AxiToAxi, DmaRoute::AxiToAxi, false);
                    if res.is_err() && set_current_app {
                        self.current_app.clear();
                    }
                    res
                })
                .unwrap_or_else(|err| Err(err.into()))
        })
    }
}

impl DmaClient for Dma<'_> {
    fn transfer_complete(&self, status: DmaStatus) {
        if let Some(processid) = self.current_app.take() {
            let _ = self.apps.enter(processid, move |_, kernel_data| {
                // Signal the app.
                kernel_data
                    .schedule_upcall(dma_subscribe::XFER_DONE as usize, (status as usize, 0, 0))
                    .ok();
            });
        };
    }

    fn transfer_error(&self, error: DmaError) {
        if let Some(processid) = self.current_app.take() {
            let _ = self.apps.enter(processid, move |_, kernel_data| {
                // Signal the app.
                kernel_data
                    .schedule_upcall(dma_subscribe::XFER_DONE as usize, (error as usize, 0, 0))
                    .ok();
            });
        };
    }
}

/// Provide an interface for userland.
impl SyscallDriver for Dma<'_> {
    fn command(
        &self,
        command_num: usize,
        r2: usize,
        r3: usize,
        processid: ProcessId,
    ) -> CommandReturn {
        match command_num as u32 {
            dma_cmd::SET_BYTE_XFER_COUNT => match self.set_transfer_size(r2, Some(processid)) {
                Ok(()) => CommandReturn::success(),
                Err(e) => CommandReturn::failure(e),
            },
            dma_cmd::SET_SRC_ADDR => {
                let addr: u64 = ((r3 as u64) << 32) | (r2 as u64);
                match self.set_source_address(addr, Some(processid)) {
                    Ok(()) => CommandReturn::success(),
                    Err(e) => CommandReturn::failure(e),
                }
            }
            dma_cmd::SET_DEST_ADDR => {
                let addr: u64 = ((r3 as u64) << 32) | (r2 as u64);
                match self.set_destination_address(addr, Some(processid)) {
                    Ok(()) => CommandReturn::success(),
                    Err(e) => CommandReturn::failure(e),
                }
            }
            dma_cmd::XFER_AXI_TO_AXI => {
                // Start the transfer
                match self.start_transfer(Some(processid)) {
                    Ok(()) => CommandReturn::success(),
                    Err(e) => CommandReturn::failure(e),
                }
            }
            dma_cmd::TRANSLATE_LOCAL_TO_CPTRA_AXI => match Self::translate_local_to_cptra_axi(
                self.sram_local_base,
                self.sram_size,
                self.cptra_sram_axi_base,
                r2,
                r3,
            ) {
                Ok(axi_addr) => CommandReturn::success_u32(axi_addr),
                Err(e) => CommandReturn::failure(e),
            },

            _ => CommandReturn::failure(ErrorCode::NOSUPPORT),
        }
    }

    fn allocate_grant(&self, processid: ProcessId) -> Result<(), kernel::process::Error> {
        self.apps.enter(processid, |_, _| {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMULATOR_SRAM_BASE: u32 = 0x4000_0000;
    const CPTRA_SRAM_AXI_BASE: u32 = 0xA8C0_0000;
    // The devel runtime SRAM is 0xF_6000 bytes (the ROM patch blob is above it); the last
    // 4 KiB are persistent storage.
    const DEVEL_DMA_SRAM_SIZE: u32 = 0x000F_6000 - 0x1000;
    const RELEASE_DMA_SRAM_SIZE: u32 = 0x0008_0000 - 0x1000;

    #[test]
    fn translate_local_to_cptra_axi_excludes_reserved_storage() {
        // Valid translation right up to _sstorage in devel (0xF_6000 - 4 KiB) and release (512 KiB - 4 KiB)
        assert_eq!(
            Dma::translate_local_to_cptra_axi(
                EMULATOR_SRAM_BASE,
                DEVEL_DMA_SRAM_SIZE,
                CPTRA_SRAM_AXI_BASE,
                (EMULATOR_SRAM_BASE + DEVEL_DMA_SRAM_SIZE - 64) as usize,
                64,
            ),
            Ok(CPTRA_SRAM_AXI_BASE + DEVEL_DMA_SRAM_SIZE - 64)
        );
        assert_eq!(
            Dma::translate_local_to_cptra_axi(
                EMULATOR_SRAM_BASE,
                RELEASE_DMA_SRAM_SIZE,
                CPTRA_SRAM_AXI_BASE,
                (EMULATOR_SRAM_BASE + RELEASE_DMA_SRAM_SIZE - 64) as usize,
                64,
            ),
            Ok(CPTRA_SRAM_AXI_BASE + RELEASE_DMA_SRAM_SIZE - 64)
        );

        // Buffer starting inside or overlapping _sstorage.._estorage is rejected
        for (base, dma_sram_size) in [
            (EMULATOR_SRAM_BASE, DEVEL_DMA_SRAM_SIZE),
            (EMULATOR_SRAM_BASE, RELEASE_DMA_SRAM_SIZE),
            (CPTRA_SRAM_AXI_BASE, RELEASE_DMA_SRAM_SIZE),
        ] {
            let sstorage = base + dma_sram_size;
            assert_eq!(
                Dma::translate_local_to_cptra_axi(
                    base,
                    dma_sram_size,
                    CPTRA_SRAM_AXI_BASE,
                    sstorage as usize,
                    64,
                ),
                Err(ErrorCode::SIZE)
            );
            assert_eq!(
                Dma::translate_local_to_cptra_axi(
                    base,
                    dma_sram_size,
                    CPTRA_SRAM_AXI_BASE,
                    (sstorage - 4) as usize,
                    8,
                ),
                Err(ErrorCode::SIZE)
            );
        }
    }

    #[test]
    fn validate_axi_endpoint_blocks_reserved_storage_and_allows_staging() {
        for (base, dma_sram_size) in [
            (EMULATOR_SRAM_BASE, DEVEL_DMA_SRAM_SIZE),
            (EMULATOR_SRAM_BASE, RELEASE_DMA_SRAM_SIZE),
            (CPTRA_SRAM_AXI_BASE, RELEASE_DMA_SRAM_SIZE),
        ] {
            // Allowed non-storage MCU SRAM buffer
            assert_eq!(
                Dma::validate_axi_endpoint(
                    base,
                    dma_sram_size,
                    CPTRA_SRAM_AXI_BASE,
                    Some(u64::from(base + dma_sram_size - 128)),
                    128,
                ),
                Ok(())
            );
            // Allowed non-MCU-SRAM peripheral ranges (Mailbox SRAM and External/Staging SRAM)
            for ext_addr in [0xA840_0000u64, 0xA880_0000u64, 0xB00C_0000u64] {
                assert_eq!(
                    Dma::validate_axi_endpoint(
                        base,
                        dma_sram_size,
                        CPTRA_SRAM_AXI_BASE,
                        Some(ext_addr),
                        512,
                    ),
                    Ok(())
                );
            }
            // Disallowed: local or Caliptra AXI view of _sstorage.._estorage
            for sstorage in [
                u64::from(base + dma_sram_size),
                u64::from(CPTRA_SRAM_AXI_BASE + dma_sram_size),
            ] {
                assert_eq!(
                    Dma::validate_axi_endpoint(
                        base,
                        dma_sram_size,
                        CPTRA_SRAM_AXI_BASE,
                        Some(sstorage),
                        64,
                    ),
                    Err(ErrorCode::SIZE)
                );
                assert_eq!(
                    Dma::validate_axi_endpoint(
                        base,
                        dma_sram_size,
                        CPTRA_SRAM_AXI_BASE,
                        Some(sstorage - 16),
                        32,
                    ),
                    Err(ErrorCode::SIZE)
                );
            }
        }
    }
}
