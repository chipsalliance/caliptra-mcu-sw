// Licensed under the Apache-2.0 license

use caliptra_mcu_registers_generated::mci;
use caliptra_mcu_registers_generated::mci::bits::{MboxExecute, MboxTargetStatus};
use caliptra_mcu_romtime::StaticRef;
use std::fs::{File, OpenOptions};
use std::io::{Read, Result as IoResult, Seek, Write};
use std::path::PathBuf;
use std::sync::{atomic, Arc, Mutex};
use std::time::{Duration, Instant};
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};

const PAGE_SIZE: usize = 256;
const ERASE_SIZE: usize = 4096;
const NUM_PAGES: usize = (64 * 1024 * 1024) / PAGE_SIZE;
const IO_COMPLETION_TIMEOUT_MS: u32 = 200;
/// Time between two reads of the target status while waiting for the MCU to release the mailbox.
const RELEASE_POLL_INTERVAL: Duration = Duration::from_micros(50);

#[derive(Debug, Copy, Clone, PartialEq)]
enum FlashOp {
    Read,
    Write,
    Erase,
}

impl FlashOp {
    /// Returns the flash operation for a mailbox command code, or `None` if the code is not
    /// one of the flash driver's.
    fn from_cmd(cmd: u32) -> Option<Self> {
        match cmd {
            1 => Some(FlashOp::Read),
            2 => Some(FlashOp::Write),
            3 => Some(FlashOp::Erase),
            _ => None,
        }
    }
}

pub struct ImaginaryFlashController {
    mci: StaticRef<mci::regs::Mci>,
    flash_file: Arc<Mutex<File>>,
    busy: atomic::AtomicBool,
}

impl ImaginaryFlashController {
    pub fn new(
        mci: StaticRef<mci::regs::Mci>,
        file_name: Option<PathBuf>,
        initial_content: Option<&[u8]>,
    ) -> Self {
        let path = file_name.unwrap_or_else(|| PathBuf::from("imaginary_flash_fpga"));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&path)
            .expect("Failed to open flash file");

        let capacity = NUM_PAGES * PAGE_SIZE;
        let metadata = file.metadata().expect("Failed to get file metadata");
        if metadata.len() < capacity as u64 || initial_content.is_some() {
            file.set_len(capacity as u64)
                .expect("Failed to set file length");
            file.seek(std::io::SeekFrom::Start(0)).unwrap();
            initialize_flash_file(&mut file, capacity, initial_content)
                .expect("Failed to init flash");
        }

        Self {
            mci,
            flash_file: Arc::new(Mutex::new(file)),
            busy: atomic::AtomicBool::new(false),
        }
    }

    pub fn process_flash_ios(&self) {
        if self.busy.load(atomic::Ordering::SeqCst) {
            return;
        }
        // If the MCU sets the EXECUTE bit, begin processing the flash operation.
        if self.mci.mcu_mbox0_csr_mbox_execute.get() != MboxExecute::Execute::SET.value {
            return;
        }

        // Mailbox 0 also carries the commands that a test sends to the firmware. Only the
        // flash driver's command codes are flash requests; the firmware answers the others.
        let cmd = self.mci.mcu_mbox0_csr_mbox_cmd.get();
        let Some(op) = FlashOp::from_cmd(cmd) else {
            return;
        };

        self.busy.store(true, atomic::Ordering::SeqCst);

        let page_num = self.mci.mcu_mbox0_csr_mbox_sram[0].get();
        let page_size = self.mci.mcu_mbox0_csr_mbox_sram[1].get();
        let status_val = match op {
            FlashOp::Read => {
                if page_num < NUM_PAGES as u32 && page_size as usize == PAGE_SIZE {
                    let mut page_buf = vec![0u8; PAGE_SIZE];
                    let io_res = {
                        let mut file = self.flash_file.lock().unwrap();
                        file.seek(std::io::SeekFrom::Start(page_num as u64 * PAGE_SIZE as u64))
                            .and_then(|_| file.read_exact(&mut page_buf))
                    };
                    if io_res.is_ok() {
                        for (i, chunk) in page_buf.chunks(4).enumerate() {
                            let word = chunk
                                .iter()
                                .enumerate()
                                .fold(0u32, |acc, (j, &b)| acc | ((b as u32) << (j * 8)));
                            self.mci.mcu_mbox0_csr_mbox_sram[i].set(word);
                        }
                        self.mci.mcu_mbox0_csr_mbox_dlen.set(PAGE_SIZE as u32);
                        MboxTargetStatus::Status::CmdComplete.value
                    } else {
                        MboxTargetStatus::Status::CmdFailure.value
                    }
                } else {
                    MboxTargetStatus::Status::CmdFailure.value
                }
            }
            FlashOp::Write => {
                if page_num < NUM_PAGES as u32 && page_size as usize == PAGE_SIZE {
                    let mut page_buf = vec![0u8; PAGE_SIZE];
                    for i in 0..(PAGE_SIZE / 4) {
                        let word = self.mci.mcu_mbox0_csr_mbox_sram[2 + i].get();
                        for j in 0..4 {
                            page_buf[i * 4 + j] = ((word >> (j * 8)) & 0xff) as u8;
                        }
                    }
                    let io_res = {
                        let mut file = self.flash_file.lock().unwrap();
                        file.seek(std::io::SeekFrom::Start(page_num as u64 * PAGE_SIZE as u64))
                            .and_then(|_| file.write_all(&page_buf))
                    };
                    if io_res.is_ok() {
                        MboxTargetStatus::Status::CmdComplete.value
                    } else {
                        MboxTargetStatus::Status::CmdFailure.value
                    }
                } else {
                    MboxTargetStatus::Status::CmdFailure.value
                }
            }
            FlashOp::Erase => {
                if page_num < NUM_PAGES as u32 && page_size as usize == PAGE_SIZE {
                    // Erase at sector (ERASE_SIZE) granularity, matching real
                    // flash hardware behavior where the minimum erase unit is
                    // a sector (4 KiB), not a page (256 B).
                    let byte_offset = page_num as usize * PAGE_SIZE;
                    let sector_start = byte_offset - (byte_offset % ERASE_SIZE);
                    let erase_buf = vec![0xFFu8; ERASE_SIZE];
                    let io_res = {
                        let mut file = self.flash_file.lock().unwrap();
                        file.seek(std::io::SeekFrom::Start(sector_start as u64))
                            .and_then(|_| file.write_all(&erase_buf))
                    };
                    if io_res.is_ok() {
                        MboxTargetStatus::Status::CmdComplete.value
                    } else {
                        MboxTargetStatus::Status::CmdFailure.value
                    }
                } else {
                    MboxTargetStatus::Status::CmdFailure.value
                }
            }
        };

        // Update the target status register
        self.mci.mcu_mbox0_csr_mbox_target_status.set(
            caliptra_mcu_mbox_common::target_status::completion_value(status_val),
        );

        // Wait up to 200 ms for the MCU to take the result and release the mailbox. The
        // hardware clears the target status on release and nothing sets it again before the
        // next result is written here, so a release is seen even when the MCU has already
        // started its next request. EXECUTE alone can be set again before it is sampled.
        // The wait ends when the model stops, because the registers must not be read once
        // the subsystem is in reset.
        let timeout = Duration::from_millis(IO_COMPLETION_TIMEOUT_MS as u64);
        let start = Instant::now();
        let state = caliptra_mcu_testing_common::get_emulator_state();
        let running = || {
            state
                .as_ref()
                .map_or(true, |state| state.running.load(atomic::Ordering::Relaxed))
        };
        while running()
            && caliptra_mcu_mbox_common::target_status::is_complete(
                self.mci.mcu_mbox0_csr_mbox_target_status.get(),
            )
        {
            if start.elapsed() > timeout {
                println!("Timeout waiting for the MCU to release the flash mailbox");
                break;
            }
            std::thread::sleep(RELEASE_POLL_INTERVAL);
        }
        self.busy.store(false, atomic::Ordering::SeqCst);
    }
}

fn initialize_flash_file(
    file: &mut File,
    size: usize,
    initial_content: Option<&[u8]>,
) -> IoResult<()> {
    let mut remaining = size;
    if let Some(content) = initial_content {
        let write_size = std::cmp::min(size, content.len());
        file.write_all(&content[..write_size])?;
        remaining -= write_size;
    }
    let chunk = vec![0xff; 1048576]; // 1MB chunk
    while remaining > 0 {
        let write_size = std::cmp::min(remaining, chunk.len());
        file.write_all(&chunk[..write_size])?;
        remaining -= write_size;
    }
    Ok(())
}
