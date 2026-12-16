/*++

Licensed under the Apache-2.0 license.

File Name:

    otp.rs

Abstract:

    OpenTitan OTP Open Source Controller emulated device.
    Supports 32-bit and 64-bit DAI access granularity with blank-check
    enforcement matching hardware behavior.

--*/
use caliptra_emu_bus::{Clock, ReadWriteRegister, Timer};
use caliptra_emu_types::{RvAddr, RvData};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_mcu_emulator_registers_generated::otp::OtpGenerated;
use caliptra_mcu_registers_generated::fuses::{self};
use caliptra_mcu_registers_generated::otp_ctrl::bits::{DirectAccessCmd, OtpStatus};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
use std::rc::Rc;
#[allow(unused_imports)] // Rust compiler doesn't like these
use tock_registers::interfaces::{Readable, Writeable};

/// OTP Digest constant default from caliptra-ss/src/fuse_ctrl/rtl/otp_ctrl_part_pkg.sv
const DIGEST_CONST: u128 = 0xF98C48B1F93772844A22D4B78FE0266F;
/// OTP Digest IV default from caliptra-ss/src/fuse_ctrl/rtl/otp_ctrl_part_pkg.sv
const DIGEST_IV: u64 = 0x90C7F21F6224F027;

const TOTAL_SIZE: usize = fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE;

/// Used to hold the state that is saved between emulator runs.
#[derive(Deserialize, Serialize)]
struct OtpState {
    partitions: Vec<u8>,
    calculate_digests_on_reset: HashSet<usize>,
    digests: Vec<u32>,
}

#[derive(Default, Clone)]
pub struct OtpArgs {
    pub fips_zeroization_cmd: Rc<Cell<bool>>,
    pub file_name: Option<PathBuf>,
    pub raw_memory: Option<Vec<u8>>,
    pub owner_pk_hash: Option<[u8; 48]>,
    pub vendor_pk_hash: Option<[u8; 48]>,
    pub vendor_pqc_type: Option<FwVerificationPqcKeyType>,
    pub soc_manifest_svn: Option<u8>,
    pub mcu_runtime_svn: Option<u8>,
    pub soc_manifest_max_svn: Option<u8>,
    pub vendor_hashes_prod_partition: Option<Vec<u8>>,
    pub vendor_test_partition: Option<Vec<u8>>,
    pub idevid_manufacturer_serial_number: Option<[u8; 16]>,
    /// Raw lifecycle partition data (LIFECYCLE_MEM_SIZE bytes) to provision.
    /// If set, written to the LIFE_CYCLE partition in OTP.
    pub lifecycle_state: Option<Vec<u8>>,
}

//#[derive(Bus)]
#[allow(dead_code)]
pub struct Otp {
    /// File to store the OTP partitions.
    file: Option<File>,
    direct_access_address: u32,
    direct_access_buffer: u32,
    direct_access_buffer_hi: u32,
    direct_access_cmd: ReadWriteRegister<u32, DirectAccessCmd::Register>,
    status: ReadWriteRegister<u32, OtpStatus::Register>,
    /// DAI error code, read from the error code register at `DAI_ERR_CODE_INDEX`.
    /// 0 = NoError, 4 = MacroWriteBlankError, 5 = AccessError.
    dai_err_code: u32,
    timer: Timer,
    partitions: Rc<RefCell<Vec<u8>>>,
    digests: [u32; fuses::OTP_PARTITIONS.len() * 2],
    /// Partitions to calculate digests for on reset.
    calculate_digests_on_reset: HashSet<usize>,
    generated: OtpGenerated,
    fips_zeroization_cmd: Rc<Cell<bool>>,
    /// Log of DAI read / write / digest commands, if enabled with
    /// `enable_dai_log`.
    dai_log: Option<Rc<RefCell<Vec<String>>>>,
}

// Ensure that we save the state before we drop the OTP instance.
impl Drop for Otp {
    fn drop(&mut self) {
        self.save_to_file().unwrap();
        if let Some(file) = &mut self.file {
            file.sync_all().unwrap();
        }
    }
}

#[allow(dead_code)]
impl Otp {
    pub fn new(clock: &Clock, args: OtpArgs) -> Result<Self, std::io::Error> {
        let file = if let Some(path) = args.file_name {
            Some(
                std::fs::File::options()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(path)?,
            )
        } else {
            None
        };

        let mut partitions = vec![0u8; TOTAL_SIZE];

        if let Some(raw_memory) = args.raw_memory {
            if raw_memory.len() > TOTAL_SIZE {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Raw memory is too large",
                ))?;
            }
            partitions[..raw_memory.len()].copy_from_slice(&raw_memory);
        }

        let partitions = Rc::new(RefCell::new(partitions));

        let mut otp = Self {
            file,
            direct_access_address: 0,
            direct_access_buffer: 0,
            direct_access_buffer_hi: 0,
            direct_access_cmd: 0u32.into(),
            status: OtpStatus::DaiIdle::SET.value.into(),
            dai_err_code: 0,
            calculate_digests_on_reset: HashSet::new(),
            timer: Timer::new(clock),
            partitions,
            digests: [0; fuses::OTP_PARTITIONS.len() * 2],
            generated: OtpGenerated::default(),
            fips_zeroization_cmd: args.fips_zeroization_cmd.clone(),
            dai_log: None,
        };
        otp.read_from_file()?;
        if let Some(mut vendor_pk_hash) = args.vendor_pk_hash {
            swap_endianness(&mut vendor_pk_hash);
            otp.partitions.borrow_mut()[fuses::VENDOR_HASHES_MANUF_PARTITION_BYTE_OFFSET
                ..fuses::VENDOR_HASHES_MANUF_PARTITION_BYTE_OFFSET + 48]
                .copy_from_slice(&vendor_pk_hash);
        }
        if let Some(mut owner_pk_hash) = args.owner_pk_hash {
            swap_endianness(&mut owner_pk_hash);
            let offset = fuses::OTP_CPTRA_SS_OWNER_PK_HASH.byte_offset;
            let size = fuses::OTP_CPTRA_SS_OWNER_PK_HASH.byte_size;
            otp.partitions.borrow_mut()[offset..offset + size].copy_from_slice(&owner_pk_hash);
        }
        // Encode as bit-count + duplication to match the fuse layout
        // (OneHotLinear{MajorityVote,Or}, bits: 2, duplication: 3):
        // MLDSA = thermometer value 1 (bit 0 set), duplicated 3x = 0b000111 = 0x07.
        // LMS   = thermometer value 2 (bits 0-1 set), duplicated 3x = 0b111111 = 0x3F.
        if let Some(pqc_type) = args.vendor_pqc_type {
            let val: u8 = match pqc_type {
                FwVerificationPqcKeyType::MLDSA => 0x07,
                FwVerificationPqcKeyType::LMS => 0x3F,
            };
            otp.partitions.borrow_mut()[fuses::VENDOR_HASHES_MANUF_PARTITION_BYTE_OFFSET + 48] =
                val;
        }
        {
            let mut partitions = otp.partitions.borrow_mut();
            if let Some(serial_number) = args.idevid_manufacturer_serial_number {
                const MANUFACTURER_SERIAL_NUMBER_OFFSET: usize = 12 * size_of::<u32>();
                let start = fuses::OTP_CPTRA_CORE_IDEVID_CERT_IDEVID_ATTR.byte_offset
                    + MANUFACTURER_SERIAL_NUMBER_OFFSET;
                let end = start + serial_number.len();
                if partitions[start..end].iter().all(|&byte| byte == 0) {
                    partitions[start..end].copy_from_slice(&serial_number);
                }
            }

            if let Some(max_svn) = args.soc_manifest_max_svn {
                let start = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN.byte_offset;
                partitions[start..start + 4].copy_from_slice(&u32::from(max_svn).to_le_bytes());
            }
            if let Some(soc_manifest_svn) = args.soc_manifest_svn {
                let svn_bitmap = Self::svn_to_bitmap(soc_manifest_svn as u32);
                let start = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_SVN.byte_offset;
                partitions[start..start + svn_bitmap.len()].copy_from_slice(&svn_bitmap);
            }
            if let Some(mcu_runtime_svn) = args.mcu_runtime_svn {
                #[cfg(hw_capability = "mcu-rt-svn-fuse")]
                {
                    if mcu_runtime_svn > 128 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("MCU runtime SVN {} exceeds maximum 128", mcu_runtime_svn),
                        ));
                    }
                    let svn_bitmap = Self::svn_to_bitmap(mcu_runtime_svn as u32);
                    let start = fuses::OTP_MCU_RUNTIME_SVN.byte_offset;
                    partitions[start..start + svn_bitmap.len()].copy_from_slice(&svn_bitmap);
                }
                #[cfg(not(hw_capability = "mcu-rt-svn-fuse"))]
                {
                    let _ = mcu_runtime_svn;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "MCU runtime SVN fuse is not supported on this hardware revision",
                    ));
                }
            }

            if let Some(vendor_hashes_prod_partition) = args.vendor_hashes_prod_partition {
                let dst_start = fuses::VENDOR_HASHES_PROD_PARTITION_BYTE_OFFSET;
                let max_len = fuses::VENDOR_HASHES_PROD_PARTITION_BYTE_SIZE;
                let copy_len = vendor_hashes_prod_partition.len().min(max_len);
                partitions[dst_start..dst_start + copy_len]
                    .copy_from_slice(&vendor_hashes_prod_partition[..copy_len]);
            }
            if let Some(vendor_test_partition) = args.vendor_test_partition {
                let dst_start = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET;
                let max_len = fuses::VENDOR_TEST_PARTITION_BYTE_SIZE;
                let copy_len = vendor_test_partition.len().min(max_len);
                partitions[dst_start..dst_start + copy_len]
                    .copy_from_slice(&vendor_test_partition[..copy_len]);
            }

            // Provision lifecycle fuses if provided and current fuses are blank.
            if let Some(lc_data) = args.lifecycle_state {
                let lc_start = fuses::LIFE_CYCLE_BYTE_OFFSET;
                let lc_end = lc_start + fuses::LIFE_CYCLE_BYTE_SIZE;
                let current_lc = &partitions[lc_start..lc_end];
                if current_lc.iter().all(|&b| b == 0) {
                    let copy_len = lc_data.len().min(fuses::LIFE_CYCLE_BYTE_SIZE);
                    partitions[lc_start..lc_start + copy_len].copy_from_slice(&lc_data[..copy_len]);
                }
            }
        }

        // if there were digests that were pending a reset, then calculate them now
        otp.calculate_digests()?;
        Ok(otp)
    }

    /// Memory map size.
    pub fn mmap_size(&self) -> RvAddr {
        4096
    }

    /// Returns a clone of the shared partitions reference.
    /// This allows the model to hold a reference to the OTP memory.
    pub fn partitions_ref(&self) -> Rc<RefCell<Vec<u8>>> {
        self.partitions.clone()
    }

    /// Extract the raw lifecycle partition bytes from OTP partition data.
    /// Returns None if the lifecycle region is all zeros (unprovisioned).
    pub fn lifecycle_bytes_from_partitions(partitions: &[u8]) -> Option<Vec<u8>> {
        let lc_start = fuses::LIFE_CYCLE_BYTE_OFFSET;
        let lc_end = lc_start + fuses::LIFE_CYCLE_BYTE_SIZE;
        if partitions.len() < lc_end {
            return None;
        }
        let lc_data = &partitions[lc_start..lc_end];
        if lc_data.iter().all(|&b| b == 0) {
            None
        } else {
            Some(lc_data.to_vec())
        }
    }

    /// Read the lifecycle partition bytes from a saved OTP file.
    /// Returns None if file doesn't exist, is empty, or lifecycle is unprovisioned.
    pub fn read_lifecycle_from_file(path: &Path) -> Option<Vec<u8>> {
        let mut file = File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        if len == 0 {
            return None;
        }
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).ok()?;
        let state: OtpState = serde_json::from_slice(&contents).ok()?;
        Self::lifecycle_bytes_from_partitions(&state.partitions)
    }

    /// Start logging DAI read / write / digest commands, one line per
    /// command, and return the shared log. Callers drain it as they go.
    pub fn enable_dai_log(&mut self) -> Rc<RefCell<Vec<String>>> {
        self.dai_log
            .get_or_insert_with(|| Rc::new(RefCell::new(Vec::new())))
            .clone()
    }

    fn log_dai(&self, entry: impl FnOnce() -> String) {
        if let Some(log) = &self.dai_log {
            log.borrow_mut().push(entry());
        }
    }

    #[cfg(hw_rev = "latest")]
    fn vendor_hash_write_locked(&mut self, addr: usize) -> bool {
        use caliptra_mcu_emulator_registers_generated::otp::OtpPeripheral;

        let manuf_start = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0.byte_offset;
        let manuf_end = fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0.byte_offset
            + fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0.byte_size;
        if (manuf_start..manuf_end).contains(&addr) {
            return self.generated.read_manuf_pk_hash_volatile_lock() & 1 != 0;
        }

        // Production hash/PQC pairs are contiguous; bit 0 protects slot 1.
        let prod_start = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_1.byte_offset;
        let prod_end = fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_15.byte_offset
            + fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_15.byte_size;
        let slot_size = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_2.byte_offset - prod_start;
        (prod_start..prod_end).contains(&addr)
            && self.generated.read_vendor_pk_hash_volatile_lock()
                & (1 << ((addr - prod_start) / slot_size))
                != 0
    }

    fn calculate_digests(&mut self) -> Result<(), std::io::Error> {
        let partitions = self.calculate_digests_on_reset.clone();
        for partition in partitions {
            self.calculate_digest(partition);
        }
        self.calculate_digests_on_reset.clear();
        self.save_to_file()
    }

    fn calculate_digest(&mut self, partition: usize) {
        let p = match fuses::OTP_PARTITIONS.get(partition) {
            Some(p) => p,
            None => return,
        };
        // Skip lifecycle partition — it has no software/hardware digest
        if !p.sw_digest && !p.hw_digest {
            return;
        }
        let addr = p.byte_offset;
        let size = p.byte_size;
        let partitions = self.partitions.borrow();
        let digest = caliptra_mcu_otp_digest::caliptra_mcu_otp_digest(
            &partitions[addr..addr + size],
            DIGEST_IV,
            DIGEST_CONST,
        );
        self.digests[partition * 2] = (digest & 0xffff_ffff) as u32;
        self.digests[partition * 2 + 1] = (digest >> 32) as u32;
    }

    fn get_state(&self) -> OtpState {
        OtpState {
            partitions: self.partitions.borrow().clone(),
            calculate_digests_on_reset: self.calculate_digests_on_reset.clone(),
            digests: self.digests.to_vec(),
        }
    }

    fn load_state(&mut self, state: &OtpState) {
        *self.partitions.borrow_mut() = state.partitions.clone();
        self.calculate_digests_on_reset = state.calculate_digests_on_reset.clone();
        self.digests.copy_from_slice(&state.digests);
    }

    fn read_from_file(&mut self) -> Result<(), std::io::Error> {
        if let Some(file) = &mut self.file {
            if file.metadata()?.len() > 0 {
                file.rewind()?;
                let state: OtpState = serde_json::from_reader(file)?;
                self.load_state(&state);
            }
        }
        Ok(())
    }

    fn save_to_file(&mut self) -> Result<(), std::io::Error> {
        let state = self.get_state();
        if let Some(file) = &mut self.file {
            file.rewind()?;
            serde_json::to_writer(file, &state)?;
        }
        Ok(())
    }

    fn digest_bytes(&self) -> Vec<u8> {
        self.digests
            .iter()
            .flat_map(|x| x.to_le_bytes().to_vec())
            .collect()
    }

    pub fn svn_to_bitmap(svn: u32) -> [u8; 16] {
        let n = if svn > 128 { 128 } else { svn };

        // Build a 128-bit value with the lowest `n` bits set.
        // Shifting by 128 is invalid, so handle that case explicitly.
        let val: u128 = if n == 0 {
            0
        } else if n == 128 {
            u128::MAX
        } else {
            (1u128 << n) - 1
        };

        val.to_le_bytes()
    }
}

/// OTP error codes matching the hardware definition.
const OTP_ERR_MACRO_WRITE_BLANK: u32 = 4;
const OTP_ERR_ACCESS: u32 = 5;

/// Index of the error code register of the DAI. The DAI follows the
/// partitions (`DaiIdx` in the RTL).
const DAI_ERR_CODE_INDEX: usize = fuses::OTP_PARTITIONS.len();
// `read_err_code_rf_err_code_24` handles the register at `DAI_ERR_CODE_INDEX`.
const _: () = assert!(DAI_ERR_CODE_INDEX == 24);

/// Returns true if `byte_addr` falls within a 64-bit access granule region.
/// Secret partition data, digest fields, and trailing ZER markers use 64-bit
/// granularity; ordinary non-secret partition data uses 32-bit granularity.
fn is_64bit_granule(byte_addr: usize) -> bool {
    for p in fuses::OTP_PARTITIONS {
        if byte_addr < p.byte_offset || byte_addr >= p.byte_offset + p.byte_size {
            continue;
        }
        // Secret (scrambled) partitions use 64-bit granules for all data.
        if p.secret {
            return true;
        }
        // Digest fields always use 64-bit granules.
        if let Some(digest_off) = p.digest_offset {
            if byte_addr >= digest_off && byte_addr < digest_off + 8 {
                return true;
            }
        }
        // Zeroizable partitions have a trailing 64-bit ZER marker.
        if p.zeroizable {
            let zer_offset = p.byte_offset + p.byte_size - 8;
            if byte_addr >= zer_offset && byte_addr < zer_offset + 8 {
                return true;
            }
        }
        return false;
    }
    false
}

/// Returns the PRESENT scrambling key for a secret partition, or None if
/// the address is in a non-secret partition.
fn scramble_key_for_addr(byte_addr: usize) -> Option<u128> {
    for (i, p) in fuses::OTP_PARTITIONS.iter().enumerate() {
        if byte_addr < p.byte_offset || byte_addr >= p.byte_offset + p.byte_size {
            continue;
        }
        return match i {
            1 => Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[0]),
            2 => Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[1]),
            3 => Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[2]),
            4 => Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[3]),
            5 => Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[4]),
            7 => Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[6]),
            13 => Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[5]),
            _ => None,
        };
    }
    None
}

impl caliptra_mcu_emulator_registers_generated::otp::OtpPeripheral for Otp {
    fn generated(&mut self) -> Option<&mut OtpGenerated> {
        Some(&mut self.generated)
    }

    fn read_otp_status(&mut self) -> caliptra_emu_bus::ReadWriteRegister<u32, OtpStatus::Register> {
        ReadWriteRegister::new(self.status.reg.get())
    }

    fn write_direct_access_address(
        &mut self,
        val: ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessAddress::Register,
        >,
    ) {
        let val = val.reg.get();
        if (val as usize) < TOTAL_SIZE {
            self.direct_access_address = val;
        }
    }

    fn read_direct_access_address(
        &mut self,
    ) -> ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessAddress::Register,
    > {
        self.direct_access_address.into()
    }

    fn write_direct_access_cmd(
        &mut self,
        val: ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessCmd::Register,
        >,
    ) {
        let val = val.reg.get();
        if val.count_ones() > 1 {
            return;
        };
        self.direct_access_cmd.reg.set(val);
        self.timer.schedule_poll_in(2);
        self.status.reg.set(OtpStatus::DaiIdle::CLEAR.value);
    }

    fn read_dai_rdata_rf_direct_access_rdata_0(&mut self) -> RvData {
        self.direct_access_buffer
    }

    fn read_dai_rdata_rf_direct_access_rdata_1(&mut self) -> RvData {
        self.direct_access_buffer_hi
    }

    fn read_err_code_rf_err_code_24(
        &mut self,
    ) -> caliptra_emu_bus::ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::otp_ctrl::bits::ErrCodeRegT::Register,
    > {
        caliptra_emu_bus::ReadWriteRegister::new(self.dai_err_code)
    }

    fn read_dai_wdata_rf_direct_access_wdata_0(&mut self) -> RvData {
        self.direct_access_buffer
    }

    fn write_dai_wdata_rf_direct_access_wdata_0(&mut self, val: RvData) {
        self.direct_access_buffer = val;
    }

    fn write_dai_wdata_rf_direct_access_wdata_1(&mut self, val: RvData) {
        self.direct_access_buffer_hi = val;
    }

    /// Called by Bus::poll() to indicate that time has passed
    fn poll(&mut self) {
        if self.fips_zeroization_cmd.get() {
            self.fips_zeroization_cmd.set(false);
            let mut partitions = self.partitions.borrow_mut();
            let secret_ranges = [
                (
                    fuses::SECRET_MANUF_PARTITION_BYTE_OFFSET,
                    fuses::SECRET_MANUF_PARTITION_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_0_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_0_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_1_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_1_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_2_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_2_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_3_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_3_BYTE_SIZE,
                ),
                (
                    fuses::VENDOR_SECRET_PROD_PARTITION_BYTE_OFFSET,
                    fuses::VENDOR_SECRET_PROD_PARTITION_BYTE_SIZE,
                ),
            ];
            for (offset, size) in secret_ranges {
                let end = (offset + size).min(partitions.len());
                for byte in &mut partitions[offset..end] {
                    *byte = 0;
                }
            }
        }

        if self.direct_access_cmd.reg.get() == 0 {
            return;
        }

        // Clear any previous DAI error before processing a new command.
        self.dai_err_code = 0;

        if self.direct_access_cmd.reg.read(DirectAccessCmd::Wr) == 1 {
            let use_64 = is_64bit_granule(self.direct_access_address as usize);
            // Align address to the access granule (mask low 2 or 3 bits)
            let addr = if use_64 {
                (self.direct_access_address & 0xffff_fff8) as usize
            } else {
                (self.direct_access_address & 0xffff_fffc) as usize
            };

            #[cfg(hw_rev = "latest")]
            let write_locked = self.vendor_hash_write_locked(addr);
            #[cfg(hw_rev = "2.1")]
            let write_locked = false;

            let mut blank_error = false;
            if !write_locked && addr + 4 <= TOTAL_SIZE {
                let mut partitions = self.partitions.borrow_mut();
                let current_lo = u32::from_le_bytes([
                    partitions[addr],
                    partitions[addr + 1],
                    partitions[addr + 2],
                    partitions[addr + 3],
                ]);

                // Blank check: writing must not attempt to clear already-set bits
                if (current_lo & self.direct_access_buffer) != current_lo {
                    blank_error = true;
                }

                if use_64 && addr + 8 <= TOTAL_SIZE {
                    let current_hi = u32::from_le_bytes([
                        partitions[addr + 4],
                        partitions[addr + 5],
                        partitions[addr + 6],
                        partitions[addr + 7],
                    ]);
                    if (current_hi & self.direct_access_buffer_hi) != current_hi {
                        blank_error = true;
                    }

                    if !blank_error {
                        // OTP can only burn bits from 0 to 1, never clear bits.
                        let mut new_lo = current_lo | self.direct_access_buffer;
                        let mut new_hi = current_hi | self.direct_access_buffer_hi;
                        if let Some(key) = scramble_key_for_addr(addr) {
                            let plaintext = ((new_hi as u64) << 32) | new_lo as u64;
                            let scrambled = caliptra_mcu_otp_digest::otp_scramble(plaintext, key);
                            new_lo = scrambled as u32;
                            new_hi = (scrambled >> 32) as u32;
                        }
                        partitions[addr..addr + 4].copy_from_slice(&new_lo.to_le_bytes());
                        partitions[addr + 4..addr + 8].copy_from_slice(&new_hi.to_le_bytes());
                    }
                } else if !blank_error {
                    let new_lo = current_lo | self.direct_access_buffer;
                    partitions[addr..addr + 4].copy_from_slice(&new_lo.to_le_bytes());
                }
            }

            if write_locked {
                self.dai_err_code = OTP_ERR_ACCESS;
            } else if blank_error {
                self.dai_err_code = OTP_ERR_MACRO_WRITE_BLANK;
            }
            if self.dai_err_code != 0 {
                self.status
                    .reg
                    .set(OtpStatus::DaiIdle::SET.value | OtpStatus::DaiError::SET.value);
            }

            self.log_dai(|| {
                format!(
                    "DAI WR  @ 0x{:04x}: data=0x{:08x}_{:08x}{}",
                    addr,
                    self.direct_access_buffer_hi,
                    self.direct_access_buffer,
                    match self.dai_err_code {
                        OTP_ERR_ACCESS => " (access error)",
                        OTP_ERR_MACRO_WRITE_BLANK => " (blank error)",
                        _ => "",
                    }
                )
            });
            // reset direct access
            self.direct_access_cmd.reg.set(0);
            self.direct_access_address = 0;
            self.direct_access_buffer = 0;
            self.direct_access_buffer_hi = 0;
        } else if self.direct_access_cmd.reg.read(DirectAccessCmd::Rd) == 1 {
            self.direct_access_cmd.reg.set(0);
            let use_64 = is_64bit_granule(self.direct_access_address as usize);
            // Align address to the access granule (mask low 2 or 3 bits).
            let addr = if use_64 {
                (self.direct_access_address & 0xffff_fff8) as usize
            } else {
                (self.direct_access_address & 0xffff_fffc) as usize
            };
            if addr + 4 <= TOTAL_SIZE {
                let mut buf = [0; 4];
                let partitions = self.partitions.borrow();
                if let Some(key) = scramble_key_for_addr(addr) {
                    // Scrambled partitions use 8-byte granules. Align the read
                    // to the 8-byte boundary so the DAI read data registers hold
                    // the whole granule, matching hardware behavior.
                    buf.copy_from_slice(&partitions[addr..addr + 4]);
                    let lo = u32::from_le_bytes(buf);
                    buf.copy_from_slice(&partitions[addr + 4..addr + 8]);
                    let hi = u32::from_le_bytes(buf);
                    let scrambled = ((hi as u64) << 32) | lo as u64;
                    let plaintext = caliptra_mcu_otp_digest::otp_unscramble(scrambled, key);
                    self.direct_access_buffer = plaintext as u32;
                    self.direct_access_buffer_hi = (plaintext >> 32) as u32;
                } else {
                    buf.copy_from_slice(&partitions[addr..addr + 4]);
                    self.direct_access_buffer = u32::from_le_bytes(buf);
                    if use_64 && addr + 8 <= TOTAL_SIZE {
                        buf.copy_from_slice(&partitions[addr + 4..addr + 8]);
                        self.direct_access_buffer_hi = u32::from_le_bytes(buf);
                    } else {
                        self.direct_access_buffer_hi = 0;
                    }
                }
            }
            self.log_dai(|| {
                format!(
                    "DAI RD  @ 0x{:04x}: data=0x{:08x}_{:08x}",
                    addr, self.direct_access_buffer_hi, self.direct_access_buffer
                )
            });
            // reset direct access
            self.direct_access_cmd.reg.set(0);
            self.direct_access_address = 0;
        } else if self.direct_access_cmd.reg.read(DirectAccessCmd::Digest) == 1 {
            // clear bottom two bits
            let addr = (self.direct_access_address & 0xffff_fffc) as usize;
            if let Some(partition) = fuses::OTP_PARTITIONS
                .iter()
                .position(|p| addr == p.byte_offset)
            {
                let p = &fuses::OTP_PARTITIONS[partition];
                // Only schedule digest calculation for partitions that have a digest
                if p.sw_digest || p.hw_digest {
                    self.calculate_digests_on_reset.insert(partition);
                }
            }
            self.log_dai(|| {
                format!(
                    "DAI DIG @ 0x{:04x}: partition={:?}",
                    addr,
                    fuses::OTP_PARTITIONS
                        .iter()
                        .position(|p| addr == p.byte_offset)
                )
            });
        }

        // Set idle status so that users know operations have completed.
        // Only set plain idle if no error was flagged earlier in this poll.
        if self.dai_err_code == 0 {
            self.status.reg.set(OtpStatus::DaiIdle::SET.value);
        }
    }

    /// Called by Bus::warm_reset() to reset the device.
    fn warm_reset(&mut self) {
        self.calculate_digests().unwrap();
    }
}

/// Convert the slice to hardware format
fn swap_endianness(value: &mut [u8]) {
    for i in (0..value.len()).step_by(4) {
        value[i..i + 4].reverse();
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use caliptra_mcu_emulator_registers_generated::otp::OtpPeripheral;
    #[allow(unused_imports)]
    use tock_registers::interfaces::{Readable, Writeable};

    const HEK_RATCHET_SEED_SIZE: usize = 32;

    #[test]
    fn preserves_raw_soc_manifest_svn_limits_unless_overridden() {
        let clock = Clock::new();
        let offset = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN.byte_offset;
        let mut raw = vec![0; fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE];
        raw[offset] = 7;
        let preserved = Otp::new(
            &clock,
            OtpArgs {
                raw_memory: Some(raw.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(preserved.partitions.borrow()[offset], 7);
        let overridden = Otp::new(
            &clock,
            OtpArgs {
                raw_memory: Some(raw),
                soc_manifest_max_svn: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(overridden.partitions.borrow()[offset], 0);
        let default = Otp::new(&clock, OtpArgs::default()).unwrap();
        assert_eq!(default.partitions.borrow()[offset], 0);
    }

    #[test]
    fn test_soc_manifest_svn_initialization_preserves_runtime_svn() {
        let clock = Clock::new();
        let otp = Otp::new(
            &clock,
            OtpArgs {
                soc_manifest_svn: Some(9),
                soc_manifest_max_svn: Some(13),
                ..Default::default()
            },
        )
        .unwrap();
        let partitions = otp.partitions.borrow();
        let runtime = fuses::OTP_CPTRA_CORE_RUNTIME_SVN.byte_offset;
        let soc = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_SVN.byte_offset;
        let maximum = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN.byte_offset;
        assert_eq!(&partitions[runtime..runtime + 16], &[0; 16]);
        assert_eq!(&partitions[soc..soc + 16], &Otp::svn_to_bitmap(9));
        assert_eq!(&partitions[maximum..maximum + 4], &13u32.to_le_bytes());
    }

    #[test]
    fn test_bootup() {
        let clock = Clock::new();
        let mut otp = Otp::new(
            &clock,
            OtpArgs {
                vendor_pqc_type: Some(FwVerificationPqcKeyType::MLDSA),
                ..Default::default()
            },
        )
        .unwrap();
        // simulate post-bootup flow
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        otp.write_integrity_check_period(0x3_FFFFu32);
        otp.write_consistency_check_period(0x3FF_FFFFu32);
        otp.write_check_timeout(0b10_0000u32);
        otp.write_check_regwen(0u32.into());
        // one-off integrity check
        otp.write_check_trigger(0b11u32.into());
        // simulate post-bootup flow
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        otp.write_integrity_check_period(0x3_FFFFu32);
        otp.write_consistency_check_period(0x3FF_FFFFu32);
        otp.write_check_timeout(0b10_0000u32);
        otp.write_check_regwen(0u32.into());
        // one-off integrity check
        otp.write_check_trigger(0b11u32.into());

        // assert_eq!(
        //     Status::CHECK_PENDING::SET.value,
        //     otp.status.reg.read(Status::CHECK_PENDING)
        // );
        // disable integrity checks
        otp.write_check_trigger_regwen(0u32.into());
        // block read access to the SW managed partitions
        otp.write_vendor_test_partition_read_lock(0u32.into());
    }

    #[test]
    fn test_idevid_manufacturer_serial_number_provisioning() {
        const SERIAL_NUMBER_OFFSET: usize = 12 * size_of::<u32>();
        let start =
            fuses::OTP_CPTRA_CORE_IDEVID_CERT_IDEVID_ATTR.byte_offset + SERIAL_NUMBER_OFFSET;
        let serial_number = [0xA5; 16];

        let clock = Clock::new();
        let otp = Otp::new(
            &clock,
            OtpArgs {
                idevid_manufacturer_serial_number: Some(serial_number),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(&otp.partitions.borrow()[start..start + 16], &serial_number);

        let mut raw_memory = vec![0u8; TOTAL_SIZE];
        raw_memory[start..start + 16].fill(0x5A);
        let otp = Otp::new(
            &clock,
            OtpArgs {
                raw_memory: Some(raw_memory),
                idevid_manufacturer_serial_number: Some(serial_number),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(&otp.partitions.borrow()[start..start + 16], &[0x5A; 16]);
    }

    #[test]
    fn test_write_and_read() {
        let clock = Clock::new();
        let mut otp = Otp::new(
            &clock,
            OtpArgs {
                vendor_pqc_type: Some(FwVerificationPqcKeyType::MLDSA),
                ..Default::default()
            },
        )
        .unwrap();

        // Only write the data portion (32-bit granule). The last 8 bytes are
        // the digest field which uses 64-bit granule and different addressing.
        let data_words = (fuses::VENDOR_TEST_PARTITION_BYTE_SIZE - 8) / 4;

        // write the vendor partition data area
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        for i in 0..data_words {
            otp.write_dai_wdata_rf_direct_access_wdata_0(i as u32);
            otp.write_direct_access_address(
                ((fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET + i * 4) as u32).into(),
            );
            otp.write_direct_access_cmd(2u32.into());
            // wait for idle
            assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::CLEAR.value);
            for _ in 0..1000 {
                if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                    break;
                }
                otp.poll();
            }
            // check that we are idle with no errors
            assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        }

        // read the vendor partition data area
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        for i in 0..data_words {
            otp.write_direct_access_address(
                ((fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET + i * 4) as u32).into(),
            );
            otp.write_direct_access_cmd(1u32.into());
            // wait for idle
            assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::CLEAR.value);
            for _ in 0..1000 {
                if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                    break;
                }
                otp.poll();
            }
            // check that we are idle with no errors
            assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
            // read the data
            let data = otp.read_dai_rdata_rf_direct_access_rdata_0();
            assert_eq!(data, i as u32);
        }
    }

    #[test]
    fn test_digest() {
        let clock = Clock::new();
        let mut otp = Otp::new(
            &clock,
            OtpArgs {
                vendor_pqc_type: Some(FwVerificationPqcKeyType::MLDSA),
                ..Default::default()
            },
        )
        .unwrap();

        // Only write the data portion (exclude the 8-byte digest field)
        let data_words = (fuses::VENDOR_TEST_PARTITION_BYTE_SIZE - 8) / 4;
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        for i in 0..data_words {
            otp.write_dai_wdata_rf_direct_access_wdata_0(i as u32);
            otp.write_direct_access_address(
                ((fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET + i * 4) as u32).into(),
            );
            otp.write_direct_access_cmd(2u32.into());
            assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::CLEAR.value);
            for _ in 0..1000 {
                if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                    break;
                }
                otp.poll();
            }
            assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        }

        // trigger a digest
        otp.write_direct_access_address((fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32).into());
        otp.write_direct_access_cmd(4u32.into());
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::CLEAR.value);
        for _ in 0..1000 {
            if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                break;
            }
            otp.poll();
        }
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
        // Digest should not be updated until warm_reset
        let old_lo = otp.digests[18];
        let old_hi = otp.digests[19];
        otp.warm_reset();
        // After reset the digest should be computed and non-zero
        assert_ne!(otp.digests[18], 0, "digest lo should be non-zero");
        assert_ne!(otp.digests[19], 0, "digest hi should be non-zero");
        assert!(
            otp.digests[18] != old_lo || otp.digests[19] != old_hi,
            "digest should change after reset"
        );
    }

    /// Write-then-rewrite: writing the same value should succeed (no blank error),
    /// but writing a value that would clear bits should fail with MacroWriteBlankError.
    #[test]
    fn test_blank_check() {
        let clock = Clock::new();
        let mut otp = Otp::new(
            &clock,
            OtpArgs {
                vendor_pqc_type: Some(FwVerificationPqcKeyType::MLDSA),
                ..Default::default()
            },
        )
        .unwrap();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32;

        // First write: 0xFF00_FF00 should succeed on blank OTP
        otp.write_dai_wdata_rf_direct_access_wdata_0(0xFF00_FF00);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        otp.poll();
        assert_eq!(
            otp.status.reg.get(),
            OtpStatus::DaiIdle::SET.value,
            "first write should succeed"
        );
        assert_eq!(otp.dai_err_code, 0);

        // Re-write same value: should succeed (OR produces same result)
        otp.write_dai_wdata_rf_direct_access_wdata_0(0xFF00_FF00);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        otp.poll();
        assert_eq!(
            otp.status.reg.get(),
            OtpStatus::DaiIdle::SET.value,
            "rewrite of same value should succeed"
        );
        assert_eq!(otp.dai_err_code, 0);

        // Write superset: should succeed (only setting more bits)
        otp.write_dai_wdata_rf_direct_access_wdata_0(0xFFFF_FFFF);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        otp.poll();
        assert_eq!(
            otp.status.reg.get(),
            OtpStatus::DaiIdle::SET.value,
            "writing superset should succeed"
        );
        assert_eq!(otp.dai_err_code, 0);

        // Write value that would clear bits: should fail
        otp.write_dai_wdata_rf_direct_access_wdata_0(0x0000_0001);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        otp.poll();
        assert_ne!(
            otp.status.reg.get() & OtpStatus::DaiError::SET.value,
            0,
            "clearing bits should produce DaiError"
        );
        assert_eq!(otp.dai_err_code, OTP_ERR_MACRO_WRITE_BLANK);
        assert_eq!(otp.dai_err_code, OTP_ERR_MACRO_WRITE_BLANK);
    }

    /// A failed DAI command reports its error code in the register that
    /// follows those of the partitions.
    #[test]
    fn test_dai_err_code_register() {
        use caliptra_emu_bus::Bus;
        use caliptra_emu_types::RvSize;
        use caliptra_mcu_emulator_registers_generated::otp::OtpBus;
        use caliptra_mcu_registers_generated::otp_ctrl::regs::OtpCtrl;

        let clock = Clock::new();
        let mut otp = Otp::new(&clock, OtpArgs::default()).unwrap();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32;
        dai_write(&mut otp, addr, 0xf);
        // Clearing a set bit fails the blank check.
        dai_write(&mut otp, addr, 0x1);

        let mut bus = OtpBus {
            periph: Box::new(otp),
        };
        let partition_0 = std::mem::offset_of!(OtpCtrl, err_code_rf_err_code_0) as u32;
        let dai = partition_0 + 4 * DAI_ERR_CODE_INDEX as u32;
        assert_eq!(bus.read(RvSize::Word, dai), Ok(OTP_ERR_MACRO_WRITE_BLANK));
        assert_eq!(bus.read(RvSize::Word, partition_0), Ok(0));
    }

    /// A DAI error stays until the next command.
    #[test]
    fn test_dai_error_is_kept_until_next_command() {
        let clock = Clock::new();
        let mut otp = Otp::new(&clock, OtpArgs::default()).unwrap();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32;
        dai_write(&mut otp, addr, 0xf);
        dai_write(&mut otp, addr, 0x1);

        otp.poll();
        assert_eq!(otp.dai_err_code, OTP_ERR_MACRO_WRITE_BLANK);
        assert_eq!(
            otp.status.reg.get(),
            OtpStatus::DaiIdle::SET.value | OtpStatus::DaiError::SET.value
        );

        assert_eq!(dai_read(&mut otp, addr), 0xf);
        assert_eq!(otp.dai_err_code, 0);
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
    }

    #[test]
    #[cfg(hw_rev = "latest")]
    fn test_vendor_pk_hash_volatile_lock_enforces_dai_writes() {
        for (slot, hash, pqc) in [
            (
                0,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0,
            ),
            (
                1,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_1,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_1,
            ),
            (
                8,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_8,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_8,
            ),
            (
                15,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_15,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_15,
            ),
        ] {
            let clock = Clock::new();
            let mut otp = Otp::new(&clock, OtpArgs::default()).unwrap();
            let addresses = [
                hash.byte_offset,
                hash.byte_offset + hash.byte_size - 4,
                pqc.byte_offset,
            ];
            for addr in addresses {
                dai_write(&mut otp, addr as u32, 1);
                assert_eq!(otp.dai_err_code, 0);
            }
            if slot == 0 {
                otp.write_manuf_pk_hash_volatile_lock(1);
                otp.write_manuf_pk_hash_volatile_lock(0);
            } else {
                otp.write_vendor_pk_hash_volatile_lock(1 << (slot - 1));
                otp.write_vendor_pk_hash_volatile_lock(0);
            }

            let original = otp.partitions.borrow().clone();
            for addr in addresses {
                dai_write(&mut otp, addr as u32, 3);
                assert_eq!(
                    otp.dai_err_code, OTP_ERR_ACCESS,
                    "slot {slot}, addr {addr:#x}"
                );
                assert_eq!(
                    otp.status.reg.get(),
                    OtpStatus::DaiIdle::SET.value | OtpStatus::DaiError::SET.value,
                );
                assert_eq!(*otp.partitions.borrow(), original);
                otp.poll();
                assert_eq!(otp.dai_err_code, OTP_ERR_ACCESS);
                assert_eq!(dai_read(&mut otp, addr as u32), 1);
                assert_eq!(otp.dai_err_code, 0);
                assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);
            }
            for addr in [hash.byte_offset - 4, pqc.byte_offset + pqc.byte_size] {
                dai_write(&mut otp, addr as u32, 3);
                assert_eq!(otp.dai_err_code, 0, "neighbor of slot {slot}: {addr:#x}");
                assert_eq!(dai_read(&mut otp, addr as u32), 3);
            }
        }
    }

    #[test]
    #[cfg(hw_rev = "latest")]
    fn test_vendor_pk_hash_lock_banks_are_independent() {
        let clock = Clock::new();
        let mut otp = Otp::new(&clock, OtpArgs::default()).unwrap();
        otp.write_manuf_pk_hash_volatile_lock(1 << 31);
        otp.write_vendor_pk_hash_volatile_lock((1 << 31) | 1);

        let manuf = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0.byte_offset as u32;
        dai_write(&mut otp, manuf, 1);
        assert_eq!(otp.dai_err_code, 0);
        assert_eq!(dai_read(&mut otp, manuf), 1);

        otp.write_manuf_pk_hash_volatile_lock(1);
        dai_write(&mut otp, manuf, 3);
        assert_eq!(otp.dai_err_code, OTP_ERR_ACCESS);

        let unlocked = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_2.byte_offset as u32;
        dai_write(&mut otp, unlocked, 1);
        assert_eq!(otp.dai_err_code, 0);
        assert_eq!(dai_read(&mut otp, unlocked), 1);
    }

    /// Helper: DAI write a 32-bit value at the given byte address.
    fn dai_write(otp: &mut Otp, addr: u32, val: u32) {
        otp.write_dai_wdata_rf_direct_access_wdata_0(val);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        for _ in 0..100 {
            otp.poll();
            if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                break;
            }
        }
    }

    /// Helper: DAI write both data registers at the given byte address.
    fn dai_write_pair(otp: &mut Otp, addr: u32, lo: u32, hi: u32) {
        otp.write_dai_wdata_rf_direct_access_wdata_0(lo);
        otp.write_dai_wdata_rf_direct_access_wdata_1(hi);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        for _ in 0..100 {
            otp.poll();
            if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                break;
            }
        }
    }

    /// Helper: DAI read both data registers from the given byte address.
    fn dai_read_pair(otp: &mut Otp, addr: u32) -> (u32, u32) {
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(1u32.into());
        for _ in 0..100 {
            otp.poll();
            if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                break;
            }
        }
        (
            otp.read_dai_rdata_rf_direct_access_rdata_0(),
            otp.read_dai_rdata_rf_direct_access_rdata_1(),
        )
    }

    /// Helper: DAI read a 32-bit value from the given byte address.
    fn dai_read(otp: &mut Otp, addr: u32) -> u32 {
        dai_read_pair(otp, addr).0
    }

    #[test]
    fn test_hek_digest_and_zer_reads_use_64bit_granules() {
        let clock = Clock::new();
        let digest = 0x1122_3344_5566_7788u64;
        let zer_marker = 0x99aa_bbcc_ddee_ff00u64;
        let hek_partition_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_0.byte_offset;
        let digest_offset = hek_partition_offset + HEK_RATCHET_SEED_SIZE;
        let zer_offset = digest_offset + 8;
        let mut raw_memory = vec![0u8; fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE];
        raw_memory[digest_offset..digest_offset + 8].copy_from_slice(&digest.to_le_bytes());
        raw_memory[zer_offset..zer_offset + 8].copy_from_slice(&zer_marker.to_le_bytes());

        let mut otp = Otp::new(
            &clock,
            OtpArgs {
                raw_memory: Some(raw_memory),
                ..Default::default()
            },
        )
        .unwrap();

        let (digest_lo, digest_hi) = dai_read_pair(&mut otp, digest_offset as u32);
        assert_eq!(digest_lo, digest as u32);
        assert_eq!(digest_hi, (digest >> 32) as u32);
        let digest_upper_word = dai_read(&mut otp, (digest_offset + 4) as u32);
        assert_eq!(
            digest_upper_word, digest_lo,
            "word reads into the upper half of a HEK digest granule must align to the 64-bit granule"
        );
        assert_ne!(
            digest_upper_word,
            (digest >> 32) as u32,
            "old 32-bit read_data-style reads must not reconstruct the HEK digest correctly"
        );

        let (zer_lo, zer_hi) = dai_read_pair(&mut otp, zer_offset as u32);
        assert_eq!(zer_lo, zer_marker as u32);
        assert_eq!(zer_hi, (zer_marker >> 32) as u32);
        let zer_upper_word = dai_read(&mut otp, (zer_offset + 4) as u32);
        assert_eq!(
            zer_upper_word, zer_lo,
            "word reads into the upper half of a HEK ZER granule must align to the 64-bit granule"
        );
        assert_ne!(
            zer_upper_word,
            (zer_marker >> 32) as u32,
            "old 32-bit read_data-style reads must not reconstruct the HEK ZER marker correctly"
        );
    }

    #[test]
    fn test_hek_digest_and_zer_writes_use_64bit_granules() {
        let clock = Clock::new();
        let digest = 0x1122_3344_5566_7788u64;
        let zer_marker = 0x99aa_bbcc_ddee_ff00u64;
        let hek_partition_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_0.byte_offset;
        let seed_word_offset = hek_partition_offset + 4;
        let digest_offset = hek_partition_offset + HEK_RATCHET_SEED_SIZE;
        let zer_offset = digest_offset + 8;
        let mut otp = Otp::new(&clock, OtpArgs::default()).unwrap();

        dai_write(&mut otp, seed_word_offset as u32, 0xa5a5_5a5a);
        assert_eq!(dai_read(&mut otp, seed_word_offset as u32), 0xa5a5_5a5a);

        dai_write_pair(
            &mut otp,
            digest_offset as u32,
            digest as u32,
            (digest >> 32) as u32,
        );
        assert_eq!(otp.dai_err_code, 0);
        assert_eq!(
            dai_read_pair(&mut otp, digest_offset as u32),
            (digest as u32, (digest >> 32) as u32)
        );

        dai_write_pair(
            &mut otp,
            zer_offset as u32,
            zer_marker as u32,
            (zer_marker >> 32) as u32,
        );
        assert_eq!(otp.dai_err_code, 0);
        assert_eq!(
            dai_read_pair(&mut otp, zer_offset as u32),
            (zer_marker as u32, (zer_marker >> 32) as u32)
        );
    }

    #[test]
    fn test_secret_partition_scrambling() {
        let clock = Clock::new();
        let mut otp = Otp::new(&clock, OtpArgs::default()).unwrap();

        // Write a known 64-bit value to the secret_manuf_partition via DAI
        let addr = fuses::SECRET_MANUF_PARTITION_BYTE_OFFSET;
        let plaintext_lo: u32 = 0xDEADBEEF;
        let plaintext_hi: u32 = 0xCAFEBABE;

        // DAI 64-bit write
        otp.write_dai_wdata_rf_direct_access_wdata_0(plaintext_lo);
        otp.write_dai_wdata_rf_direct_access_wdata_1(plaintext_hi);
        otp.write_direct_access_address((addr as u32).into());
        otp.write_direct_access_cmd(2u32.into()); // write command
        for _ in 0..1000 {
            if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                break;
            }
            otp.poll();
        }
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);

        // Read raw memory (bypassing DAI) to verify scrambled storage
        let (raw_lo, raw_hi) = {
            let raw = otp.partitions.borrow();
            let lo = u32::from_le_bytes(raw[addr..addr + 4].try_into().unwrap());
            let hi = u32::from_le_bytes(raw[addr + 4..addr + 8].try_into().unwrap());
            (lo, hi)
        };

        // The raw data should NOT equal the plaintext (it should be scrambled)
        let plaintext_u64 = ((plaintext_hi as u64) << 32) | plaintext_lo as u64;
        let raw_u64 = ((raw_hi as u64) << 32) | raw_lo as u64;
        assert_ne!(
            raw_u64, plaintext_u64,
            "Raw OTP data should be scrambled, not plaintext"
        );

        // Verify that otp_scramble produces the same result
        let expected_scrambled = caliptra_mcu_otp_digest::otp_scramble(
            plaintext_u64,
            caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[0],
        );
        assert_eq!(
            raw_u64, expected_scrambled,
            "Raw OTP data should match otp_scramble output"
        );

        // Read back through DAI and verify we get plaintext
        otp.write_direct_access_address((addr as u32).into());
        otp.write_direct_access_cmd(1u32.into()); // read command
        for _ in 0..1000 {
            if otp.status.reg.read(OtpStatus::DaiIdle) != 0 {
                break;
            }
            otp.poll();
        }
        assert_eq!(otp.status.reg.get(), OtpStatus::DaiIdle::SET.value);

        let read_lo = otp.read_dai_rdata_rf_direct_access_rdata_0();
        let read_hi = otp.read_dai_rdata_rf_direct_access_rdata_1();
        assert_eq!(read_lo, plaintext_lo, "DAI read lo should return plaintext");
        assert_eq!(read_hi, plaintext_hi, "DAI read hi should return plaintext");
    }

    #[test]
    fn test_mcu_runtime_svn_otp_provisioning() {
        let clock = Clock::new();
        #[cfg(hw_capability = "mcu-rt-svn-fuse")]
        {
            let otp = Otp::new(
                &clock,
                OtpArgs {
                    mcu_runtime_svn: Some(37),
                    ..Default::default()
                },
            )
            .unwrap();
            let start = fuses::OTP_MCU_RUNTIME_SVN.byte_offset;
            let len = fuses::OTP_MCU_RUNTIME_SVN.byte_size;
            assert_eq!(
                &otp.partitions.borrow()[start..start + len],
                &Otp::svn_to_bitmap(37)
            );

            let err = Otp::new(
                &clock,
                OtpArgs {
                    mcu_runtime_svn: Some(129),
                    ..Default::default()
                },
            )
            .err()
            .expect("SVN > 128 should fail");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
        #[cfg(not(hw_capability = "mcu-rt-svn-fuse"))]
        {
            let err = Otp::new(
                &clock,
                OtpArgs {
                    mcu_runtime_svn: Some(1),
                    ..Default::default()
                },
            )
            .err()
            .expect("MCU runtime SVN should be unsupported on 2.1");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}
