// Licensed under the Apache-2.0 license

//! Burn the Caliptra-owned SVN floors requested by the MCU runtime SVN
//! header: `CPTRA_CORE_RUNTIME_SVN` and `CPTRA_CORE_SOC_MANIFEST_SVN`.
//!
//! Caliptra Core cannot write its own fuses, so MCU ROM is the OTP
//! writer for the subsystem. The new floors come from the authenticated
//! SVN header. Before any burn, MCU ROM checks each floor against the
//! running image reported by `FW_INFO`, so that a floor never rejects the
//! image that is running on the next cold boot:
//!
//! * `caliptra_runtime_min_svn <= FW_INFO.fw_svn`
//! * `soc_manifest_min_svn <= FW_INFO.soc_manifest_current_svn` and
//!   `soc_manifest_min_svn <= CPTRA_CORE_SOC_MANIFEST_MAX_SVN`

use crate::{fatal_error, RomEnv};
use caliptra_api::mailbox::{CommandId, FwInfoResp, MailboxReqHeader};
use caliptra_mcu_error::McuError;
use caliptra_mcu_registers_generated::fuses::{
    FuseEntryInfo, OTP_CPTRA_CORE_RUNTIME_SVN, OTP_CPTRA_CORE_SOC_MANIFEST_SVN,
};
use caliptra_mcu_romtime::{CaliptraSoC, McuComponentSvnManifest, Otp};
use core::fmt::Write;
use zerocopy::{FromBytes, IntoBytes};

/// Both fuses are 128 raw bits with linear-OR semantics: the logical
/// floor equals the number of trailing 1 bits.
pub(crate) const CALIPTRA_SVN_BITS: u32 = 128;

/// Running SVNs and limits that bound the Caliptra-owned floors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CaliptraOwnedSvnBounds {
    /// `FW_INFO.fw_svn`.
    fw_svn: u32,
    /// `FW_INFO.soc_manifest_current_svn`.
    soc_manifest_current_svn: u32,
    /// `CPTRA_CORE_SOC_MANIFEST_MAX_SVN`.
    soc_manifest_max_svn: u32,
}

/// Validate the header's Caliptra-owned floors against `FW_INFO` (and,
/// for the SoC manifest floor, `CPTRA_CORE_SOC_MANIFEST_MAX_SVN`) before
/// any OTP write, so that no floor can exceed the running image and
/// brick the next boot. No OTP writes. Caller must have verified
/// `CPTRA_CORE_ANTI_ROLLBACK_DISABLE` is not set.
pub(crate) fn check_caliptra_owned_svns(env: &mut RomEnv, manifest: &McuComponentSvnManifest) {
    if manifest.caliptra_runtime_min_svn == 0 && manifest.soc_manifest_min_svn == 0 {
        return;
    }
    let mut bounds = query_fw_info_svns(&mut env.soc_manager);
    if manifest.soc_manifest_min_svn > 0 {
        bounds.soc_manifest_max_svn = read_soc_manifest_max_svn(&env.otp);
    }
    if let Err(err) = check_floors(
        manifest.caliptra_runtime_min_svn,
        manifest.soc_manifest_min_svn,
        &bounds,
    ) {
        caliptra_mcu_romtime::println!(
            "[mcu-rom] SVN header floors (caliptra_runtime_min_svn {}, soc_manifest_min_svn {}) \
             exceed FW_INFO.fw_svn {}, FW_INFO.soc_manifest_current_svn {} or \
             CPTRA_CORE_SOC_MANIFEST_MAX_SVN {}",
            manifest.caliptra_runtime_min_svn,
            manifest.soc_manifest_min_svn,
            bounds.fw_svn,
            bounds.soc_manifest_current_svn,
            bounds.soc_manifest_max_svn
        );
        fatal_error(err);
    }
}

/// Check each non-zero floor against its bounds. A floor of 0 requests
/// no update and is always accepted.
fn check_floors(
    caliptra_runtime_min_svn: u8,
    soc_manifest_min_svn: u8,
    bounds: &CaliptraOwnedSvnBounds,
) -> Result<(), McuError> {
    let runtime_floor = u32::from(caliptra_runtime_min_svn);
    if runtime_floor > bounds.fw_svn {
        return Err(McuError::ROM_CALIPTRA_RUNTIME_SVN_BURN_ERROR);
    }
    let soc_floor = u32::from(soc_manifest_min_svn);
    if soc_floor > 0
        && (soc_floor > bounds.soc_manifest_current_svn || soc_floor > bounds.soc_manifest_max_svn)
    {
        return Err(McuError::ROM_SOC_MANIFEST_SVN_BURN_ERROR);
    }
    Ok(())
}

/// Apply the header's Caliptra-owned SVN burns. Caller must have run
/// [`check_caliptra_owned_svns`] first; only OTP HW errors fatal here.
pub(crate) fn burn_caliptra_owned_svns(env: &mut RomEnv, manifest: &McuComponentSvnManifest) {
    if manifest.caliptra_runtime_min_svn > 0 {
        burn_svn(
            &env.otp,
            OTP_CPTRA_CORE_RUNTIME_SVN,
            manifest.caliptra_runtime_min_svn.into(),
        );
    }
    if manifest.soc_manifest_min_svn > 0 {
        burn_svn(
            &env.otp,
            OTP_CPTRA_CORE_SOC_MANIFEST_SVN,
            manifest.soc_manifest_min_svn.into(),
        );
    }
}

fn burn_fatal() -> ! {
    caliptra_mcu_romtime::println!("[mcu-rom] Caliptra-owned SVN burn failed");
    fatal_error(McuError::ROM_CALIPTRA_RUNTIME_SVN_BURN_ERROR);
}

/// Read the running SVNs from `FW_INFO`; `soc_manifest_max_svn` is left 0.
fn query_fw_info_svns(soc_manager: &mut CaliptraSoC) -> CaliptraOwnedSvnBounds {
    // Safety: `MailboxReqHeader` is `repr(C)` with size 4; transmuting
    // an all-zero header to `[u32; 1]` is sound.
    let mut req_u32: [u32; core::mem::size_of::<MailboxReqHeader>() / 4] =
        unsafe { core::mem::transmute(MailboxReqHeader { chksum: 0 }) };
    let mut resp_u32 = [0u32; core::mem::size_of::<FwInfoResp>() / 4];

    if soc_manager
        .exec_mailbox_req_u32(CommandId::FW_INFO.into(), &mut req_u32, &mut resp_u32)
        .is_err()
    {
        burn_fatal();
    }
    match FwInfoResp::ref_from_bytes(resp_u32.as_bytes()) {
        Ok(resp) => CaliptraOwnedSvnBounds {
            fw_svn: resp.fw_svn,
            soc_manifest_current_svn: resp.soc_manifest_current_svn,
            soc_manifest_max_svn: 0,
        },
        Err(_) => burn_fatal(),
    }
}

/// `CPTRA_CORE_SOC_MANIFEST_MAX_SVN` is a plain 32-bit value, read as
/// the MCU runtime `FuseIncreaseMinSvn` command reads it.
fn read_soc_manifest_max_svn(otp: &Otp) -> u32 {
    match otp.read_cptra_core_soc_manifest_max_svn() {
        Ok(bytes) => u32::from_le_bytes(bytes),
        Err(_) => burn_fatal(),
    }
}

/// Advance `entry` to `target` (with read-back verification) when it
/// exceeds the current fuse floor.
fn burn_svn(otp: &Otp, entry: &'static FuseEntryInfo, target: u32) {
    if target > CALIPTRA_SVN_BITS {
        caliptra_mcu_romtime::println!("[mcu-rom] {} target {} too large", entry.name, target);
        fatal_error(McuError::ROM_CALIPTRA_RUNTIME_SVN_BURN_ERROR);
    }

    let current_words = read_svn_words(otp, entry);
    let current = decode_svn(&current_words);
    if target <= current {
        return;
    }

    let target_words = encode_svn(target);
    let base_word = entry.byte_offset / 4;
    for (i, (cur, tgt)) in current_words.iter().zip(target_words.iter()).enumerate() {
        if *cur != *tgt && otp.write_word(base_word + i, *tgt).is_err() {
            burn_fatal();
        }
    }

    let new_svn = decode_svn(&read_svn_words(otp, entry));
    if new_svn < target {
        burn_fatal();
    }
    caliptra_mcu_romtime::println!(
        "[mcu-rom] Burned {}: {} -> {}",
        entry.name,
        current,
        new_svn
    );
}

fn read_svn_words(otp: &Otp, entry: &FuseEntryInfo) -> [u32; 4] {
    let mut bytes = [0u8; 16];
    if otp.read_entry_raw(entry, &mut bytes).is_err() {
        burn_fatal();
    }
    let mut words = [0u32; 4];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
    }
    words
}

fn decode_svn(words: &[u32; 4]) -> u32 {
    let mut total = 0u32;
    for w in words.iter() {
        let ones = (!*w).trailing_zeros();
        total += ones;
        if ones < 32 {
            return total;
        }
    }
    total
}

fn encode_svn(svn: u32) -> [u32; 4] {
    let mut words = [0u32; 4];
    let mut remaining = svn.min(CALIPTRA_SVN_BITS);
    for w in words.iter_mut() {
        let n = remaining.min(32);
        *w = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        remaining -= n;
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_svn_handles_zero() {
        assert_eq!(decode_svn(&[0; 4]), 0);
    }

    #[test]
    fn encode_svn_zero_is_empty() {
        assert_eq!(encode_svn(0), [0; 4]);
    }

    #[test]
    fn encode_decode_roundtrip() {
        for svn in [1u32, 7, 31, 32, 33, 63, 64, 65, 127, 128] {
            assert_eq!(decode_svn(&encode_svn(svn)), svn);
        }
    }

    const BOUNDS: CaliptraOwnedSvnBounds = CaliptraOwnedSvnBounds {
        fw_svn: 7,
        soc_manifest_current_svn: 5,
        soc_manifest_max_svn: 6,
    };

    #[test]
    fn check_floors_accepts_no_update() {
        assert_eq!(
            check_floors(0, 0, &CaliptraOwnedSvnBounds::default()),
            Ok(())
        );
    }

    #[test]
    fn check_floors_accepts_soc_manifest_floor_within_bounds() {
        for floor in 1..=5 {
            assert_eq!(check_floors(0, floor, &BOUNDS), Ok(()), "floor {floor}");
        }
        // Equal to both the running SVN and the maximum.
        let bounds = CaliptraOwnedSvnBounds {
            soc_manifest_current_svn: 6,
            ..BOUNDS
        };
        assert_eq!(check_floors(7, 6, &bounds), Ok(()));
    }

    #[test]
    fn check_floors_rejects_soc_manifest_floor_above_running_svn() {
        // The default SoC manifest has SVN 0, so any floor is rejected.
        let bounds = CaliptraOwnedSvnBounds {
            soc_manifest_current_svn: 0,
            ..BOUNDS
        };
        for floor in [1, 5] {
            assert_eq!(
                check_floors(0, floor, &bounds),
                Err(McuError::ROM_SOC_MANIFEST_SVN_BURN_ERROR),
                "floor {floor}"
            );
        }
        // Within the maximum (6) but above the running SVN (5).
        assert_eq!(
            check_floors(0, 6, &BOUNDS),
            Err(McuError::ROM_SOC_MANIFEST_SVN_BURN_ERROR)
        );
    }

    #[test]
    fn check_floors_rejects_soc_manifest_floor_above_max_svn() {
        // Within the running SVN (8) but above the maximum (6).
        let bounds = CaliptraOwnedSvnBounds {
            soc_manifest_current_svn: 8,
            ..BOUNDS
        };
        for floor in [7, 8] {
            assert_eq!(
                check_floors(0, floor, &bounds),
                Err(McuError::ROM_SOC_MANIFEST_SVN_BURN_ERROR),
                "floor {floor}"
            );
        }
        // An unprovisioned maximum rejects every floor.
        let bounds = CaliptraOwnedSvnBounds {
            soc_manifest_max_svn: 0,
            ..BOUNDS
        };
        assert_eq!(
            check_floors(0, 1, &bounds),
            Err(McuError::ROM_SOC_MANIFEST_SVN_BURN_ERROR)
        );
    }

    #[test]
    fn check_floors_keeps_caliptra_runtime_bound() {
        assert_eq!(check_floors(7, 0, &BOUNDS), Ok(()));
        assert_eq!(
            check_floors(8, 0, &BOUNDS),
            Err(McuError::ROM_CALIPTRA_RUNTIME_SVN_BURN_ERROR)
        );
        // A bad runtime floor is reported even when the SoC floor is fine.
        assert_eq!(
            check_floors(8, 5, &BOUNDS),
            Err(McuError::ROM_CALIPTRA_RUNTIME_SVN_BURN_ERROR)
        );
    }

    #[test]
    fn encode_svn_max_is_all_ones() {
        assert_eq!(encode_svn(CALIPTRA_SVN_BITS), [u32::MAX; 4]);
    }
}
