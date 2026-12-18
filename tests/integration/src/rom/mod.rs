// Licensed under the Apache-2.0 license

#[cfg(hw_capability = "rom-patching")]
mod rom_patch_harness;
mod test_ecc_errors;
mod test_hitless_update;
#[cfg(hw_capability = "rom-i3c-dot-recovery")]
mod test_i3c_services;
mod test_lc_ctrl;
#[cfg(all(not(feature = "fpga_realtime"), hw_capability = "mci-boot-fsm-error"))]
mod test_mci_boot_fsm_error;
mod test_otp_blank_check;
mod test_otp_scramble_check;
mod test_rom_hooks;
#[cfg(not(feature = "fpga_realtime"))]
mod test_rom_measurement;
#[cfg(all(hw_capability = "rom-patching", not(feature = "fpga_realtime")))]
mod test_rom_patch;
// Needs the emulator: it checks the exact fault cause the emulator records.
#[cfg(all(hw_capability = "rom-patching", not(feature = "fpga_realtime")))]
mod test_rom_patch_faults;
#[cfg(all(hw_capability = "rom-patching", feature = "fpga_realtime"))]
mod test_rom_patch_fpga;
#[cfg(hw_capability = "rom-patching")]
mod test_rom_patch_otp;
#[cfg(all(hw_capability = "rom-patching", not(feature = "fpga_realtime")))]
mod test_rom_patch_redirects;
#[cfg(all(hw_capability = "rom-patching", not(feature = "fpga_realtime")))]
mod test_rom_patch_refusals;
mod test_sw_digest_lock;
mod test_vendor_key_policy;
mod test_warm_reset;

// testing this requires enabling the BootFSM breakpoint which is only implemented
// on FPGA for now.
#[cfg(feature = "fpga_realtime")]
mod test_bootfsm_timeout;
