/*++

Licensed under the Apache-2.0 license.

File Name:

    main.rs

Abstract:

    File contains main entry point for MCU ROM

--*/

#![cfg_attr(target_arch = "riscv32", no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(all(feature = "htg940", not(hw_rev = "latest")))]
compile_error!("HTG-940 USB recovery requires CALIPTRA_HW_REV=latest");

#[cfg(all(feature = "test-lpcip-usb-enumeration", not(hw_rev = "latest")))]
compile_error!("LPCIP USB enumeration requires CALIPTRA_HW_REV=latest");

#[cfg(all(
    target_arch = "riscv32",
    hw_rev = "latest",
    any(
        feature = "test-lpcip-usb-enumeration",
        feature = "test-lpcip-usb-ocp-recovery"
    )
))]
mod usb;

#[cfg(target_arch = "riscv32")]
mod io;
#[cfg(target_arch = "riscv32")]
mod riscv;

#[cfg(any(target_arch = "riscv32", test))]
mod flash;

#[cfg(target_arch = "riscv32")]
#[no_mangle]
pub extern "C" fn main() {
    riscv::rom_entry();
}

#[cfg(all(not(target_arch = "riscv32"), not(test)))]
#[no_mangle]
pub extern "C" fn main() {
    // no-op on x86 just to keep the build clean
    println!("nop");
}
