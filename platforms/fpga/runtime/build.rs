// Licensed under the Apache-2.0 license

fn main() {
    caliptra_mcu_hw_revision::HardwareRevision::from_env()
        .unwrap_or_else(|error| panic!("{error}"))
        .emit_build_configuration();
    if std::env::var_os("CARGO_FEATURE_TEST_USB_STRESS_MCU1_HTG940").is_some()
        && std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("riscv32")
    {
        let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("mcu1-layout.ld");
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
    }
}
