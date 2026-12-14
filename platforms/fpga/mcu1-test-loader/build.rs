// Licensed under the Apache-2.0 license

fn main() {
    println!("cargo:rerun-if-env-changed=MCU1_RUNTIME_BIN");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("riscv32") {
        return;
    }
    let payload = std::env::var("MCU1_RUNTIME_BIN")
        .expect("MCU1_RUNTIME_BIN must name the SRAM-linked MCU1 runtime binary");
    let payload = std::fs::canonicalize(payload).expect("MCU1 runtime binary does not exist");
    let bytes = std::fs::read(&payload).expect("Could not read MCU1 runtime binary");
    let length = bytes.len();
    assert!(
        !bytes.starts_with(b"\x7fELF"),
        "MCU1_RUNTIME_BIN must be raw binary, not ELF"
    );
    assert!(
        length > 0 && length <= 128 * 1024 - 48 && length.is_multiple_of(4),
        "MCU1 runtime must be nonempty, word-aligned, and fit in the ROM payload budget"
    );
    println!("cargo:rustc-env=MCU1_RUNTIME_BIN={}", payload.display());
    println!("cargo:rerun-if-changed={}", payload.display());
    let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("loader-layout.ld");
    println!("cargo:rerun-if-changed={}", script.display());
    println!("cargo:rustc-link-arg=-T{}", script.display());
}
