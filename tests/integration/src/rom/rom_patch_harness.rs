// Licensed under the Apache-2.0 license

//! Patch-test inputs come from all-fw.zip on execution runners. Only standalone
//! local runs without a firmware bundle may invoke the shared builder.

use caliptra_mcu_builder::FirmwareBinaries;
#[cfg(not(feature = "fpga_realtime"))]
use caliptra_mcu_builder::RomPatch;
#[cfg(not(feature = "fpga_realtime"))]
use std::collections::HashMap;
#[cfg(not(feature = "fpga_realtime"))]
use std::hash::Hash;
#[cfg(not(feature = "fpga_realtime"))]
use std::path::PathBuf;
use std::sync::LazyLock;
#[cfg(not(feature = "fpga_realtime"))]
use std::sync::Mutex;

#[cfg(not(feature = "fpga_realtime"))]
pub(super) fn memo<K: Eq + Hash, V: Clone>(
    cache: &Mutex<HashMap<K, V>>,
    key: K,
    make: impl FnOnce() -> V,
) -> V {
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    cache.entry(key).or_insert_with(make).clone()
}

fn bundle() -> &'static FirmwareBinaries {
    if std::env::var_os("CPTRA_FIRMWARE_BUNDLE").is_some() {
        let bundle = FirmwareBinaries::from_env().expect("reading supplied firmware bundle");
        assert_eq!(
            bundle
                .rom_patch_artifact("platform.txt")
                .expect("missing patch platform marker"),
            crate::platform().as_bytes(),
            "ROM patch artifacts do not match test platform"
        );
        return bundle;
    }
    static LOCAL: LazyLock<FirmwareBinaries> = LazyLock::new(|| FirmwareBinaries {
        rom_patch_artifacts: caliptra_mcu_builder::rom_patch_tests::build_rom_patch_test_artifacts(
            crate::platform(),
        )
        .expect("preparing local ROM patch test artifacts"),
        ..Default::default()
    });
    &LOCAL
}

pub(super) fn artifact(name: &str) -> Vec<u8> {
    bundle()
        .rom_patch_artifact(name)
        .expect("missing ROM patch artifact")
        .to_vec()
}

#[cfg(not(feature = "fpga_realtime"))]
fn materialize(name: &str) -> PathBuf {
    // Keep extracted ELFs alive for the process.
    static DIRECTORY: LazyLock<tempfile::TempDir> =
        LazyLock::new(|| tempfile::tempdir().expect("creating prepared ROM patch directory"));
    let dir = DIRECTORY.path().join(name);
    std::fs::create_dir_all(&dir).expect("creating case directory");
    for ext in ["bin", "elf"] {
        std::fs::write(
            dir.join("rom").with_extension(ext),
            artifact(&format!("{name}/rom.{ext}")),
        )
        .expect("extracting prepared ROM patch input");
    }
    dir.join("rom.bin")
}

#[cfg(not(feature = "fpga_realtime"))]
pub(super) fn baseline_rom(feature: &str) -> PathBuf {
    materialize(&format!("baseline-{feature}"))
}

#[cfg(not(feature = "fpga_realtime"))]
pub(super) fn patch_case(name: &str) -> RomPatch {
    bundle()
        .rom_patch_test_case(name)
        .expect("reading prepared ROM patch case")
}
