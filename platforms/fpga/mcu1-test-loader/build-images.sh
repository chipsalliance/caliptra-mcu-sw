#!/usr/bin/env bash
# Licensed under the Apache-2.0 license
set -euo pipefail

if (( $# != 1 )); then
    echo "Usage: build-images.sh OUTPUT_DIRECTORY" >&2
    exit 2
fi
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$root"
out=${1:?Usage: build-images.sh OUTPUT_DIRECTORY}
mkdir -p "$out"
out=$(realpath "$out")
for name in mcu1-runtime.elf mcu1-runtime.bin mcu1-rom.elf mcu1-rom.bin; do
    if [[ -e "$out/$name" ]]; then
        echo "Refusing to overwrite $out/$name" >&2
        exit 1
    fi
done
export CALIPTRA_HW_REV=latest
cargo build --locked --release --target riscv32imc-unknown-none-elf \
    -p caliptra-mcu-runtime-fpga --no-default-features \
    --features test-usb-stress-mcu1-htg940
target=${CARGO_TARGET_DIR:-"$root/target"}/riscv32imc-unknown-none-elf/release
cp "$target/caliptra-mcu-runtime-fpga" "$out/mcu1-runtime.elf"
rust-objcopy -O binary "$out/mcu1-runtime.elf" "$out/mcu1-runtime.bin"
MCU1_RUNTIME_BIN="$out/mcu1-runtime.bin" \
    cargo build --locked --release --target riscv32imc-unknown-none-elf \
    -p caliptra-mcu1-test-loader
cp "$target/caliptra-mcu1-test-loader" "$out/mcu1-rom.elf"
rust-objcopy -O binary "$out/mcu1-rom.elf" "$out/mcu1-rom.bin"
bytes=$(stat -c %s "$out/mcu1-rom.bin")
if (( bytes > 131024 )); then
    echo "MCU1 ROM loader/payload exceeds 128 KiB minus digest reservation" >&2
    exit 1
fi
truncate -s 131024 "$out/mcu1-rom.bin"
openssl dgst -sha384 -binary "$out/mcu1-rom.bin" > "$out/rom-digest.tmp"
cat "$out/rom-digest.tmp" >> "$out/mcu1-rom.bin"
rm "$out/rom-digest.tmp"
sha384sum "$out/mcu1-runtime.bin" "$out/mcu1-rom.bin" > "$out/SHA384SUMS"
printf 'MCU1 loader plus runtime: %s bytes (limit 131024)\n' "$bytes"
