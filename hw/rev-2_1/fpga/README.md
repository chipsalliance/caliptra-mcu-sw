<!-- Licensed under the Apache-2.0 license -->

# Caliptra 2.1 Subsystem FPGA Runtime and JTAG Assets

FPGA synthesis sources, wrapper register definitions, board setup documentation
and bitstream builds are maintained in
[caliptra-infra](https://github.com/chipsalliance/caliptra-infra/tree/main/hw/2.1/subsystem/fpga).
SD card image builds are maintained in
[caliptra-infra/ci-tools/fpga-image](https://github.com/chipsalliance/caliptra-infra/tree/main/ci-tools/fpga-image).

This directory retains:

- `bitstream_manifests/subsystem.toml`: prebuilt image selection for CI and FPGA bootstrap.
- `kernel-modules/`: host-side runtime helper drivers.
- `launch_openocd.sh` and `openocd_ss.txt`: JTAG debugging support.
- `i3c_driver_board/`: I3C adapter board documentation.

See the [MCU FPGA guide](../../../docs/src/fpga.md) for firmware testing.
