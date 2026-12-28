# Exported-CDI Signer Context Tests

The `test-signer-context-retention` host tool runs the mailbox signer scenarios
over a test bridge. The integration harness starts the tool and uses a
loopback connection to provide fresh hardware-model boots, raw MCU and Core
mailbox requests, and PL0/PL1 AXI user selection. The tool verifies the results
and exits nonzero on failure. Caliptra Util Host Validator CI runs this same
harness nightly and on manual runs; regular pull-request CI does not run these
scenarios.

Run from the repository root:

```sh
(cd caliptra-util-host && cargo build -p test-signer-context-retention)
SIGNER_CONTEXT_RETENTION_BIN="$PWD/target/caliptra-util-host/debug/test-signer-context-retention" \
  cargo test -p caliptra-mcu-tests-integration --lib -- \
    test_signer_context_retention::test_signer_context_retention \
    --exact --nocapture --include-ignored
```

Use the repository's normal hardware revision selection before building. The
FPGA harness runs the mailbox cases only (`--mailbox-only`); A10 uses an
emulator-specific EKP fixture.

| ID | Coverage |
|---|---|
| A1 | ECDSA-384 certificate chain; ML-DSA-87 chain through LDevID |
| A2 | Sign and verify multiple distinct objects |
| A3 | Accept only supported digest and message sizes |
| A4 | Reject malformed frames and verify full-size SIGN uses only the declared input |
| A5 | Resolve the default and explicit MCU runtime target; reject an unknown target |
| A6 | Allow CERT at PL1, verify the PL1-issued ECDSA certificate against the runtime alias, deny SIGN at PL1, and verify SIGN at PL0 |
| A7 | Reject SIGN before CERT on a fresh boot |
| A8 | Cross-algorithm re-export in both directions |
| A9 | Same-state re-export |
| A10 | Verify EKP reports before and after re-export on the same boot |

The fake-backed failure-injection tests remain in the Measurement API crate.
The B1–B8 update and reset scenarios are not implemented by this tool yet.
