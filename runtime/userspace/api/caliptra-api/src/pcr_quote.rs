// Licensed under the Apache-2.0 license

//! PCR quote queries via Caliptra mailbox — alloc-backed.

use caliptra_api::mailbox::{QuotePcrsEcc384Resp, QuotePcrsMldsa87Resp};
use mcu_error::codes::INVARIANT;
use mcu_error::McuResult;
use zerocopy::{little_endian::U32, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::wire::{
    calc_checksum, CMD_QUOTE_PCRS_ECC384, CMD_QUOTE_PCRS_MLDSA87, MBOX_RESP_HEADER_SIZE,
};
use crate::ScratchAlloc;

const PCR_VALUE_SIZE: usize = 48;
const NUM_PCRS: usize = 32;
const NONCE_SIZE: usize = 32;
const PCRS_OFFSET: usize = MBOX_RESP_HEADER_SIZE;
const PCRS_SIZE: usize = NUM_PCRS * PCR_VALUE_SIZE;
const NONCE_OFFSET: usize = PCRS_OFFSET + PCRS_SIZE;
const RESET_CTRS_OFFSET: usize = NONCE_OFFSET + NONCE_SIZE;
const RESET_CTRS_SIZE: usize = NUM_PCRS * 4;
const ECC384_DIGEST_OFFSET: usize = RESET_CTRS_OFFSET + RESET_CTRS_SIZE;
const ECC384_DIGEST_SIZE: usize = 48;
const ECC384_SIGNATURE_OFFSET: usize = ECC384_DIGEST_OFFSET + ECC384_DIGEST_SIZE;
const ECC384_SIGNATURE_SIZE: usize = 96;
const MLDSA87_DIGEST_OFFSET: usize = RESET_CTRS_OFFSET + RESET_CTRS_SIZE;
const MLDSA87_DIGEST_SIZE: usize = 64;
const MLDSA87_SIGNATURE_OFFSET: usize = MLDSA87_DIGEST_OFFSET + MLDSA87_DIGEST_SIZE;
const MLDSA87_SIGNATURE_SIZE: usize = 4627;
pub const PCR_QUOTE_ECC384_LEN: usize = ECC384_RSP_SIZE - MBOX_RESP_HEADER_SIZE;
pub const PCR_QUOTE_MLDSA87_LEN: usize = MLDSA87_RSP_SIZE - MBOX_RESP_HEADER_SIZE;
pub const PCR_QUOTE_MAX_LEN: usize = PCR_QUOTE_MLDSA87_LEN;

/// Buffer capacity `pcr_quote_ecc384` requires in `out`.
///
/// Includes the mailbox response header and trailing public key, neither of
/// which is returned: the response is received directly into `out` and then
/// the quote is shifted down over the header.
/// Staging it in a separate allocation instead would hold two nearly
/// quote-sized buffers at once, which for ML-DSA-87 alone exhausts the SPDM
/// scratch pool. Callers reserving per-request buffers must use these, not the
/// `*_LEN` constants.
pub const PCR_QUOTE_ECC384_BUF_LEN: usize = core::mem::size_of::<QuotePcrsEcc384Resp>();
/// Buffer capacity `pcr_quote_mldsa87` requires in `out`; see
/// [`PCR_QUOTE_ECC384_BUF_LEN`].
pub const PCR_QUOTE_MLDSA87_BUF_LEN: usize = core::mem::size_of::<QuotePcrsMldsa87Resp>();
/// Worst-case `out` capacity across every PCR quote algorithm.
pub const PCR_QUOTE_MAX_BUF_LEN: usize = PCR_QUOTE_MLDSA87_BUF_LEN;

#[repr(C)]
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
struct QuotePcrsReq {
    chksum: U32,
    nonce: [u8; NONCE_SIZE],
}

const REQ_SIZE: usize = core::mem::size_of::<QuotePcrsReq>();
const _: () = assert!(REQ_SIZE == 36);

// Response layout (we don't deserialize the full struct — just extract by offset):
// hdr:        8 bytes (chksum + fips_status)
// pcrs:       32 * 48 = 1536 bytes
// nonce:      32 bytes
// reset_ctrs: 32 * 4 = 128 bytes
// digest:     48 bytes
// sig_r:      48 bytes
// sig_s:      48 bytes
// Total:      1848 bytes
const ECC384_RSP_SIZE: usize = ECC384_SIGNATURE_OFFSET + ECC384_SIGNATURE_SIZE;
const _: () = assert!(ECC384_RSP_SIZE == 1848);
const _: () = assert!(PCR_QUOTE_ECC384_LEN == 1840);

// MLDSA response layout has the same prefix, a 64-byte digest, and a 4627-byte
// signature. Preserve the existing 4-byte-aligned quote payload; the full wire
// response also includes a trailing public key that is not returned here.
const MLDSA87_RSP_SIZE: usize = align4(MLDSA87_SIGNATURE_OFFSET + MLDSA87_SIGNATURE_SIZE);
const _: () = assert!(MLDSA87_RSP_SIZE == 6396);
const _: () = assert!(PCR_QUOTE_MLDSA87_LEN == 6388);

/// Generate a Caliptra ECC PCR quote into `out`, excluding the mailbox response header.
///
/// The returned payload shape is PCRs, nonce, reset counters, digest, and ECC signature.
#[inline(never)]
pub async fn pcr_quote_ecc384<A: ScratchAlloc>(
    alloc: &A,
    nonce: Option<&[u8; NONCE_SIZE]>,
    out: &mut [u8],
) -> McuResult<usize> {
    pcr_quote(
        alloc,
        CMD_QUOTE_PCRS_ECC384,
        nonce,
        out,
        ECC384_RSP_SIZE,
        PCR_QUOTE_ECC384_BUF_LEN,
    )
    .await
}

/// Generate a Caliptra MLDSA87 PCR quote into `out`, excluding the mailbox response header.
#[inline(never)]
pub async fn pcr_quote_mldsa87<A: ScratchAlloc>(
    alloc: &A,
    nonce: Option<&[u8; NONCE_SIZE]>,
    out: &mut [u8],
) -> McuResult<usize> {
    pcr_quote(
        alloc,
        CMD_QUOTE_PCRS_MLDSA87,
        nonce,
        out,
        MLDSA87_RSP_SIZE,
        PCR_QUOTE_MLDSA87_BUF_LEN,
    )
    .await
}

async fn pcr_quote<A: ScratchAlloc>(
    alloc: &A,
    cmd: u32,
    nonce: Option<&[u8; NONCE_SIZE]>,
    out: &mut [u8],
    rsp_size: usize,
    wire_size: usize,
) -> McuResult<usize> {
    let quote_len = rsp_size
        .checked_sub(MBOX_RESP_HEADER_SIZE)
        .ok_or(INVARIANT)?;
    // Receive the full wire response, including the unused trailing public key.
    // See `PCR_QUOTE_ECC384_BUF_LEN` for why this is not staged separately.
    if out.len() < wire_size {
        return Err(INVARIANT);
    }

    let mut req = alloc.alloc(REQ_SIZE)?;
    req.fill(0);
    match nonce {
        Some(nonce) => req[4..4 + NONCE_SIZE].copy_from_slice(nonce),
        None => crate::rng_generate(alloc, &mut req[4..4 + NONCE_SIZE]).await?,
    }
    let checksum = calc_checksum(cmd, &req[4..]);
    req[..4].copy_from_slice(&checksum.to_le_bytes());

    let rsp_len = crate::wire::mbox_execute(cmd, &req, &mut out[..wire_size]).await?;
    if rsp_len != wire_size {
        return Err(INVARIANT);
    }

    // Offsets are relative to the full response, so check before the shift.
    if out[NONCE_OFFSET..NONCE_OFFSET + NONCE_SIZE] != req[4..4 + NONCE_SIZE] {
        return Err(INVARIANT);
    }

    out.copy_within(MBOX_RESP_HEADER_SIZE..rsp_size, 0);
    Ok(quote_len)
}

const fn align4(value: usize) -> usize {
    (value + 3) & !3
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use caliptra_mcu_libtock_platform::Syscalls;
    use caliptra_mcu_libtock_unittest::fake;
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use std::{rc::Rc, vec, vec::Vec};

    struct TestAlloc;

    impl ScratchAlloc for TestAlloc {
        type Buf<'a> = Vec<u8>;

        fn alloc(&self, len: usize) -> McuResult<Self::Buf<'_>> {
            Ok(vec![0; len])
        }
    }

    fn run_with_upcalls<T>(future: impl Future<Output = T>) -> T {
        let mut future = core::pin::pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..1024 {
            if let Poll::Ready(value) = future.as_mut().poll(&mut context) {
                return value;
            }
            fake::Syscalls::yield_no_wait();
        }
        panic!("PCR quote test did not complete");
    }

    const QUOTES: [(u32, usize, usize); 2] = [
        (
            CMD_QUOTE_PCRS_ECC384,
            ECC384_RSP_SIZE,
            PCR_QUOTE_ECC384_BUF_LEN,
        ),
        (
            CMD_QUOTE_PCRS_MLDSA87,
            MLDSA87_RSP_SIZE,
            PCR_QUOTE_MLDSA87_BUF_LEN,
        ),
    ];

    #[test]
    fn undersized_output_is_rejected_before_sending_a_request() {
        let _kernel = fake::Kernel::new();
        for (command, quote_size, wire_size) in QUOTES {
            let mut out = vec![0xA5; wire_size - 1];
            assert_eq!(
                run_with_upcalls(pcr_quote(
                    &TestAlloc,
                    command,
                    Some(&[0x34; NONCE_SIZE]),
                    &mut out,
                    quote_size,
                    wire_size,
                )),
                Err(INVARIANT)
            );
            assert!(out.iter().all(|byte| *byte == 0xA5));
        }
    }

    #[test]
    fn invalid_length_or_nonce_is_rejected_and_the_next_quote_succeeds() {
        let kernel = fake::Kernel::new();
        let mailbox = Rc::new(fake::FakeMailboxDriver::new());
        kernel.add_driver(&mailbox);
        let nonce = [0x34; NONCE_SIZE];

        for (command, quote_size, wire_size) in QUOTES {
            for (response_len, response_nonce, expected) in [
                (wire_size - 1, nonce, Err(INVARIANT)),
                (wire_size, [0x35; NONCE_SIZE], Err(INVARIANT)),
                (wire_size, nonce, Ok(quote_size - MBOX_RESP_HEADER_SIZE)),
            ] {
                let mut response = vec![0x5A; response_len];
                response[NONCE_OFFSET..NONCE_OFFSET + NONCE_SIZE].copy_from_slice(&response_nonce);
                mailbox.add_ready_response(command, &response);
                let mut out = vec![0xA5; wire_size + 1];
                assert_eq!(
                    run_with_upcalls(pcr_quote(
                        &TestAlloc,
                        command,
                        Some(&nonce),
                        &mut out,
                        quote_size,
                        wire_size,
                    )),
                    expected
                );
                fake::Syscalls::unallow_ro(
                    caliptra_mcu_libsyscall_caliptra::mailbox::MAILBOX_DRIVER_NUM,
                    0,
                );
                fake::Syscalls::unallow_rw(
                    caliptra_mcu_libsyscall_caliptra::mailbox::MAILBOX_DRIVER_NUM,
                    0,
                );
                assert_eq!(out[wire_size], 0xA5);
                if let Ok(quote_len) = expected {
                    assert_eq!(
                        &out[..quote_len],
                        &response[MBOX_RESP_HEADER_SIZE..quote_size]
                    );
                }
            }
        }
    }
}
