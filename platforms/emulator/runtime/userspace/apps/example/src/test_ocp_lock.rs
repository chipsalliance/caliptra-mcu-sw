// Licensed under the Apache-2.0 license

use caliptra_api::mailbox::{CapabilitiesResp, CommandId, HpkeAlgorithms, MailboxReqHeader};
use caliptra_api::Capabilities;
use caliptra_mcu_libsyscall_caliptra::mailbox::Mailbox;
use caliptra_mcu_libsyscall_caliptra::system::System;
use caliptra_mcu_measurement_api::attestation_manifest::{
    ATTESTATION_MANIFEST_FIXED_HEADER_SIZE, ATTESTATION_MANIFEST_MARKER,
    ATTESTATION_MANIFEST_VERSION,
};
use caliptra_mcu_measurement_api::signer::CaliptraDpeSigner;
use caliptra_mcu_measurement_api::{BootKind, DpeProfile, EvidenceReadinessPolicy};
use caliptra_mcu_romtime::println;
use caliptra_mcu_scratch_alloc::{BitmapAllocator, StaticBitmapAllocatorCell, BITMAP_SLOT_SIZE};
use core::mem::size_of;
use core::ptr::NonNull;
use mcu_caliptra_api::ocp_lock::{
    EndorsementIssuer, HpkeHandle, OcpLock, OcpLockEnumerateHpkeHandlesResp, OcpLockSigner,
};
use mcu_caliptra_api::raw::raw_mailbox_execute;
use zerocopy::{FromBytes, IntoBytes};

static EXAMPLE_ATTESTATION_MANIFEST_BYTES: [u8; ATTESTATION_MANIFEST_FIXED_HEADER_SIZE] = {
    let mut bytes = [0u8; ATTESTATION_MANIFEST_FIXED_HEADER_SIZE];
    let marker = ATTESTATION_MANIFEST_MARKER.to_le_bytes();
    let size = (ATTESTATION_MANIFEST_FIXED_HEADER_SIZE as u32).to_le_bytes();
    let version = ATTESTATION_MANIFEST_VERSION.to_le_bytes();
    bytes[0] = marker[0];
    bytes[1] = marker[1];
    bytes[2] = marker[2];
    bytes[3] = marker[3];
    bytes[4] = size[0];
    bytes[5] = size[1];
    bytes[6] = size[2];
    bytes[7] = size[3];
    bytes[8] = version[0];
    bytes[9] = version[1];
    bytes[10] = version[2];
    bytes[11] = version[3];
    bytes[12] = size[0];
    bytes[13] = size[1];
    bytes[14] = size[2];
    bytes[15] = size[3];
    // entry_count = 0 (bytes 16..20), tcb_entry_count = 0 (bytes 20..24)
    // vendor_len = 4 ("test"), model_len = 4 ("test")
    bytes[24] = 4;
    bytes[26] = 4;
    bytes[28] = b't';
    bytes[29] = b'e';
    bytes[30] = b's';
    bytes[31] = b't';
    bytes[128] = b't';
    bytes[129] = b'e';
    bytes[130] = b's';
    bytes[131] = b't';
    bytes
};

const OCP_LOCK_SIGNER_SCRATCH_SIZE: usize = 9 * 1024;
const OCP_LOCK_SIGNER_SCRATCH_SLOTS: usize = OCP_LOCK_SIGNER_SCRATCH_SIZE / BITMAP_SLOT_SIZE;

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct OcpLockSignerScratchSlot([u8; BITMAP_SLOT_SIZE]);

static OCP_LOCK_SIGNER_ALLOCATOR: StaticBitmapAllocatorCell = StaticBitmapAllocatorCell::new();
static mut OCP_LOCK_SIGNER_SCRATCH: [OcpLockSignerScratchSlot; OCP_LOCK_SIGNER_SCRATCH_SLOTS] =
    [OcpLockSignerScratchSlot([0; BITMAP_SLOT_SIZE]); OCP_LOCK_SIGNER_SCRATCH_SLOTS];

fn init_ocp_lock_signer_allocator() -> &'static BitmapAllocator {
    let scratch_ptr = unsafe {
        NonNull::new_unchecked(core::ptr::addr_of_mut!(OCP_LOCK_SIGNER_SCRATCH).cast::<u8>())
    };
    // SAFETY: this test initializes the allocator once and owns its static
    // backing storage for the task's lifetime.
    unsafe { OCP_LOCK_SIGNER_ALLOCATOR.init_once(scratch_ptr, OCP_LOCK_SIGNER_SCRATCH_SIZE) }
}

pub(crate) async fn test_get_algorithms() {
    println!("Starting OCP LOCK get algorithms test");

    let mailbox = Mailbox::new();

    // First check capabilities to ensure OCP LOCK is supported by caliptra-sw
    println!("Checking Caliptra capabilities...");
    let mut cap_req = MailboxReqHeader::default();
    let mut cap_resp_bytes = [0u8; size_of::<CapabilitiesResp>()];

    println!("Executing CAPABILITIES mailbox command");
    match raw_mailbox_execute(
        CommandId::CAPABILITIES.into(),
        cap_req.as_mut_bytes(),
        &mut cap_resp_bytes,
    )
    .await
    {
        Ok(size) => {
            println!("CAPABILITIES command finished with size {}", size);
            if size != size_of::<CapabilitiesResp>() {
                println!("Error: Unexpected capabilities response size {}", size);
                System::exit(1);
            }
            let cap_resp = CapabilitiesResp::read_from_bytes(&cap_resp_bytes).unwrap();
            let caps = Capabilities::try_from(cap_resp.capabilities.as_ref()).unwrap();
            println!("Capabilities: {:?}", caps);
            if !caps.contains(caliptra_api::Capabilities::RT_OCP_LOCK) {
                println!("Error: RT_OCP_LOCK capability not found!");
                System::exit(1);
            }
            println!("RT_OCP_LOCK capability is present");
        }
        Err(err) => {
            println!("Failed to get capabilities: {:?}", err);
            System::exit(1);
        }
    }

    let ocp_lock = OcpLock::new(&mailbox, &crate::ocp_lock_config::EXAMPLE_RUNTIME_CONFIG);

    println!("Sending OCP_LOCK_GET_ALGORITHMS command...");

    match ocp_lock.get_algorithms().await {
        Ok(resp) => {
            println!("OCP_LOCK_GET_ALGORITHMS command success");
            // Check that some algorithms are returned.
            // Based on caliptra-sw implementation, it should return all supported ones.
            if resp.hpke_algorithms.is_empty() {
                println!("Error: No HPKE algorithms returned");
                System::exit(1);
            }
            println!("HPKE algorithms: {:?}", resp.hpke_algorithms);
            println!("Access key sizes: {:?}", resp.access_key_sizes);
        }
        Err(err) => {
            println!("OCP_LOCK_GET_ALGORITHMS command failed with err {:?}", err);
            System::exit(1);
        }
    }

    println!("Test passed");
}

/// A buffer for an endorsement certificate. It is also the buffer that receives DPE's response
/// when the signer derives the exported CDI again, which DPE stages in place, so it has to be
/// 4-byte aligned and at least `DERIVE_CONTEXT_EXPORTED_CDI_RESP_PREFIX_LEN +
/// DPE_MAX_LEAF_CERT_SIZE` (10,332) bytes long.
#[repr(C, align(4))]
struct CertBuf([u8; OcpLock::MAX_ENDORSEMENT_CERT_SIZE]);

fn fail(message: &str) -> ! {
    println!("{}", message);
    System::exit(1);
    unreachable!()
}

/// Builds the endorsement certificate of `handle` with `signer` and reports its size.
async fn endorse(
    ocp_lock: &OcpLock<'_>,
    handle: &HpkeHandle,
    cert_buf: &mut CertBuf,
    signer: &impl OcpLockSigner,
    what: &str,
) {
    match ocp_lock
        .get_hpke_public_key_x509(handle, &mut cert_buf.0, signer)
        .await
    {
        Ok(cert_len) => println!(
            "OCP LOCK get HPKE public key x509 success ({}), size {}",
            what, cert_len
        ),
        Err(err) => {
            println!(
                "OCP_LOCK_GET_HPKE_PUBLIC_KEY_X509 ({}) failed with err {:x?}",
                what, err
            );
            fail("endorsement certificate failed")
        }
    }
}

/// What a certificate signed with the exported CDI has to name as its issuer, read from the
/// certificate DPE returns when the exported CDI is derived now. Deriving revokes the exported CDI
/// that was stored and replaces it.
async fn identity_of_a_new_derivation(
    scratch: &'static BitmapAllocator,
    profile: DpeProfile,
    cert_buf: &mut CertBuf,
) -> EndorsementIssuer {
    let cert_len =
        caliptra_mcu_measurement_api::export_cdi_and_stash(scratch, None, profile, &mut cert_buf.0)
            .await
            .unwrap_or_else(|_| fail("export_cdi_and_stash failed"));
    EndorsementIssuer::from_cert(&cert_buf.0[..cert_len]).unwrap_or_else(|| {
        fail("the DPE certificate has no readable Subject Name and Subject Key Identifier")
    })
}

/// An example of the OCP LOCK endorsement certificate when the exported CDI that signs it has to
/// be derived again.
///
/// The Issuer of the certificate is the Subject Name of the certificate DPE emitted for the
/// exported CDI, and its Authority Key Identifier is that certificate's Subject Key Identifier.
/// They are only in the response to the derivation, so `CaliptraDpeSigner::issuer()` derives the
/// exported CDI again when it has not seen that response. Nothing has to be derived beforehand,
/// and this test does not derive anything itself before it asks for the first certificate.
///
/// Points to watch, which this test follows:
/// - The buffer that gets the certificate also receives the DPE response while the signer derives
///   again, so it has to be 4-byte aligned and large enough (see `CertBuf`), and its contents are
///   overwritten. `get_hpke_public_key_x509` zeroes what it does not use afterwards.
/// - There is one exported CDI per target. Deriving it again, for either algorithm, revokes the one
///   that was stored, so anything that kept its handle has to read the new one from DPE handle
///   storage. A signer for the other algorithm derives it again for that algorithm.
/// - The identity has to come from the certificate of the derivation that made the key that
///   signs, never from a constant. The same CDI gives the same keys and names, so deriving again
///   gives the same identity, as long as the measurements it comes from do not change.
/// - The signer's scratch allocator has to hold a `DeriveContext` request next to what signing
///   needs; DPE's response itself goes into the certificate buffer.
pub(crate) async fn test_get_hpke_public_key_x509() {
    println!("Starting OCP LOCK get HPKE public key x509 test");

    let mailbox = Mailbox::new();
    let signer_scratch = init_ocp_lock_signer_allocator();
    let mut cert_buf = CertBuf([0u8; OcpLock::MAX_ENDORSEMENT_CERT_SIZE]);
    let cert_buf = &mut cert_buf;

    caliptra_mcu_measurement_api::init(
        &EXAMPLE_ATTESTATION_MANIFEST_BYTES,
        &[],
        BootKind::ColdBoot,
        EvidenceReadinessPolicy::ReadyAfterBootInit,
        signer_scratch,
    )
    .await
    .unwrap();

    let ocp_lock = OcpLock::new(&mailbox, &crate::ocp_lock_config::EXAMPLE_RUNTIME_CONFIG);
    let signer = CaliptraDpeSigner::new(signer_scratch);

    println!("Enumerate HPKE handles...");
    let mut handles_resp = OcpLockEnumerateHpkeHandlesResp::default();
    ocp_lock
        .enumerate_hpke_handles(&mut handles_resp)
        .await
        .unwrap_or_else(|err| {
            println!("OCP_LOCK_ENUMERATE_HPKE_HANDLES failed with err {:?}", err);
            System::exit(1);
            unreachable!();
        });

    let handle = handles_resp.hpke_handles[..handles_resp.hpke_handle_count as usize]
        .iter()
        .find(|handle| handle.hpke_algorithm == HpkeAlgorithms::ECDH_P384_HKDF_SHA384_AES_256_GCM)
        .unwrap();

    // 1. Nothing was derived: the signer derives the exported CDI itself, reads the identity from
    //    DPE's response, and keeps it for the next certificate.
    println!("Step 1: nothing derived yet");
    endorse(
        &ocp_lock,
        handle,
        cert_buf,
        &signer,
        "derived by the signer",
    )
    .await;
    let identity = signer
        .issuer(&mut cert_buf.0)
        .await
        .unwrap_or_else(|_| fail("the signer has no issuer"));

    // 2. Deriving again, here by hand, replaces the exported CDI and gives the same identity.
    println!("Step 2: derive the exported CDI again by hand");
    if identity_of_a_new_derivation(signer_scratch, DpeProfile::P384Sha384, cert_buf).await
        != identity
    {
        fail("deriving the exported CDI again changed its certificate's name");
    }

    // 3. The exported CDI is revoked, as it is when a component in its lineage is updated. The
    //    identity the Measurement API kept belongs to a CDI that is gone, so the signer does not
    //    use it: it derives again, and the certificate names the same certificate as in step 1.
    println!("Step 3: the exported CDI is revoked");
    caliptra_mcu_measurement_api::revoke_exported_cdi(signer_scratch, None)
        .await
        .unwrap_or_else(|_| fail("revoke_exported_cdi failed"));
    endorse(
        &ocp_lock,
        handle,
        cert_buf,
        &signer,
        "derived again after a revocation",
    )
    .await;
    let identity_again = signer
        .issuer(&mut cert_buf.0)
        .await
        .unwrap_or_else(|_| fail("the signer has no issuer"));
    if identity_again != identity {
        fail("the certificate was named differently after the exported CDI was derived again");
    }

    println!("Test passed");
}
