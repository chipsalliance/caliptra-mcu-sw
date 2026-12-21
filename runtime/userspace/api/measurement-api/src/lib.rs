// Licensed under the Apache-2.0 license

#![no_std]
#![allow(async_fn_in_trait)]

mod api;
pub mod attestation_manifest;
pub mod errors;
pub mod image_metadata;
#[cfg(feature = "ocp-lock")]
pub mod signer;

#[cfg(feature = "ocp-lock")]
pub use signer::CaliptraDpeSigner;

pub use attestation_manifest::{
    parse_and_validate_owner, parse_and_validate_owner_fw_load_list,
    parse_and_validate_owner_measurement_policy, AttestationManifest, OwnerFwLoadList,
    OwnerMeasurementPolicy, OWNER_MEASUREMENT_POLICY_IDENTIFIER, OWSM_FW_ID, O_AUTH_KEY_ID,
    V_AUTH_KEY_ID,
};

use api::MeasurementApi;
use caliptra_mcu_libsyscall_caliptra::DefaultSyscalls;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use errors::{MeasurementApiError, MeasurementApiResult};
pub use image_metadata::{
    ImageMetadata, ImageMetadataFlags, MeasurementOperation, IMAGE_MEASUREMENT_DIGEST_SIZE,
};
pub use mcu_caliptra_api::{
    DpeProfile, ExportedCdiSigningInput, ImageHashSource, SigningInput,
    EXPORTED_CDI_MAX_MLDSA87_TBS_SIZE,
};
use mcu_caliptra_api::{ScratchAlloc, DPE_LABEL_LEN};
use mcu_error::McuResult;

static MEASUREMENT_API: Mutex<
    CriticalSectionRawMutex,
    Option<MeasurementApi<'static, DefaultSyscalls>>,
> = Mutex::new(None);

pub const ATTESTATION_KID_SIZE: usize = 48;
pub const ATTESTATION_P384_DIGEST_SIZE: usize = ATTESTATION_KID_SIZE;
pub const ATTESTATION_P384_SIGNATURE_SIZE: usize = 96;
pub const ATTESTATION_MLDSA87_SIGNATURE_SIZE: usize = mcu_caliptra_api::DPE_MLDSA87_SIGNATURE_SIZE;
pub const EXPORTED_CDI_SIZE: usize = 32;

/// Target algorithm for measurement evidence signing.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum MeasurementSigningAlgo {
    EccP384,
    MlDsa87,
}

/// Request-scoped raw evidence in a tagged-bytes class. Vendor and model are
/// inherited from the authenticated Base Attestation Manifest.
pub struct RawValueEvidence<'a> {
    pub class_id: &'a [u8],
    pub raw_value: &'a [u8],
}

/// Concise-evidence storage and optional producer-supplied measurements.
pub struct EvidenceBuffer<'a> {
    pub buffer: &'a mut [u8],
    pub additional_evidence: &'a [RawValueEvidence<'a>],
}

/// Builds evidence token buffers and the to-be-signed digest while Measurement
/// API keeps measurement state locked.
///
/// Implementations must not call back into Measurement API, because
/// [`signed_measurement_evidence`] holds the global Measurement API lock while
/// invoking this hook.
pub trait EvidenceBuilder<A: ScratchAlloc> {
    /// Return the target signing algorithm.
    fn signing_algo(&self) -> MeasurementSigningAlgo {
        MeasurementSigningAlgo::EccP384
    }

    /// Return the final token `kid` slot.
    fn kid_buffer_mut(&mut self) -> McuResult<&mut [u8; ATTESTATION_KID_SIZE]>;

    /// Pass the ML-DSA-87 public-key hash `tr` to the builder.
    /// Only called when `signing_algo() == MeasurementSigningAlgo::MlDsa87`.
    fn set_mldsa87_tr(&mut self, _tr: &[u8; mcu_caliptra_api::MLDSA87_TR_SIZE]) -> McuResult<()> {
        Ok(())
    }

    /// Return the final concise-evidence slot.
    fn concise_evidence_buffer_mut(&mut self) -> McuResult<&mut [u8]>;

    /// Return the evidence slot together with measurements collected by the
    /// producer before entering the Measurement API.
    fn concise_evidence_with_additional_mut(&mut self) -> McuResult<EvidenceBuffer<'_>> {
        Ok(EvidenceBuffer {
            buffer: self.concise_evidence_buffer_mut()?,
            additional_evidence: &[],
        })
    }

    /// Build the evidence payload and signature digest/mu from concise evidence.
    /// Writes the SHA-384 digest (48 bytes) for EccP384 or the external `mu`
    /// (64 bytes) for MlDsa87 into `signing_input`.
    async fn prepare_signing_input(
        &mut self,
        alloc: &A,
        concise_evidence_len: usize,
        signing_input: &mut [u8],
    ) -> McuResult<usize>;

    /// Finalize the evidence layout for `payload_len` and return the final
    /// token length plus the final signature slot.
    fn signature_buffer_mut(&mut self, payload_len: usize) -> McuResult<(usize, &mut [u8])>;
}

/// Reset classification passed to `measurement_boot_init`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BootKind {
    /// Cold boot: persistent measurement state is stale and must be
    /// reinitialized.
    ColdBoot,
    /// MCU hitless update: preserved measurement state must be validated
    /// against the authenticated attestation policy.
    HitlessUpdate,
}

/// Policy for when evidence generation becomes available after boot init.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EvidenceReadinessPolicy {
    /// Evidence can be emitted immediately after Measurement API boot init.
    ReadyAfterBootInit,
    /// Evidence is blocked until all initial SoC image measurements are stashed.
    RequireInitialSocLoadComplete,
}

/// Attestation availability state owned by the Measurement API.
///
/// Later Measurement API entry points gate evidence generation and component
/// measurement-state mutation on this state.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AttestationState {
    /// Boot initialization has not completed yet.
    Uninitialized,
    /// Boot policy/root state is initialized, but initial SoC image
    /// measurements are not yet complete.
    InitialMeasurementsPending,
    /// Measurement state is valid; attestation flows may run.
    Active,
    /// Measurement state is invalid; normal attestation flows are blocked
    /// until cold boot reinitializes measurement state.
    Error,
}

/// Initialize the global Measurement API instance.
///
/// The caller provides the authenticated Attestation Manifest bytes and the
/// reset classification. After this succeeds, cert/sign/evidence paths use the
/// global Measurement API surface below so DPE Handle Storage updates remain
/// serialized.
pub async fn init<A: ScratchAlloc>(
    manifest_bytes: &'static [u8],
    soc_image_load_fw_ids: &'static [u32],
    boot_kind: BootKind,
    readiness_policy: EvidenceReadinessPolicy,
    alloc: &A,
) -> MeasurementApiResult {
    let mut api = MeasurementApi::<DefaultSyscalls>::new(manifest_bytes, soc_image_load_fw_ids)?;
    let result = api
        .measurement_boot_init(boot_kind, readiness_policy, alloc)
        .await;
    let mut guard = MEASUREMENT_API.lock().await;
    guard.replace(api);
    result
}

/// Return whether the active attestation manifest policy includes `fw_id`.
pub async fn policy_contains_component(fw_id: u32) -> bool {
    let guard = MEASUREMENT_API.lock().await;
    guard
        .as_ref()
        .map(|api| api.manifest_lookup(fw_id).is_ok())
        .unwrap_or(false)
}

/// Return the DPE leaf certificate length for the configured attestation target.
pub async fn leaf_cert_size<A: ScratchAlloc>(
    alloc: &A,
    profile: DpeProfile,
    key_label: &[u8; DPE_LABEL_LEN],
) -> MeasurementApiResult<usize> {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.leaf_cert_size(alloc, profile, key_label).await
}

/// Measure or sync the Vendor Authorization Key (`0x0000_0004`) under the `MCU_RT` DPE context.
pub async fn measure_vendor_auth_key<A: ScratchAlloc>(
    alloc: &A,
    vendor_auth_key_digest: &[u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
    boot: BootKind,
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.measure_vendor_auth_key(alloc, vendor_auth_key_digest, boot)
        .await
}

/// Measure or sync the Owner Authorization Manifest preamble (`0x0000_0003`) under the Vendor Auth Key DPE context.
pub async fn measure_owsm<A: ScratchAlloc>(
    alloc: &A,
    preamble_digest: &[u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
    svn: u32,
    boot: BootKind,
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.measure_owsm(alloc, preamble_digest, svn, boot).await
}

/// Measure or sync the Owner Measurement Policy (`0x0000_0005`) under the OWSM DPE context.
pub async fn measure_owner_measurement_policy<A: ScratchAlloc>(
    alloc: &A,
    policy_digest: &[u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
    boot: BootKind,
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.measure_owner_measurement_policy(alloc, policy_digest, boot)
        .await
}

/// Measure or sync the Owner Authorization Key (`0x0000_0006`) under the Owner Policy DPE context.
pub async fn measure_owner_auth_key<A: ScratchAlloc>(
    alloc: &A,
    owner_auth_key_digest: &[u8; IMAGE_MEASUREMENT_DIGEST_SIZE],
    boot: BootKind,
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.measure_owner_auth_key(alloc, owner_auth_key_digest, boot)
        .await
}

/// Validate and set authenticated Owner Measurement Policy (Component 0x0000_0005) bytes.
pub async fn validate_and_set_owner_policy(
    owner_policy_bytes: &'static [u8],
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.validate_and_set_owner_policy(owner_policy_bytes)
}

/// Authorize one MCU-managed initial-load component.
pub async fn authorize_and_stash<A: ScratchAlloc>(
    alloc: &A,
    fw_id: u32,
    metadata: ImageMetadata,
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.authorize_and_stash(alloc, fw_id, metadata).await
}

/// Mark initial SoC image measurements complete after regular image loading.
pub async fn mark_initial_soc_load_complete() -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.mark_initial_soc_load_complete()
}

/// Permanently disable attestation by transitioning the Measurement API to an error state.
pub async fn disable_attestation() {
    let mut guard = MEASUREMENT_API.lock().await;
    if let Some(api) = guard.as_mut() {
        api.disable_attestation();
    }
}

/// Fetch a DPE leaf certificate slice for the configured attestation target.
pub async fn leaf_cert_slice<A: ScratchAlloc>(
    alloc: &A,
    profile: DpeProfile,
    key_label: &[u8; DPE_LABEL_LEN],
    cert_offset: u32,
    dst: &mut [u8],
) -> MeasurementApiResult<usize> {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.leaf_cert_slice(alloc, profile, key_label, cert_offset, dst)
        .await
}

/// Compute the COSE `kid` for the configured attestation target.
pub async fn leaf_kid<A: ScratchAlloc>(
    alloc: &A,
    key_label: &[u8; DPE_LABEL_LEN],
    kid: &mut [u8; ATTESTATION_P384_DIGEST_SIZE],
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.leaf_kid(alloc, key_label, kid).await
}

/// Sign a typed input with the configured attestation target.
pub async fn sign<A: ScratchAlloc>(
    alloc: &A,
    key_label: &[u8; DPE_LABEL_LEN],
    signing_input: SigningInput<'_>,
    signature: &mut [u8],
) -> MeasurementApiResult<usize> {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.sign(alloc, key_label, signing_input, signature).await
}

/// Generate a selected-AK `kid`, encode concise evidence, build the evidence
/// digest, and sign it as one serialized Measurement API operation.
///
/// This prevents component-update measurement mutation from interleaving between
/// the `kid`/evidence read and final signature. The caller supplies
/// `digest_builder` for the transport-neutral payload shape, but that builder
/// must not call Measurement API while this function holds the lock.
///
/// `pki_entity_slot` selects the endorsement hierarchy for the signing key.
/// TODO: it is unused while every slot signs with the same DPE leaf key; pass
/// it to the cert store once signing is slot-aware.
#[inline(never)]
pub async fn signed_measurement_evidence<A, B>(
    alloc: &A,
    key_label: &[u8; DPE_LABEL_LEN],
    _pki_entity_slot: u8,
    evidence_builder: &mut B,
) -> McuResult<usize>
where
    A: ScratchAlloc,
    B: EvidenceBuilder<A>,
{
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;

    let algo = evidence_builder.signing_algo();
    match algo {
        MeasurementSigningAlgo::EccP384 => {
            let kid = evidence_builder.kid_buffer_mut()?;
            api.leaf_kid(alloc, key_label, kid).await?;
        }
        MeasurementSigningAlgo::MlDsa87 => {
            let kid = evidence_builder.kid_buffer_mut()?;
            let mut tr = [0u8; mcu_caliptra_api::MLDSA87_TR_SIZE];
            api.leaf_kid_and_tr(alloc, key_label, kid, &mut tr).await?;
            evidence_builder.set_mldsa87_tr(&tr)?;
        }
    }
    let concise_evidence_len = {
        let evidence = evidence_builder.concise_evidence_with_additional_mut()?;
        api.encode_measurement_evidence(alloc, evidence.buffer, evidence.additional_evidence)
            .await?
    };

    let mut sig_buf = [0u8; mcu_caliptra_api::DPE_MLDSA87_MU_SIZE];
    let payload_len = evidence_builder
        .prepare_signing_input(alloc, concise_evidence_len, &mut sig_buf)
        .await?;
    let (evidence_len, signature) = evidence_builder.signature_buffer_mut(payload_len)?;

    let (signing_input, expected_sig_len) = match algo {
        MeasurementSigningAlgo::EccP384 => {
            let digest = sig_buf
                .get(..ATTESTATION_P384_DIGEST_SIZE)
                .and_then(|s| s.first_chunk::<ATTESTATION_P384_DIGEST_SIZE>())
                .ok_or(mcu_error::codes::INTERNAL_BUG)?;
            (
                SigningInput::EccP384Digest(digest),
                ATTESTATION_P384_SIGNATURE_SIZE,
            )
        }
        MeasurementSigningAlgo::MlDsa87 => (
            SigningInput::Mldsa87Mu(&sig_buf),
            ATTESTATION_MLDSA87_SIGNATURE_SIZE,
        ),
    };

    let sig_len = api.sign(alloc, key_label, signing_input, signature).await?;
    if sig_len != expected_sig_len {
        return Err(mcu_error::codes::INTERNAL_BUG);
    }
    Ok(evidence_len)
}

/// Encode concise measurement evidence for all eligible manifest entries.
pub async fn encode_measurement_evidence<A: ScratchAlloc>(
    alloc: &A,
    buffer: &mut [u8],
) -> MeasurementApiResult<usize> {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.encode_measurement_evidence(alloc, buffer, &[]).await
}

/// Derive an exported CDI context from `target_fw_id`, persist the 32-byte exported CDI
/// handle in DPE handle storage, update the rotated target handle, and write the emitted
/// leaf certificate into `cert_out`.
///
/// `target_fw_id`: pass `None` to use the default `EXPORT_CDI_TARGET` configured in `MCAM`,
/// or `Some(fw_id)` to select an explicit `EXPORT_CDI_TARGET` DPE node (for multi-CDI use).
pub async fn export_cdi_and_stash<A: ScratchAlloc>(
    alloc: &A,
    target_fw_id: Option<u32>,
    profile: DpeProfile,
    cert_out: &mut [u8],
) -> MeasurementApiResult<usize> {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.export_cdi_and_stash(alloc, target_fw_id, profile, cert_out)
        .await
}

/// Retrieve the stashed 32-byte exported CDI handle via an outparam.
///
/// `target_fw_id`: pass `None` to use the default `EXPORT_CDI_TARGET` configured in `MCAM`,
/// or `Some(fw_id)` to select an explicit `EXPORT_CDI_TARGET` DPE node.
pub async fn read_exported_cdi(
    target_fw_id: Option<u32>,
    cdi_out: &mut [u8; EXPORTED_CDI_SIZE],
) -> MeasurementApiResult {
    let guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_ref()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.read_exported_cdi(target_fw_id, cdi_out)
}

/// The Subject Name and Subject Key Identifier of the certificate that DPE emitted when the
/// exported CDI of `target_fw_id` was derived for `profile`. A certificate signed with that
/// exported CDI names them as its issuer and authority key identifier.
///
/// Fails with [`MeasurementApiError::ExportedCdiNotDerived`] until [`export_cdi_and_stash`] has
/// derived that exported CDI for `profile` in this MCU runtime, and again once it is revoked.
///
/// `target_fw_id`: pass `None` to use the default `EXPORT_CDI_TARGET` configured in `MCAM`,
/// or `Some(fw_id)` to select an explicit `EXPORT_CDI_TARGET` DPE node. Only the identity of the
/// default target is kept, so any other target fails.
#[cfg(feature = "ocp-lock")]
pub async fn exported_cdi_issuer(
    target_fw_id: Option<u32>,
    profile: DpeProfile,
) -> MeasurementApiResult<mcu_caliptra_api::ocp_lock::EndorsementIssuer> {
    let guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_ref()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.exported_cdi_issuer(target_fw_id, profile)
}

/// Revoke the stored exported CDI handle in Caliptra and clear its slot in
/// DPE handle storage.
///
/// `target_fw_id`: pass `None` to use the default `EXPORT_CDI_TARGET` configured in `MCAM`,
/// or `Some(fw_id)` to select an explicit `EXPORT_CDI_TARGET` DPE node.
pub async fn revoke_exported_cdi<A: ScratchAlloc>(
    alloc: &A,
    target_fw_id: Option<u32>,
) -> MeasurementApiResult {
    let mut guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_mut()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.revoke_exported_cdi(alloc, target_fw_id).await
}

/// Sign a typed input with the stored exported CDI handle for `target_fw_id`.
///
/// `target_fw_id`: pass `None` to use the default `EXPORT_CDI_TARGET` configured in `MCAM`,
/// or `Some(fw_id)` to select an explicit `EXPORT_CDI_TARGET` DPE node.
pub async fn sign_with_exported_cdi<A: ScratchAlloc>(
    alloc: &A,
    target_fw_id: Option<u32>,
    signing_input: ExportedCdiSigningInput<'_>,
    signature: &mut [u8],
) -> MeasurementApiResult<usize> {
    let guard = MEASUREMENT_API.lock().await;
    let api = guard
        .as_ref()
        .ok_or(MeasurementApiError::AttestationDisabled)?;
    api.sign_with_exported_cdi(alloc, target_fw_id, signing_input, signature)
        .await
}
