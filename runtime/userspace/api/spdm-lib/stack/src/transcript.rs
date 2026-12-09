// Licensed under the Apache-2.0 license

//! Transcript manager.
//!
//! Generic over the [`Hash::State`](caliptra_mcu_spdm_traits::Hash)
//! associated type so the manager works with any hash backend —
//! Caliptra mailbox (200-byte ctx), software (sha2 crate), test
//! mocks (whatever).
//!
//! Holds **only running hash states** — never the raw bytes of the
//! transcript.
//!
//! ## Design
//!
//! `M1 = A ∥ B ∥ C` and `L1/L2` for MEASUREMENTS starts
//! with `VCA`, where `A` is the VCA bytes. We keep an always-running
//! VCA hash and **fork it with a fallible hash-clone operation** the
//! first time M1 / L1 start contributing. This lets heap-backed hash
//! states report allocation failure instead of panicking.

use caliptra_mcu_spdm_traits::{McuResult, SpdmPalHash, SpdmPalHashAlgo, SpdmPalIo};

pub(crate) struct NoInlineFut<F>(pub(crate) F);

impl<F: core::future::Future> core::future::Future for NoInlineFut<F> {
    type Output = F::Output;

    #[inline(never)]
    fn poll(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Self::Output> {
        // SAFETY: structural pin projection to inner future.
        unsafe { self.map_unchecked_mut(|s| &mut s.0).poll(cx) }
    }
}

/// One of the running transcripts the responder maintains.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    /// Always-running VCA hash.
    Vca,
    /// `M1` transcript — CHALLENGE_AUTH signature input.
    M1,
    /// `L1` transcript — MEASUREMENTS signature input.
    L1,
}

/// SPDM transcript state.
///
/// `S` is the [`Hash::State`] of the chosen hash backend.
///
/// # Heap allocation
///
/// When `S = HashState` (the caliptra-api backend), each of
/// the three `Option<S>` slots allocates 200 bytes on the global
/// heap via `Box` when initialized — up to 600 bytes total.
/// See [`HashState`](caliptra_api::sha::HashState) for details.
pub struct Transcript<S> {
    pub(crate) vca: Option<S>,
    pub(crate) m1: Option<S>,
    pub(crate) l1: Option<S>,
}

impl<S> Default for Transcript<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> Transcript<S> {
    pub const fn new() -> Self {
        Self {
            vca: None,
            m1: None,
            l1: None,
        }
    }

    /// Drops every connection-scoped transcript context.
    ///
    /// Called by the dispatcher on every `GET_VERSION` so a restarted
    /// negotiation cannot reuse VCA/M1/L1 state from the prior connection.
    #[inline(never)]
    pub fn reset(&mut self) {
        self.vca = None;
        self.m1 = None;
        self.l1 = None;
    }

    pub fn append_vca<'a, H>(
        &'a mut self,
        hash: &'a H,
        io: &'a impl SpdmPalIo,
        bytes: &'a [u8],
    ) -> impl core::future::Future<Output = McuResult<()>> + 'a
    where
        H: SpdmPalHash<State = S> + 'a,
    {
        NoInlineFut(self.append(Slot::Vca, hash, io, bytes))
    }

    pub fn append_m1<'a, H>(
        &'a mut self,
        hash: &'a H,
        io: &'a impl SpdmPalIo,
        bytes: &'a [u8],
    ) -> impl core::future::Future<Output = McuResult<()>> + 'a
    where
        H: SpdmPalHash<State = S> + 'a,
    {
        NoInlineFut(self.append(Slot::M1, hash, io, bytes))
    }

    pub fn append_l1<'a, H>(
        &'a mut self,
        hash: &'a H,
        io: &'a impl SpdmPalIo,
        bytes: &'a [u8],
    ) -> impl core::future::Future<Output = McuResult<()>> + 'a
    where
        H: SpdmPalHash<State = S> + 'a,
    {
        NoInlineFut(self.append(Slot::L1, hash, io, bytes))
    }

    pub fn finalize_m1<'a, H>(
        &'a mut self,
        hash: &'a H,
        io: &'a impl SpdmPalIo,
        out: &'a mut [u8],
    ) -> impl core::future::Future<Output = McuResult<()>> + 'a
    where
        H: SpdmPalHash<State = S> + 'a,
    {
        NoInlineFut(self.finalize(Slot::M1, hash, io, out))
    }

    pub fn finalize_l1<'a, H>(
        &'a mut self,
        hash: &'a H,
        io: &'a impl SpdmPalIo,
        out: &'a mut [u8],
    ) -> impl core::future::Future<Output = McuResult<()>> + 'a
    where
        H: SpdmPalHash<State = S> + 'a,
    {
        NoInlineFut(self.finalize(Slot::L1, hash, io, out))
    }

    // ---- Workhorses ------------------------------------------------------

    async fn append<H>(
        &mut self,
        slot: Slot,
        hash: &H,
        io: &impl SpdmPalIo,
        bytes: &[u8],
    ) -> McuResult<()>
    where
        H: SpdmPalHash<State = S>,
    {
        // Lazy init / fork on first call after reset.
        match slot {
            Slot::Vca if self.vca.is_none() => {
                self.vca = Some(hash.hash_init(io, SpdmPalHashAlgo::Sha384, bytes).await?);
                return Ok(());
            }
            Slot::M1 if self.m1.is_none() => {
                // M1 is only finalized by plaintext CHALLENGE. Inside a restored
                // session where no plaintext VCA is active, skip M1 accumulation.
                let Some(vca) = self.vca.as_ref() else {
                    return Ok(());
                };
                self.m1 = Some(hash.hash_clone(io, vca)?);
            }
            Slot::L1 if self.l1.is_none() => {
                let vca = self.vca.as_ref().ok_or(mcu_error::codes::INVARIANT)?;
                self.l1 = Some(hash.hash_clone(io, vca)?);
            }
            _ => {}
        }
        let state = self.slot_mut(slot).ok_or(mcu_error::codes::INVARIANT)?;
        hash.hash_update(io, state, bytes).await
    }

    async fn finalize<H>(
        &mut self,
        slot: Slot,
        hash: &H,
        io: &impl SpdmPalIo,
        out: &mut [u8],
    ) -> McuResult<()>
    where
        H: SpdmPalHash<State = S>,
    {
        let state = self.slot_mut(slot).ok_or(mcu_error::codes::INVARIANT)?;
        hash.hash_finish(io, state, out).await?;
        *self.slot_opt_mut(slot) = None;
        Ok(())
    }

    #[inline]
    fn slot_mut(&mut self, slot: Slot) -> Option<&mut S> {
        match slot {
            Slot::Vca => self.vca.as_mut(),
            Slot::M1 => self.m1.as_mut(),
            Slot::L1 => self.l1.as_mut(),
        }
    }

    #[inline]
    fn slot_opt_mut(&mut self, slot: Slot) -> &mut Option<S> {
        match slot {
            Slot::Vca => &mut self.vca,
            Slot::M1 => &mut self.m1,
            Slot::L1 => &mut self.l1,
        }
    }

    /// Clone-and-finalize the VCA state to produce a VCA digest
    /// without consuming the running state.
    ///
    /// This is used to seed per-session TH transcripts: TH starts
    /// with `hash(VCA)` (the 48-byte SHA-384 digest), not a fork of
    /// the running VCA hash state.
    pub async fn vca_digest<H>(
        &self,
        hash: &H,
        io: &impl SpdmPalIo,
        out: &mut [u8],
    ) -> McuResult<()>
    where
        H: SpdmPalHash<State = S>,
    {
        let vca = self.vca.as_ref().ok_or(mcu_error::codes::INVARIANT)?;
        let mut clone = hash.hash_clone(io, vca)?;
        hash.hash_finish(io, &mut clone, out).await
    }
}
