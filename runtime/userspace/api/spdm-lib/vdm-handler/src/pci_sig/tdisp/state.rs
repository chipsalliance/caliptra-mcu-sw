// Licensed under the Apache-2.0 license

//! Configurable-capacity TDISP responder state.

use core::cell::Cell;

use caliptra_mcu_spdm_codec::vendor_defined::pci_sig::tdisp::{
    InterfaceId, START_INTERFACE_NONCE_SIZE,
};

/// Default maximum number of TDISP interfaces tracked by [`super::TdispResponder::new`].
pub const MAX_TDISP_INTERFACES: usize = 64;

/// Single TDISP interface-state slot for caller-sized responder storage.
pub struct TdispSlot(Cell<Option<TdispInterfaceState>>);

impl TdispSlot {
    /// Creates an empty interface-state slot.
    pub const fn new() -> Self {
        Self(Cell::new(None))
    }

    /// Creates an array of `N` empty interface-state slots.
    pub const fn array<const N: usize>() -> [Self; N] {
        [const { Self::new() }; N]
    }
}

impl Default for TdispSlot {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct TdispState<S = [TdispSlot; MAX_TDISP_INTERFACES]> {
    interfaces: S,
}

impl TdispState<[TdispSlot; MAX_TDISP_INTERFACES]> {
    pub(crate) const fn new() -> Self {
        Self {
            interfaces: TdispSlot::array(),
        }
    }
}

impl<S> TdispState<S>
where
    S: AsRef<[TdispSlot]>,
{
    pub(crate) fn with_storage(mut interfaces: S) -> Option<Self>
    where
        S: AsMut<[TdispSlot]>,
    {
        let slice = interfaces.as_mut();
        if slice.is_empty() {
            return None;
        }
        for slot in slice {
            slot.0.set(None);
        }
        Some(Self { interfaces })
    }

    pub(crate) fn capacity(&self) -> usize {
        self.interfaces.as_ref().len()
    }

    pub(crate) fn interface_state(&self, interface_id: InterfaceId) -> Option<TdispInterfaceState> {
        self.interfaces
            .as_ref()
            .iter()
            .find_map(|slot| match slot.0.get() {
                Some(state) if state.interface_id == interface_id => Some(state),
                _ => None,
            })
    }

    pub(crate) fn init_interface(&self, interface_id: InterfaceId) -> bool {
        let slots = self.interfaces.as_ref();
        if let Some(slot) = slots
            .iter()
            .find(|slot| matches!(slot.0.get(), Some(state) if state.interface_id == interface_id))
        {
            slot.0.set(Some(TdispInterfaceState::new(interface_id)));
            return true;
        }
        if let Some(slot) = slots.iter().find(|slot| slot.0.get().is_none()) {
            slot.0.set(Some(TdispInterfaceState::new(interface_id)));
            return true;
        }
        false
    }

    pub(crate) fn set_nonce(
        &self,
        interface_id: InterfaceId,
        nonce: Option<[u8; START_INTERFACE_NONCE_SIZE]>,
    ) -> bool {
        if let Some(slot) =
            self.interfaces.as_ref().iter().find(
                |slot| matches!(slot.0.get(), Some(state) if state.interface_id == interface_id),
            )
        {
            slot.0.set(Some(TdispInterfaceState {
                interface_id,
                start_interface_nonce: nonce,
            }));
            return true;
        }
        false
    }

    pub(crate) fn release_interface(&self, interface_id: InterfaceId) {
        if let Some(slot) =
            self.interfaces.as_ref().iter().find(
                |slot| matches!(slot.0.get(), Some(state) if state.interface_id == interface_id),
            )
        {
            slot.0.set(None);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct TdispInterfaceState {
    interface_id: InterfaceId,
    pub(crate) start_interface_nonce: Option<[u8; START_INTERFACE_NONCE_SIZE]>,
}

impl TdispInterfaceState {
    const fn new(interface_id: InterfaceId) -> Self {
        Self {
            interface_id,
            start_interface_nonce: None,
        }
    }
}
