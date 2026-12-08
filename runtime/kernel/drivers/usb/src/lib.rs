// Licensed under the Apache-2.0 license

#![cfg_attr(not(test), no_std)]

pub mod hil;
#[cfg(hw_rev = "latest")]
pub mod lpcip;

/// USB 2.0 High-Speed Bulk maximum packet size (`wMaxPacketSize`).
pub const MAX_BULK_PACKET_SIZE: usize = 512;
