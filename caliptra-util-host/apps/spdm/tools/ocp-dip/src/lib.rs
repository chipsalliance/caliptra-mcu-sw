// Licensed under the Apache-2.0 license

//! OCP Device Identity Provisioning (DIP) host library over SPDM.
//!
//! Provides COSE/CWT evidence verification ([`ocp_dip`]) and SPDM host flows
//! ([`ocp_dev_identity_provision`]) for discovering device keypair inventories
//! and exporting verified attested CSRs for offline CA issuance.

pub mod ocp_dev_identity_provision;
pub mod ocp_dip;
