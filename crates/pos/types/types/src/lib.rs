// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

#![cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    forbid(unsafe_code)
)]
#![cfg_attr(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    deny(unsafe_code)
)]

extern crate rand_08 as rand;

pub use account_address::AccountAddress as PeerId;

#[forbid(unsafe_code)]
pub mod account_address;
#[forbid(unsafe_code)]
pub mod account_config;
#[forbid(unsafe_code)]
pub mod block_info;
#[forbid(unsafe_code)]
pub mod block_metadata;
#[forbid(unsafe_code)]
pub mod chain_id;
#[forbid(unsafe_code)]
pub mod contract_event;
#[forbid(unsafe_code)]
pub mod epoch_change;
#[forbid(unsafe_code)]
pub mod epoch_state;
#[forbid(unsafe_code)]
pub mod event;
pub(crate) mod keccak_batch;
#[forbid(unsafe_code)]
pub mod ledger_info;
#[forbid(unsafe_code)]
pub mod mempool_status;
#[forbid(unsafe_code)]
pub mod on_chain_config;
#[forbid(unsafe_code)]
pub mod proof;
#[cfg(any(test, feature = "fuzzing"))]
#[forbid(unsafe_code)]
pub mod proptest_types;
#[cfg(any(test, feature = "fuzzing"))]
#[forbid(unsafe_code)]
pub mod test_helpers;
#[forbid(unsafe_code)]
pub mod transaction;
#[forbid(unsafe_code)]
pub mod validator_config;
#[forbid(unsafe_code)]
pub mod validator_info;
#[forbid(unsafe_code)]
pub mod validator_signer;
#[forbid(unsafe_code)]
pub mod validator_verifier;
#[forbid(unsafe_code)]
pub mod vm_status;

#[forbid(unsafe_code)]
pub mod committed_block;
#[forbid(unsafe_code)]
pub mod reward_distribution_event;
#[forbid(unsafe_code)]
pub mod term_state;
#[cfg(test)]
#[forbid(unsafe_code)]
mod unit_tests;
