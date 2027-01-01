// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

mod block_metadata_test;
mod contract_event_test;
mod transaction_test;
mod validator_set_test;

/// Like `bcs::test_helpers::assert_canonical_encode_decode`, but only decodes
/// from a slice. The `bcs` helper also decodes from a reader, which types that
/// borrow from the input, such as `HashValue`, do not support.
pub(crate) fn assert_canonical_encode_decode<T>(t: T)
where T: serde::Serialize
        + serde::de::DeserializeOwned
        + std::fmt::Debug
        + PartialEq {
    let bytes = bcs::to_bytes(&t).unwrap();
    let decoded: T = bcs::from_bytes(&bytes).unwrap();
    assert_eq!(t, decoded);
}
