// Copyright (c) The Diem Core Contributors
// SPDX-License-Identifier: Apache-2.0

// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

mod on_disk;
mod suite;

use crate::{from_base64, to_base64};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct Base64Wrapper {
    #[serde(serialize_with = "to_base64", deserialize_with = "from_base64")]
    bytes: Vec<u8>,
}

#[test]
fn test_base64_serde_standard_and_padding() {
    let cases: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"\xfb\xff\xfe", "+//+"),
    ];

    for (raw, expected_b64) in cases {
        let value = Base64Wrapper {
            bytes: raw.to_vec(),
        };
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(json, format!(r#"{{"bytes":"{}"}}"#, expected_b64));
        let decoded: Base64Wrapper = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, value);
    }

    // Padding is optional when reading.
    for (unpadded, raw) in [("Zg", "f"), ("Zg=", "f"), ("Zm8", "fo")] {
        let json = format!(r#"{{"bytes":"{}"}}"#, unpadded);
        let decoded: Base64Wrapper = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.bytes, raw.as_bytes());
    }

    // Non-zero trailing bits must be rejected.
    assert!(
        serde_json::from_str::<Base64Wrapper>(r#"{"bytes":"/x=="}"#).is_err()
    );
}
