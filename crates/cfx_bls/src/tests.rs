// Copyright 2027 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::*;

const MESSAGE: &[u8] = b"conflux";

/// The order of the group, as a little-endian scalar.
const ORDER: &str =
    "01000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73";

fn vector(name: &str) -> Vec<u8> {
    let value = include_str!("test_vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no vector {name}"));
    hex::decode(value).unwrap()
}

fn public_key(i: u8) -> PublicKey {
    PublicKey::from_bytes(&vector(&format!("public_key_{i}"))).unwrap()
}

fn signature(i: u8) -> Signature {
    Signature::from_bytes(&vector(&format!("signature_{i}"))).unwrap()
}

/// The point at infinity: a flag in the first byte and zeros.
fn infinity(len: usize, flag: u8) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bytes[0] = flag;
    bytes
}

#[test]
fn keys_and_signatures_keep_their_bytes() {
    for i in 1..=3 {
        let key = PrivateKey::new(&[i; 32]);
        assert_eq!(key.to_bytes(), vector(&format!("private_key_{i}")));
        assert!(PrivateKey::from_bytes(&key.to_bytes()).unwrap() == key);

        let public = key.public_key();
        let compressed = vector(&format!("public_key_{i}"));
        let uncompressed = vector(&format!("public_key_uncompressed_{i}"));
        assert_eq!(public.to_bytes(), compressed);
        assert_eq!(public.to_uncompressed(), uncompressed);
        for bytes in [&compressed, &uncompressed] {
            assert_eq!(PublicKey::from_bytes(bytes).unwrap(), public);
            assert_eq!(PublicKey::from_bytes_unchecked(bytes).unwrap(), public);
        }

        let signature = key.sign(MESSAGE);
        let compressed = vector(&format!("signature_compressed_{i}"));
        let uncompressed = vector(&format!("signature_{i}"));
        assert_eq!(signature.to_bytes(), uncompressed);
        for bytes in [&compressed, &uncompressed] {
            assert_eq!(Signature::from_bytes(bytes).unwrap(), signature);
            assert_eq!(
                Signature::from_bytes_unchecked(bytes).unwrap(),
                signature
            );
        }
    }
}

#[test]
fn verifies_signatures() {
    assert!(signature(1).verify(MESSAGE, &public_key(1)));
    assert!(!signature(1).verify(MESSAGE, &public_key(2)));
    assert!(!signature(1).verify(b"other", &public_key(1)));
}

#[test]
fn verifies_aggregated_signatures() {
    let keys = [1, 2, 3].map(public_key);
    let aggregated = Signature::aggregate(&[1, 2, 3].map(signature)).unwrap();
    assert_eq!(aggregated.to_bytes(), vector("aggregated_signature"));

    assert!(aggregated.verify_same_message(MESSAGE, &keys));
    assert!(!aggregated.verify_same_message(b"other", &keys));
    assert!(!aggregated.verify_same_message(MESSAGE, &keys[..2]));
    assert!(!aggregated.verify_same_message(MESSAGE, &[]));
    assert_eq!(Signature::aggregate(&[]), Err(Error::ZeroSizedInput));

    // A key at infinity adds nothing to the sum, but must not be accepted.
    let zero = PublicKey::from_bytes(&infinity(48, 0xc0)).unwrap();
    let with_zero = [keys[0], keys[1], keys[2], zero];
    assert!(!aggregated.verify_same_message(MESSAGE, &with_zero));
}

#[test]
fn verifies_possession_proofs() {
    for i in 1..=3 {
        for (name, legacy) in [("current", false), ("legacy", true)] {
            let commit = vector(&format!("commit_{i}_{name}"));
            let answer = vector(&format!("answer_{i}_{name}"));
            let proof = PossessionProof::from_bytes(&commit, &answer).unwrap();
            assert_eq!(proof.to_bytes(), [commit, answer]);

            assert!(proof.verify(&public_key(i), legacy));
            assert!(!proof.verify(&public_key(i), !legacy));
            assert!(!proof.verify(&public_key(i % 3 + 1), legacy));
        }
    }
}

/// The hash covers the compressed key, whatever form the key was read from.
#[test]
fn possession_proof_accepts_an_uncompressed_key() {
    let key =
        PublicKey::from_bytes(&vector("public_key_uncompressed_1")).unwrap();
    let proof = PossessionProof::from_bytes(
        &vector("commit_1_current"),
        &vector("answer_1_current"),
    )
    .unwrap();
    assert!(proof.verify(&key, false));
}

#[test]
fn proves_possession() {
    let key = PrivateKey::new(&[1; 32]);
    for legacy in [false, true] {
        let proof = PossessionProof::prove(&key, legacy);
        assert!(proof.verify(&key.public_key(), legacy));
        assert!(!proof.verify(&key.public_key(), !legacy));
        // The commitment must be fresh, or the private key leaks.
        let second = PossessionProof::prove(&key, legacy);
        assert_ne!(proof.to_bytes()[0], second.to_bytes()[0]);
    }
}

#[test]
fn rejects_points_outside_the_group() {
    for name in ["g1_outside_group", "g1_outside_group_uncompressed"] {
        let bytes = vector(name);
        assert_eq!(PublicKey::from_bytes(&bytes), Err(Error::GroupDecode));
        assert!(PublicKey::from_bytes_unchecked(&bytes).is_ok());
    }
    for name in ["g2_outside_group", "g2_outside_group_uncompressed"] {
        let bytes = vector(name);
        assert_eq!(Signature::from_bytes(&bytes), Err(Error::GroupDecode));
        assert!(Signature::from_bytes_unchecked(&bytes).is_ok());
    }
}

#[test]
fn decodes_infinity() {
    for (len, flag) in [(48, 0xc0), (96, 0x40)] {
        let key = PublicKey::from_bytes(&infinity(len, flag)).unwrap();
        assert_eq!(key.to_bytes(), infinity(48, 0xc0));
        let signature = Signature::from_bytes(&infinity(192, 0x40)).unwrap();
        assert!(!signature.verify(MESSAGE, &key));
    }
    for (len, flag) in [(96, 0xc0), (192, 0x40)] {
        let signature = Signature::from_bytes(&infinity(len, flag)).unwrap();
        assert_eq!(signature.to_bytes(), infinity(192, 0x40));
        assert!(!signature.verify(MESSAGE, &public_key(1)));
    }
}

#[test]
fn rejects_wrong_lengths() {
    for len in [0, 47, 49, 95, 97, 192] {
        let bytes = vec![0xc0; len];
        assert_eq!(PublicKey::from_bytes(&bytes), Err(Error::SizeMismatch));
    }
    for len in [0, 48, 95, 97, 191, 193] {
        let bytes = vec![0xc0; len];
        assert_eq!(Signature::from_bytes(&bytes), Err(Error::SizeMismatch));
    }
}

/// Decodes `bytes` with each value of the three flag bits. `Some(true)` is the
/// expected point, `Some(false)` another point and `None` an error.
fn decode_with_flags<T: PartialEq>(
    bytes: &[u8], expected: &T, decode: fn(&[u8]) -> Result<T, Error>,
) -> [Option<bool>; 8] {
    std::array::from_fn(|flags| {
        let mut bytes = bytes.to_vec();
        bytes[0] = bytes[0] & 0x1f | (flags as u8) << 5;
        match decode(&bytes) {
            Ok(point) => Some(point == *expected),
            Err(error) => {
                assert_eq!(error, Error::GroupDecode);
                None
            }
        }
    })
}

/// The flags are, from the highest bit: compressed, infinity, and the sign of
/// y. All the vectors used here have the sign 0.
///
/// Note that the long form with the `compressed` flag is read as the short
/// form, and the second half is ignored. This looks like an accident, but a
/// node that rejects it could disagree with the others about a transaction.
#[test]
fn interprets_the_flag_bits() {
    const SHORT: [Option<bool>; 8] =
        [None, None, None, None, Some(true), Some(false), None, None];
    const LONG: [Option<bool>; 8] = [
        Some(true),
        None,
        None,
        None,
        Some(true),
        Some(false),
        None,
        None,
    ];
    const LONG_BAD_TAIL: [Option<bool>; 8] =
        [None, None, None, None, Some(true), Some(false), None, None];
    let bad_tail = |mut bytes: Vec<u8>| {
        *bytes.last_mut().unwrap() ^= 1;
        bytes
    };

    let point = public_key(1);
    let short = vector("public_key_1");
    let long = vector("public_key_uncompressed_1");
    for decode in [PublicKey::from_bytes, PublicKey::from_bytes_unchecked] {
        assert_eq!(decode_with_flags(&short, &point, decode), SHORT);
        assert_eq!(decode_with_flags(&long, &point, decode), LONG);
        let long = bad_tail(long.clone());
        assert_eq!(decode_with_flags(&long, &point, decode), LONG_BAD_TAIL);
    }

    let point = signature(1);
    let short = vector("signature_compressed_1");
    let long = vector("signature_1");
    for decode in [Signature::from_bytes, Signature::from_bytes_unchecked] {
        assert_eq!(decode_with_flags(&short, &point, decode), SHORT);
        assert_eq!(decode_with_flags(&long, &point, decode), LONG);
        let long = bad_tail(long.clone());
        assert_eq!(decode_with_flags(&long, &point, decode), LONG_BAD_TAIL);
    }
}

#[test]
fn checks_scalars() {
    assert!(PrivateKey::from_bytes(&[0; 32]).is_ok());
    for len in [0, 31, 33] {
        assert!(matches!(
            PrivateKey::from_bytes(&vec![0; len]),
            Err(Error::SizeMismatch)
        ));
    }

    let mut scalar = hex::decode(ORDER).unwrap();
    assert!(matches!(
        PrivateKey::from_bytes(&scalar),
        Err(Error::InvalidPrivateKey)
    ));
    scalar[0] -= 1;
    assert!(PrivateKey::from_bytes(&scalar).is_ok());
}

/// The register contract puts this text into transaction error messages.
#[test]
fn error_debug_texts() {
    let text = |e: Error| format!("{e:?}");
    assert_eq!(text(Error::SizeMismatch), "SizeMismatch");
    assert_eq!(text(Error::GroupDecode), "GroupDecode");
    assert_eq!(text(Error::InvalidPrivateKey), "InvalidPrivateKey");
}
