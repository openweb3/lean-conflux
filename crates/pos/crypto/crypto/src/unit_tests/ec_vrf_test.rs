//! Known-answer tests for the EC-VRF wrapper.
//!
//! VRF outputs take part in PoS proposer election, so they must stay byte for
//! byte the same when the `vrf`, `openssl` or `hmac-sha256` crates change. The
//! vectors were generated with vrf-rs f7bdb21 and hmac-sha256 1.1.8.

use crate::{
    ec_vrf::{EcVrfPrivateKey, EcVrfProof, EcVrfPublicKey},
    PrivateKey, VRFPrivateKey, VRFProof, ValidCryptoMaterial,
};
use std::convert::TryFrom;

struct Vector {
    private_key: &'static str,
    public_key: &'static str,
    seed: &'static str,
    proof: &'static str,
    hash: &'static str,
}

const VECTORS: [Vector; 3] = [
    Vector {
        private_key: "0000000000000000000000000000000000000000000000000000000000000001",
        public_key: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        seed: "",
        proof: "0291e3a80eeb57ee323d165768d0fcfcfcaf9d1d237fe7bd8b328639e44f3b997747b3b74a02d46d9c48254519996151f3758d9f3a122918cdefd37083225c0c66ac16cb606f517ca4c3fbde6285f14871",
        hash: "3246e1769d2327381d521470ae14e42a368fb16b45f53c33cb170651ff17039f",
    },
    Vector {
        private_key: "1111111111111111111111111111111111111111111111111111111111111111",
        public_key: "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
        seed: "73616d706c65",
        proof: "03b94ef39cc4b73ac6ae765e9f9a3039564bae94f546773c6d77dca5b60a926df03f613c92b613b343bfd2d21b12d77e027065ed3cedf854a6cf11ee41fa61f1c92ed252bfc597d3db9630335a422a020c",
        hash: "b3afa3f46422dabdb8fd207121b61968d608728e232107409c4f78d0b6dbb32a",
    },
    Vector {
        private_key: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        public_key: "0284bf7562262bbd6940085748f3be6afa52ae317155181ece31b66351ccffa4b0",
        seed: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        proof: "03906dfca730f32937cb1d823e82691612020a460bb09e56d7494d6da33804e0c946fa1d2978b9d36457150a853b8dce59a3b95ec95a3cc989f64418e1e6d3f395eab737a0e2abb72174b9eb8cd9ba5903",
        hash: "697b3c98788b1e103c64079ddc95a6066aff52d5782ad57eccd10c5ba75e8976",
    },
];

#[test]
fn known_answers() {
    for v in &VECTORS {
        let private_key = EcVrfPrivateKey::try_from(
            hex::decode(v.private_key).unwrap().as_slice(),
        )
        .unwrap();
        let public_key: EcVrfPublicKey = private_key.public_key();
        assert_eq!(hex::encode(public_key.to_bytes()), v.public_key);

        let seed = hex::decode(v.seed).unwrap();
        let proof = private_key.compute(&seed).unwrap();
        assert_eq!(hex::encode(ValidCryptoMaterial::to_bytes(&proof)), v.proof);
        assert_eq!(hex::encode(proof.to_hash().unwrap().as_ref()), v.hash);
        assert_eq!(
            hex::encode(proof.verify(&seed, &public_key).unwrap().as_ref()),
            v.hash
        );
    }
}

#[test]
fn rejects_tampered_proof_seed_and_key() {
    let v = &VECTORS[1];
    let public_key = EcVrfPublicKey::from(hex::decode(v.public_key).unwrap());
    let other_key =
        EcVrfPublicKey::from(hex::decode(VECTORS[0].public_key).unwrap());
    let seed = hex::decode(v.seed).unwrap();
    let bytes = hex::decode(v.proof).unwrap();
    let proof = EcVrfProof::try_from(bytes.as_slice()).unwrap();

    assert!(proof.verify(&seed, &other_key).is_err());
    assert!(proof.verify(b"other", &public_key).is_err());

    for index in [0, 1, 40, bytes.len() - 1] {
        let mut tampered = bytes.clone();
        tampered[index] ^= 0x01;
        let tampered = EcVrfProof::try_from(tampered.as_slice()).unwrap();
        assert!(tampered.verify(&seed, &public_key).is_err());
    }
    let truncated = EcVrfProof::try_from(&bytes[..80]).unwrap();
    assert!(truncated.verify(&seed, &public_key).is_err());
}
