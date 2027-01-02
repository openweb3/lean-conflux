// Copyright 2027 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{Error, PrivateKey, PublicKey};
use blstrs::{G1Projective, Scalar};
use group::Group;
use rand_08::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};

/// A proof that someone knows the private key of a public key (a Schnorr proof
/// made non-interactive with SHA-256). The PoS register contract requires it.
///
/// `legacy` selects the rule from before `cip_sigma_fix`, where the public key
/// was not part of the hash.
pub struct PossessionProof {
    commit: PublicKey,
    answer: PrivateKey,
}

impl PossessionProof {
    pub fn prove(private_key: &PrivateKey, legacy: bool) -> Self {
        let mut key_material = [0; 32];
        OsRng.fill_bytes(&mut key_material);
        let nonce = PrivateKey::new(&key_material);

        let commit = nonce.public_key();
        let challenge = challenge(&private_key.public_key(), &commit, legacy);
        let answer =
            Scalar::from(private_key.0) * challenge + Scalar::from(nonce.0);
        Self {
            commit,
            answer: PrivateKey(answer.into()),
        }
    }

    #[must_use]
    pub fn verify(&self, public_key: &PublicKey, legacy: bool) -> bool {
        let challenge = challenge(public_key, &self.commit, legacy);
        G1Projective::generator() * Scalar::from(self.answer.0)
            == G1Projective::from(public_key.0) * challenge
                + G1Projective::from(self.commit.0)
    }

    /// Reads the commitment, encoded like a public key, and the answer, encoded
    /// like a private key.
    pub fn from_bytes(commit: &[u8], answer: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            commit: PublicKey::from_bytes(commit)?,
            answer: PrivateKey::from_bytes(answer)?,
        })
    }

    /// The commitment and the answer.
    pub fn to_bytes(&self) -> [Vec<u8>; 2] {
        [self.commit.to_bytes(), self.answer.to_bytes()]
    }
}

fn challenge(
    public_key: &PublicKey, commit: &PublicKey, legacy: bool,
) -> Scalar {
    let mut hasher = Sha256::new();
    if !legacy {
        hasher.update(public_key.to_bytes());
    }
    hasher.update(commit.to_bytes());
    let mut hash: [u8; 32] = hasher.finalize().into();
    // Keep 254 bits, which always fit into a scalar.
    hash[0] &= 0x3f;
    Scalar::from_bytes_be(&hash).expect("less than the group order")
}
