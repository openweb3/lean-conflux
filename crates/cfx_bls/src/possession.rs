// Copyright 2027 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{Error, PrivateKey, PublicKey};
use bls_signatures::{sigma_protocol, Serialize};
use rand_08::rngs::OsRng;

/// A proof that someone knows the private key of a public key (a Schnorr proof
/// made non-interactive with SHA-256). The PoS register contract requires it.
///
/// `legacy` selects the rule from before `cip_sigma_fix`, where the public key
/// was not part of the hash.
pub struct PossessionProof {
    commit: sigma_protocol::Commit,
    answer: sigma_protocol::Answer,
}

impl PossessionProof {
    pub fn prove(private_key: &PrivateKey, legacy: bool) -> Self {
        let (commit, answer) =
            sigma_protocol::prove(private_key.0, &mut OsRng, legacy);
        Self { commit, answer }
    }

    #[must_use]
    pub fn verify(&self, public_key: &PublicKey, legacy: bool) -> bool {
        sigma_protocol::verify(public_key.0, self.commit, self.answer, legacy)
    }

    /// Reads the commitment, encoded like a public key, and the answer, encoded
    /// like a private key.
    pub fn from_bytes(commit: &[u8], answer: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            commit: sigma_protocol::decode_commit(commit)?,
            answer: sigma_protocol::decode_answer(answer)?,
        })
    }

    /// The commitment and the answer.
    pub fn to_bytes(&self) -> [Vec<u8>; 2] {
        [
            bls_signatures::PublicKey::from(self.commit).as_bytes(),
            bls_signatures::PrivateKey::from(self.answer).as_bytes(),
        ]
    }
}
