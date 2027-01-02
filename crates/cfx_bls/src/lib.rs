// Copyright 2027 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! BLS12-381 signatures as used by the Conflux PoS chain.
//!
//! The rest of the code must go through this crate and not use a BLS library
//! directly, because the encodings are part of consensus and differ from what
//! such libraries do by default:
//!
//! - A public key is written compressed (48 bytes), a signature uncompressed
//!   (192 bytes).
//! - Both forms are accepted for both types. Whether a PoS registration or a
//!   vote is valid depends on this.
//! - The `Debug` text of [`Error`] ends up in the error message of a failed
//!   registration transaction.

mod possession;
#[cfg(test)]
mod tests;

pub use possession::PossessionProof;

use bls_signatures::Serialize;
use blstrs::{Bls12, G1Affine, G1Projective, G2Affine, Gt};
use group::{prime::PrimeCurveAffine, Curve, Group};
use pairing::{MillerLoopResult, MultiMillerLoop};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input has a length that no encoding has.
    SizeMismatch,
    /// The input does not encode a point of the group.
    GroupDecode,
    /// The input is not a canonical scalar.
    InvalidPrivateKey,
    /// There is nothing to aggregate.
    ZeroSizedInput,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SizeMismatch => "Size mismatch",
            Self::GroupDecode => "Group decode error",
            Self::InvalidPrivateKey => "Invalid Private Key",
            Self::ZeroSizedInput => "Zero sized input",
        })
    }
}

impl std::error::Error for Error {}

impl From<bls_signatures::Error> for Error {
    fn from(error: bls_signatures::Error) -> Self {
        use bls_signatures::Error as E;
        match error {
            E::SizeMismatch => Self::SizeMismatch,
            E::InvalidPrivateKey => Self::InvalidPrivateKey,
            E::ZeroSizedInput => Self::ZeroSizedInput,
            E::GroupDecode | E::CurveDecode | E::FieldDecode | E::Io(_) => {
                Self::GroupDecode
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PrivateKey(bls_signatures::PrivateKey);

impl PrivateKey {
    /// Derives a key from at least 32 bytes of secret randomness.
    ///
    /// Panics if there are fewer bytes.
    pub fn new(key_material: &[u8]) -> Self {
        Self(bls_signatures::PrivateKey::new(key_material))
    }

    /// Reads a little-endian scalar of 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(bls_signatures::PrivateKey::from_bytes(bytes)?))
    }

    pub fn to_bytes(&self) -> Vec<u8> { self.0.as_bytes() }

    pub fn public_key(&self) -> PublicKey { PublicKey(self.0.public_key()) }

    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey(bls_signatures::PublicKey);

impl PublicKey {
    /// Reads the compressed or uncompressed form and checks that it is a point
    /// of the group.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let point = if let Ok(short) = bytes.try_into() {
            G1Affine::from_compressed(short)
        } else if let Ok(long) = bytes.try_into() {
            G1Affine::from_uncompressed(long)
        } else {
            return Err(Error::SizeMismatch);
        };
        Self::from_point(point.into())
    }

    /// Like [`Self::from_bytes`], but does not check that the point is in the
    /// group. Only for data that was checked before.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, Error> {
        let point = if let Ok(short) = bytes.try_into() {
            G1Affine::from_compressed_unchecked(short)
        } else if let Ok(long) = bytes.try_into() {
            G1Affine::from_uncompressed_unchecked(long)
        } else {
            return Err(Error::SizeMismatch);
        };
        Self::from_point(point.into())
    }

    /// The compressed form, 48 bytes.
    pub fn to_bytes(&self) -> Vec<u8> { self.0.as_bytes() }

    /// The uncompressed form, 96 bytes.
    pub fn to_uncompressed(&self) -> Vec<u8> {
        self.0.as_affine().to_uncompressed().to_vec()
    }

    fn from_point(point: Option<G1Affine>) -> Result<Self, Error> {
        let point = point.ok_or(Error::GroupDecode)?;
        Ok(Self(G1Projective::from(point).into()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature(bls_signatures::Signature);

impl Signature {
    /// Reads the compressed or uncompressed form and checks that it is a point
    /// of the group.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let point = if let Ok(short) = bytes.try_into() {
            G2Affine::from_compressed(short)
        } else if let Ok(long) = bytes.try_into() {
            G2Affine::from_uncompressed(long)
        } else {
            return Err(Error::SizeMismatch);
        };
        Self::from_point(point.into())
    }

    /// Like [`Self::from_bytes`], but does not check that the point is in the
    /// group. Only for data that was checked before.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, Error> {
        let point = if let Ok(short) = bytes.try_into() {
            G2Affine::from_compressed_unchecked(short)
        } else if let Ok(long) = bytes.try_into() {
            G2Affine::from_uncompressed_unchecked(long)
        } else {
            return Err(Error::SizeMismatch);
        };
        Self::from_point(point.into())
    }

    /// The uncompressed form, 192 bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        G2Affine::from(self.0).to_uncompressed().to_vec()
    }

    fn from_point(point: Option<G2Affine>) -> Result<Self, Error> {
        Ok(Self(point.ok_or(Error::GroupDecode)?.into()))
    }

    /// Combines signatures into one.
    pub fn aggregate(signatures: &[Self]) -> Result<Self, Error> {
        let signatures: Vec<_> = signatures.iter().map(|s| s.0).collect();
        Ok(Self(bls_signatures::aggregate(&signatures)?))
    }

    /// Checks a signature of one signer.
    #[must_use]
    pub fn verify(&self, message: &[u8], public_key: &PublicKey) -> bool {
        bls_signatures::verify_messages(&self.0, &[message], &[public_key.0])
    }

    /// Checks an aggregated signature of several signers over one message.
    ///
    /// This is only safe if every public key came with a valid
    /// [`PossessionProof`].
    #[must_use]
    pub fn verify_same_message(
        &self, message: &[u8], public_keys: &[PublicKey],
    ) -> bool {
        if public_keys.is_empty() {
            return false;
        }
        let mut sum = G1Projective::identity();
        for key in public_keys {
            let key = G1Projective::from(key.0);
            // Such a key would add nothing to the sum.
            if key.is_identity().into() {
                return false;
            }
            sum += key;
        }

        // e(sum, hash) == e(generator, signature)
        let hash = bls_signatures::hash(message).to_affine();
        let signature = G2Affine::from(self.0);
        Bls12::multi_miller_loop(&[
            (&sum.to_affine(), &hash.into()),
            (&-G1Affine::generator(), &signature.into()),
        ])
        .final_exponentiation()
            == Gt::identity()
    }
}
