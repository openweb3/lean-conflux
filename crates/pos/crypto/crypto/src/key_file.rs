use std::path::Path;

use anyhow::{anyhow, Result};
use pkcs8::{
    der::asn1::OctetStringRef,
    pkcs5::{pbes2, scrypt},
    AlgorithmIdentifierRef, EncryptedPrivateKeyInfoRef, ObjectIdentifier,
    PrivateKeyInfoRef, SecretDocument,
};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};

const OID: &str = "1.0.0";
const SCRYPT_LOG_N: u8 = 15;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;

// TODO(lpl): Store crypto parameters.
fn algorithm_identifier() -> AlgorithmIdentifierRef<'static> {
    AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(OID),
        parameters: None,
    }
}

/// Encrypt `pri_key` with `passwd`, and save it to `path`.
pub fn save_pri_key<P: AsRef<Path>, K: Serialize>(
    path: P, passwd: impl AsRef<[u8]>, pri_key: &K,
) -> Result<()> {
    let encoded_pri_keys = bcs::to_bytes(pri_key)?;
    let pri_key_info = PrivateKeyInfoRef::new(
        algorithm_identifier(),
        OctetStringRef::new(encoded_pri_keys.as_ref())?,
    );
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    OsRng.try_fill_bytes(&mut salt)?;
    OsRng.try_fill_bytes(&mut iv)?;
    let scrypt_params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P)?;
    let pbes2_params =
        pbes2::Parameters::generate_scrypt_aes256cbc(scrypt_params, &salt, iv)?;
    let encrypted = pri_key_info.encrypt_with_params(pbes2_params, passwd)?;
    encrypted.write_der_file(path)?;
    Ok(())
}

/// Load `passwd` encrypted private key from `path`.
pub fn load_pri_key<'de, P: AsRef<Path>, K: DeserializeOwned>(
    path: P, passwd: impl AsRef<[u8]>,
) -> Result<K> {
    let encrypted_doc = SecretDocument::read_der_file(path)
        .map_err(|e| anyhow!("read file with error {}", e))?;
    let encrypted = encrypted_doc
        .decode_msg::<EncryptedPrivateKeyInfoRef<'_>>()
        .map_err(|e| anyhow!("read file with error {}", e))?;
    let encoded_keys = encrypted
        .decrypt(passwd)
        .map_err(|e| anyhow!("decrypt with error {}", e))?;
    let pri_key_info = encoded_keys
        .decode_msg::<PrivateKeyInfoRef<'_>>()
        .map_err(|e| anyhow!("decrypt with error {}", e))?;
    Ok(bcs::from_bytes(pri_key_info.private_key.as_bytes())?)
}
