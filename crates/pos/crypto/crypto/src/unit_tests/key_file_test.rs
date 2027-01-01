// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use pkcs8::{
    pkcs5::{self, pbes2},
    EncryptedPrivateKeyInfoRef, ObjectIdentifier, PrivateKeyInfoRef,
    SecretDocument, Version,
};
use rand::{rngs::OsRng, RngCore};

use crate::{
    bls::BLSPrivateKey,
    ec_vrf::EcVrfPrivateKey,
    key_file::{load_pri_key, save_pri_key},
    ValidCryptoMaterial,
};

const EXPECTED_BLS_HEX: &str =
    "12dffb48521f21f1bdfefc0789d671ac6deb517f2f2c7e8ba3f62c1610bb320c";
const EXPECTED_VRF_HEX: &str =
    "b723473dcd18720239e17d24692344f7225f1d253dbd906aa59863badeb14846";

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/unit_tests/key_files")
        .join(name)
}

struct TempKeyFile {
    path: PathBuf,
}

impl TempKeyFile {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let rand_suffix = OsRng.next_u64();
        let file_name = format!(
            "diem_crypto_{}_{}_{}_{:016x}.der",
            tag,
            std::process::id(),
            seq,
            rand_suffix
        );
        Self {
            path: std::env::temp_dir().join(file_name),
        }
    }

    fn path(&self) -> &Path { &self.path }
}

impl Drop for TempKeyFile {
    fn drop(&mut self) { let _ = fs::remove_file(&self.path); }
}

#[test]
fn test_load_pkcs8_0_7_fixtures() {
    let (bls, vrf): (BLSPrivateKey, EcVrfPrivateKey) =
        load_pri_key(fixture_path("pkcs8_0_7.der"), "test-password").unwrap();
    assert_eq!(hex::encode(bls.to_bytes()), EXPECTED_BLS_HEX);
    assert_eq!(hex::encode(vrf.to_bytes()), EXPECTED_VRF_HEX);

    let (bls_empty, vrf_empty): (BLSPrivateKey, EcVrfPrivateKey) =
        load_pri_key(fixture_path("pkcs8_0_7_empty_password.der"), "").unwrap();
    assert_eq!(hex::encode(bls_empty.to_bytes()), EXPECTED_BLS_HEX);
    assert_eq!(hex::encode(vrf_empty.to_bytes()), EXPECTED_VRF_HEX);
}

#[test]
fn test_load_wrong_password_returns_err() {
    let err = load_pri_key::<_, (BLSPrivateKey, EcVrfPrivateKey)>(
        fixture_path("pkcs8_0_7.der"),
        "wrong-password",
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("decrypt with error"),
        "unexpected error: {}",
        err
    );

    let err_empty = load_pri_key::<_, (BLSPrivateKey, EcVrfPrivateKey)>(
        fixture_path("pkcs8_0_7_empty_password.der"),
        "non-empty",
    )
    .unwrap_err();
    assert!(
        err_empty.to_string().contains("decrypt with error"),
        "unexpected error: {}",
        err_empty
    );
}

#[test]
fn test_save_and_load_roundtrip_format_and_permissions() {
    let (bls, vrf): (BLSPrivateKey, EcVrfPrivateKey) =
        load_pri_key(fixture_path("pkcs8_0_7.der"), "test-password").unwrap();
    let tmp = TempKeyFile::new("roundtrip");
    let passwd = "new-test-password";

    save_pri_key(tmp.path(), passwd, &(&bls, &vrf)).unwrap();

    // Verify Unix permissions are 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(tmp.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Verify roundtrip decryption.
    let (loaded_bls, loaded_vrf): (BLSPrivateKey, EcVrfPrivateKey) =
        load_pri_key(tmp.path(), passwd).unwrap();
    assert_eq!(loaded_bls.to_bytes(), bls.to_bytes());
    assert_eq!(loaded_vrf.to_bytes(), vrf.to_bytes());

    // Verify wrong password fails on newly written file.
    assert!(load_pri_key::<_, (BLSPrivateKey, EcVrfPrivateKey)>(
        tmp.path(),
        "wrong-password"
    )
    .is_err());

    // Inspect DER structure: PBES2, scrypt N=32768 r=8 p=1, 16-byte salt,
    // AES-256-CBC, 16-byte IV, inner OID 1.0.0 with no params, PKCS#8 v1.
    let doc = SecretDocument::read_der_file(tmp.path()).unwrap();
    let epki = doc.decode_msg::<EncryptedPrivateKeyInfoRef<'_>>().unwrap();
    let (first_salt, first_iv) = match &epki.encryption_algorithm {
        pkcs5::EncryptionScheme::Pbes2(params) => {
            let salt = match &params.kdf {
                pbes2::Kdf::Scrypt(scrypt_params) => {
                    assert_eq!(scrypt_params.cost_parameter, 32768);
                    assert_eq!(scrypt_params.block_size, 8);
                    assert_eq!(scrypt_params.parallelization, 1);
                    assert_eq!(scrypt_params.salt.as_bytes().len(), 16);
                    assert_eq!(scrypt_params.key_length, None);
                    scrypt_params.salt.as_bytes().to_vec()
                }
                other => panic!("expected scrypt KDF, got {:?}", other),
            };
            let iv = match params.encryption {
                pbes2::EncryptionScheme::Aes256Cbc { iv } => {
                    assert_eq!(iv.len(), 16);
                    iv
                }
                other => panic!("expected AES-256-CBC, got {:?}", other),
            };
            (salt, iv)
        }
        other => panic!("expected PBES2 encryption scheme, got {:?}", other),
    };

    let decrypted_doc = epki.decrypt(passwd).unwrap();
    let pki = decrypted_doc
        .decode_msg::<PrivateKeyInfoRef<'_>>()
        .unwrap();
    assert_eq!(pki.version(), Version::V1);
    assert_eq!(pki.algorithm.oid, ObjectIdentifier::new_unwrap("1.0.0"));
    assert!(pki.algorithm.parameters.is_none());

    // Verify overwriting an existing file works and generates fresh salt/IV.
    let new_passwd = "overwritten-password";
    save_pri_key(tmp.path(), new_passwd, &(&bls, &vrf)).unwrap();
    let (reloaded_bls, reloaded_vrf): (BLSPrivateKey, EcVrfPrivateKey) =
        load_pri_key(tmp.path(), new_passwd).unwrap();
    assert_eq!(reloaded_bls.to_bytes(), bls.to_bytes());
    assert_eq!(reloaded_vrf.to_bytes(), vrf.to_bytes());

    let doc2 = SecretDocument::read_der_file(tmp.path()).unwrap();
    let epki2 = doc2.decode_msg::<EncryptedPrivateKeyInfoRef<'_>>().unwrap();
    match &epki2.encryption_algorithm {
        pkcs5::EncryptionScheme::Pbes2(params) => {
            let salt2 = params.kdf.scrypt().unwrap().salt.as_bytes();
            let iv2 = match params.encryption {
                pbes2::EncryptionScheme::Aes256Cbc { iv } => iv,
                other => panic!("expected AES-256-CBC, got {:?}", other),
            };
            assert_ne!(salt2, first_salt.as_slice());
            assert_ne!(iv2, first_iv);
        }
        other => panic!("expected PBES2 encryption scheme, got {:?}", other),
    }
}
