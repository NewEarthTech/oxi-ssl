//! Writing a private key as `genpkey` and `pkey` write it: PKCS#8, or the
//! traditional form of its algorithm, in PEM or DER, and encrypted under a
//! passphrase when a cipher was named.
//!
//! Encryption is PBES2 with the oracle's defaults, HMAC-SHA-256, 2,048
//! PBKDF2 iterations, a fresh 16-byte salt and an IV of the cipher's IV
//! length, under the ciphers `oxi-ssl-pkcs` encrypts with ([`Pbes2Cipher`]).
//! The plaintext key stays in the wiped buffer it was encoded into.

use oxi_ssl::pkcs::{EncryptOptions, EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters};
use oxi_ssl::pkcs::{KeyAlgorithm, PemCipher, PrivateKey};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::codec::KeyCodecs;

const ENCRYPTED_PRIVATE_KEY_LABEL: &str = "ENCRYPTED PRIVATE KEY";

/// The cipher `req -cipher` names, of those oxi-ssl encrypts with, in any
/// letter case: the names `enc` takes (`key_cipher::lookup`), such as
/// `aes-128-cbc`, `aes128`, `des3`, `camellia-128-ctr`, `aes128-wrap`, or a
/// dotted object identifier, of a cipher PBES2 runs, as the oracle writes
/// it: `aes-128-cfb8` and `aes-128-cfb1` are AES-128-CFB there. Every other
/// name is unknown here, where the oracle takes any cipher it knows,
/// authenticated ones included, and fails as it writes the key.
pub fn cipher(name: &[u8]) -> Option<Pbes2Cipher> {
    crate::commands::key_cipher::lookup(name).ok()?.pbes2
}

/// How a private key is written.
#[derive(Clone, Copy, Debug, Default)]
pub struct Encoding<'a> {
    /// DER rather than PEM.
    pub der: bool,
    /// The algorithm's traditional form rather than PKCS#8: SEC 1 for EC,
    /// PKCS#1 for RSA. Other keys have none, and are written as PKCS#8 in
    /// DER and not at all in PEM, as the oracle writes them.
    pub traditional: bool,
    /// The cipher and passphrase to encrypt with.
    pub encryption: Option<(Pbes2Cipher, &'a [u8])>,
}

/// The key as `encoding` asks, in a buffer wiped on drop, or `None` when
/// it cannot be written so: an `-encopt` that stops it, no form the
/// settings allow, or no traditional form in PEM.
pub fn encode_private(
    key: &PrivateKey,
    encoding: &Encoding<'_>,
    codecs: &KeyCodecs,
) -> Option<Zeroizing<Vec<u8>>> {
    if codecs.encopt_error().is_some() {
        return None;
    }
    if encoding.traditional {
        let traditional = match key.algorithm() {
            KeyAlgorithm::Ec if encoding.der => Some(key.to_sec1_der().ok()?),
            KeyAlgorithm::Ec => Some(pem_bytes(key.to_sec1_pem().ok()?)),
            KeyAlgorithm::Rsa if encoding.der => Some(key.to_pkcs1_der().ok()?),
            KeyAlgorithm::Rsa => Some(pem_bytes(key.to_pkcs1_pem().ok()?)),
            _ if encoding.der => None,
            _ => return None,
        };
        if traditional.is_some() {
            return traditional;
        }
    }
    let der = key
        .to_der_with(&codecs.encode_options(key.algorithm()))
        .ok()?;
    match encoding.encryption {
        Some((cipher, passphrase)) => encrypt(&der, cipher, passphrase, encoding.der),
        None if encoding.der => Some(der),
        None => Some(pem_bytes(oxi_ssl::pem::encode("PRIVATE KEY", &der))),
    }
}

/// PKCS#8 DER encrypted under `passphrase` with `cipher` and the oracle's
/// other defaults, as DER or in an `ENCRYPTED PRIVATE KEY` block.
fn encrypt(
    der: &[u8],
    cipher: Pbes2Cipher,
    passphrase: &[u8],
    as_der: bool,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut options = EncryptOptions::default();
    options.cipher = cipher;
    let parameters = Pbes2Parameters::generate(&options, &mut SystemRng).ok()?;
    let encrypted = EncryptedPrivateKeyInfo::encrypt(der, passphrase, &parameters).ok()?;
    Some(if as_der {
        Zeroizing::new(encrypted)
    } else {
        pem_bytes(oxi_ssl::pem::encode(
            ENCRYPTED_PRIVATE_KEY_LABEL,
            &encrypted,
        ))
    })
}

/// The key's traditional form, SEC 1 for EC and PKCS#1 for RSA, in PEM
/// under the traditional PEM encryption (`Proc-Type` and `DEK-Info`) with
/// `cipher`, `passphrase`, and a fresh IV, in a buffer wiped on drop.
/// `None` for a key with no traditional form, an empty passphrase, which
/// the oracle refuses here and only here, or a generator that fails.
pub fn encrypt_traditional(
    key: &PrivateKey,
    cipher: PemCipher,
    passphrase: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if passphrase.is_empty() {
        return None;
    }
    key.to_encrypted_traditional_pem(cipher, passphrase, &mut SystemRng)
        .ok()
        .map(pem_bytes)
}

/// PEM text as bytes, moved rather than copied, so no copy is left behind.
pub fn pem_bytes(mut pem: Zeroizing<String>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(std::mem::take(&mut *pem).into_bytes())
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::{Pbes2Cipher, PemCipher, PrivateKey};

    use super::{cipher, encrypt_traditional};

    /// The traditional PEM encryption refuses an empty passphrase, as the
    /// oracle's `ec`, `rsa`, `pkey`, and `genrsa` do, and takes any other.
    #[test]
    fn the_traditional_encryption_refuses_an_empty_passphrase() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../rust/app-cases/files/keys/P-256.pem");
        let key = PrivateKey::from_pem(&std::fs::read(path).expect("fixture")).expect("key");
        let aes = PemCipher::from_name("AES-128-CBC").expect("AES-128-CBC");
        assert!(encrypt_traditional(&key, aes, b"").is_none());
        assert!(encrypt_traditional(&key, aes, b"x").is_some());
    }

    #[test]
    fn ciphers_are_named_as_the_oracle_names_them() {
        let named = |name: &str| cipher(name.as_bytes());
        assert_eq!(named("aes-256-cbc"), Some(Pbes2Cipher::Aes256Cbc));
        assert_eq!(named("AES256"), Some(Pbes2Cipher::Aes256Cbc));
        assert_eq!(named("Aes-128-CBC"), Some(Pbes2Cipher::Aes128Cbc));
        assert_eq!(named("aes192"), Some(Pbes2Cipher::Aes192Cbc));
        assert_eq!(
            named("2.16.840.1.101.3.4.1.22"),
            Some(Pbes2Cipher::Aes192Cbc)
        );
        assert_eq!(named("des3"), Some(Pbes2Cipher::DesEde3Cbc));
        assert_eq!(named("DES-EDE3-CBC"), Some(Pbes2Cipher::DesEde3Cbc));
        assert_eq!(named("CAMELLIA256"), Some(Pbes2Cipher::Camellia256Cbc));
        assert_eq!(named("camellia-128-cbc"), Some(Pbes2Cipher::Camellia128Cbc));
        assert_eq!(named("aria128"), Some(Pbes2Cipher::Aria128Cbc));
        assert_eq!(named("aria-256-cbc"), Some(Pbes2Cipher::Aria256Cbc));
        assert_eq!(
            named("1.2.392.200011.61.1.1.1.2"),
            Some(Pbes2Cipher::Camellia128Cbc)
        );
        assert_eq!(named("aes-256-ecb"), Some(Pbes2Cipher::Aes256Ecb));
        assert_eq!(
            named("2.16.840.1.101.3.4.1.1"),
            Some(Pbes2Cipher::Aes128Ecb)
        );
        assert_eq!(named("Camellia-128-ECB"), Some(Pbes2Cipher::Camellia128Ecb));
        assert_eq!(named("aes-192-ofb"), Some(Pbes2Cipher::Aes192Ofb));
        assert_eq!(named("AES-256-CFB8"), Some(Pbes2Cipher::Aes256Cfb));
        assert_eq!(named("aes-128-cfb1"), Some(Pbes2Cipher::Aes128Cfb));
        assert_eq!(named("camellia-128-ctr"), Some(Pbes2Cipher::Camellia128Ctr));
        assert_eq!(
            named("1.2.410.200046.1.1.14"),
            Some(Pbes2Cipher::Aria256Ofb)
        );
        assert_eq!(named("aes128-wrap"), Some(Pbes2Cipher::Aes128Wrap));
        assert_eq!(named("aes-192-wrap"), Some(Pbes2Cipher::Aes192Wrap));
        assert_eq!(
            named("id-aes256-wrap-pad"),
            Some(Pbes2Cipher::Aes256WrapPad)
        );
        for refused in [
            "id-aes256-CBC",
            "id-aes256-ECB",
            "aes-128",
            "aes_128_cbc",
            "des-ede3",
            "des",
            "aes-128-ctr",
            "camellia-128-cfb8",
            "aria-256-cfb1",
            "des-ede3-ofb",
            "des-ede3-cfb",
            "aes-128-wrap-inv",
            "aes-128-wrap-pad-inv",
        ] {
            assert_eq!(named(refused), None, "{refused}");
        }
    }
}
