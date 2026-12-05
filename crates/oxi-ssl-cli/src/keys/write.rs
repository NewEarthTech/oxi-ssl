//! Writing a private key as `genpkey` and `pkey` write it: PKCS#8, or the
//! traditional form of its algorithm, in PEM or DER, and encrypted under a
//! passphrase when a cipher was named.
//!
//! Encryption is PBES2 with the oracle's defaults, HMAC-SHA-256, 2,048
//! PBKDF2 iterations, and a fresh 16-byte salt and IV, under AES-CBC: the
//! only ciphers `oxi-ssl-pkcs` encrypts with. The plaintext key stays in
//! the wiped buffer it was encoded into.

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::pkcs::{EncryptOptions, EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters};
use oxi_ssl::pkcs::{KeyAlgorithm, PrivateKey};
use oxi_ssl::rand::SystemRng;
use zeroize::Zeroizing;

use super::codec::KeyCodecs;

const ENCRYPTED_PRIVATE_KEY_LABEL: &str = "ENCRYPTED PRIVATE KEY";

/// The cipher an unlisted option of `genpkey` or `pkey` names, of those
/// oxi-ssl encrypts with: AES-CBC, as the oracle names it, `aes-128-cbc`
/// or `aes128` in any letter case, or by its dotted object identifier.
/// Every other name the oracle takes there is refused (docs/research/
/// cli-keys.md, "Encrypted keys").
pub fn cipher(name: &[u8]) -> Option<Pbes2Cipher> {
    let text = std::str::from_utf8(name).ok()?;
    let oid = text.parse::<ObjectIdentifier>().ok();
    Pbes2Cipher::ALL.into_iter().find(|cipher| {
        let bits = cipher.key_len() * 8;
        oid.as_ref() == Some(&cipher.oid())
            || text.eq_ignore_ascii_case(cipher.name())
            || text.eq_ignore_ascii_case(&format!("aes{bits}"))
    })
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

/// PEM text as bytes, moved rather than copied, so no copy is left behind.
fn pem_bytes(mut pem: Zeroizing<String>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(std::mem::take(&mut *pem).into_bytes())
}

#[cfg(test)]
mod tests {
    use oxi_ssl::pkcs::Pbes2Cipher;

    use super::cipher;

    #[test]
    fn ciphers_are_named_as_the_oracle_names_aes_cbc() {
        let named = |name: &str| cipher(name.as_bytes());
        assert_eq!(named("aes-256-cbc"), Some(Pbes2Cipher::Aes256Cbc));
        assert_eq!(named("AES256"), Some(Pbes2Cipher::Aes256Cbc));
        assert_eq!(named("Aes-128-CBC"), Some(Pbes2Cipher::Aes128Cbc));
        assert_eq!(named("aes192"), Some(Pbes2Cipher::Aes192Cbc));
        assert_eq!(
            named("2.16.840.1.101.3.4.1.22"),
            Some(Pbes2Cipher::Aes192Cbc)
        );
        for refused in [
            "id-aes256-CBC",
            "aes-128",
            "aes_128_cbc",
            "aes-256-ecb",
            "des3",
        ] {
            assert_eq!(named(refused), None, "{refused}");
        }
    }
}
