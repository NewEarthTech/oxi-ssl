//! The signature algorithm `openssl ocsp` 4.1.1 signs with for each key,
//! and signing and checking through oxi-ssl-x509's one dispatch,
//! [`SignatureAlgorithm::sign`] and [`SignatureAlgorithm::verify`], with
//! its errors as this crate's.

use alloc::vec::Vec;

use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl_x509::{Algorithm, Randomness, RsaPssParameters, SignatureAlgorithm};

use crate::Error;

/// The signature algorithm `openssl ocsp` 4.1.1 signs a response or
/// request with for `key`, over `digest` (`-rmd`) when given and the
/// key's scheme takes one: SHA-256 with PKCS #1 v1.5 for RSA, RSASSA-PSS
/// with SHA-256, MGF1 over SHA-256 and a 32-byte salt for an RSA-PSS key
/// without restrictions, ECDSA with SHA-256 on every curve, and the key's
/// own algorithm for Ed25519, Ed448, ML-DSA, and SLH-DSA.
///
/// # Errors
///
/// [`Error::UnsupportedAlgorithm`] for a key that cannot sign, such as
/// ML-KEM, or a digest the scheme has no algorithm for.
pub fn default_signature_algorithm(
    key: &PrivateKey,
    digest: Option<Digest>,
) -> Result<SignatureAlgorithm, Error> {
    let algorithm = key.algorithm();
    let digest_or_sha256 = digest.unwrap_or(Digest::Sha256);
    let row = match algorithm {
        KeyAlgorithm::Rsa | KeyAlgorithm::Ec => {
            Algorithm::for_key(algorithm, Some(digest_or_sha256))
        }
        KeyAlgorithm::RsaPss => {
            if let PrivateKey::RsaPss {
                parameters: Some(restriction),
                ..
            } = key
            {
                return Ok(SignatureAlgorithm::RsaPss(RsaPssParameters {
                    digest: restriction.digest(),
                    mgf1_digest: restriction.mgf1_digest(),
                    salt_length: restriction.salt_length(),
                }));
            }
            let salt = u64::try_from(digest_or_sha256.output_len())
                .map_err(|_| Error::UnsupportedAlgorithm)?;
            return Ok(SignatureAlgorithm::RsaPss(RsaPssParameters {
                digest: digest_or_sha256,
                mgf1_digest: digest_or_sha256,
                salt_length: salt,
            }));
        }
        KeyAlgorithm::Ed25519
        | KeyAlgorithm::Ed448
        | KeyAlgorithm::MlDsa(_)
        | KeyAlgorithm::SlhDsa(_) => Algorithm::for_key(algorithm, None),
        _ => None,
    };
    row.map(SignatureAlgorithm::Known)
        .ok_or(Error::UnsupportedAlgorithm)
}

/// This crate's error for one of the dispatch's.
fn error(error: oxi_ssl_x509::Error) -> Error {
    match error {
        oxi_ssl_x509::Error::InvalidSignature => Error::SignatureFailure,
        oxi_ssl_x509::Error::KeyMismatch => Error::KeyMismatch,
        oxi_ssl_x509::Error::UnsupportedAlgorithm
        | oxi_ssl_x509::Error::InvalidAlgorithmParameters => Error::UnsupportedAlgorithm,
        oxi_ssl_x509::Error::UnsupportedKey => Error::UnsupportedKey,
        oxi_ssl_x509::Error::Signing => Error::Signing,
        other => Error::from(other),
    }
}

/// Checks `signature` over `message` under `algorithm` with `key`.
pub(crate) fn verify(
    algorithm: &SignatureAlgorithm,
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    algorithm.verify(key, message, signature).map_err(error)
}

/// Signs `message` under `algorithm` with `key`.
pub(crate) fn sign(
    algorithm: &SignatureAlgorithm,
    key: &PrivateKey,
    message: &[u8],
    randomness: Randomness<'_>,
) -> Result<Vec<u8>, Error> {
    algorithm.sign(key, message, randomness).map_err(error)
}
