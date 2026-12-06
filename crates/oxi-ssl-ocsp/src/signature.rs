//! Signing and checking a response's or request's signature under an
//! X.509 signature algorithm, and the algorithm `openssl ocsp` 4.1.1
//! signs with for each key.
//!
//! oxi-ssl-x509 keeps its own dispatch from a [`SignatureAlgorithm`] to
//! oxi-ssl-pkey private, so this module holds the same table for OCSP.

use alloc::vec::Vec;

use oxi_ssl_hash::{Algorithm as Digest, Hasher};
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl_pkey::ec;
use oxi_ssl_pkey::rsa::{PssParams, SaltLength};
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::{Algorithm, RsaPssParameters, SignatureAlgorithm, SignatureLayout};

use crate::Error;

/// How a signature's randomness is chosen.
pub(crate) enum Randomness<'r> {
    /// Hedged ML-DSA and SLH-DSA, an ECDSA nonce drawn at random, an
    /// RSASSA-PSS salt, and RSA blinding.
    Drawn(&'r mut dyn Rng),
    /// ML-DSA's and SLH-DSA's deterministic variants and the RFC 6979
    /// ECDSA nonce, as `-rsigopt deterministic:1` and `-rsigopt
    /// nonce-type:1` choose. RSA has none here: its private operation is
    /// blinded with fresh randomness.
    Deterministic,
}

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

fn key_fits(algorithm: Algorithm, key: KeyAlgorithm) -> Result<(), Error> {
    if algorithm.accepts_key(key) {
        Ok(())
    } else {
        Err(Error::KeyMismatch)
    }
}

/// The PSS parameters a signature is made and checked under: its own,
/// which an RSASSA-PSS key's parameters restrict to their digests and at
/// least their salt length (RFC 4055 section 3.3).
fn pss_parameters(
    signature: &RsaPssParameters,
    key: Option<&oxi_ssl_pkcs::RsaPssParameters>,
) -> Result<PssParams, Error> {
    if let Some(key) = key
        && (key.digest() != signature.digest
            || key.mgf1_digest() != signature.mgf1_digest
            || key.salt_length() > signature.salt_length)
    {
        return Err(Error::KeyMismatch);
    }
    let salt = usize::try_from(signature.salt_length).map_err(|_| Error::SignatureFailure)?;
    Ok(PssParams {
        digest: signature.digest,
        mgf1_digest: signature.mgf1_digest,
        salt_length: SaltLength::Exact(salt),
    })
}

fn digest(algorithm: Digest, message: &[u8]) -> Result<Vec<u8>, Error> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(message);
    let mut out = alloc::vec![0; algorithm.output_len()];
    hasher
        .finalize_into(&mut out)
        .map_err(|_| Error::UnsupportedAlgorithm)?;
    Ok(out)
}

/// Checks `signature` over `message` under `signature_algorithm` with
/// `key`.
///
/// # Errors
///
/// [`Error::UnsupportedAlgorithm`] for an algorithm oxi-ssl does not
/// verify, [`Error::KeyMismatch`] for a key of another kind, and
/// [`Error::SignatureFailure`] for a signature that does not verify.
pub(crate) fn verify(
    signature_algorithm: &SignatureAlgorithm,
    key: &PublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let algorithm = signature_algorithm
        .algorithm()
        .ok_or(Error::UnsupportedAlgorithm)?;
    key_fits(algorithm, key.algorithm())?;
    let valid = match (algorithm.layout(), key) {
        (SignatureLayout::Raw, PublicKey::MlDsa(key)) => {
            key.verify(message, &[], signature).is_ok()
        }
        (SignatureLayout::Raw, PublicKey::SlhDsa(key)) => {
            key.verify(message, &[], signature).is_ok()
        }
        (SignatureLayout::Raw, PublicKey::Ed25519(key)) => signature
            .try_into()
            .is_ok_and(|signature| key.verify(message, signature).is_ok()),
        (SignatureLayout::Raw, PublicKey::Ed448(key)) => signature
            .try_into()
            .is_ok_and(|signature| key.verify(message, signature).is_ok()),
        (SignatureLayout::EcdsaDer, PublicKey::Ec { key, .. }) => {
            let hash = algorithm.digest().ok_or(Error::UnsupportedAlgorithm)?;
            let digest = digest(hash, message)?;
            ec::Signature::from_der(key.curve(), signature)
                .and_then(|signature| key.verify_digest(&digest, &signature))
                .is_ok()
        }
        (SignatureLayout::RsaPkcs1v15, PublicKey::Rsa(key)) => {
            let hash = algorithm.digest().ok_or(Error::UnsupportedAlgorithm)?;
            key.verify_pkcs1v15(hash, &digest(hash, message)?, signature)
                .is_ok()
        }
        (SignatureLayout::RsaPss, PublicKey::Rsa(_) | PublicKey::RsaPss { .. }) => {
            let SignatureAlgorithm::RsaPss(parameters) = signature_algorithm else {
                return Err(Error::UnsupportedAlgorithm);
            };
            let (rsa, restriction) = match key {
                PublicKey::RsaPss { key, parameters } => (key, parameters.as_ref()),
                PublicKey::Rsa(key) => (key, None),
                _ => return Err(Error::KeyMismatch),
            };
            let parameters = pss_parameters(parameters, restriction)?;
            let digest = digest(parameters.digest, message)?;
            rsa.verify_pss(&parameters, &digest, signature).is_ok()
        }
        _ => return Err(Error::KeyMismatch),
    };
    valid.then_some(()).ok_or(Error::SignatureFailure)
}

/// Signs `message` under `signature_algorithm` with `key`.
///
/// # Errors
///
/// [`Error::UnsupportedAlgorithm`], [`Error::KeyMismatch`],
/// [`Error::UnsupportedKey`] for RSA asked to sign deterministically, and
/// [`Error::Signing`] when the algorithm fails.
pub(crate) fn sign(
    signature_algorithm: &SignatureAlgorithm,
    key: &PrivateKey,
    message: &[u8],
    randomness: Randomness<'_>,
) -> Result<Vec<u8>, Error> {
    let algorithm = signature_algorithm
        .algorithm()
        .ok_or(Error::UnsupportedAlgorithm)?;
    key_fits(algorithm, key.algorithm())?;
    let signed = match (algorithm.layout(), key, randomness) {
        (SignatureLayout::Raw, PrivateKey::MlDsa(key), Randomness::Drawn(mut rng)) => {
            key.sign(message, &[], &mut rng).ok()
        }
        (SignatureLayout::Raw, PrivateKey::MlDsa(key), Randomness::Deterministic) => {
            key.sign_deterministic(message, &[]).ok()
        }
        (SignatureLayout::Raw, PrivateKey::SlhDsa(key), Randomness::Drawn(mut rng)) => {
            key.sign(message, &[], &mut rng).ok()
        }
        (SignatureLayout::Raw, PrivateKey::SlhDsa(key), Randomness::Deterministic) => {
            key.sign_deterministic(message, &[]).ok()
        }
        (SignatureLayout::Raw, PrivateKey::Ed25519(key), _) => Some(key.sign(message).to_vec()),
        (SignatureLayout::Raw, PrivateKey::Ed448(key), _) => Some(key.sign(message).to_vec()),
        (SignatureLayout::EcdsaDer, PrivateKey::Ec { key, .. }, randomness) => {
            let hash = algorithm.digest().ok_or(Error::UnsupportedAlgorithm)?;
            let digest = digest(hash, message)?;
            match randomness {
                Randomness::Drawn(mut rng) => key.sign_digest(&digest, &mut rng),
                Randomness::Deterministic => key.sign_digest_deterministic(&digest, hash),
            }
            .ok()
            .map(|signature| signature.to_der())
        }
        (SignatureLayout::RsaPkcs1v15, PrivateKey::Rsa(key), Randomness::Drawn(mut rng)) => {
            let hash = algorithm.digest().ok_or(Error::UnsupportedAlgorithm)?;
            key.sign_pkcs1v15(hash, &digest(hash, message)?, &mut rng)
                .ok()
        }
        (
            SignatureLayout::RsaPss,
            PrivateKey::Rsa(_) | PrivateKey::RsaPss { .. },
            Randomness::Drawn(mut rng),
        ) => {
            let SignatureAlgorithm::RsaPss(parameters) = signature_algorithm else {
                return Err(Error::UnsupportedAlgorithm);
            };
            let (rsa, restriction) = match key {
                PrivateKey::RsaPss { key, parameters } => (key, parameters.as_ref()),
                PrivateKey::Rsa(key) => (key, None),
                _ => return Err(Error::KeyMismatch),
            };
            let parameters = pss_parameters(parameters, restriction)?;
            let digest = digest(parameters.digest, message)?;
            rsa.sign_pss(&parameters, &digest, &mut rng).ok()
        }
        (
            SignatureLayout::RsaPkcs1v15 | SignatureLayout::RsaPss,
            PrivateKey::Rsa(_) | PrivateKey::RsaPss { .. },
            Randomness::Deterministic,
        ) => return Err(Error::UnsupportedKey),
        _ => return Err(Error::KeyMismatch),
    };
    signed.ok_or(Error::Signing)
}
