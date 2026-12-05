//! Security levels (`-auth_level`): the least strength, in bits, a key and a
//! signature digest must have, per SSL_CTX_set_security_level(3): level 1 is
//! 80 bits, 2 is 112, 3 is 128, 4 is 192, and 5 is 256.

use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::{KeyAlgorithm, PublicKey};
use oxi_ssl_pkey::{ec, ml_dsa, ml_kem};

use crate::{SignatureAlgorithm, SignatureLayout};

/// The strength level `level` asks for. Level 0 asks for none.
pub(crate) fn required_bits(level: u8) -> u32 {
    match level {
        0 => 0,
        1 => 80,
        2 => 112,
        3 => 128,
        4 => 192,
        _ => 256,
    }
}

/// The strength of a public key in bits.
pub(crate) fn key_bits(key: &PublicKey) -> u32 {
    match key {
        PublicKey::Ec { key, .. } => match key.curve() {
            ec::Curve::P256 => 128,
            ec::Curve::P384 => 192,
            ec::Curve::P521 => 256,
            _ => 0,
        },
        _ => algorithm_bits(key.algorithm()),
    }
}

fn algorithm_bits(algorithm: KeyAlgorithm) -> u32 {
    match algorithm {
        KeyAlgorithm::X25519 | KeyAlgorithm::Ed25519 => 128,
        KeyAlgorithm::X448 | KeyAlgorithm::Ed448 => 224,
        KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa44)
        | KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem512) => 128,
        KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa65)
        | KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem768) => 192,
        KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa87)
        | KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem1024) => 256,
        KeyAlgorithm::SlhDsa(set) => u32::try_from(set.n() * 8).unwrap_or(0),
        _ => 0,
    }
}

/// The strength of a digest as a signature hash: its collision resistance,
/// and none for SHA-1, which the oracle refuses from level 1 on.
fn digest_bits(digest: Digest) -> u32 {
    match digest {
        Digest::Sha224 | Digest::Sha512_224 | Digest::Sha3_224 => 112,
        Digest::Sha256 | Digest::Sha512_256 | Digest::Sha3_256 => 128,
        Digest::Sha384 | Digest::Sha3_384 => 192,
        Digest::Sha512 | Digest::Sha3_512 => 256,
        _ => 0,
    }
}

/// The strength of a signature made with `algorithm` by a key of
/// `signer_bits`: the digest's for schemes that hash first, the key's for
/// ML-DSA, SLH-DSA, and EdDSA, which sign the message itself.
pub(crate) fn signature_bits(algorithm: &SignatureAlgorithm, signer_bits: u32) -> u32 {
    match algorithm {
        SignatureAlgorithm::RsaPss(parameters) => digest_bits(parameters.digest),
        SignatureAlgorithm::Known(known) => match (known.layout(), known.digest()) {
            (SignatureLayout::Raw, _) => signer_bits,
            (_, Some(digest)) => digest_bits(digest),
            (_, None) => 0,
        },
        _ => 0,
    }
}
