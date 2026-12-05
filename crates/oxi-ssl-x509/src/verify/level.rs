//! Security levels (`-auth_level`): the least strength, in bits, a key and a
//! signature digest must have, per SSL_CTX_set_security_level(3): level 1 is
//! 80 bits, 2 is 112, 3 is 128, 4 is 192, and 5 is 256.

use oxi_ssl_asn1::{Integer, ObjectIdentifier, Reader};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::{KeyAlgorithm, PublicKey, SubjectPublicKeyInfo};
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

/// The strength in bits of the key in a SubjectPublicKeyInfo: the decoded
/// key's, or for an EC key on a curve oxi-ssl lacks half the field size its
/// point encodes, and for RSA the NIST SP 800-57 strength of its modulus
/// size. `None` when nothing tells.
pub(crate) fn spki_bits(spki: &[u8], decoded: Option<&PublicKey>) -> Option<u32> {
    if let Some(key) = decoded {
        return Some(key_bits(key));
    }
    let info = SubjectPublicKeyInfo::from_der(spki).ok()?;
    let oid = info.algorithm.oid();
    let bits = info.subject_public_key.as_bytes();
    if *oid == ID_EC_PUBLIC_KEY {
        let field_octets = match bits.first()? {
            0x04 => (bits.len() - 1) / 2,
            0x02 | 0x03 => bits.len() - 1,
            _ => return None,
        };
        return u32::try_from(field_octets * 4).ok();
    }
    if *oid == RSA_ENCRYPTION {
        let mut reader = Reader::new(bits);
        let mut fields = reader.read_sequence().ok()?;
        let modulus: Integer<'_> = fields.read().ok()?;
        let magnitude = modulus.as_bytes();
        let skip = magnitude.iter().take_while(|&&octet| octet == 0).count();
        let top = magnitude.get(skip)?;
        let size = (magnitude.len() - skip - 1) * 8 + (8 - top.leading_zeros() as usize);
        return Some(rsa_bits(size));
    }
    None
}

/// NIST SP 800-57 part 1 table 2, as SSL_CTX_set_security_level(3) rates
/// RSA keys.
fn rsa_bits(modulus_bits: usize) -> u32 {
    match modulus_bits {
        15360.. => 256,
        7680.. => 192,
        3072.. => 128,
        2048.. => 112,
        1024.. => 80,
        _ => 0,
    }
}

const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.10045.2.1");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.1");

/// The strength of a public key in bits.
pub(crate) fn key_bits(key: &PublicKey) -> u32 {
    match key {
        PublicKey::Ec { key, .. } => match key.curve() {
            ec::Curve::P256 => 128,
            ec::Curve::P384 => 192,
            ec::Curve::P521 => 256,
            _ => 0,
        },
        PublicKey::Rsa(key) | PublicKey::RsaPss { key, .. } => rsa_bits(key.bits()),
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
    if let SignatureAlgorithm::RsaPss(parameters) = algorithm {
        return digest_bits(parameters.digest);
    }
    match algorithm
        .algorithm()
        .map(|known| (known.layout(), known.digest()))
    {
        Some((SignatureLayout::Raw, _)) => signer_bits,
        Some((_, Some(digest))) => digest_bits(digest),
        _ => 0,
    }
}
