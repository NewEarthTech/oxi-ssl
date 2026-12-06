//! Algorithm identifiers, the digests CMS names, and the signature schemes
//! a SignerInfo signs and verifies with: one table from a key and a digest
//! to the signatureAlgorithm OpenSSL 4.1.1 writes, and the dispatch from a
//! signatureAlgorithm to oxi-ssl-pkey.

use alloc::vec::Vec;

use oxi_ssl_asn1::{Null, ObjectIdentifier, Writer};
use oxi_ssl_hash::{Algorithm as Digest, Hasher};
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl_pkey::ec;
use oxi_ssl_pkey::rsa::{PssParams, SaltLength};
use oxi_ssl_pkey::slh_dsa::ParameterSet as SlhSet;
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::{Algorithm, RsaPssParameters, SignatureAlgorithm, SignatureLayout};

use crate::ber::{BerReader, Tlv};
use crate::{Error, oid};

/// An AlgorithmIdentifier: an object identifier and the DER of its
/// parameters, if any (RFC 5280 section 4.1.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmIdentifier {
    oid: ObjectIdentifier,
    parameters: Option<Vec<u8>>,
}

impl AlgorithmIdentifier {
    /// An identifier with no parameters.
    pub fn new(oid: ObjectIdentifier) -> Self {
        Self {
            oid,
            parameters: None,
        }
    }

    /// An identifier whose parameters are the DER element `parameters`.
    pub fn with_parameters(oid: ObjectIdentifier, parameters: Vec<u8>) -> Self {
        Self {
            oid,
            parameters: Some(parameters),
        }
    }

    /// The object identifier.
    pub fn oid(&self) -> &ObjectIdentifier {
        &self.oid
    }

    /// The parameters element, as read.
    pub fn parameters(&self) -> Option<&[u8]> {
        self.parameters.as_deref()
    }

    /// The digest this identifier names, with absent or NULL parameters
    /// (RFC 5754 section 2), or `None`.
    pub fn digest(&self) -> Option<Digest> {
        let digest = digest_of(&self.oid)?;
        match self.parameters.as_deref() {
            None | Some([0x05, 0x00]) => Some(digest),
            Some(_) => None,
        }
    }

    /// The identifier OpenSSL writes for `digest`, parameters absent
    /// (RFC 5754 section 2), or `None` for a digest CMS has no identifier
    /// for.
    pub fn for_digest(digest: Digest) -> Option<Self> {
        DIGESTS
            .iter()
            .find(|(d, _)| *d == digest)
            .map(|(_, oid)| Self::new(oid.clone()))
    }

    /// Writes the SEQUENCE.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.oid);
            if let Some(parameters) = &self.parameters {
                crate::ber::write_der(w, parameters);
            }
        });
    }

    /// The DER of the SEQUENCE.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }

    /// Reads one from BER; the parameters are kept as DER.
    pub(crate) fn decode(reader: &mut BerReader<'_>, max_len: usize) -> Result<Self, Error> {
        let mut fields = reader.sequence()?;
        let oid: ObjectIdentifier = fields.primitive()?;
        let parameters = if fields.is_empty() {
            None
        } else {
            Some(to_der(&fields.read_any()?, max_len)?)
        };
        fields.finish()?;
        Ok(Self { oid, parameters })
    }
}

/// The DER of an element read as BER, rewritten by
/// [`oxi_ssl_asn1::ber_to_der`]: DER input comes back as it was.
pub(crate) fn to_der(tlv: &Tlv<'_>, max_len: usize) -> Result<Vec<u8>, Error> {
    Ok(oxi_ssl_asn1::ber_to_der(tlv.encoding(), &[], max_len)?.to_vec())
}

/// The digest identifiers CMS names (RFC 5754 section 2, RFC 8702
/// section 2, NIST CSOR).
const DIGESTS: [(Digest, ObjectIdentifier); 13] = [
    (Digest::Sha1, ObjectIdentifier::from_dotted("1.3.14.3.2.26")),
    (
        Digest::Sha224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.4"),
    ),
    (
        Digest::Sha256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.1"),
    ),
    (
        Digest::Sha384,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.2"),
    ),
    (
        Digest::Sha512,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.3"),
    ),
    (
        Digest::Sha512_224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.5"),
    ),
    (
        Digest::Sha512_256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.6"),
    ),
    (
        Digest::Sha3_224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.7"),
    ),
    (
        Digest::Sha3_256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.8"),
    ),
    (
        Digest::Sha3_384,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.9"),
    ),
    (
        Digest::Sha3_512,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.10"),
    ),
    (
        Digest::Shake128,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.11"),
    ),
    (
        Digest::Shake256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.12"),
    ),
];

/// The digest an identifier's object identifier names.
fn digest_of(oid: &ObjectIdentifier) -> Option<Digest> {
    DIGESTS.iter().find(|(_, o)| o == oid).map(|(d, _)| *d)
}

/// The digest of `data`: SHAKE128 and SHAKE256 at 256 and 512 bits, as
/// CMS takes them (RFC 8702 section 3.1).
pub(crate) fn digest(algorithm: Digest, data: &[u8]) -> Vec<u8> {
    let mut hasher = Hasher::new(algorithm);
    hasher.update(data);
    let mut out = alloc::vec![0; algorithm.output_len()];
    let done = if algorithm.is_xof() {
        hasher.finalize_xof_into(&mut out)
    } else {
        hasher.finalize_into(&mut out)
    };
    match done {
        Ok(()) => out,
        Err(_) => Vec::new(),
    }
}

/// The digest OpenSSL 4.1.1 picks for a key when `-md` names none, for a
/// signer with signed attributes or, when `attributes` is false, without:
/// SHA-256 for RSA and ECDSA, SHA-512 for Ed25519 (RFC 8419), SHAKE256
/// for ML-DSA with attributes and SHA-512 without (RFC 9882 section 3.3),
/// and RFC 9814's per-set digest for SLH-DSA. Ed448 has none in 4.1.1;
/// RFC 8419 section 3.1 names SHAKE256, which 3.5.10 signs with when
/// asked.
pub fn default_digest(key: KeyAlgorithm, attributes: bool) -> Option<Digest> {
    Some(match key {
        KeyAlgorithm::Rsa | KeyAlgorithm::RsaPss | KeyAlgorithm::Ec => Digest::Sha256,
        KeyAlgorithm::Ed25519 => Digest::Sha512,
        KeyAlgorithm::MlDsa(_) if !attributes => Digest::Sha512,
        KeyAlgorithm::Ed448 | KeyAlgorithm::MlDsa(_) => Digest::Shake256,
        KeyAlgorithm::SlhDsa(set) => slh_dsa_digest(set),
        _ => return None,
    })
}

/// RFC 9814 section 4: SHA-256 for the SHA2 sets at category 1, SHA-512
/// for the others, SHAKE128 and SHAKE256 for the SHAKE sets likewise.
fn slh_dsa_digest(set: SlhSet) -> Digest {
    let shake = matches!(
        set,
        SlhSet::Shake128s
            | SlhSet::Shake128f
            | SlhSet::Shake192s
            | SlhSet::Shake192f
            | SlhSet::Shake256s
            | SlhSet::Shake256f
    );
    match (shake, set.n() == 16) {
        (false, true) => Digest::Sha256,
        (false, false) => Digest::Sha512,
        (true, true) => Digest::Shake128,
        (true, false) => Digest::Shake256,
    }
}

/// How an RSA signer pads: OpenSSL's `-keyopt rsa_padding_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaPadding {
    /// RSASSA-PKCS1-v1_5, written as rsaEncryption (RFC 3370 section 3.2).
    Pkcs1v15,
    /// RSASSA-PSS with MGF1 over the signer's digest and a salt as long as
    /// the digest (RFC 4056 section 3), the parameters OpenSSL writes.
    Pss,
}

/// The signatureAlgorithm a signer writes for `key` over `digest`.
pub(crate) fn signature_algorithm(
    key: &PrivateKey,
    digest: Digest,
    padding: RsaPadding,
) -> Result<AlgorithmIdentifier, Error> {
    let algorithm = key.algorithm();
    match (algorithm, padding) {
        (KeyAlgorithm::Rsa, RsaPadding::Pkcs1v15) => {
            let mut writer = Writer::new();
            writer.write(&Null);
            Ok(AlgorithmIdentifier::with_parameters(
                oid::RSA_ENCRYPTION,
                writer.into_vec(),
            ))
        }
        (KeyAlgorithm::Rsa, RsaPadding::Pss) | (KeyAlgorithm::RsaPss, _) => {
            let parameters = pss_for(key, digest)?;
            from_x509(&SignatureAlgorithm::RsaPss(parameters))
        }
        (KeyAlgorithm::Ec, _) => {
            let row = Algorithm::for_key(KeyAlgorithm::Ec, Some(digest))
                .ok_or(Error::UnsupportedAlgorithm)?;
            from_x509(&SignatureAlgorithm::Known(row))
        }
        (
            KeyAlgorithm::Ed25519
            | KeyAlgorithm::Ed448
            | KeyAlgorithm::MlDsa(_)
            | KeyAlgorithm::SlhDsa(_),
            _,
        ) => {
            let row = Algorithm::for_key(algorithm, None).ok_or(Error::UnsupportedAlgorithm)?;
            from_x509(&SignatureAlgorithm::Known(row))
        }
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

/// The PSS parameters a signer writes: the key's restrictions when it has
/// them, else MGF1 over `digest` and a salt of the digest's length.
fn pss_for(key: &PrivateKey, digest: Digest) -> Result<RsaPssParameters, Error> {
    if let PrivateKey::RsaPss {
        parameters: Some(restriction),
        ..
    } = key
    {
        return Ok(RsaPssParameters {
            digest: restriction.digest(),
            mgf1_digest: restriction.mgf1_digest(),
            salt_length: restriction.salt_length(),
        });
    }
    let salt = u64::try_from(digest.output_len()).map_err(|_| Error::UnsupportedAlgorithm)?;
    Ok(RsaPssParameters {
        digest,
        mgf1_digest: digest,
        salt_length: salt,
    })
}

fn from_x509(algorithm: &SignatureAlgorithm) -> Result<AlgorithmIdentifier, Error> {
    let der = algorithm.to_der();
    let mut reader = BerReader::new(&der, 8);
    AlgorithmIdentifier::decode(&mut reader, der.len())
}

/// How a signature's randomness is chosen.
pub(crate) enum Randomness<'r> {
    /// Hedged ML-DSA and SLH-DSA, a random ECDSA nonce, an RSASSA-PSS salt,
    /// and RSA blinding.
    Drawn(&'r mut dyn Rng),
    /// ML-DSA's and SLH-DSA's deterministic variants and the RFC 6979 ECDSA
    /// nonce. RSA has none: its private operation is blinded.
    Deterministic,
}

/// What the signer signs: the DER of the signed attributes, or the content
/// itself when there are none.
pub(crate) fn sign(
    key: &PrivateKey,
    signature_algorithm: &AlgorithmIdentifier,
    digest_algorithm: Digest,
    message: &[u8],
    randomness: Randomness<'_>,
) -> Result<Vec<u8>, Error> {
    let scheme = Scheme::of(signature_algorithm, digest_algorithm)?;
    let signed = match (scheme, key, randomness) {
        (Scheme::Pure, PrivateKey::Ed25519(key), _) => Some(key.sign(message).to_vec()),
        (Scheme::Pure, PrivateKey::Ed448(key), _) => Some(key.sign(message).to_vec()),
        (Scheme::Pure, PrivateKey::MlDsa(key), Randomness::Drawn(mut rng)) => {
            key.sign(message, &[], &mut rng).ok()
        }
        (Scheme::Pure, PrivateKey::MlDsa(key), Randomness::Deterministic) => {
            key.sign_deterministic(message, &[]).ok()
        }
        (Scheme::Pure, PrivateKey::SlhDsa(key), Randomness::Drawn(mut rng)) => {
            key.sign(message, &[], &mut rng).ok()
        }
        (Scheme::Pure, PrivateKey::SlhDsa(key), Randomness::Deterministic) => {
            key.sign_deterministic(message, &[]).ok()
        }
        (Scheme::Ecdsa(hash), PrivateKey::Ec { key, .. }, randomness) => {
            let digest = digest(hash, message);
            match randomness {
                Randomness::Drawn(mut rng) => key.sign_digest(&digest, &mut rng),
                Randomness::Deterministic => key.sign_digest_deterministic(&digest, hash),
            }
            .ok()
            .map(|signature| signature.to_der())
        }
        (Scheme::Pkcs1(hash), PrivateKey::Rsa(key), Randomness::Drawn(mut rng)) => key
            .sign_pkcs1v15(hash, &digest(hash, message), &mut rng)
            .ok(),
        (
            Scheme::Pss(parameters),
            PrivateKey::Rsa(key) | PrivateKey::RsaPss { key, .. },
            Randomness::Drawn(mut rng),
        ) => {
            let params = pss_params(&parameters);
            key.sign_pss(&params, &digest(parameters.digest, message), &mut rng)
                .ok()
        }
        (Scheme::Pkcs1(_) | Scheme::Pss(_), PrivateKey::Rsa(_) | PrivateKey::RsaPss { .. }, _) => {
            return Err(Error::UnsupportedKey);
        }
        _ => return Err(Error::KeyMismatch),
    };
    signed.ok_or(Error::Signing)
}

/// Checks `signature` over `message` with `key`.
pub(crate) fn verify(
    key: &PublicKey,
    signature_algorithm: &AlgorithmIdentifier,
    digest_algorithm: Digest,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let scheme = Scheme::of(signature_algorithm, digest_algorithm)?;
    let valid = match (scheme, key) {
        (Scheme::Pure, PublicKey::Ed25519(key)) => signature
            .try_into()
            .is_ok_and(|signature| key.verify(message, signature).is_ok()),
        (Scheme::Pure, PublicKey::Ed448(key)) => signature
            .try_into()
            .is_ok_and(|signature| key.verify(message, signature).is_ok()),
        (Scheme::Pure, PublicKey::MlDsa(key)) => key.verify(message, &[], signature).is_ok(),
        (Scheme::Pure, PublicKey::SlhDsa(key)) => key.verify(message, &[], signature).is_ok(),
        (Scheme::Ecdsa(hash), PublicKey::Ec { key, .. }) => {
            ec::Signature::from_der(key.curve(), signature)
                .and_then(|signature| key.verify_digest(&digest(hash, message), &signature))
                .is_ok()
        }
        (Scheme::Pkcs1(hash), PublicKey::Rsa(key)) => key
            .verify_pkcs1v15(hash, &digest(hash, message), signature)
            .is_ok(),
        (Scheme::Pkcs1(_), PublicKey::RsaPss { .. }) => return Err(Error::UnsupportedPadding),
        (Scheme::Pss(parameters), PublicKey::Rsa(rsa)) => rsa
            .verify_pss(
                &pss_params(&parameters),
                &digest(parameters.digest, message),
                signature,
            )
            .is_ok(),
        (
            Scheme::Pss(parameters),
            PublicKey::RsaPss {
                key: rsa,
                parameters: restriction,
            },
        ) => {
            if let Some(restriction) = restriction
                && (restriction.digest() != parameters.digest
                    || restriction.mgf1_digest() != parameters.mgf1_digest
                    || restriction.salt_length() > parameters.salt_length)
            {
                return Err(Error::KeyMismatch);
            }
            rsa.verify_pss(
                &pss_params(&parameters),
                &digest(parameters.digest, message),
                signature,
            )
            .is_ok()
        }
        _ => return Err(Error::KeyMismatch),
    };
    valid.then_some(()).ok_or(Error::InvalidSignature)
}

fn pss_params(parameters: &RsaPssParameters) -> PssParams {
    PssParams {
        digest: parameters.digest,
        mgf1_digest: parameters.mgf1_digest,
        salt_length: usize::try_from(parameters.salt_length)
            .map_or(SaltLength::Max, SaltLength::Exact),
    }
}

/// What a signatureAlgorithm, with the SignerInfo's digestAlgorithm, asks
/// of the key.
#[derive(Clone, Copy, Debug)]
enum Scheme {
    /// EdDSA, ML-DSA, and SLH-DSA over the message itself, with an empty
    /// context (RFC 8419, RFC 9882, RFC 9814).
    Pure,
    /// ECDSA over the digest (RFC 5753 section 2.1.1).
    Ecdsa(Digest),
    /// RSASSA-PKCS1-v1_5 over the digest (RFC 3370 section 3.2).
    Pkcs1(Digest),
    /// RSASSA-PSS (RFC 4056).
    Pss(RsaPssParameters),
}

impl Scheme {
    /// The scheme of `signature_algorithm`: rsaEncryption takes its digest
    /// from the digestAlgorithm, a row of the x509 registry its own.
    fn of(
        signature_algorithm: &AlgorithmIdentifier,
        digest_algorithm: Digest,
    ) -> Result<Self, Error> {
        if signature_algorithm.oid == oid::RSA_ENCRYPTION {
            return match signature_algorithm.parameters.as_deref() {
                None | Some([0x05, 0x00]) => Ok(Self::Pkcs1(digest_algorithm)),
                Some(_) => Err(Error::UnsupportedAlgorithm),
            };
        }
        let parsed = SignatureAlgorithm::from_der(&signature_algorithm.to_der())
            .map_err(|_| Error::UnsupportedAlgorithm)?;
        if let SignatureAlgorithm::RsaPss(parameters) = parsed {
            return Ok(Self::Pss(parameters));
        }
        let row = parsed.algorithm().ok_or(Error::UnsupportedAlgorithm)?;
        match (row.layout(), row.digest()) {
            (SignatureLayout::Raw, _) => Ok(Self::Pure),
            (SignatureLayout::EcdsaDer, Some(hash)) => Ok(Self::Ecdsa(hash)),
            (SignatureLayout::RsaPkcs1v15, Some(hash)) => Ok(Self::Pkcs1(hash)),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_identifier_takes_absent_or_null_parameters_only() {
        let sha256 = AlgorithmIdentifier::for_digest(Digest::Sha256).expect("sha256");
        assert_eq!(sha256.digest(), Some(Digest::Sha256));
        let null =
            AlgorithmIdentifier::with_parameters(sha256.oid().clone(), alloc::vec![0x05, 0x00]);
        assert_eq!(null.digest(), Some(Digest::Sha256));
        let other = AlgorithmIdentifier::with_parameters(
            sha256.oid().clone(),
            alloc::vec![0x02, 0x01, 0x00],
        );
        assert_eq!(other.digest(), None);
    }

    #[test]
    fn shake_digests_have_cms_lengths() {
        assert_eq!(digest(Digest::Shake128, b"").len(), 32);
        assert_eq!(digest(Digest::Shake256, b"").len(), 64);
    }
}
