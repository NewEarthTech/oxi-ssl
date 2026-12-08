//! Algorithm identifiers, the digests CMS names, and the signature schemes
//! a SignerInfo signs and verifies with: one table from a key and a digest
//! to the signatureAlgorithm OpenSSL 4.1.1 writes, and the dispatch from a
//! signatureAlgorithm to oxi-ssl-pkey.

use alloc::vec::Vec;

use oxi_ssl_asn1::{Null, ObjectIdentifier, Writer};
use oxi_ssl_hash::{Algorithm as Digest, Hasher};
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey, PublicKey};
use oxi_ssl_pkey::slh_dsa::ParameterSet as SlhSet;
use oxi_ssl_x509::{Algorithm, Randomness, RsaPssParameters, SignatureAlgorithm, SignatureLayout};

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

    /// Whether `other` is the same algorithm modulo encoding (RFC 6211
    /// section 3): the same identifier with the same parameters, NULL and
    /// absent parameters counting as the same (RFC 3370 section 2.1), and
    /// RSASSA-PSS parameters compared as values, a default written out
    /// equal to one left out.
    pub fn same_as(&self, other: &Self) -> bool {
        if self.oid != other.oid {
            return false;
        }
        let null_or_absent =
            |parameters: Option<&[u8]>| matches!(parameters, None | Some([0x05, 0x00]));
        if self.parameters == other.parameters
            || (null_or_absent(self.parameters()) && null_or_absent(other.parameters()))
        {
            return true;
        }
        match (
            SignatureAlgorithm::from_der(&self.to_der()),
            SignatureAlgorithm::from_der(&other.to_der()),
        ) {
            (Ok(SignatureAlgorithm::RsaPss(a)), Ok(SignatureAlgorithm::RsaPss(b))) => a == b,
            _ => false,
        }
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
    finish(algorithm, &mut hasher)
}

/// The digest `hasher`, of `algorithm`, has taken in, as [`digest`] gives
/// it.
pub(crate) fn finish(algorithm: Digest, hasher: &mut Hasher) -> Vec<u8> {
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

/// The salt length of an RSASSA-PSS signature (`-keyopt
/// rsa_pss_saltlen`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PssSalt {
    /// As long as the digest (`digest`, -1).
    Digest,
    /// As long as the key allows (`max`, -2, and `auto`, -3, which
    /// signs with the longest).
    Max,
    /// As long as the digest, or the longest the key allows when that is
    /// shorter (`auto-digestmax`, -4).
    AutoDigestMax,
    /// This many bytes.
    Length(u64),
}

/// The settings of an RSASSA-PSS signer beyond the padding: the salt and
/// the MGF1 digest (`-keyopt rsa_pss_saltlen`, `rsa_mgf1_md`). Left unset,
/// a salt as long as the digest and MGF1 over the digest, or an RSA-PSS
/// key's own restrictions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PssSettings {
    /// The salt length.
    pub salt: Option<PssSalt>,
    /// MGF1's digest.
    pub mgf1: Option<Digest>,
}

/// The signatureAlgorithm a signer writes for `key` over `digest`.
pub(crate) fn signature_algorithm(
    key: &PrivateKey,
    digest: Digest,
    padding: RsaPadding,
    pss: PssSettings,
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
            let parameters = pss_for(key, digest, pss)?;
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
/// them, else MGF1 over `digest` and a salt of the digest's length, each
/// changed by `settings`. A salt longer than the key allows (RFC 8017
/// section 9.1.1: the encoded message holds the digest, the salt and two
/// more bytes), or shorter than a restricted key's least, fails as the
/// signature would.
fn pss_for(
    key: &PrivateKey,
    digest: Digest,
    settings: PssSettings,
) -> Result<RsaPssParameters, Error> {
    let (digest, mgf1, salt, least) = match key {
        PrivateKey::RsaPss {
            parameters: Some(restriction),
            ..
        } => (
            restriction.digest(),
            restriction.mgf1_digest(),
            restriction.salt_length(),
            restriction.salt_length(),
        ),
        _ => {
            let salt =
                u64::try_from(digest.output_len()).map_err(|_| Error::UnsupportedAlgorithm)?;
            (digest, digest, salt, 0)
        }
    };
    let hash_len = u64::try_from(digest.output_len()).map_err(|_| Error::UnsupportedAlgorithm)?;
    let bits = match key.public_key() {
        PublicKey::Rsa(rsa) | PublicKey::RsaPss { key: rsa, .. } => rsa.bits(),
        _ => return Err(Error::UnsupportedKey),
    };
    let encoded = u64::try_from(bits.saturating_sub(1).div_ceil(8)).unwrap_or(u64::MAX);
    let longest = encoded.checked_sub(hash_len + 2).ok_or(Error::Signing)?;
    let salt = match settings.salt {
        None => salt,
        Some(PssSalt::Digest) => hash_len,
        Some(PssSalt::Max) => longest,
        Some(PssSalt::AutoDigestMax) => hash_len.min(longest),
        Some(PssSalt::Length(length)) => length,
    };
    if salt > longest || salt < least {
        return Err(Error::Signing);
    }
    Ok(RsaPssParameters {
        digest,
        mgf1_digest: settings.mgf1.unwrap_or(mgf1),
        salt_length: salt,
    })
}

fn from_x509(algorithm: &SignatureAlgorithm) -> Result<AlgorithmIdentifier, Error> {
    let der = algorithm.to_der();
    let mut reader = BerReader::new(&der, 8);
    AlgorithmIdentifier::decode(&mut reader, der.len())
}

/// What the signer signs: the DER of the signed attributes, or the content
/// itself when there are none, through oxi-ssl-x509's signature dispatch.
pub(crate) fn sign(
    key: &PrivateKey,
    signature_algorithm: &AlgorithmIdentifier,
    digest_algorithm: Digest,
    message: &[u8],
    randomness: Randomness<'_>,
) -> Result<Vec<u8>, Error> {
    x509_algorithm(signature_algorithm, digest_algorithm)?
        .sign(key, message, randomness)
        .map_err(signing_error)
}

/// Checks `signature` over `message` with `key`. An rsaEncryption
/// signature by an RSA-PSS key fails as OpenSSL fails it.
pub(crate) fn verify(
    key: &PublicKey,
    signature_algorithm: &AlgorithmIdentifier,
    digest_algorithm: Digest,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let algorithm = x509_algorithm(signature_algorithm, digest_algorithm)?;
    let layout = algorithm.algorithm().map(Algorithm::layout);
    if matches!(key, PublicKey::RsaPss { .. }) && layout == Some(SignatureLayout::RsaPkcs1v15) {
        return Err(Error::UnsupportedPadding);
    }
    algorithm
        .verify(key, message, signature)
        .map_err(signing_error)
}

/// The x509 signature algorithm a SignerInfo's signatureAlgorithm names,
/// with its digestAlgorithm: rsaEncryption takes its digest from the
/// digestAlgorithm (RFC 3370 section 3.2), every other identifier is a
/// row of the x509 registry or RSASSA-PSS with its parameters.
fn x509_algorithm(
    signature_algorithm: &AlgorithmIdentifier,
    digest_algorithm: Digest,
) -> Result<SignatureAlgorithm, Error> {
    if signature_algorithm.oid == oid::RSA_ENCRYPTION {
        return match signature_algorithm.parameters.as_deref() {
            None | Some([0x05, 0x00]) => {
                Algorithm::for_key(KeyAlgorithm::Rsa, Some(digest_algorithm))
                    .map(SignatureAlgorithm::Known)
                    .ok_or(Error::UnsupportedAlgorithm)
            }
            Some(_) => Err(Error::UnsupportedAlgorithm),
        };
    }
    let parsed = SignatureAlgorithm::from_der(&signature_algorithm.to_der())
        .map_err(|_| Error::UnsupportedAlgorithm)?;
    parsed
        .algorithm()
        .map(|_| parsed.clone())
        .ok_or(Error::UnsupportedAlgorithm)
}

/// The CMS error for a failure of x509's signature dispatch.
fn signing_error(error: oxi_ssl_x509::Error) -> Error {
    match error {
        oxi_ssl_x509::Error::UnsupportedAlgorithm => Error::UnsupportedAlgorithm,
        oxi_ssl_x509::Error::UnsupportedKey => Error::UnsupportedKey,
        oxi_ssl_x509::Error::KeyMismatch => Error::KeyMismatch,
        oxi_ssl_x509::Error::InvalidSignature => Error::InvalidSignature,
        oxi_ssl_x509::Error::Signing => Error::Signing,
        other => Error::X509(other),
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
