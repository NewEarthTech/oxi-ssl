//! How each recipient kind protects the content-encryption key: RSA key
//! transport's padding (RFC 8017, RFC 3560), the key agreement schemes and
//! their KDFs (RFC 5753, RFC 8418), the KEM recipient's HKDF (RFC 9629,
//! RFC 8619), and the password recipient's PBKDF2 (RFC 3211, RFC 8018).
//! The tables here serve encryption and decryption alike.

use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Tag, Writer};
use oxi_ssl_hash::Algorithm as Digest;
use zeroize::Zeroizing;

use crate::ber::BerReader;
use crate::cipher::KeyWrap;
use crate::{AlgorithmIdentifier, Error, oid};

/// How RSA key transport pads the content-encryption key.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyTransportPadding {
    /// RSAES-PKCS1-v1_5 under rsaEncryption (RFC 3370 section 4.2.1),
    /// OpenSSL's default.
    Pkcs1v15,
    /// RSAES-OAEP (RFC 3560): the label's hash, MGF1's hash, and the label,
    /// as `-keyopt rsa_padding_mode:oaep` with `rsa_oaep_md`,
    /// `rsa_mgf1_md`, and `rsa_oaep_label` choose them.
    Oaep {
        /// The label's hash; SHA-1 by default.
        digest: Digest,
        /// MGF1's hash; SHA-1 by default.
        mgf1_digest: Digest,
        /// The label; empty by default.
        label: Vec<u8>,
    },
}

impl KeyTransportPadding {
    /// RSAES-OAEP with OpenSSL's defaults: SHA-1, MGF1 with SHA-1, and an
    /// empty label.
    pub fn oaep() -> Self {
        Self::Oaep {
            digest: Digest::Sha1,
            mgf1_digest: Digest::Sha1,
            label: Vec::new(),
        }
    }

    /// The keyEncryptionAlgorithm: rsaEncryption with NULL parameters, or
    /// rsaesOaep with RSAES-OAEP-params, each field left out at its
    /// default.
    pub(crate) fn identifier(&self) -> Result<AlgorithmIdentifier, Error> {
        let mut writer = Writer::new();
        match self {
            Self::Pkcs1v15 => {
                writer.element(Tag::NULL, &[]);
                Ok(AlgorithmIdentifier::with_parameters(
                    oid::RSA_ENCRYPTION,
                    writer.into_vec(),
                ))
            }
            Self::Oaep {
                digest,
                mgf1_digest,
                label,
            } => {
                let hash = digest_identifier(*digest)?;
                let mgf1 = digest_identifier(*mgf1_digest)?;
                writer.sequence(|w| {
                    if *digest != Digest::Sha1 {
                        w.explicit(0, |w| hash.encode(w));
                    }
                    if *mgf1_digest != Digest::Sha1 {
                        w.explicit(1, |w| {
                            w.sequence(|w| {
                                w.write(&oid::MGF1);
                                mgf1.encode(w);
                            });
                        });
                    }
                    if !label.is_empty() {
                        w.explicit(2, |w| {
                            w.sequence(|w| {
                                w.write(&oid::P_SPECIFIED);
                                w.element(Tag::OCTET_STRING, label);
                            });
                        });
                    }
                });
                Ok(AlgorithmIdentifier::with_parameters(
                    oid::RSAES_OAEP,
                    writer.into_vec(),
                ))
            }
        }
    }

    /// The padding `identifier` names.
    pub(crate) fn of(identifier: &AlgorithmIdentifier) -> Result<Self, Error> {
        if *identifier.oid() == oid::RSA_ENCRYPTION {
            return match identifier.parameters() {
                None | Some([0x05, 0x00]) => Ok(Self::Pkcs1v15),
                Some(_) => Err(Error::InvalidParameters),
            };
        }
        if *identifier.oid() != oid::RSAES_OAEP {
            return Err(Error::UnsupportedAlgorithm);
        }
        let (mut digest, mut mgf1_digest, mut label) = (Digest::Sha1, Digest::Sha1, Vec::new());
        if let Some(der) = identifier.parameters() {
            let mut top = BerReader::new(der, 8);
            let mut fields = top.sequence()?;
            top.finish()?;
            if let Some(tlv) = fields.read_optional(Tag::context_constructed(0))? {
                let mut inner = fields.enter(&tlv)?;
                digest = AlgorithmIdentifier::decode(&mut inner, der.len())?
                    .digest()
                    .ok_or(Error::UnsupportedAlgorithm)?;
                inner.finish()?;
            }
            if let Some(tlv) = fields.read_optional(Tag::context_constructed(1))? {
                let mut inner = fields.enter(&tlv)?;
                let mgf = AlgorithmIdentifier::decode(&mut inner, der.len())?;
                inner.finish()?;
                if *mgf.oid() != oid::MGF1 {
                    return Err(Error::UnsupportedAlgorithm);
                }
                let params = mgf.parameters().ok_or(Error::InvalidParameters)?;
                mgf1_digest =
                    AlgorithmIdentifier::decode(&mut BerReader::new(params, 4), der.len())?
                        .digest()
                        .ok_or(Error::UnsupportedAlgorithm)?;
            }
            if let Some(tlv) = fields.read_optional(Tag::context_constructed(2))? {
                let mut inner = fields.enter(&tlv)?;
                let source = AlgorithmIdentifier::decode(&mut inner, der.len())?;
                inner.finish()?;
                if *source.oid() != oid::P_SPECIFIED {
                    return Err(Error::UnsupportedAlgorithm);
                }
                let params = source.parameters().ok_or(Error::InvalidParameters)?;
                let mut reader = BerReader::new(params, 4);
                label = reader.octets(None)?;
                reader.finish()?;
            }
            fields.finish()?;
        }
        Ok(Self::Oaep {
            digest,
            mgf1_digest,
            label,
        })
    }
}

/// A digest's identifier for OAEP's parameters: SHA-1 and SHA-2 with NULL
/// parameters, as OpenSSL writes them.
fn digest_identifier(digest: Digest) -> Result<AlgorithmIdentifier, Error> {
    let plain = AlgorithmIdentifier::for_digest(digest).ok_or(Error::UnsupportedAlgorithm)?;
    let mut writer = Writer::new();
    writer.element(Tag::NULL, &[]);
    Ok(AlgorithmIdentifier::with_parameters(
        plain.oid().clone(),
        writer.into_vec(),
    ))
}

/// The KDF of a key agreement scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgreementKdf {
    /// ANSI X9.63's KDF over this hash (RFC 5753 section 7.1.11, RFC 8418
    /// section 2.1).
    X963(Digest),
    /// HKDF over this hash, the user keying material as its salt (RFC 8418
    /// section 2.2).
    Hkdf(Digest),
}

/// One key agreement scheme: its identifier, its KDF, and whether it is
/// cofactor Diffie-Hellman, which on the NIST curves, whose cofactor is 1,
/// computes what standard Diffie-Hellman does.
struct Scheme {
    oid: ObjectIdentifier,
    kdf: AgreementKdf,
    cofactor: bool,
}

const fn scheme(oid: &str, kdf: AgreementKdf, cofactor: bool) -> Scheme {
    Scheme {
        oid: ObjectIdentifier::from_dotted(oid),
        kdf,
        cofactor,
    }
}

const SCHEMES: [Scheme; 13] = [
    scheme(
        "1.3.133.16.840.63.0.2",
        AgreementKdf::X963(Digest::Sha1),
        false,
    ),
    scheme("1.3.132.1.11.0", AgreementKdf::X963(Digest::Sha224), false),
    scheme("1.3.132.1.11.1", AgreementKdf::X963(Digest::Sha256), false),
    scheme("1.3.132.1.11.2", AgreementKdf::X963(Digest::Sha384), false),
    scheme("1.3.132.1.11.3", AgreementKdf::X963(Digest::Sha512), false),
    scheme(
        "1.3.133.16.840.63.0.3",
        AgreementKdf::X963(Digest::Sha1),
        true,
    ),
    scheme("1.3.132.1.14.0", AgreementKdf::X963(Digest::Sha224), true),
    scheme("1.3.132.1.14.1", AgreementKdf::X963(Digest::Sha256), true),
    scheme("1.3.132.1.14.2", AgreementKdf::X963(Digest::Sha384), true),
    scheme("1.3.132.1.14.3", AgreementKdf::X963(Digest::Sha512), true),
    scheme(
        "1.2.840.113549.1.9.16.3.19",
        AgreementKdf::Hkdf(Digest::Sha256),
        false,
    ),
    scheme(
        "1.2.840.113549.1.9.16.3.20",
        AgreementKdf::Hkdf(Digest::Sha384),
        false,
    ),
    scheme(
        "1.2.840.113549.1.9.16.3.21",
        AgreementKdf::Hkdf(Digest::Sha512),
        false,
    ),
];

impl AgreementKdf {
    /// The KDF of the scheme `oid` names, or `None`.
    pub(crate) fn of(oid: &ObjectIdentifier) -> Option<Self> {
        SCHEMES.iter().find(|s| s.oid == *oid).map(|s| s.kdf)
    }

    /// The identifier of standard Diffie-Hellman with this KDF, or of
    /// cofactor Diffie-Hellman when `cofactor` is set, or `None` for a
    /// pairing no scheme names.
    pub(crate) fn scheme_oid(self, cofactor: bool) -> Option<ObjectIdentifier> {
        SCHEMES
            .iter()
            .find(|s| s.kdf == self && s.cofactor == cofactor)
            .map(|s| s.oid.clone())
    }

    /// The key-encryption key for `wrap` from the shared secret `secret`
    /// and `ukm`: the KDF over the DER of ECC-CMS-SharedInfo (RFC 5753
    /// section 7.2, RFC 8418 section 2).
    pub(crate) fn derive(
        self,
        secret: &[u8],
        wrap: KeyWrap,
        ukm: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let kek_len = wrap.kek_len();
        let bits = u32::try_from(kek_len * 8).map_err(|_| Error::InvalidKeyLength)?;
        let mut info = Writer::new();
        info.sequence(|w| {
            wrap.identifier().encode(w);
            if let Some(ukm) = ukm {
                w.explicit(0, |w| w.element(Tag::OCTET_STRING, ukm));
            }
            w.explicit(2, |w| w.element(Tag::OCTET_STRING, &bits.to_be_bytes()));
        });
        let info = info.into_vec();
        let mut kek = Zeroizing::new(vec![0; kek_len]);
        agreement_kdf(self, secret, ukm.unwrap_or_default(), &info, &mut kek)
            .map_err(|_| Error::UnsupportedAlgorithm)?;
        Ok(kek)
    }
}

/// The KDF of a key agreement over the shared secret: X9.63's, or HKDF's
/// with `salt` (RFC 8418 section 2), into `kek`. The secret goes to
/// oxi-ssl-hash and nowhere else, and the result comes back unread. Not
/// generic and kept out of line, so that `scripts/ct-scans/cms.scan` roots
/// it.
#[inline(never)]
fn agreement_kdf(
    kdf: AgreementKdf,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    kek: &mut [u8],
) -> Result<(), oxi_ssl_hash::Error> {
    match kdf {
        AgreementKdf::X963(digest) => oxi_ssl_hash::x963kdf::derive_dyn(digest, secret, info, kek),
        AgreementKdf::Hkdf(digest) => {
            oxi_ssl_hash::hkdf::derive_dyn(digest, salt, secret, info, kek)
        }
    }
}

/// The HKDF identifiers of RFC 8619, which a KEM recipient names its KDF
/// with, parameters absent.
const HKDFS: [(Digest, &str); 3] = [
    (Digest::Sha256, "1.2.840.113549.1.9.16.3.28"),
    (Digest::Sha384, "1.2.840.113549.1.9.16.3.29"),
    (Digest::Sha512, "1.2.840.113549.1.9.16.3.30"),
];

/// The hash of the HKDF `identifier` names, parameters absent (RFC 8619
/// section 3), or `None`.
pub(crate) fn hkdf_digest(identifier: &AlgorithmIdentifier) -> Option<Digest> {
    if identifier.parameters().is_some() {
        return None;
    }
    HKDFS
        .iter()
        .find(|(_, dotted)| ObjectIdentifier::from_dotted(dotted) == *identifier.oid())
        .map(|(digest, _)| *digest)
}

/// The identifier of HKDF over `digest`, or `None` past SHA-256, SHA-384,
/// and SHA-512.
pub(crate) fn hkdf_identifier(digest: Digest) -> Option<AlgorithmIdentifier> {
    HKDFS
        .iter()
        .find(|(d, _)| *d == digest)
        .map(|(_, dotted)| AlgorithmIdentifier::new(ObjectIdentifier::from_dotted(dotted)))
}

/// The KEM recipient's key-encryption key: HKDF with an empty salt over the
/// shared secret, `info` the DER of CMSORIforKEMOtherInfo (RFC 9629
/// section 5, RFC 9936 section 2.2.1).
pub(crate) fn kem_kek(
    digest: Digest,
    secret: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut kek = Zeroizing::new(vec![0; len]);
    kem_hkdf(digest, secret, info, &mut kek).map_err(|_| Error::InvalidParameters)?;
    Ok(kek)
}

/// HKDF with an empty salt over a KEM's shared secret, into `kek`. The
/// secret goes to oxi-ssl-hash and nowhere else, and the result comes back
/// unread. Not generic and kept out of line, so that
/// `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn kem_hkdf(
    digest: Digest,
    secret: &[u8],
    info: &[u8],
    kek: &mut [u8],
) -> Result<(), oxi_ssl_hash::Error> {
    oxi_ssl_hash::hkdf::derive_dyn(digest, &[], secret, info, kek)
}

/// The PRFs PBKDF2 names (RFC 8018 appendix B.1).
const PRFS: [(Digest, &str); 5] = [
    (Digest::Sha1, "1.2.840.113549.2.7"),
    (Digest::Sha224, "1.2.840.113549.2.8"),
    (Digest::Sha256, "1.2.840.113549.2.9"),
    (Digest::Sha384, "1.2.840.113549.2.10"),
    (Digest::Sha512, "1.2.840.113549.2.11"),
];

/// PBKDF2's parameters (RFC 8018 appendix A.2), as a password recipient
/// carries them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pbkdf2 {
    pub(crate) salt: Vec<u8>,
    pub(crate) iterations: u32,
    pub(crate) key_length: Option<u64>,
    pub(crate) prf: Digest,
}

impl Pbkdf2 {
    /// The keyDerivationAlgorithm: PBKDF2 with a salt and an iteration
    /// count, and the PRF when it is not the default HMAC-SHA-1, as
    /// OpenSSL writes it.
    pub(crate) fn identifier(&self) -> AlgorithmIdentifier {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.element(Tag::OCTET_STRING, &self.salt);
            w.write(&u64::from(self.iterations));
            if let Some(length) = self.key_length {
                w.write(&length);
            }
            if self.prf != Digest::Sha1
                && let Some((_, dotted)) = PRFS.iter().find(|(d, _)| *d == self.prf)
            {
                w.sequence(|w| {
                    w.write(&ObjectIdentifier::from_dotted(dotted));
                    w.element(Tag::NULL, &[]);
                });
            }
        });
        AlgorithmIdentifier::with_parameters(oid::PBKDF2, writer.into_vec())
    }

    /// The parameters of a PBKDF2 `identifier`.
    pub(crate) fn of(identifier: &AlgorithmIdentifier) -> Result<Self, Error> {
        if *identifier.oid() != oid::PBKDF2 {
            return Err(Error::UnsupportedAlgorithm);
        }
        let der = identifier.parameters().ok_or(Error::InvalidParameters)?;
        let mut top = BerReader::new(der, 8);
        let mut fields = top.sequence()?;
        top.finish()?;
        let salt = fields.octets(None)?;
        let iterations =
            u32::try_from(fields.small_integer()?).map_err(|_| Error::InvalidParameters)?;
        let key_length = if fields.peek_tag()? == Some(Tag::INTEGER) {
            Some(fields.small_integer()?)
        } else {
            None
        };
        let prf = if fields.is_empty() {
            Digest::Sha1
        } else {
            let prf = AlgorithmIdentifier::decode(&mut fields, der.len())?;
            if !matches!(prf.parameters(), None | Some([0x05, 0x00])) {
                return Err(Error::InvalidParameters);
            }
            PRFS.iter()
                .find(|(_, dotted)| ObjectIdentifier::from_dotted(dotted) == *prf.oid())
                .map(|(digest, _)| *digest)
                .ok_or(Error::UnsupportedAlgorithm)?
        };
        fields.finish()?;
        Ok(Self {
            salt,
            iterations,
            key_length,
            prf,
        })
    }

    /// The key-encryption key of `len` bytes from `password`.
    pub(crate) fn derive(&self, password: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self
            .key_length
            .is_some_and(|length| usize::try_from(length).ok() != Some(len))
        {
            return Err(Error::InvalidKeyLength);
        }
        let mut kek = Zeroizing::new(vec![0; len]);
        password_kdf(self.prf, password, &self.salt, self.iterations, &mut kek)
            .map_err(|_| Error::InvalidParameters)?;
        Ok(kek)
    }
}

/// PBKDF2 over the password, into `kek`. The password goes to oxi-ssl-hash
/// and nowhere else, and the result comes back unread. Not generic and
/// kept out of line, so that `scripts/ct-scans/cms.scan` roots it.
#[inline(never)]
fn password_kdf(
    prf: Digest,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    kek: &mut [u8],
) -> Result<(), oxi_ssl_hash::Error> {
    oxi_ssl_hash::pbkdf2::derive_dyn(prf, password, salt, iterations, kek)
}
