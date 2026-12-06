//! The signature-algorithm registry: one table row per algorithm, and the
//! typed value an AlgorithmIdentifier parses into.

use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_asn1::{Null, ObjectIdentifier, Reader, Writer};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::{AlgorithmIdentifier, KeyAlgorithm};
use oxi_ssl_pkey::{ml_dsa, slh_dsa};

use crate::Error;

/// What the parameters of an algorithm's AlgorithmIdentifier must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParametersRule {
    /// Absent: RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA), RFC 8410 (EdDSA),
    /// RFC 5758 section 3.2 (ECDSA with SHA-2), and NIST CSOR (ECDSA with
    /// SHA-3).
    Absent,
    /// NULL, which oxi-ssl writes; absent is read too, as RFC 4055 section
    /// 5 asks of the RSA signature identifiers with SHA-1 and SHA-2.
    Null,
    /// NULL and nothing else, as RFC 9688 section 3.1 requires of the RSA
    /// signature identifiers with SHA-3.
    NullRequired,
    /// RSASSA-PSS-params (RFC 4055 section 3.1).
    RsaPss,
}

/// How an algorithm lays out the bytes of the signatureValue BIT STRING.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureLayout {
    /// The signature as the scheme makes it: ML-DSA and SLH-DSA in their
    /// pure form with an empty context, Ed25519 and Ed448 in their plain
    /// form.
    Raw,
    /// `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 5480
    /// section 2.2.3 and RFC 5758 section 3.2) over the digest of the TBS.
    EcdsaDer,
    /// RSASSA-PKCS1-v1_5 over the digest of the TBS (RFC 8017 section 8.2).
    RsaPkcs1v15,
    /// RSASSA-PSS over the digest of the TBS (RFC 8017 section 8.1).
    RsaPss,
}

/// One row of the registry.
#[derive(Debug)]
struct Row {
    name: &'static str,
    oid: ObjectIdentifier,
    parameters: ParametersRule,
    key: Option<KeyAlgorithm>,
    digest: Option<Digest>,
    layout: SignatureLayout,
}

const fn row(
    name: &'static str,
    oid: &str,
    parameters: ParametersRule,
    key: Option<KeyAlgorithm>,
    digest: Option<Digest>,
    layout: SignatureLayout,
) -> Row {
    Row {
        name,
        oid: ObjectIdentifier::from_dotted(oid),
        parameters,
        key,
        digest,
        layout,
    }
}

const fn ml_dsa_row(name: &'static str, oid: &str, set: ml_dsa::ParameterSet) -> Row {
    row(
        name,
        oid,
        ParametersRule::Absent,
        Some(KeyAlgorithm::MlDsa(set)),
        None,
        SignatureLayout::Raw,
    )
}

const fn slh_dsa_row(name: &'static str, oid: &str, set: slh_dsa::ParameterSet) -> Row {
    row(
        name,
        oid,
        ParametersRule::Absent,
        Some(KeyAlgorithm::SlhDsa(set)),
        None,
        SignatureLayout::Raw,
    )
}

const fn ecdsa_row(name: &'static str, oid: &str, digest: Digest) -> Row {
    row(
        name,
        oid,
        ParametersRule::Absent,
        Some(KeyAlgorithm::Ec),
        Some(digest),
        SignatureLayout::EcdsaDer,
    )
}

const fn rsa_row(name: &'static str, oid: &str, digest: Digest) -> Row {
    row(
        name,
        oid,
        ParametersRule::Null,
        Some(KeyAlgorithm::Rsa),
        Some(digest),
        SignatureLayout::RsaPkcs1v15,
    )
}

const fn rsa_sha3_row(name: &'static str, oid: &str, digest: Digest) -> Row {
    row(
        name,
        oid,
        ParametersRule::NullRequired,
        Some(KeyAlgorithm::Rsa),
        Some(digest),
        SignatureLayout::RsaPkcs1v15,
    )
}

/// The registry. Names are the ones `openssl x509 -text` prints. The
/// ML-DSA, SLH-DSA, and EdDSA identifiers are also their key identifiers.
/// RSA rows name rsaEncryption keys; [`Algorithm::accepts_key`] also lets
/// an RSASSA-PSS key verify RSASSA-PSS.
static ROWS: [Row; 38] = {
    use ml_dsa::ParameterSet as M;
    use slh_dsa::ParameterSet as S;
    [
        ml_dsa_row("ML-DSA-44", "2.16.840.1.101.3.4.3.17", M::MlDsa44),
        ml_dsa_row("ML-DSA-65", "2.16.840.1.101.3.4.3.18", M::MlDsa65),
        ml_dsa_row("ML-DSA-87", "2.16.840.1.101.3.4.3.19", M::MlDsa87),
        slh_dsa_row("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", S::Sha2_128s),
        slh_dsa_row("SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", S::Sha2_128f),
        slh_dsa_row("SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22", S::Sha2_192s),
        slh_dsa_row("SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", S::Sha2_192f),
        slh_dsa_row("SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", S::Sha2_256s),
        slh_dsa_row("SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25", S::Sha2_256f),
        slh_dsa_row(
            "SLH-DSA-SHAKE-128s",
            "2.16.840.1.101.3.4.3.26",
            S::Shake128s,
        ),
        slh_dsa_row(
            "SLH-DSA-SHAKE-128f",
            "2.16.840.1.101.3.4.3.27",
            S::Shake128f,
        ),
        slh_dsa_row(
            "SLH-DSA-SHAKE-192s",
            "2.16.840.1.101.3.4.3.28",
            S::Shake192s,
        ),
        slh_dsa_row(
            "SLH-DSA-SHAKE-192f",
            "2.16.840.1.101.3.4.3.29",
            S::Shake192f,
        ),
        slh_dsa_row(
            "SLH-DSA-SHAKE-256s",
            "2.16.840.1.101.3.4.3.30",
            S::Shake256s,
        ),
        slh_dsa_row(
            "SLH-DSA-SHAKE-256f",
            "2.16.840.1.101.3.4.3.31",
            S::Shake256f,
        ),
        row(
            "ED25519",
            "1.3.101.112",
            ParametersRule::Absent,
            Some(KeyAlgorithm::Ed25519),
            None,
            SignatureLayout::Raw,
        ),
        row(
            "ED448",
            "1.3.101.113",
            ParametersRule::Absent,
            Some(KeyAlgorithm::Ed448),
            None,
            SignatureLayout::Raw,
        ),
        ecdsa_row("ecdsa-with-SHA1", "1.2.840.10045.4.1", Digest::Sha1),
        ecdsa_row("ecdsa-with-SHA224", "1.2.840.10045.4.3.1", Digest::Sha224),
        ecdsa_row("ecdsa-with-SHA256", "1.2.840.10045.4.3.2", Digest::Sha256),
        ecdsa_row("ecdsa-with-SHA384", "1.2.840.10045.4.3.3", Digest::Sha384),
        ecdsa_row("ecdsa-with-SHA512", "1.2.840.10045.4.3.4", Digest::Sha512),
        ecdsa_row(
            "ecdsa_with_SHA3-224",
            "2.16.840.1.101.3.4.3.9",
            Digest::Sha3_224,
        ),
        ecdsa_row(
            "ecdsa_with_SHA3-256",
            "2.16.840.1.101.3.4.3.10",
            Digest::Sha3_256,
        ),
        ecdsa_row(
            "ecdsa_with_SHA3-384",
            "2.16.840.1.101.3.4.3.11",
            Digest::Sha3_384,
        ),
        ecdsa_row(
            "ecdsa_with_SHA3-512",
            "2.16.840.1.101.3.4.3.12",
            Digest::Sha3_512,
        ),
        rsa_row(
            "sha1WithRSAEncryption",
            "1.2.840.113549.1.1.5",
            Digest::Sha1,
        ),
        rsa_row(
            "sha224WithRSAEncryption",
            "1.2.840.113549.1.1.14",
            Digest::Sha224,
        ),
        rsa_row(
            "sha256WithRSAEncryption",
            "1.2.840.113549.1.1.11",
            Digest::Sha256,
        ),
        rsa_row(
            "sha384WithRSAEncryption",
            "1.2.840.113549.1.1.12",
            Digest::Sha384,
        ),
        rsa_row(
            "sha512WithRSAEncryption",
            "1.2.840.113549.1.1.13",
            Digest::Sha512,
        ),
        rsa_row(
            "sha512-224WithRSAEncryption",
            "1.2.840.113549.1.1.15",
            Digest::Sha512_224,
        ),
        rsa_row(
            "sha512-256WithRSAEncryption",
            "1.2.840.113549.1.1.16",
            Digest::Sha512_256,
        ),
        rsa_sha3_row("RSA-SHA3-224", "2.16.840.1.101.3.4.3.13", Digest::Sha3_224),
        rsa_sha3_row("RSA-SHA3-256", "2.16.840.1.101.3.4.3.14", Digest::Sha3_256),
        rsa_sha3_row("RSA-SHA3-384", "2.16.840.1.101.3.4.3.15", Digest::Sha3_384),
        rsa_sha3_row("RSA-SHA3-512", "2.16.840.1.101.3.4.3.16", Digest::Sha3_512),
        row(
            "rsassaPss",
            "1.2.840.113549.1.1.10",
            ParametersRule::RsaPss,
            Some(KeyAlgorithm::Rsa),
            None,
            SignatureLayout::RsaPss,
        ),
    ]
};

/// A signature algorithm in the registry.
///
/// ```
/// use oxi_ssl_hash::Algorithm as Digest;
/// use oxi_ssl_pkcs::KeyAlgorithm;
/// use oxi_ssl_x509::{Algorithm, SignatureLayout};
///
/// let p256 = Algorithm::for_key(KeyAlgorithm::Ec, Some(Digest::Sha256));
/// assert_eq!(p256.map(Algorithm::name), Some("ecdsa-with-SHA256"));
/// assert_eq!(p256.map(Algorithm::layout), Some(SignatureLayout::EcdsaDer));
/// let oid = "2.16.840.1.101.3.4.3.18".parse()?;
/// assert_eq!(Algorithm::from_oid(&oid).map(Algorithm::name), Some("ML-DSA-65"));
/// # Ok::<(), oxi_ssl_asn1::Error>(())
/// ```
#[derive(Clone, Copy)]
pub struct Algorithm(&'static Row);

impl Algorithm {
    /// Every algorithm in the registry, in table order.
    pub fn all() -> impl Iterator<Item = Self> + Clone {
        ROWS.iter().map(Self)
    }

    /// The algorithm with this object identifier.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::all().find(|algorithm| algorithm.oid() == oid)
    }

    /// The algorithm that signs with `key` over `digest`: `None` for
    /// ML-DSA, SLH-DSA, Ed25519, and Ed448, which sign the TBS itself, and
    /// the hash for ECDSA. RSASSA-PSS has no single row for a digest; build
    /// it with [`SignatureAlgorithm::RsaPss`].
    pub fn for_key(key: KeyAlgorithm, digest: Option<Digest>) -> Option<Self> {
        Self::all().find(|algorithm| {
            algorithm.0.key == Some(key)
                && algorithm.0.digest == digest
                && algorithm.layout() != SignatureLayout::RsaPss
        })
    }

    /// OpenSSL's name for the algorithm, as `openssl x509 -text` prints it.
    pub fn name(self) -> &'static str {
        self.0.name
    }

    /// The object identifier.
    pub fn oid(self) -> &'static ObjectIdentifier {
        &self.0.oid
    }

    /// What the AlgorithmIdentifier's parameters must be.
    pub fn parameters_rule(self) -> ParametersRule {
        self.0.parameters
    }

    /// The key algorithm that signs and verifies: the key's own algorithm
    /// for ML-DSA, SLH-DSA and EdDSA, EC for ECDSA, and rsaEncryption for
    /// RSA. Every row names one.
    pub fn key(self) -> Option<KeyAlgorithm> {
        self.0.key
    }

    /// Whether a key of `key` verifies this algorithm's signatures: the
    /// row's key, and for RSASSA-PSS an RSASSA-PSS key too (RFC 4055
    /// section 1.2 keeps such a key to PSS).
    pub fn accepts_key(self, key: KeyAlgorithm) -> bool {
        self.0.key == Some(key)
            || (self.layout() == SignatureLayout::RsaPss && key == KeyAlgorithm::RsaPss)
    }

    /// The digest computed over the TBS before signing, or `None` when the
    /// scheme signs the TBS itself. RSASSA-PSS takes its digest from its
    /// parameters.
    pub fn digest(self) -> Option<Digest> {
        self.0.digest
    }

    /// How the signature bytes are laid out.
    pub fn layout(self) -> SignatureLayout {
        self.0.layout
    }
}

impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        self.0.oid == other.0.oid
    }
}

impl Eq for Algorithm {}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Algorithm({})", self.name())
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// RSASSA-PSS-params (RFC 4055 section 3.1): the message digest, the MGF1
/// digest, and the salt length. The trailer field is always 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsaPssParameters {
    /// The digest of the message and of the encoding.
    pub digest: Digest,
    /// The digest MGF1 uses.
    pub mgf1_digest: Digest,
    /// The salt length in bytes.
    pub salt_length: u64,
}

const ID_MGF1: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.8");

/// The digest identifiers RSASSA-PSS-params name (RFC 4055 section 2.1,
/// RFC 8017 appendix B.1, NIST CSOR).
const DIGEST_OIDS: [(Digest, ObjectIdentifier); 11] = [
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
];

const PSS_DEFAULT_SALT: u64 = 20;

impl RsaPssParameters {
    /// Parses the parameters element. Fields equal to their DEFAULT must be
    /// left out (X.690 11.5), and the trailer field must be 1.
    fn decode(der: &[u8], depth: &Reader<'_>) -> Result<Self, Error> {
        let mut outer = depth.encapsulated(der)?;
        let mut fields = outer.read_sequence()?;
        outer.finish()?;
        let digest = match fields.read_optional_explicit(0)? {
            Some(mut field) => {
                let digest = decode_digest(&mut field)?;
                field.finish()?;
                non_default(digest, Digest::Sha1)?
            }
            None => Digest::Sha1,
        };
        let mgf1_digest = match fields.read_optional_explicit(1)? {
            Some(mut field) => {
                let mgf = AlgorithmIdentifier::decode(&mut field).map_err(der_error)?;
                field.finish()?;
                if *mgf.oid() != ID_MGF1 {
                    return Err(Error::InvalidAlgorithmParameters);
                }
                let parameters = mgf.parameters().ok_or(Error::InvalidAlgorithmParameters)?;
                let mut inner = fields.encapsulated(parameters)?;
                let digest = decode_digest(&mut inner)?;
                inner.finish()?;
                non_default(digest, Digest::Sha1)?
            }
            None => Digest::Sha1,
        };
        let salt_length = match fields.read_optional_explicit(2)? {
            Some(mut field) => {
                let salt = field.read::<u64>()?;
                field.finish()?;
                non_default(salt, PSS_DEFAULT_SALT)?
            }
            None => PSS_DEFAULT_SALT,
        };
        if let Some(mut field) = fields.read_optional_explicit(3)? {
            field.read::<u64>()?;
            field.finish()?;
            return Err(Error::InvalidAlgorithmParameters);
        }
        fields.finish()?;
        Ok(Self {
            digest,
            mgf1_digest,
            salt_length,
        })
    }

    /// Writes the parameters SEQUENCE, leaving out each field at its
    /// default and giving each digest NULL parameters, as OpenSSL does.
    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            if self.digest != Digest::Sha1 {
                w.explicit(0, |w| encode_digest(w, self.digest));
            }
            if self.mgf1_digest != Digest::Sha1 {
                w.explicit(1, |w| {
                    w.sequence(|w| {
                        w.write(&ID_MGF1);
                        encode_digest(w, self.mgf1_digest);
                    });
                });
            }
            if self.salt_length != PSS_DEFAULT_SALT {
                w.explicit(2, |w| w.write(&self.salt_length));
            }
        });
    }
}

fn non_default<T: PartialEq>(value: T, default: T) -> Result<T, Error> {
    if value == default {
        Err(Error::ExplicitDefault)
    } else {
        Ok(value)
    }
}

/// Reads a digest AlgorithmIdentifier with absent or NULL parameters.
fn decode_digest(reader: &mut Reader<'_>) -> Result<Digest, Error> {
    let identifier = AlgorithmIdentifier::decode(reader).map_err(der_error)?;
    null_or_absent(identifier.parameters())?;
    DIGEST_OIDS
        .iter()
        .find(|(_, oid)| oid == identifier.oid())
        .map(|(digest, _)| *digest)
        .ok_or(Error::InvalidAlgorithmParameters)
}

fn encode_digest(writer: &mut Writer, digest: Digest) {
    if let Some((_, oid)) = DIGEST_OIDS.iter().find(|(known, _)| *known == digest) {
        writer.sequence(|w| {
            w.write(oid);
            w.write(&Null);
        });
    }
}

fn null_or_absent(parameters: Option<&[u8]>) -> Result<(), Error> {
    match parameters {
        None | Some([0x05, 0x00]) => Ok(()),
        Some(_) => Err(Error::InvalidAlgorithmParameters),
    }
}

/// The error of the key-file layer's AlgorithmIdentifier reader, which
/// only fails on DER.
pub(crate) fn der_error(err: oxi_ssl_pkcs::Error) -> Error {
    match err {
        oxi_ssl_pkcs::Error::Der(err) => Error::Der(err),
        other => Error::PublicKey(other),
    }
}

/// An AlgorithmIdentifier naming a signature algorithm, parsed against the
/// registry.
///
/// An identifier the registry does not know still parses, so a certificate
/// signed with it can be read and written back; only verification refuses
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// A registry algorithm whose parameters follow its rule: absent, or
    /// NULL for RSA PKCS#1 v1.5. The rsassaPss row is written with an empty
    /// parameters SEQUENCE, every field at its default, and reads back as
    /// [`SignatureAlgorithm::RsaPss`].
    Known(Algorithm),
    /// An RSA PKCS#1 v1.5 algorithm with SHA-1 or SHA-2 read with its NULL
    /// parameters left out, which RFC 4055 section 5 lets a reader accept;
    /// written back the same way.
    KnownWithoutNull(Algorithm),
    /// RSASSA-PSS with its parameters.
    RsaPss(RsaPssParameters),
    /// An identifier the registry does not know, with the DER of its
    /// parameters element when it has one.
    Unknown {
        /// The object identifier.
        oid: ObjectIdentifier,
        /// The parameters element, as read.
        parameters: Option<Vec<u8>>,
    },
}

const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.10");

impl SignatureAlgorithm {
    /// Reads an AlgorithmIdentifier.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the next element is not an AlgorithmIdentifier,
    /// and [`Error::InvalidAlgorithmParameters`] when a registry algorithm
    /// carries parameters its rule does not allow.
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let identifier = AlgorithmIdentifier::decode(reader).map_err(der_error)?;
        let parameters = identifier.parameters();
        let Some(algorithm) = Algorithm::from_oid(identifier.oid()) else {
            return Ok(Self::Unknown {
                oid: identifier.oid().clone(),
                parameters: parameters.map(<[u8]>::to_vec),
            });
        };
        match algorithm.parameters_rule() {
            ParametersRule::Absent if parameters.is_some() => {
                Err(Error::InvalidAlgorithmParameters)
            }
            ParametersRule::Absent => Ok(Self::Known(algorithm)),
            ParametersRule::Null => match parameters {
                None => Ok(Self::KnownWithoutNull(algorithm)),
                Some([0x05, 0x00]) => Ok(Self::Known(algorithm)),
                Some(_) => Err(Error::InvalidAlgorithmParameters),
            },
            ParametersRule::NullRequired => match parameters {
                Some([0x05, 0x00]) => Ok(Self::Known(algorithm)),
                _ => Err(Error::InvalidAlgorithmParameters),
            },
            ParametersRule::RsaPss => {
                let der = parameters.ok_or(Error::InvalidAlgorithmParameters)?;
                RsaPssParameters::decode(der, reader).map(Self::RsaPss)
            }
        }
    }

    /// Parses DER that holds one AlgorithmIdentifier and nothing after it.
    ///
    /// # Errors
    ///
    /// The errors of [`SignatureAlgorithm::decode`], and [`Error::Der`] when
    /// bytes follow it.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let algorithm = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(algorithm)
    }

    /// Reads the one AlgorithmIdentifier that `reader` holds.
    pub(crate) fn decode_whole(mut reader: Reader<'_>) -> Result<Self, Error> {
        let algorithm = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(algorithm)
    }

    /// [`SignatureAlgorithm::decode_whole`], but a registry algorithm whose
    /// parameters break its rule, such as Ed25519 with NULL parameters,
    /// reads as [`SignatureAlgorithm::Unknown`], so a CRL so written loads,
    /// as both oracles load it, and a signature under it never verifies.
    /// Both oracles fail such a CRL's signature (8) when the identifiers in
    /// and outside its TBSCertList differ, and when they match verify an
    /// Ed25519 signature whatever its parameters; oxi-ssl fails it then
    /// too, the stricter answer.
    pub(crate) fn decode_whole_lenient(reader: Reader<'_>) -> Result<Self, Error> {
        match Self::decode_whole(reader.clone()) {
            Err(Error::InvalidAlgorithmParameters) => {
                let mut reader = reader;
                let identifier = AlgorithmIdentifier::decode(&mut reader).map_err(der_error)?;
                reader.finish()?;
                Ok(Self::Unknown {
                    oid: identifier.oid().clone(),
                    parameters: identifier.parameters().map(<[u8]>::to_vec),
                })
            }
            result => result,
        }
    }

    /// Writes the AlgorithmIdentifier: parameters absent or NULL as the
    /// registry row says, the PSS parameters, or an unknown identifier's
    /// parameters as read.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| match self {
            Self::Known(algorithm) => {
                w.write(algorithm.oid());
                match algorithm.parameters_rule() {
                    ParametersRule::Null | ParametersRule::NullRequired => w.write(&Null),
                    ParametersRule::RsaPss => w.sequence(|_| {}),
                    ParametersRule::Absent => {}
                }
            }
            Self::KnownWithoutNull(algorithm) => w.write(algorithm.oid()),
            Self::RsaPss(parameters) => {
                w.write(&RSASSA_PSS);
                parameters.encode(w);
            }
            Self::Unknown { oid, parameters } => {
                w.write(oid);
                if let Some(Ok(element)) = parameters
                    .as_deref()
                    .map(|der| Reader::new(der).read_element())
                {
                    w.element(element.tag(), element.contents());
                }
            }
        });
    }

    /// The DER encoding.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }

    /// The registry row, or `None` for an unknown identifier. RSASSA-PSS
    /// gives its own row.
    pub fn algorithm(&self) -> Option<Algorithm> {
        match self {
            Self::Known(algorithm) | Self::KnownWithoutNull(algorithm) => Some(*algorithm),
            Self::RsaPss(_) => Algorithm::from_oid(&RSASSA_PSS),
            Self::Unknown { .. } => None,
        }
    }

    /// The object identifier.
    pub fn oid(&self) -> &ObjectIdentifier {
        match self {
            Self::Known(algorithm) | Self::KnownWithoutNull(algorithm) => algorithm.oid(),
            Self::RsaPss(_) => &RSASSA_PSS,
            Self::Unknown { oid, .. } => oid,
        }
    }
}

impl From<Algorithm> for SignatureAlgorithm {
    fn from(algorithm: Algorithm) -> Self {
        Self::Known(algorithm)
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;

    use oxi_ssl_hash::Algorithm as Digest;
    use oxi_ssl_pkcs::KeyAlgorithm;

    use super::{Algorithm, ParametersRule, RsaPssParameters, SignatureAlgorithm, SignatureLayout};
    use crate::Error;

    #[test]
    fn registry_names_and_identifiers_are_unique() {
        let names: BTreeSet<_> = Algorithm::all().map(Algorithm::name).collect();
        let oids: BTreeSet<_> = Algorithm::all().map(|a| a.oid().to_string()).collect();
        assert_eq!((names.len(), oids.len()), (38, 38));
    }

    /// RFC 9881, RFC 9909, and RFC 8410 sign under the key's own
    /// identifier.
    #[test]
    fn signing_identifiers_equal_key_identifiers_for_ml_dsa_slh_dsa_and_eddsa() {
        let raw: alloc::vec::Vec<_> = Algorithm::all()
            .filter(|a| a.layout() == SignatureLayout::Raw)
            .collect();
        assert_eq!(raw.len(), 17);
        for algorithm in raw {
            let key = algorithm.key().expect("a key");
            assert_eq!(key.oid(), *algorithm.oid(), "{algorithm}");
            assert_eq!(Algorithm::for_key(key, None), Some(algorithm));
        }
    }

    #[test]
    fn every_ml_dsa_and_slh_dsa_key_has_a_row() {
        let sets = KeyAlgorithm::all()
            .filter(|key| matches!(key, KeyAlgorithm::MlDsa(_) | KeyAlgorithm::SlhDsa(_)))
            .filter(|key| Algorithm::for_key(*key, None).is_some())
            .count();
        assert_eq!(sets, 15);
    }

    #[test]
    fn null_parameters_on_an_absent_rule_are_refused() {
        let ml_dsa_65_null = [
            0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x05,
            0x00,
        ];
        assert_eq!(
            SignatureAlgorithm::from_der(&ml_dsa_65_null),
            Err(Error::InvalidAlgorithmParameters)
        );
    }

    #[test]
    fn rsa_reads_null_and_absent_and_writes_each_back() {
        let sha256_rsa = Algorithm::for_key_rsa_for_tests(Digest::Sha256);
        let with_null = SignatureAlgorithm::Known(sha256_rsa).to_der();
        assert_eq!(with_null.len(), 15);
        let absent = [&[0x30, 0x0b][..], &with_null[2..13]].concat();
        let read = SignatureAlgorithm::from_der(&with_null);
        assert_eq!(read, Ok(SignatureAlgorithm::Known(sha256_rsa)));
        let read_absent = SignatureAlgorithm::from_der(&absent).expect("absent");
        assert_eq!(
            read_absent,
            SignatureAlgorithm::KnownWithoutNull(sha256_rsa)
        );
        assert_eq!(read_absent.to_der(), absent);
        assert_eq!(read_absent.algorithm(), Some(sha256_rsa));
        assert_eq!(sha256_rsa.parameters_rule(), ParametersRule::Null);
    }

    /// RFC 9688 section 3.1: the RSA SHA-3 identifiers carry NULL, never
    /// absent parameters.
    #[test]
    fn rsa_sha3_needs_null() {
        let rsa_sha3 = Algorithm::all()
            .find(|a| a.name() == "RSA-SHA3-256")
            .expect("row");
        let with_null = SignatureAlgorithm::Known(rsa_sha3).to_der();
        assert_eq!(
            SignatureAlgorithm::from_der(&with_null),
            Ok(SignatureAlgorithm::Known(rsa_sha3))
        );
        let oid_len = usize::from(with_null[3]);
        let absent = [
            &[0x30, u8::try_from(oid_len + 2).expect("short")][..],
            &with_null[2..4 + oid_len],
        ]
        .concat();
        assert_eq!(
            SignatureAlgorithm::from_der(&absent),
            Err(Error::InvalidAlgorithmParameters)
        );
    }

    #[test]
    fn rsa_parameters_other_than_null_are_refused_even_an_octet_string() {
        // sha256WithRSAEncryption with an empty OCTET STRING as parameters.
        let der = crate::tests::hex("300d06092a864886f70d01010b0400");
        assert_eq!(
            SignatureAlgorithm::from_der(&der),
            Err(Error::InvalidAlgorithmParameters)
        );
    }

    /// RFC 4055 section 3.1: trailerField is 1, its DEFAULT, so it is never
    /// written; written out, as 1 or anything else, it is refused.
    #[test]
    fn a_pss_trailer_field_written_out_is_refused() {
        for trailer in [1u8, 2] {
            let der = crate::tests::hex(&alloc::format!(
                "301206092a864886f70d01010a3005a3030201{trailer:02x}"
            ));
            assert_eq!(
                SignatureAlgorithm::from_der(&der),
                Err(Error::InvalidAlgorithmParameters)
            );
        }
    }

    /// The rsassaPss row on its own writes an empty parameters SEQUENCE,
    /// every field at its default, which reads back as those defaults.
    #[test]
    fn the_rsassa_pss_row_writes_what_it_reads() {
        let row = Algorithm::all()
            .find(|a| a.layout() == SignatureLayout::RsaPss)
            .expect("row");
        let der = SignatureAlgorithm::Known(row).to_der();
        assert_eq!(
            SignatureAlgorithm::from_der(&der),
            Ok(SignatureAlgorithm::RsaPss(RsaPssParameters {
                digest: Digest::Sha1,
                mgf1_digest: Digest::Sha1,
                salt_length: 20,
            }))
        );
    }

    /// The parameters `openssl req -sigopt rsa_padding_mode:pss
    /// -sigopt rsa_pss_saltlen:32` writes with SHA-256 (4.1.1).
    #[test]
    fn pss_parameters_match_the_oracle_encoding() {
        let oracle = crate::tests::hex(
            "304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a86\
             4886f70d010108300d06096086480165030402010500a203020120",
        );
        let parsed = SignatureAlgorithm::from_der(&oracle);
        let expected = SignatureAlgorithm::RsaPss(RsaPssParameters {
            digest: Digest::Sha256,
            mgf1_digest: Digest::Sha256,
            salt_length: 32,
        });
        assert_eq!(parsed, Ok(expected.clone()));
        assert_eq!(expected.to_der(), oracle);
    }

    #[test]
    fn pss_defaults_written_out_are_refused() {
        let salt_20 = crate::tests::hex("301206092a864886f70d01010a3005a203020114");
        assert_eq!(
            SignatureAlgorithm::from_der(&salt_20),
            Err(Error::ExplicitDefault)
        );
    }

    #[test]
    fn unknown_identifier_parses_and_writes_back() {
        let der = crate::tests::hex("300d06092a864886f70d0101040500");
        let parsed = SignatureAlgorithm::from_der(&der).expect("parses");
        assert!(matches!(parsed, SignatureAlgorithm::Unknown { .. }));
        assert_eq!(parsed.to_der(), der);
    }

    /// Every registry row, written out from the standards rather than from
    /// the table: RFC 9881 (ML-DSA), RFC 9909 (SLH-DSA), RFC 8410 (EdDSA),
    /// RFC 5758 and NIST CSOR (ECDSA), RFC 4055 and RFC 9688 (RSA).
    #[test]
    fn every_registry_row_is_pinned() {
        use ParametersRule::{Absent, Null, NullRequired, RsaPss};
        use SignatureLayout::{EcdsaDer, Raw, RsaPkcs1v15};
        let nist = |arc: u32| alloc::format!("2.16.840.1.101.3.4.3.{arc}");
        let pkcs1 = |arc: u32| alloc::format!("1.2.840.113549.1.1.{arc}");
        let mut expected: alloc::vec::Vec<(
            &str,
            alloc::string::String,
            ParametersRule,
            Option<Digest>,
            SignatureLayout,
        )> = alloc::vec![
            ("ML-DSA-44", nist(17), Absent, None, Raw),
            ("ML-DSA-65", nist(18), Absent, None, Raw),
            ("ML-DSA-87", nist(19), Absent, None, Raw),
        ];
        let slh = [
            "SHA2-128s",
            "SHA2-128f",
            "SHA2-192s",
            "SHA2-192f",
            "SHA2-256s",
            "SHA2-256f",
            "SHAKE-128s",
            "SHAKE-128f",
            "SHAKE-192s",
            "SHAKE-192f",
            "SHAKE-256s",
            "SHAKE-256f",
        ];
        let slh_names: alloc::vec::Vec<alloc::string::String> = slh
            .iter()
            .map(|set| alloc::format!("SLH-DSA-{set}"))
            .collect();
        for (arc, name) in (20..).zip(&slh_names) {
            expected.push((name, nist(arc), Absent, None, Raw));
        }
        expected.extend([
            ("ED25519", "1.3.101.112".into(), Absent, None, Raw),
            ("ED448", "1.3.101.113".into(), Absent, None, Raw),
            (
                "ecdsa-with-SHA1",
                "1.2.840.10045.4.1".into(),
                Absent,
                Some(Digest::Sha1),
                EcdsaDer,
            ),
            (
                "ecdsa-with-SHA224",
                "1.2.840.10045.4.3.1".into(),
                Absent,
                Some(Digest::Sha224),
                EcdsaDer,
            ),
            (
                "ecdsa-with-SHA256",
                "1.2.840.10045.4.3.2".into(),
                Absent,
                Some(Digest::Sha256),
                EcdsaDer,
            ),
            (
                "ecdsa-with-SHA384",
                "1.2.840.10045.4.3.3".into(),
                Absent,
                Some(Digest::Sha384),
                EcdsaDer,
            ),
            (
                "ecdsa-with-SHA512",
                "1.2.840.10045.4.3.4".into(),
                Absent,
                Some(Digest::Sha512),
                EcdsaDer,
            ),
            (
                "ecdsa_with_SHA3-224",
                nist(9),
                Absent,
                Some(Digest::Sha3_224),
                EcdsaDer,
            ),
            (
                "ecdsa_with_SHA3-256",
                nist(10),
                Absent,
                Some(Digest::Sha3_256),
                EcdsaDer,
            ),
            (
                "ecdsa_with_SHA3-384",
                nist(11),
                Absent,
                Some(Digest::Sha3_384),
                EcdsaDer,
            ),
            (
                "ecdsa_with_SHA3-512",
                nist(12),
                Absent,
                Some(Digest::Sha3_512),
                EcdsaDer,
            ),
            (
                "sha1WithRSAEncryption",
                pkcs1(5),
                Null,
                Some(Digest::Sha1),
                RsaPkcs1v15,
            ),
            (
                "sha224WithRSAEncryption",
                pkcs1(14),
                Null,
                Some(Digest::Sha224),
                RsaPkcs1v15,
            ),
            (
                "sha256WithRSAEncryption",
                pkcs1(11),
                Null,
                Some(Digest::Sha256),
                RsaPkcs1v15,
            ),
            (
                "sha384WithRSAEncryption",
                pkcs1(12),
                Null,
                Some(Digest::Sha384),
                RsaPkcs1v15,
            ),
            (
                "sha512WithRSAEncryption",
                pkcs1(13),
                Null,
                Some(Digest::Sha512),
                RsaPkcs1v15,
            ),
            (
                "sha512-224WithRSAEncryption",
                pkcs1(15),
                Null,
                Some(Digest::Sha512_224),
                RsaPkcs1v15,
            ),
            (
                "sha512-256WithRSAEncryption",
                pkcs1(16),
                Null,
                Some(Digest::Sha512_256),
                RsaPkcs1v15,
            ),
            (
                "RSA-SHA3-224",
                nist(13),
                NullRequired,
                Some(Digest::Sha3_224),
                RsaPkcs1v15,
            ),
            (
                "RSA-SHA3-256",
                nist(14),
                NullRequired,
                Some(Digest::Sha3_256),
                RsaPkcs1v15,
            ),
            (
                "RSA-SHA3-384",
                nist(15),
                NullRequired,
                Some(Digest::Sha3_384),
                RsaPkcs1v15,
            ),
            (
                "RSA-SHA3-512",
                nist(16),
                NullRequired,
                Some(Digest::Sha3_512),
                RsaPkcs1v15,
            ),
            (
                "rsassaPss",
                pkcs1(10),
                RsaPss,
                None,
                SignatureLayout::RsaPss,
            ),
        ]);
        let rows: alloc::vec::Vec<_> = Algorithm::all()
            .map(|a| {
                (
                    a.name(),
                    a.oid().to_string(),
                    a.parameters_rule(),
                    a.digest(),
                    a.layout(),
                )
            })
            .collect();
        assert_eq!(rows, expected);
        for algorithm in Algorithm::all() {
            let key = algorithm.key().expect("every row names a key");
            let family = match algorithm.layout() {
                SignatureLayout::Raw => key.oid() == *algorithm.oid(),
                EcdsaDer => key == KeyAlgorithm::Ec,
                RsaPkcs1v15 | SignatureLayout::RsaPss => key == KeyAlgorithm::Rsa,
            };
            assert!(family, "{algorithm}");
        }
    }

    /// The digest identifiers RSASSA-PSS parameters carry (RFC 4055 section
    /// 2.1 and NIST CSOR), each written into the parameters and read back.
    #[test]
    fn every_pss_digest_identifier_is_pinned() {
        let digests = [
            (Digest::Sha224, "2.16.840.1.101.3.4.2.4"),
            (Digest::Sha256, "2.16.840.1.101.3.4.2.1"),
            (Digest::Sha384, "2.16.840.1.101.3.4.2.2"),
            (Digest::Sha512, "2.16.840.1.101.3.4.2.3"),
            (Digest::Sha512_224, "2.16.840.1.101.3.4.2.5"),
            (Digest::Sha512_256, "2.16.840.1.101.3.4.2.6"),
            (Digest::Sha3_224, "2.16.840.1.101.3.4.2.7"),
            (Digest::Sha3_256, "2.16.840.1.101.3.4.2.8"),
            (Digest::Sha3_384, "2.16.840.1.101.3.4.2.9"),
            (Digest::Sha3_512, "2.16.840.1.101.3.4.2.10"),
        ];
        for (digest, dotted) in digests {
            let parameters = RsaPssParameters {
                digest,
                mgf1_digest: digest,
                salt_length: 32,
            };
            let der = SignatureAlgorithm::RsaPss(parameters).to_der();
            let oid: oxi_ssl_asn1::ObjectIdentifier = dotted.parse().expect("oid");
            let mut writer = oxi_ssl_asn1::Writer::new();
            writer.write(&oid);
            let oid_der = writer.into_vec();
            let found = der
                .windows(oid_der.len())
                .filter(|w| *w == oid_der.as_slice())
                .count();
            assert_eq!(found, 2, "{dotted}: once for the message, once for MGF1");
            assert_eq!(
                SignatureAlgorithm::from_der(&der),
                Ok(SignatureAlgorithm::RsaPss(parameters)),
                "{dotted}"
            );
        }
    }

    #[test]
    fn rsa_parameters_other_than_null_are_refused() {
        // sha256WithRSAEncryption with INTEGER 0 as its parameters.
        let der = crate::tests::hex("300e06092a864886f70d01010b020100");
        assert_eq!(
            SignatureAlgorithm::from_der(&der),
            Err(Error::InvalidAlgorithmParameters)
        );
    }

    #[test]
    fn an_unknown_pss_digest_is_refused() {
        let mut writer = oxi_ssl_asn1::Writer::new();
        writer.sequence(|w| {
            w.write(&oxi_ssl_asn1::ObjectIdentifier::from_dotted(
                "1.2.840.113549.1.1.10",
            ));
            w.sequence(|w| {
                w.explicit(0, |w| {
                    w.sequence(|w| {
                        w.write(&oxi_ssl_asn1::ObjectIdentifier::from_dotted("1.2.3.4"));
                        w.write(&oxi_ssl_asn1::Null);
                    });
                });
            });
        });
        assert_eq!(
            SignatureAlgorithm::from_der(&writer.into_vec()),
            Err(Error::InvalidAlgorithmParameters)
        );
    }

    impl Algorithm {
        fn for_key_rsa_for_tests(digest: Digest) -> Self {
            Self::all()
                .find(|a| a.layout() == SignatureLayout::RsaPkcs1v15 && a.digest() == Some(digest))
                .expect("row")
        }
    }
}
