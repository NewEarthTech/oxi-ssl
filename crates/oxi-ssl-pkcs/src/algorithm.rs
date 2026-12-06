//! Algorithm identifiers and the registry of key algorithms.

use core::fmt;

use oxi_ssl_asn1::{ObjectIdentifier, Reader, Tag, Writer};
use oxi_ssl_pkey::{ml_dsa, ml_kem, slh_dsa};

use crate::Error;

/// An AlgorithmIdentifier (RFC 5280, section 4.1.1.2): an object identifier
/// and optional parameters, kept as the DER of one element and borrowed from
/// the input.
///
/// ```
/// use oxi_ssl_asn1::{ObjectIdentifier, Reader};
/// use oxi_ssl_pkcs::AlgorithmIdentifier;
///
/// // id-ecPublicKey with the named curve prime256v1
/// let der = [
///     0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
///     0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
/// ];
/// let algorithm = AlgorithmIdentifier::decode(&mut Reader::new(&der))?;
/// assert_eq!(*algorithm.oid(), ObjectIdentifier::from_dotted("1.2.840.10045.2.1"));
/// assert_eq!(algorithm.parameters(), Some(&der[11..]));
/// # Ok::<(), oxi_ssl_pkcs::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmIdentifier<'a> {
    oid: ObjectIdentifier,
    parameters: Option<&'a [u8]>,
}

impl<'a> AlgorithmIdentifier<'a> {
    /// An identifier with `oid` and, when given, the DER of one parameters
    /// element. Absent parameters and NULL parameters (`05 00`) differ.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `parameters` is not exactly one DER element.
    pub fn new(oid: ObjectIdentifier, parameters: Option<&'a [u8]>) -> Result<Self, Error> {
        if let Some(der) = parameters {
            let mut reader = Reader::new(der);
            reader.read_element()?;
            reader.finish()?;
        }
        Ok(Self { oid, parameters })
    }

    /// The algorithm's object identifier.
    pub fn oid(&self) -> &ObjectIdentifier {
        &self.oid
    }

    /// The DER of the parameters element, or `None` when the field is absent.
    pub fn parameters(&self) -> Option<&'a [u8]> {
        self.parameters
    }

    /// Reads `SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }`.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the next element is not that structure.
    pub fn decode(reader: &mut Reader<'a>) -> Result<Self, Error> {
        let element = reader.read_element()?;
        if element.tag() != Tag::SEQUENCE {
            return Err(oxi_ssl_asn1::Error::UnexpectedTag {
                expected: Tag::SEQUENCE,
                found: element.tag(),
            }
            .into());
        }
        let contents = element.contents();
        let oid: ObjectIdentifier = Reader::new(contents).read()?;
        // An identifier holds at most 127 contents octets, so DER gives its
        // element one tag octet and one length octet.
        let parameters = contents
            .get(2 + oid.as_bytes().len()..)
            .filter(|rest| !rest.is_empty());
        Self::new(oid, parameters)
    }

    /// Writes the identifier.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.oid);
            if let Some(Ok(element)) = self.parameters.map(|der| Reader::new(der).read_element()) {
                w.element(element.tag(), element.contents());
            }
        });
    }
}

/// A key algorithm oxi-ssl reads and writes, under the names and object
/// identifier that `openssl list -public-key-algorithms` prints for it.
///
/// The variant is the algorithm family. The post-quantum families carry the
/// parameter set, whose name comes from its own module.
///
/// ```
/// use oxi_ssl_pkcs::KeyAlgorithm;
/// use oxi_ssl_pkey::ml_kem::ParameterSet;
///
/// assert_eq!(KeyAlgorithm::from_name("ed25519"), Some(KeyAlgorithm::Ed25519));
/// assert_eq!(KeyAlgorithm::Ed25519.name(), "ED25519");
/// assert_eq!(KeyAlgorithm::Ec.oid().to_string(), "1.2.840.10045.2.1");
/// let ml_kem = KeyAlgorithm::from_name("MLKEM768");
/// assert_eq!(ml_kem, Some(KeyAlgorithm::MlKem(ParameterSet::MlKem768)));
/// assert_eq!(ml_kem.map(KeyAlgorithm::name), Some("ML-KEM-768"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// X25519 key agreement (RFC 7748, RFC 8410).
    X25519,
    /// X448 key agreement (RFC 7748, RFC 8410).
    X448,
    /// Ed25519 signatures (RFC 8032, RFC 8410).
    Ed25519,
    /// Ed448 signatures (RFC 8032, RFC 8410).
    Ed448,
    /// Elliptic-curve keys on a named curve (RFC 5480, RFC 5915).
    Ec,
    /// ML-KEM key encapsulation (FIPS 203, RFC 9935).
    MlKem(ml_kem::ParameterSet),
    /// ML-DSA signatures (FIPS 204, RFC 9881).
    MlDsa(ml_dsa::ParameterSet),
    /// SLH-DSA signatures (FIPS 205, RFC 9909).
    SlhDsa(slh_dsa::ParameterSet),
    /// RSA keys under `rsaEncryption` (RFC 8017, RFC 3279).
    Rsa,
    /// RSA keys restricted to RSASSA-PSS signatures, `id-RSASSA-PSS`
    /// (RFC 4055, section 3.1).
    RsaPss,
    /// Finite-field Diffie-Hellman keys under `dhKeyAgreement`, with PKCS #3
    /// parameters.
    Dh,
    /// Finite-field Diffie-Hellman keys under `dhpublicnumber`, with X9.42
    /// parameters (RFC 3279, section 2.3.3).
    Dhx,
}

/// The algorithms with no parameter set, in registry order.
const CLASSICAL: [KeyAlgorithm; 5] = [
    KeyAlgorithm::X25519,
    KeyAlgorithm::X448,
    KeyAlgorithm::Ed25519,
    KeyAlgorithm::Ed448,
    KeyAlgorithm::Ec,
];

/// RSA and RSA-PSS.
const RSA_FAMILY: [KeyAlgorithm; 2] = [KeyAlgorithm::Rsa, KeyAlgorithm::RsaPss];

/// DH and DHX.
const DH_FAMILY: [KeyAlgorithm; 2] = [KeyAlgorithm::Dh, KeyAlgorithm::Dhx];

/// The object identifier of each ML-KEM set, in the order of
/// [`ml_kem::ParameterSet::ALL`] (RFC 9935, section 3). The array length
/// ties the table to that list, so a new set fails the build here.
const ML_KEM_OIDS: [ObjectIdentifier; ml_kem::ParameterSet::ALL.len()] = [
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.1"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.2"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.3"),
];

/// The object identifier of each ML-DSA set, in the order of
/// [`ml_dsa::ParameterSet::ALL`] (RFC 9881, section 2).
const ML_DSA_OIDS: [ObjectIdentifier; ml_dsa::ParameterSet::ALL.len()] = [
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.17"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.18"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.19"),
];

/// The object identifier of each SLH-DSA set, in the order of
/// [`slh_dsa::ParameterSet::ALL`] (RFC 9909, section 3).
const SLH_DSA_OIDS: [ObjectIdentifier; slh_dsa::ParameterSet::ALL.len()] = [
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.20"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.21"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.22"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.23"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.24"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.25"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.26"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.27"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.28"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.29"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.30"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3.31"),
];

/// The NIST arcs the post-quantum identifiers sit under: KEMs and
/// signature algorithms.
const NIST_KEM_ARC: ObjectIdentifier = ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4");
const NIST_SIGNATURE_ARC: ObjectIdentifier = ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.3");

/// The identifier of `set` in a table that follows its module's `ALL`.
///
/// Every set is in its module's `ALL`, so the search finds it. If a module
/// ever broke that, the set would get the bare family arc, an identifier no
/// reader takes for a key algorithm, rather than another set's.
fn set_oid<S: Copy + PartialEq>(
    sets: &[S],
    oids: &[ObjectIdentifier],
    arc: ObjectIdentifier,
    set: S,
) -> ObjectIdentifier {
    sets.iter()
        .zip(oids)
        .find(|(known, _)| **known == set)
        .map_or(arc, |(_, oid)| oid.clone())
}

/// One row of the registry.
struct Row {
    name: &'static str,
    aliases: &'static [&'static str],
    oid: ObjectIdentifier,
}

impl KeyAlgorithm {
    /// Every key algorithm but DH and DHX: the five with no parameter set,
    /// every set of ML-KEM, ML-DSA, and SLH-DSA in the order their modules
    /// list them, then RSA and RSA-PSS.
    ///
    /// DH and DHX keys and parameters are read and written, and
    /// [`KeyAlgorithm::from_oid`] and [`KeyAlgorithm::from_name`] find them,
    /// but this list leaves them out until the command-line tool, whose
    /// tests require a row for every algorithm listed here, has theirs.
    pub fn all() -> impl Iterator<Item = Self> + Clone {
        CLASSICAL
            .into_iter()
            .chain(ml_kem::ParameterSet::ALL.iter().copied().map(Self::MlKem))
            .chain(ml_dsa::ParameterSet::ALL.iter().copied().map(Self::MlDsa))
            .chain(slh_dsa::ParameterSet::ALL.iter().copied().map(Self::SlhDsa))
            .chain(RSA_FAMILY)
    }

    /// The registry: the name, aliases, and object identifier of each
    /// algorithm, as `openssl list -public-key-algorithms` prints them. A
    /// post-quantum set's name is its module's, and its aliases are left to
    /// its module's `from_name`.
    fn row(self) -> Row {
        let (name, aliases, oid): (_, &[&str], _) = match self {
            Self::X25519 => (
                "X25519",
                &[],
                const { ObjectIdentifier::from_dotted("1.3.101.110") },
            ),
            Self::X448 => (
                "X448",
                &[],
                const { ObjectIdentifier::from_dotted("1.3.101.111") },
            ),
            Self::Ed25519 => (
                "ED25519",
                &[],
                const { ObjectIdentifier::from_dotted("1.3.101.112") },
            ),
            Self::Ed448 => (
                "ED448",
                &[],
                const { ObjectIdentifier::from_dotted("1.3.101.113") },
            ),
            Self::Ec => (
                "EC",
                &["id-ecPublicKey"],
                const { ObjectIdentifier::from_dotted("1.2.840.10045.2.1") },
            ),
            Self::Rsa => (
                "RSA",
                &["rsaEncryption", "2.5.8.1.1"],
                const { ObjectIdentifier::from_dotted("1.2.840.113549.1.1.1") },
            ),
            Self::RsaPss => (
                "RSA-PSS",
                &["RSASSA-PSS", "rsassaPss"],
                const { ObjectIdentifier::from_dotted("1.2.840.113549.1.1.10") },
            ),
            Self::Dh => (
                "DH",
                &["dhKeyAgreement"],
                const { ObjectIdentifier::from_dotted("1.2.840.113549.1.3.1") },
            ),
            Self::Dhx => (
                "DHX",
                &["X9.42 DH", "dhpublicnumber"],
                const { ObjectIdentifier::from_dotted("1.2.840.10046.2.1") },
            ),
            Self::MlKem(set) => (
                set.name(),
                &[],
                set_oid(ml_kem::ParameterSet::ALL, &ML_KEM_OIDS, NIST_KEM_ARC, set),
            ),
            Self::MlDsa(set) => (
                set.name(),
                &[],
                set_oid(
                    ml_dsa::ParameterSet::ALL,
                    &ML_DSA_OIDS,
                    NIST_SIGNATURE_ARC,
                    set,
                ),
            ),
            Self::SlhDsa(set) => (
                set.name(),
                &[],
                set_oid(
                    &slh_dsa::ParameterSet::ALL,
                    &SLH_DSA_OIDS,
                    NIST_SIGNATURE_ARC,
                    set,
                ),
            ),
        };
        Row { name, aliases, oid }
    }

    /// OpenSSL's name for the algorithm, such as `ED25519` or `ML-KEM-768`.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// The object identifier in the algorithm identifier of its keys.
    pub fn oid(self) -> ObjectIdentifier {
        self.row().oid
    }

    /// Looks up an algorithm by any name `openssl genpkey -algorithm`
    /// accepts for it, in any letter case: its name, an alias such as
    /// `id-ecPublicKey`, `MLKEM768`, or `id-ml-dsa-65`, or its object
    /// identifier in dotted form. The post-quantum names come from each
    /// parameter set's own `from_name`.
    pub fn from_name(name: &str) -> Option<Self> {
        if let Some(set) = ml_kem::ParameterSet::from_name(name) {
            return Some(Self::MlKem(set));
        }
        if let Some(set) = ml_dsa::ParameterSet::from_name(name) {
            return Some(Self::MlDsa(set));
        }
        if let Some(set) = slh_dsa::ParameterSet::from_name(name) {
            return Some(Self::SlhDsa(set));
        }
        let oid = name.parse::<ObjectIdentifier>().ok();
        CLASSICAL
            .into_iter()
            .chain(RSA_FAMILY)
            .chain(DH_FAMILY)
            .find(|algorithm| {
                let row = algorithm.row();
                oid == Some(row.oid)
                    || core::iter::once(row.name)
                        .chain(row.aliases.iter().copied())
                        .any(|known| known.eq_ignore_ascii_case(name))
            })
    }

    /// Looks up an algorithm by the object identifier of its keys.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::registered().find(|algorithm| algorithm.oid() == *oid)
    }

    /// Every registry row: [`KeyAlgorithm::all`], then DH and DHX.
    fn registered() -> impl Iterator<Item = Self> {
        Self::all().chain(DH_FAMILY)
    }
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;

    use oxi_ssl_pkey::{ml_dsa, ml_kem, slh_dsa};

    use super::KeyAlgorithm;

    #[test]
    fn names_and_identifiers_are_unique() {
        let names: BTreeSet<_> = KeyAlgorithm::registered()
            .map(|a| a.name().to_ascii_lowercase())
            .collect();
        let oids: BTreeSet<_> = KeyAlgorithm::registered()
            .map(|a| a.oid().to_string())
            .collect();
        assert_eq!(
            (
                KeyAlgorithm::all().count(),
                KeyAlgorithm::registered().count(),
                names.len(),
                oids.len()
            ),
            (25, 27, 27, 27)
        );
    }

    #[test]
    fn every_algorithm_is_found_by_its_name_and_identifier() {
        for algorithm in KeyAlgorithm::registered() {
            assert_eq!(KeyAlgorithm::from_name(algorithm.name()), Some(algorithm));
            assert_eq!(KeyAlgorithm::from_oid(&algorithm.oid()), Some(algorithm));
            let dotted = algorithm.oid().to_string();
            assert_eq!(KeyAlgorithm::from_name(&dotted), Some(algorithm));
        }
    }

    /// The identifiers here agree with each module's own table, which its
    /// `from_name` reads.
    #[test]
    fn post_quantum_identifiers_match_their_modules() {
        let mut checked = 0;
        for algorithm in KeyAlgorithm::all() {
            let dotted = algorithm.oid().to_string();
            let matches = match algorithm {
                KeyAlgorithm::MlKem(set) => ml_kem::ParameterSet::from_name(&dotted) == Some(set),
                KeyAlgorithm::MlDsa(set) => ml_dsa::ParameterSet::from_name(&dotted) == Some(set),
                KeyAlgorithm::SlhDsa(set) => slh_dsa::ParameterSet::from_name(&dotted) == Some(set),
                _ => continue,
            };
            assert!(matches, "{algorithm} has {dotted}");
            checked += 1;
        }
        assert_eq!(checked, 18);
    }

    #[test]
    fn aliases_resolve_as_the_oracle_resolves_them() {
        let cases = [
            ("id-ecPublicKey", KeyAlgorithm::Ec),
            ("ed448", KeyAlgorithm::Ed448),
            ("1.3.101.110", KeyAlgorithm::X25519),
            (
                "mlkem512",
                KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem512),
            ),
            (
                "id-alg-ml-kem-1024",
                KeyAlgorithm::MlKem(ml_kem::ParameterSet::MlKem1024),
            ),
            (
                "id-ml-dsa-65",
                KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa65),
            ),
            (
                "MLDSA87",
                KeyAlgorithm::MlDsa(ml_dsa::ParameterSet::MlDsa87),
            ),
            (
                "id-slh-dsa-shake-256f",
                KeyAlgorithm::SlhDsa(slh_dsa::ParameterSet::Shake256f),
            ),
            ("rsaEncryption", KeyAlgorithm::Rsa),
            ("2.5.8.1.1", KeyAlgorithm::Rsa),
            ("1.2.840.113549.1.1.1", KeyAlgorithm::Rsa),
            ("rsassa-pss", KeyAlgorithm::RsaPss),
            ("rsassaPss", KeyAlgorithm::RsaPss),
            ("dhKeyAgreement", KeyAlgorithm::Dh),
            ("1.2.840.113549.1.3.1", KeyAlgorithm::Dh),
            ("x9.42 dh", KeyAlgorithm::Dhx),
            ("dhpublicnumber", KeyAlgorithm::Dhx),
            ("1.2.840.10046.2.1", KeyAlgorithm::Dhx),
        ];
        for (name, algorithm) in cases {
            assert_eq!(KeyAlgorithm::from_name(name), Some(algorithm), "{name}");
        }
        assert_eq!(KeyAlgorithm::from_name("bogus"), None);
        assert_eq!(KeyAlgorithm::from_name("1.2.3"), None);
    }
}
