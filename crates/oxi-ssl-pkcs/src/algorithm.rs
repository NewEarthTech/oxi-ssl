//! Algorithm identifiers and the registry of key algorithms.

use core::fmt;

use oxi_ssl_asn1::{ObjectIdentifier, Reader, Tag, Writer};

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
/// ```
/// use oxi_ssl_pkcs::KeyAlgorithm;
///
/// assert_eq!(KeyAlgorithm::from_name("ed25519"), Some(KeyAlgorithm::Ed25519));
/// assert_eq!(KeyAlgorithm::Ed25519.name(), "ED25519");
/// assert_eq!(KeyAlgorithm::Ec.oid().to_string(), "1.2.840.10045.2.1");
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
}

/// One row of the registry.
struct Row {
    name: &'static str,
    aliases: &'static [&'static str],
    oid: ObjectIdentifier,
}

impl KeyAlgorithm {
    /// Every key algorithm, in the order the registry lists them.
    pub const ALL: [Self; 5] = [
        Self::X25519,
        Self::X448,
        Self::Ed25519,
        Self::Ed448,
        Self::Ec,
    ];

    /// The registry: the names and object identifier of each algorithm, as
    /// `openssl list -public-key-algorithms` prints them.
    fn row(self) -> Row {
        let (name, aliases, oid): (_, &[&str], _) = match self {
            Self::X25519 => ("X25519", &[], "1.3.101.110"),
            Self::X448 => ("X448", &[], "1.3.101.111"),
            Self::Ed25519 => ("ED25519", &[], "1.3.101.112"),
            Self::Ed448 => ("ED448", &[], "1.3.101.113"),
            Self::Ec => ("EC", &["id-ecPublicKey"], "1.2.840.10045.2.1"),
        };
        Row {
            name,
            aliases,
            oid: ObjectIdentifier::from_dotted(oid),
        }
    }

    /// OpenSSL's name for the algorithm.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// The other names OpenSSL accepts for the algorithm.
    pub fn aliases(self) -> &'static [&'static str] {
        self.row().aliases
    }

    /// The object identifier in the algorithm identifier of its keys.
    pub fn oid(self) -> ObjectIdentifier {
        self.row().oid
    }

    /// Looks up an algorithm by its name or an alias, in any letter case, as
    /// `openssl genpkey -algorithm` does.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|algorithm| {
            let row = algorithm.row();
            core::iter::once(row.name)
                .chain(row.aliases.iter().copied())
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    /// Looks up an algorithm by the object identifier of its keys.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.row().oid == *oid)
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

    use super::KeyAlgorithm;

    #[test]
    fn names_and_identifiers_are_unique() {
        let names: BTreeSet<_> = KeyAlgorithm::ALL
            .iter()
            .flat_map(|a| core::iter::once(a.name()).chain(a.aliases().iter().copied()))
            .map(str::to_ascii_lowercase)
            .collect();
        let oids: BTreeSet<_> = KeyAlgorithm::ALL
            .iter()
            .map(|a| a.oid().to_string())
            .collect();
        assert_eq!((names.len(), oids.len()), (6, 5));
    }

    #[test]
    fn every_algorithm_is_found_by_its_name_and_identifier() {
        for algorithm in KeyAlgorithm::ALL {
            assert_eq!(KeyAlgorithm::from_name(algorithm.name()), Some(algorithm));
            assert_eq!(KeyAlgorithm::from_oid(&algorithm.oid()), Some(algorithm));
        }
    }
}
