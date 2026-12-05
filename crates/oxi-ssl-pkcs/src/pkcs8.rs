//! PrivateKeyInfo (RFC 5208) and OneAsymmetricKey (RFC 5958).

use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_asn1::{BitString, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use zeroize::Zeroizing;

use crate::{AlgorithmIdentifier, Error};

/// A PrivateKeyInfo, which RFC 5958 calls OneAsymmetricKey, borrowed from the
/// input:
///
/// ```text
/// OneAsymmetricKey ::= SEQUENCE {
///   version                   Version,
///   privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
///   privateKey                PrivateKey,
///   attributes            [0] Attributes OPTIONAL,
///   ...,
///   [[2: publicKey        [1] PublicKey OPTIONAL ]],
///   ...
/// }
/// ```
///
/// Decoding reads version 0 (v1) and version 1 (v2), and refuses a public
/// key under v1, as OpenSSL does. Encoding writes v2 only when a public key
/// is present, so a v2 input without one comes back as v1, the form OpenSSL
/// writes. `Debug` leaves out the private key.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateKeyInfo<'a> {
    /// The key's algorithm and its parameters.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// The contents of the privateKey OCTET STRING, whose format the
    /// algorithm defines.
    pub private_key: &'a [u8],
    /// The contents of the `[0]` attributes, a SET OF Attribute, kept as
    /// read. Decoding checks that each is `SEQUENCE { type OBJECT
    /// IDENTIFIER, values SET }`.
    pub attributes: Option<&'a [u8]>,
    /// The `[1]` public key of a v2 structure.
    pub public_key: Option<BitString<'a>>,
}

const ATTRIBUTES: Tag = Tag::context_constructed(0);

impl<'a> PrivateKeyInfo<'a> {
    /// Parses DER that holds one PrivateKeyInfo and nothing after it.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not that structure, attributes included,
    /// and [`Error::UnsupportedVersion`] for a version other than v1 and v2
    /// or a v1 structure with a public key.
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let info = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(info)
    }

    /// Reads a PrivateKeyInfo.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKeyInfo::from_der`], less the check for
    /// trailing input.
    pub fn decode(reader: &mut Reader<'a>) -> Result<Self, Error> {
        Self::decode_fields(reader).map(|(info, _)| info)
    }

    /// Reads a PrivateKeyInfo, and returns with it a reader at the depth of
    /// its fields, whose nesting the private key inside continues.
    pub(crate) fn decode_fields(reader: &mut Reader<'a>) -> Result<(Self, Reader<'a>), Error> {
        let mut fields = reader.read_sequence()?;
        let version: u64 = fields.read()?;
        let algorithm = AlgorithmIdentifier::decode(&mut fields)?;
        let private_key = fields.read::<OctetString>()?.as_bytes();
        let attributes = if fields.peek_tag()? == Some(ATTRIBUTES) {
            let attributes = fields.read_element()?.contents();
            check_attributes(attributes)?;
            Some(attributes)
        } else {
            None
        };
        let public_key = fields.read_optional_implicit::<BitString>(1)?;
        let depth = fields.clone();
        fields.finish()?;
        match (version, &public_key) {
            (0, None) | (1, _) => Ok((
                Self {
                    algorithm,
                    private_key,
                    attributes,
                    public_key,
                },
                depth,
            )),
            _ => Err(Error::UnsupportedVersion),
        }
    }

    /// Writes the PrivateKeyInfo.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&u64::from(self.public_key.is_some()));
            self.algorithm.encode(w);
            w.write(&OctetString::new(self.private_key));
            if let Some(attributes) = self.attributes {
                w.element(ATTRIBUTES, attributes);
            }
            if let Some(public_key) = &self.public_key {
                w.write_implicit(1, public_key);
            }
        });
    }

    /// The DER encoding, zeroized on drop.
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        Zeroizing::new(writer.into_vec())
    }
}

/// Checks that `contents` is a SET OF Attribute (RFC 5958, section 2, with
/// `Attribute` from RFC 5912):
///
/// ```text
/// Attribute ::= SEQUENCE {
///   type    OBJECT IDENTIFIER,
///   values  SET OF AttributeValue
/// }
/// ```
///
/// Each value must be one whole element; what it holds is the attribute's
/// business. An empty set of values and attributes out of DER order are
/// read, as OpenSSL reads them.
fn check_attributes(contents: &[u8]) -> Result<(), Error> {
    let mut attributes = Reader::new(contents);
    while !attributes.is_empty() {
        let mut attribute = attributes.read_sequence()?;
        attribute.read::<ObjectIdentifier>()?;
        let mut values = attribute.read_set()?;
        attribute.finish()?;
        while !values.is_empty() {
            values.read_element()?;
        }
    }
    Ok(())
}

impl fmt::Debug for PrivateKeyInfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKeyInfo")
            .field("algorithm", &self.algorithm)
            .field(
                "private_key",
                &format_args!("[{} bytes]", self.private_key.len()),
            )
            .field("attributes", &self.attributes)
            .field("public_key", &self.public_key)
            .finish()
    }
}
