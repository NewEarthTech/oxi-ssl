//! GeneralName (RFC 5280 section 4.2.1.6), the name form that alternative
//! names, name constraints, key identifiers, and access descriptions share.

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{Class, Ia5String, ObjectIdentifier, OctetString, Reader, Tag, Writer};

use crate::{Any, Error, Name};

/// One GeneralName.
///
/// ```text
/// GeneralName ::= CHOICE {
///      otherName                 [0] IMPLICIT OtherName,
///      rfc822Name                [1] IMPLICIT IA5String,
///      dNSName                   [2] IMPLICIT IA5String,
///      x400Address               [3] IMPLICIT ORAddress,
///      directoryName             [4] EXPLICIT Name,
///      ediPartyName              [5] IMPLICIT EDIPartyName,
///      uniformResourceIdentifier [6] IMPLICIT IA5String,
///      iPAddress                 [7] IMPLICIT OCTET STRING,
///      registeredID              [8] IMPLICIT OBJECT IDENTIFIER }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeneralName {
    /// `OtherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0]
    /// EXPLICIT ANY }`.
    OtherName {
        /// The type of the value.
        type_id: ObjectIdentifier,
        /// The value element.
        value: Any,
    },
    /// An email address.
    Rfc822Name(String),
    /// A DNS name.
    DnsName(String),
    /// An X.400 address, as its SEQUENCE contents octets.
    X400Address(Vec<u8>),
    /// A distinguished name.
    DirectoryName(Name),
    /// An EDI party name, as its SEQUENCE contents octets.
    EdiPartyName(Vec<u8>),
    /// A URI.
    Uri(String),
    /// An IP address: 4 or 16 octets, or with a mask of the same length in
    /// a name constraint.
    IpAddress(Vec<u8>),
    /// A registered object identifier.
    RegisteredId(ObjectIdentifier),
}

impl GeneralName {
    /// Reads one GeneralName.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the next element is not a GeneralName.
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let tag = reader.peek_tag()?.ok_or(oxi_ssl_asn1::Error::Truncated)?;
        if tag.class() != Class::ContextSpecific {
            return Err(unexpected(tag));
        }
        let name = match (tag.number(), tag.is_constructed()) {
            (0, true) => {
                let mut fields = reader.read_constructed(tag)?;
                let type_id = fields.read()?;
                let mut explicit = fields.read_explicit(0)?;
                let value = Any::decode(&mut explicit)?;
                explicit.finish()?;
                fields.finish()?;
                Self::OtherName { type_id, value }
            }
            (1, false) => Self::Rfc822Name(ia5(reader, 1)?),
            (2, false) => Self::DnsName(ia5(reader, 2)?),
            (3, true) => Self::X400Address(reader.read_element()?.contents().to_vec()),
            (4, true) => {
                let mut explicit = reader.read_explicit(4)?;
                let name = Name::decode(&mut explicit)?;
                explicit.finish()?;
                Self::DirectoryName(name)
            }
            (5, true) => Self::EdiPartyName(reader.read_element()?.contents().to_vec()),
            (6, false) => Self::Uri(ia5(reader, 6)?),
            (7, false) => {
                Self::IpAddress(reader.read_implicit::<OctetString>(7)?.as_bytes().to_vec())
            }
            (8, false) => Self::RegisteredId(reader.read_implicit(8)?),
            _ => return Err(unexpected(tag)),
        };
        Ok(name)
    }

    /// Writes the GeneralName.
    pub fn encode(&self, writer: &mut Writer) {
        match self {
            Self::OtherName { type_id, value } => {
                writer.constructed(Tag::context_constructed(0), |w| {
                    w.write(type_id);
                    w.explicit(0, |w| value.encode(w));
                });
            }
            Self::Rfc822Name(text) => writer.element(Tag::context(1), text.as_bytes()),
            Self::DnsName(text) => writer.element(Tag::context(2), text.as_bytes()),
            Self::X400Address(contents) => {
                writer.element(Tag::context_constructed(3), contents);
            }
            Self::DirectoryName(name) => writer.explicit(4, |w| name.encode(w)),
            Self::EdiPartyName(contents) => {
                writer.element(Tag::context_constructed(5), contents);
            }
            Self::Uri(text) => writer.element(Tag::context(6), text.as_bytes()),
            Self::IpAddress(octets) => writer.element(Tag::context(7), octets),
            Self::RegisteredId(oid) => writer.write_implicit(8, oid),
        }
    }
}

fn ia5(reader: &mut Reader<'_>, number: u32) -> Result<String, Error> {
    Ok(reader.read_implicit::<Ia5String>(number)?.as_str().into())
}

fn unexpected(found: Tag) -> Error {
    Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
        expected: Tag::context(2),
        found,
    })
}

/// Reads `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName`, or its
/// contents under an IMPLICIT tag, from `reader` to its end.
pub(crate) fn decode_all(reader: &mut Reader<'_>) -> Result<Vec<GeneralName>, Error> {
    let mut names = Vec::new();
    while !reader.is_empty() {
        names.push(address(GeneralName::decode(reader)?)?);
    }
    if names.is_empty() {
        return Err(Error::InvalidValue);
    }
    Ok(names)
}

/// A name, refused when it is an iPAddress that is not four octets (IPv4) or
/// sixteen (IPv6), as RFC 5280 section 4.2.1.6 requires of a name.
pub(crate) fn address(name: GeneralName) -> Result<GeneralName, Error> {
    match &name {
        GeneralName::IpAddress(octets) if octets.len() != 4 && octets.len() != 16 => {
            Err(Error::InvalidValue)
        }
        _ => Ok(name),
    }
}

pub(crate) fn encode_all(writer: &mut Writer, names: &[GeneralName]) {
    for name in names {
        name.encode(writer);
    }
}
