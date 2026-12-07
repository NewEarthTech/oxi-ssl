//! Distinguished names (RFC 5280 section 4.1.2.4): an RDNSequence of typed
//! attribute values, and their printing under `-nameopt` ([`Name::print`]).

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{Ia5String, ObjectIdentifier, PrintableString, Reader, Tag, Writer};

use crate::{Any, Error};

mod objects;
mod print;

pub use print::{
    FieldName, NameContext, NameFlags, NameOptionError, NameOptions, Separator, object_by_name,
    object_name,
};

/// Attribute types from X.520, RFC 4519, and PKCS #9 that certificates
/// name most often.
pub mod attribute {
    use oxi_ssl_asn1::ObjectIdentifier;

    /// commonName (2.5.4.3).
    pub const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.3");
    /// surname (2.5.4.4).
    pub const SURNAME: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.4");
    /// serialNumber (2.5.4.5), a PrintableString.
    pub const SERIAL_NUMBER: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.5");
    /// countryName (2.5.4.6), a two-letter PrintableString.
    pub const COUNTRY: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.6");
    /// localityName (2.5.4.7).
    pub const LOCALITY: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.7");
    /// stateOrProvinceName (2.5.4.8).
    pub const STATE: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.8");
    /// organizationName (2.5.4.10).
    pub const ORGANIZATION: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.10");
    /// organizationalUnitName (2.5.4.11).
    pub const ORGANIZATIONAL_UNIT: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.4.11");
    /// emailAddress (1.2.840.113549.1.9.1), an IA5String.
    pub const EMAIL_ADDRESS: ObjectIdentifier =
        ObjectIdentifier::from_dotted("1.2.840.113549.1.9.1");
    /// domainComponent (0.9.2342.19200300.100.1.25), an IA5String.
    pub const DOMAIN_COMPONENT: ObjectIdentifier =
        ObjectIdentifier::from_dotted("0.9.2342.19200300.100.1.25");
}

const NUMERIC_STRING: Tag = Tag::new(oxi_ssl_asn1::Class::Universal, false, 18);
const TELETEX_STRING: Tag = Tag::new(oxi_ssl_asn1::Class::Universal, false, 20);
const VISIBLE_STRING: Tag = Tag::new(oxi_ssl_asn1::Class::Universal, false, 26);
const UNIVERSAL_STRING: Tag = Tag::new(oxi_ssl_asn1::Class::Universal, false, 28);
const BMP_STRING: Tag = Tag::new(oxi_ssl_asn1::Class::Universal, false, 30);

/// An attribute value: one of the string types X.520's DirectoryString and
/// the fixed-type attributes use, or any other element as read.
///
/// Each variant keeps the string type it was read with, so the name writes
/// back byte for byte. Matching names (RFC 5280 section 7.1) belongs to path
/// validation.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttributeValue {
    /// UTF8String.
    Utf8(String),
    /// PrintableString: letters, digits, space, and `'()+,-./:=?`.
    Printable(String),
    /// IA5String: ASCII.
    Ia5(String),
    /// NumericString: digits and space.
    Numeric(String),
    /// VisibleString: printable ASCII.
    Visible(String),
    /// TeletexString (T.61), kept as its octets: no one character set
    /// decodes it.
    Teletex(Vec<u8>),
    /// BMPString, UTF-16 big-endian without surrogate pairs, decoded.
    Bmp(String),
    /// UniversalString, UCS-4 big-endian, decoded.
    Universal(String),
    /// Any other element.
    Other(Any),
}

impl AttributeValue {
    /// The text of a string value, or `None` for TeletexString and other
    /// elements.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Utf8(text)
            | Self::Printable(text)
            | Self::Ia5(text)
            | Self::Numeric(text)
            | Self::Visible(text)
            | Self::Bmp(text)
            | Self::Universal(text) => Some(text),
            Self::Teletex(_) | Self::Other(_) => None,
        }
    }

    /// Reads a value of a type both oracles read in a name: every
    /// universal type but BOOLEAN, INTEGER, OCTET STRING, NULL, OBJECT
    /// IDENTIFIER, ENUMERATED, SET, VideotexString, UTCTime,
    /// GeneralizedTime, GraphicString, VisibleString, GeneralString and the
    /// numbers past 30, primitive or constructed alike. They refuse a
    /// certificate, CRL or request whose name holds one of those, or a tag
    /// of another class, under a known attribute type or an unknown one
    /// (`docs/research/x509-oracle.md`, "Names under `-nameopt`").
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let element = reader.read_element()?;
        let tag = element.tag();
        if tag.class() != oxi_ssl_asn1::Class::Universal
            || !matches!(tag.number(), 3 | 7..=9 | 11..=16 | 18..=20 | 22 | 28..=30)
        {
            return Err(Error::InvalidValue);
        }
        let contents = element.contents();
        let text = || core::str::from_utf8(contents).map_err(|_| invalid_string());
        let value = match element.tag() {
            Tag::UTF8_STRING => Self::Utf8(text()?.into()),
            Tag::PRINTABLE_STRING => {
                Self::Printable(PrintableString::new(text()?)?.as_str().into())
            }
            Tag::IA5_STRING => Self::Ia5(Ia5String::new(text()?)?.as_str().into()),
            NUMERIC_STRING => Self::Numeric(checked(text()?, |b| b.is_ascii_digit() || b == b' ')?),
            VISIBLE_STRING => Self::Visible(checked(text()?, |b| (0x20..=0x7e).contains(&b))?),
            TELETEX_STRING => Self::Teletex(contents.to_vec()),
            BMP_STRING => Self::Bmp(decode_bmp(contents)?),
            UNIVERSAL_STRING => Self::Universal(decode_universal(contents)?),
            tag => Self::Other(Any::new(tag, contents)),
        };
        Ok(value)
    }

    pub(crate) fn encode(&self, writer: &mut Writer) {
        match self {
            Self::Utf8(text) => writer.element(Tag::UTF8_STRING, text.as_bytes()),
            Self::Printable(text) => writer.element(Tag::PRINTABLE_STRING, text.as_bytes()),
            Self::Ia5(text) => writer.element(Tag::IA5_STRING, text.as_bytes()),
            Self::Numeric(text) => writer.element(NUMERIC_STRING, text.as_bytes()),
            Self::Visible(text) => writer.element(VISIBLE_STRING, text.as_bytes()),
            Self::Teletex(octets) => writer.element(TELETEX_STRING, octets),
            Self::Bmp(text) => {
                let octets: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
                writer.element(BMP_STRING, &octets);
            }
            Self::Universal(text) => {
                let octets: Vec<u8> = text
                    .chars()
                    .flat_map(|c| u32::from(c).to_be_bytes())
                    .collect();
                writer.element(UNIVERSAL_STRING, &octets);
            }
            Self::Other(any) => any.encode(writer),
        }
    }
}

fn invalid_string() -> Error {
    Error::Der(oxi_ssl_asn1::Error::InvalidString)
}

fn checked(text: &str, allowed: impl Fn(u8) -> bool) -> Result<String, Error> {
    if text.bytes().all(allowed) {
        Ok(text.into())
    } else {
        Err(invalid_string())
    }
}

/// UCS-2: pairs of octets, no surrogates (X.680 41.15).
fn decode_bmp(octets: &[u8]) -> Result<String, Error> {
    let (units, []) = octets.as_chunks::<2>() else {
        return Err(invalid_string());
    };
    units
        .iter()
        .map(|&unit| char::from_u32(u32::from(u16::from_be_bytes(unit))))
        .collect::<Option<String>>()
        .ok_or_else(invalid_string)
}

/// UCS-4: quadruples of octets, each a Unicode scalar value.
fn decode_universal(octets: &[u8]) -> Result<String, Error> {
    let (units, []) = octets.as_chunks::<4>() else {
        return Err(invalid_string());
    };
    units
        .iter()
        .map(|&unit| char::from_u32(u32::from_be_bytes(unit)))
        .collect::<Option<String>>()
        .ok_or_else(invalid_string)
}

/// `AttributeTypeAndValue ::= SEQUENCE { type OBJECT IDENTIFIER, value ANY }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeTypeAndValue {
    oid: ObjectIdentifier,
    value: AttributeValue,
}

impl AttributeTypeAndValue {
    /// An attribute of type `oid`.
    pub fn new(oid: ObjectIdentifier, value: AttributeValue) -> Self {
        Self { oid, value }
    }

    /// The attribute type.
    pub fn oid(&self) -> &ObjectIdentifier {
        &self.oid
    }

    /// The value.
    pub fn value(&self) -> &AttributeValue {
        &self.value
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.write(&self.oid);
            self.value.encode(w);
        });
    }

    fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }
}

/// `RelativeDistinguishedName ::= SET SIZE (1..MAX) OF
/// AttributeTypeAndValue`, held in the DER order of its encodings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelativeDistinguishedName {
    attributes: Vec<AttributeTypeAndValue>,
}

impl RelativeDistinguishedName {
    /// An RDN of the given attributes, which it puts in DER order.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for an empty list.
    pub fn new(mut attributes: Vec<AttributeTypeAndValue>) -> Result<Self, Error> {
        if attributes.is_empty() {
            return Err(Error::InvalidValue);
        }
        attributes.sort_by_cached_key(AttributeTypeAndValue::to_der);
        Ok(Self { attributes })
    }

    /// The attributes, in DER order.
    pub fn attributes(&self) -> &[AttributeTypeAndValue] {
        &self.attributes
    }
}

impl From<AttributeTypeAndValue> for RelativeDistinguishedName {
    fn from(attribute: AttributeTypeAndValue) -> Self {
        Self {
            attributes: alloc::vec![attribute],
        }
    }
}

/// A distinguished name: `Name ::= RDNSequence`, a sequence of RDNs, most
/// significant first.
///
/// ```
/// use oxi_ssl_x509::{AttributeValue, Name, name::attribute};
///
/// let name = Name::from_attributes([
///     (attribute::COUNTRY, AttributeValue::Printable("US".into())),
///     (attribute::COMMON_NAME, AttributeValue::Utf8("root".into())),
/// ]);
/// let read = Name::from_der(&name.to_der())?;
/// assert_eq!(read, name);
/// assert_eq!(read.attributes().count(), 2);
/// # Ok::<(), oxi_ssl_x509::Error>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    rdns: Vec<RelativeDistinguishedName>,
}

impl Name {
    /// A name of the given RDNs.
    pub fn new(rdns: Vec<RelativeDistinguishedName>) -> Self {
        Self { rdns }
    }

    /// A name with one attribute in each RDN, in the given order, the shape
    /// `openssl req -subj /C=US/O=.../CN=...` writes.
    pub fn from_attributes(
        attributes: impl IntoIterator<Item = (ObjectIdentifier, AttributeValue)>,
    ) -> Self {
        Self::new(
            attributes
                .into_iter()
                .map(|(oid, value)| AttributeTypeAndValue::new(oid, value).into())
                .collect(),
        )
    }

    /// The RDNs.
    pub fn rdns(&self) -> &[RelativeDistinguishedName] {
        &self.rdns
    }

    /// Every attribute, RDN by RDN.
    pub fn attributes(&self) -> impl Iterator<Item = &AttributeTypeAndValue> {
        self.rdns.iter().flat_map(|rdn| rdn.attributes.iter())
    }

    /// Whether the name has no RDN, as an empty subject does when the
    /// subject alternative name extension names the subject (RFC 5280
    /// section 4.1.2.6).
    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }

    /// Parses DER that holds one Name and nothing after it.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the DER is not a Name, including an RDN whose
    /// attributes are not in DER order, and [`Error::InvalidValue`] for an
    /// empty RDN.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let name = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(name)
    }

    /// Reads a Name.
    ///
    /// # Errors
    ///
    /// The errors of [`Name::from_der`].
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut sequence = reader.read_sequence()?;
        let mut rdns = Vec::new();
        while !sequence.is_empty() {
            let mut set = sequence.read_set_of()?;
            let mut attributes = Vec::new();
            while !set.is_empty() {
                let mut fields = set.read_sequence()?;
                let oid = fields.read()?;
                let value = AttributeValue::decode(&mut fields)?;
                fields.finish()?;
                attributes.push(AttributeTypeAndValue { oid, value });
            }
            if attributes.is_empty() {
                return Err(Error::InvalidValue);
            }
            rdns.push(RelativeDistinguishedName { attributes });
        }
        Ok(Self { rdns })
    }

    /// Writes the Name.
    pub fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            for rdn in &self.rdns {
                w.set_of(|w| {
                    for attribute in &rdn.attributes {
                        attribute.encode(w);
                    }
                });
            }
        });
    }

    /// The DER encoding. For a name that was read, it is the bytes read.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::{AttributeTypeAndValue, AttributeValue, Name, RelativeDistinguishedName};
    use crate::name::attribute;
    use crate::{Any, Error};

    fn round_trip(value: AttributeValue) -> Result<Name, Error> {
        let name = Name::from_attributes([(attribute::COMMON_NAME, value)]);
        Name::from_der(&name.to_der())
    }

    #[test]
    fn every_string_type_writes_back() {
        let values = [
            AttributeValue::Utf8("é".into()),
            AttributeValue::Printable("A b'()+,-./:=?".into()),
            AttributeValue::Ia5("a@b".into()),
            AttributeValue::Numeric("0 9".into()),
            AttributeValue::Teletex(vec![0xe9, 0x41]),
            AttributeValue::Bmp("Ωa".into()),
            AttributeValue::Universal("𝄞".into()),
            AttributeValue::Other(Any::new(oxi_ssl_asn1::Tag::SEQUENCE, &[0x05, 0x00])),
        ];
        for value in values {
            let name = Name::from_attributes([(attribute::COMMON_NAME, value.clone())]);
            assert_eq!(round_trip(value), Ok(name));
        }
    }

    #[test]
    fn printable_string_with_an_at_sign_is_refused() {
        let der = [
            0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x01, b'@',
        ];
        assert_eq!(
            Name::from_der(&der),
            Err(Error::Der(oxi_ssl_asn1::Error::InvalidString))
        );
    }

    /// A name of one commonName whose value is the element `tag` holding
    /// `contents`.
    fn common_name_of(tag: u8, contents: &[u8]) -> alloc::vec::Vec<u8> {
        let mut value = alloc::vec![tag, u8::try_from(contents.len()).expect("short")];
        value.extend_from_slice(contents);
        let mut atv = alloc::vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv.extend(value);
        let wrap = |tag: u8, inner: alloc::vec::Vec<u8>| {
            let mut out = alloc::vec![tag, u8::try_from(inner.len()).expect("short")];
            out.extend(inner);
            out
        };
        wrap(0x30, wrap(0x31, wrap(0x30, atv)))
    }

    #[test]
    fn restricted_strings_refuse_characters_outside_their_sets() {
        let refused = Err(Error::Der(oxi_ssl_asn1::Error::InvalidString));
        assert_eq!(
            Name::from_der(&common_name_of(0x12, b"A")),
            refused,
            "NumericString"
        );
        assert!(Name::from_der(&common_name_of(0x12, b"0 9")).is_ok());
        let surrogate = [0x00, 0x00, 0xd8, 0x00];
        assert_eq!(Name::from_der(&common_name_of(0x1c, &surrogate)), refused);
        let past_unicode = [0x00, 0x11, 0x00, 0x00];
        assert_eq!(
            Name::from_der(&common_name_of(0x1c, &past_unicode)),
            refused
        );
        assert_eq!(Name::from_der(&common_name_of(0x1c, &[0, 0, 0])), refused);
    }

    #[test]
    fn values_of_the_types_the_oracles_refuse_are_refused() {
        let refused = [
            (0x01, &[0xff][..]),
            (0x02, &[0x01]),
            (0x04, b"ab"),
            (0x04, b""),
            (0x05, b""),
            (0x06, &[0x2a, 0x03]),
            (0x0a, &[0x01]),
            (0x31, &[0x05, 0x00]),
            (0x15, b"ab"),
            (0x17, b"260101000000Z"),
            (0x18, b"20260101000000Z"),
            (0x19, b"ab"),
            (0x1a, b"ab"),
            (0x1b, b"ab"),
            (0x80, b"ab"),
            (0x40, b"ab"),
            (0xc0, b"ab"),
            (0xa0, &[0x0c, 0x00]),
            // Other classes under the numbers of types that are read.
            (0x83, &[0x00, 0x61]),
            (0x8c, b"ab"),
            (0x4c, b"ab"),
            (0xd6, b"ab"),
            (0xb0, &[0x05, 0x00]),
        ];
        for (tag, contents) in refused {
            assert_eq!(
                Name::from_der(&common_name_of(tag, contents)),
                Err(Error::InvalidValue),
                "{tag:#04x}"
            );
        }
        let read = [
            (0x03, &[0x00, 0x61][..]),
            (0x07, b"ab"),
            (0x09, b""),
            (0x0c, b"ab"),
            (0x0d, &[0x03]),
            (0x0e, b"2026"),
            (0x12, b"12"),
            (0x13, b"ab"),
            (0x14, b"ab"),
            (0x16, b"ab"),
            (0x1c, &[0, 0, 0, 0x61]),
            (0x1e, &[0, 0x61]),
            (0x28, &[0x02, 0x01, 0x01]),
            (0x2b, &[0x02, 0x01, 0x01]),
            (0x30, &[0x05, 0x00]),
        ];
        for (tag, contents) in read {
            assert!(
                Name::from_der(&common_name_of(tag, contents)).is_ok(),
                "{tag:#04x}"
            );
        }
        let high = [
            0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x1f, 0x1f, 0x00,
            0x00,
        ];
        assert_eq!(Name::from_der(&high), Err(Error::InvalidValue));
    }

    #[test]
    fn bmp_string_with_a_surrogate_is_refused() {
        let der = [
            0x30, 0x0d, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x1e, 0x02, 0xd8,
            0x00,
        ];
        assert_eq!(
            Name::from_der(&der),
            Err(Error::Der(oxi_ssl_asn1::Error::InvalidString))
        );
    }

    #[test]
    fn empty_rdn_is_refused() {
        assert_eq!(
            Name::from_der(&[0x30, 0x02, 0x31, 0x00]),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            RelativeDistinguishedName::new(vec![]),
            Err(Error::InvalidValue)
        );
    }

    #[test]
    fn multi_valued_rdn_is_held_in_der_order() {
        let cn =
            AttributeTypeAndValue::new(attribute::COMMON_NAME, AttributeValue::Utf8("z".into()));
        let o =
            AttributeTypeAndValue::new(attribute::ORGANIZATION, AttributeValue::Utf8("a".into()));
        let rdn = RelativeDistinguishedName::new(vec![o.clone(), cn.clone()]).expect("rdn");
        assert_eq!(rdn.attributes(), [cn, o]);
        let name = Name::new(vec![rdn]);
        assert_eq!(Name::from_der(&name.to_der()), Ok(name));
    }

    #[test]
    fn empty_name_writes_an_empty_sequence() {
        assert_eq!(Name::default().to_der(), [0x30, 0x00]);
        assert!(Name::from_der(&[0x30, 0x00]).expect("empty").is_empty());
    }
}
