//! Distinguished names from text, as OpenSSL 4.1.1 builds them: `-subj`
//! and `-set_issuer` strings, and the `name = value` sections of
//! configuration files (dirName, and `req`'s distinguished_name).
//!
//! Each value is read as Latin-1, one character per byte, as the oracle
//! reads it, and takes the string type and size bounds of its attribute
//! ([`RULES`]): country codes are PrintableStrings of two characters,
//! email addresses and domain components IA5Strings, and the rest
//! UTF8Strings (docs/research/cli-x509.md, "Names from text").

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::x509::name::object_by_name;
use oxi_ssl::x509::{AttributeTypeAndValue, AttributeValue, Name, RelativeDistinguishedName};

/// The string type an attribute takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Printable,
    Ia5,
    Utf8,
}

/// The attributes whose type or size OpenSSL's string table fixes: dotted
/// identifier, type, least and most characters.
const RULES: [(&str, Kind, usize, usize); 17] = [
    ("2.5.4.6", Kind::Printable, 2, 2),
    ("2.5.4.3", Kind::Utf8, 1, 64),
    ("2.5.4.10", Kind::Utf8, 1, 64),
    ("2.5.4.11", Kind::Utf8, 1, 64),
    ("2.5.4.7", Kind::Utf8, 1, 128),
    ("2.5.4.8", Kind::Utf8, 1, 128),
    ("1.2.840.113549.1.9.1", Kind::Ia5, 1, 128),
    ("2.5.4.5", Kind::Printable, 1, 64),
    ("0.9.2342.19200300.100.1.25", Kind::Ia5, 0, usize::MAX),
    ("2.5.4.46", Kind::Printable, 0, usize::MAX),
    ("1.3.6.1.4.1.311.60.2.1.3", Kind::Printable, 2, 2),
    ("2.5.4.42", Kind::Utf8, 1, 32_768),
    ("2.5.4.4", Kind::Utf8, 1, 32_768),
    ("2.5.4.43", Kind::Utf8, 1, 32_768),
    ("2.5.4.41", Kind::Utf8, 1, 32_768),
    ("2.5.4.98", Kind::Printable, 3, 3),
    ("2.5.4.99", Kind::Printable, 3, 3),
];

/// Why a value does not fit its attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// Fewer characters than the attribute takes.
    TooShort,
    /// More characters than the attribute takes.
    TooLong,
    /// A character the string type cannot hold.
    IllegalCharacters,
}

fn printable(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&byte)
}

/// The value `bytes`, read as Latin-1, gives attribute `oid`.
///
/// # Errors
///
/// [`EntryError`] when the value does not fit the attribute's string type
/// or size.
pub fn entry(oid: &ObjectIdentifier, bytes: &[u8]) -> Result<AttributeValue, EntryError> {
    let dotted = oid.to_string();
    let (kind, least, most) = RULES
        .iter()
        .find(|(id, ..)| *id == dotted)
        .map_or((Kind::Utf8, 0, usize::MAX), |&(_, kind, least, most)| {
            (kind, least, most)
        });
    if bytes.len() < least {
        return Err(EntryError::TooShort);
    }
    if bytes.len() > most {
        return Err(EntryError::TooLong);
    }
    let latin1 = || {
        bytes
            .iter()
            .map(|&byte| char::from(byte))
            .collect::<String>()
    };
    match kind {
        Kind::Printable if bytes.iter().all(|&byte| printable(byte)) => {
            Ok(AttributeValue::Printable(latin1()))
        }
        Kind::Ia5 if bytes.is_ascii() => Ok(AttributeValue::Ia5(latin1())),
        Kind::Utf8 => Ok(AttributeValue::Utf8(latin1())),
        _ => Err(EntryError::IllegalCharacters),
    }
}

/// The identifier a field name names, as OpenSSL's `OBJ_txt2obj` reads
/// one: a short name, a long name, or dotted digits of a known object.
pub fn field(name: &[u8]) -> Option<ObjectIdentifier> {
    let text = std::str::from_utf8(name).ok()?;
    if let Some(oid) = object_by_name(text) {
        return Some(oid);
    }
    let oid: ObjectIdentifier = text.parse().ok()?;
    oxi_ssl::x509::name::object_name(&oid).map(|_| oid)
}

/// A note `-subj` prints on stderr and goes on past.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// `<command> warning: ...`.
    Warning(Vec<u8>),
    /// `<command> hint: ...`.
    Hint(Vec<u8>),
}

/// Reads a `-subj` or `-set_issuer` string. `role` is `subject` or
/// `issuer`, as the messages name it. Returns the name and the notes to
/// print, or the line that ends the command.
///
/// # Errors
///
/// The message, without the command's prefix.
pub fn parse_name(text: &[u8], role: &str) -> Result<(Name, Vec<Note>), Vec<u8>> {
    let Some(mut rest) = text.strip_prefix(b"/") else {
        let mut message = format!(
            "{role} name is expected to be in the format /type0=value0/type1=value1/type2=... \
             where characters may be escaped by \\. This name is not in that format: '"
        )
        .into_bytes();
        message.extend_from_slice(text);
        message.push(b'\'');
        return Err(message);
    };
    let mut rdns: Vec<Vec<AttributeTypeAndValue>> = Vec::new();
    let mut notes = Vec::new();
    let mut joined = false;
    let mut separator = b'/';
    while !rest.is_empty() {
        let (type_name, after) = match rest.iter().position(|&byte| byte == b'=') {
            Some(equals) => (&rest[..equals], &rest[equals + 1..]),
            None => {
                let mut message = b"Missing '=' after RDN type string '".to_vec();
                message.extend_from_slice(rest);
                message.extend_from_slice(format!("' in {role} name string").as_bytes());
                return Err(message);
            }
        };
        let mut value = Vec::new();
        let mut at = 0;
        let mut next_separator = None;
        while let Some(&byte) = after.get(at) {
            at += 1;
            match byte {
                b'\\' => match after.get(at) {
                    Some(&escaped) => {
                        value.push(escaped);
                        at += 1;
                    }
                    None => {
                        return Err(
                            format!("Escape character at end of {role} name string").into_bytes()
                        );
                    }
                },
                b'/' | b'+' => {
                    next_separator = Some(byte);
                    break;
                }
                _ => value.push(byte),
            }
        }
        rest = &after[at..];
        let component = |separator: u8| {
            let mut quoted = vec![separator];
            quoted.extend_from_slice(type_name);
            quoted.push(b'=');
            quoted.extend_from_slice(&value);
            quoted
        };
        match field(type_name) {
            None => {
                let mut warning = format!("Skipping unknown {role} name attribute \"").into_bytes();
                warning.extend_from_slice(type_name);
                warning.push(b'"');
                notes.push(Note::Warning(warning));
                if joined && type_name.first() == Some(&b'+') {
                    notes.push(Note::Hint(
                        b"a '+' in a value string needs be escaped using '\\' else a new member \
                          of a multi-valued RDN is expected"
                            .to_vec(),
                    ));
                }
            }
            Some(_) if value.is_empty() => {
                let mut warning =
                    format!("No value provided for {role} name attribute \"").into_bytes();
                warning.extend_from_slice(type_name);
                warning.extend_from_slice(b"\", skipped");
                notes.push(Note::Warning(warning));
            }
            Some(oid) => {
                let Ok(attribute) = entry(&oid, &value) else {
                    let mut message = format!("Error adding {role} name attribute \"").into_bytes();
                    message.extend(component(separator));
                    message.push(b'"');
                    return Err(message);
                };
                let pair = AttributeTypeAndValue::new(oid, attribute);
                match rdns.last_mut() {
                    Some(last) if joined => last.push(pair),
                    _ => rdns.push(vec![pair]),
                }
            }
        }
        joined = next_separator == Some(b'+');
        separator = next_separator.unwrap_or(b'/');
    }
    Ok((build(rdns).ok_or_else(Vec::new)?, notes))
}

fn build(rdns: Vec<Vec<AttributeTypeAndValue>>) -> Option<Name> {
    let rdns = rdns
        .into_iter()
        .map(RelativeDistinguishedName::new)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    Some(Name::new(rdns))
}

/// Why a section of `name = value` lines does not make a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionError {
    /// A field name that names no object.
    UnknownField(Vec<u8>),
    /// A value that does not fit its attribute.
    Entry(EntryError),
}

/// A name from a configuration section, as dirName and the CRL
/// distribution point's relativename read one: each line an attribute, a
/// field name's text up to its first `.`, `:` or `,` skipped so a field
/// can repeat, and a `+` before it joining the RDN before.
///
/// # Errors
///
/// [`SectionError`] for an unknown field or a value that does not fit.
pub fn from_section(
    values: &[(Vec<u8>, Vec<u8>)],
) -> Result<Vec<Vec<AttributeTypeAndValue>>, SectionError> {
    let mut rdns: Vec<Vec<AttributeTypeAndValue>> = Vec::new();
    for (name, value) in values {
        let mut field_name = name.as_slice();
        if let Some(cut) = field_name
            .iter()
            .position(|&byte| matches!(byte, b'.' | b':' | b','))
            && cut + 1 < field_name.len()
        {
            field_name = &field_name[cut + 1..];
        }
        let joined = field_name.first() == Some(&b'+');
        if joined {
            field_name = &field_name[1..];
        }
        let oid =
            field(field_name).ok_or_else(|| SectionError::UnknownField(field_name.to_vec()))?;
        let attribute = entry(&oid, value).map_err(SectionError::Entry)?;
        let pair = AttributeTypeAndValue::new(oid, attribute);
        match rdns.last_mut() {
            Some(last) if joined => last.push(pair),
            _ => rdns.push(vec![pair]),
        }
    }
    Ok(rdns)
}

/// A name from its RDNs, as [`from_section`] gives them.
pub fn name_of(rdns: Vec<Vec<AttributeTypeAndValue>>) -> Option<Name> {
    build(rdns)
}

#[cfg(test)]
mod tests {
    use super::{EntryError, Note, entry, parse_name};
    use oxi_ssl::x509::AttributeValue;
    use oxi_ssl::x509::name::attribute;

    #[test]
    fn values_take_their_attributes_types() {
        assert_eq!(
            entry(&attribute::COUNTRY, b"US"),
            Ok(AttributeValue::Printable("US".into()))
        );
        assert_eq!(entry(&attribute::COUNTRY, b"USA"), Err(EntryError::TooLong));
        assert_eq!(
            entry(&attribute::COMMON_NAME, &[b'c', 0xe9]),
            Ok(AttributeValue::Utf8("c\u{e9}".into()))
        );
        assert_eq!(
            entry(&attribute::EMAIL_ADDRESS, &[0xe9]),
            Err(EntryError::IllegalCharacters)
        );
    }

    #[test]
    fn unknown_and_empty_fields_are_skipped_with_a_warning() {
        let parsed = parse_name(b"/cn=x/CN=/O=o", "subject");
        let Ok((name, notes)) = parsed else {
            panic!("{parsed:?}");
        };
        assert_eq!(name.rdns().len(), 1);
        assert!(matches!(&notes[..], [Note::Warning(_), Note::Warning(_)]));
    }

    #[test]
    fn a_name_must_start_with_a_slash() {
        assert!(parse_name(b"CN=x", "subject").is_err());
        assert!(parse_name(b"/CN=a\\", "subject").is_err());
    }
}
