//! Distinguished names from text, as OpenSSL 4.1.1 builds them: `-subj`
//! and `-set_issuer` strings, and the `name = value` sections of
//! configuration files (dirName, and `req`'s distinguished_name).
//!
//! Each value is read as Latin-1, one character per byte, as the oracle
//! reads it, and takes the string type and size bounds of its attribute
//! (`RULES`): country codes are PrintableStrings of two characters,
//! email addresses and domain components IA5Strings, and the rest
//! UTF8Strings (docs/research/cli-x509.md, "Names from text").

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::x509::name::object_by_name;
use oxi_ssl::x509::{AttributeTypeAndValue, AttributeValue, Name, RelativeDistinguishedName};

/// The string types a value may take, as bits of OpenSSL's `B_ASN1_*`
/// masks: what `string_mask` in a `req` section allows, and what each
/// attribute's row of the string table allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringMask(u32);

const PRINTABLE: u32 = 0x0002;
const T61: u32 = 0x0004;
const IA5: u32 = 0x0010;
const UNIVERSAL: u32 = 0x0100;
const BMP: u32 = 0x0800;
const UTF8: u32 = 0x2000;
/// A DirectoryString: what an attribute the table does not list takes.
const DIRECTORY: u32 = PRINTABLE | T61 | BMP | UTF8;
/// A PKCS #9 string: a DirectoryString or an IA5String (RFC 2985 5.2.1).
const PKCS9: u32 = DIRECTORY | IA5;

impl StringMask {
    /// `utf8only`, the default: UTF8String wherever the table lets an
    /// attribute choose.
    pub const UTF8_ONLY: Self = Self(UTF8);
    /// `default`: any type.
    pub const ANY: Self = Self(u32::MAX);

    /// A `string_mask` value: `default`, `pkix` (no TeletexString),
    /// `nombstr` (no BMPString or UTF8String), `utf8only`, or `MASK:` and a
    /// number as C's `strtoul` reads one.
    pub fn parse(text: &[u8]) -> Option<Self> {
        if let Some(number) = text.strip_prefix(b"MASK:") {
            // Only the low bits name string types.
            let low = strtoul(number)? & u64::from(u32::MAX);
            return u32::try_from(low).ok().map(Self);
        }
        match text {
            b"default" => Some(Self::ANY),
            b"pkix" => Some(Self(!T61)),
            b"nombstr" => Some(Self(!(BMP | UTF8))),
            b"utf8only" => Some(Self::UTF8_ONLY),
            _ => None,
        }
    }
}

/// A whole number as C's `strtoul` reads one into 64 bits: white space, a
/// sign, then digits in base 16 after `0x`, base 8 after `0`, else base
/// 10. A minus negates modulo 2^64, a number too large reads as the
/// largest, and nothing may follow the digits.
fn strtoul(text: &[u8]) -> Option<u64> {
    let start = text
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
        .unwrap_or(text.len());
    let (negative, rest) = match text[start..].split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, &text[start..]),
    };
    let hex = (rest.starts_with(b"0x") || rest.starts_with(b"0X"))
        && rest.get(2).is_some_and(u8::is_ascii_hexdigit);
    let (radix, digits) = if hex {
        (16, &rest[2..])
    } else if rest.first() == Some(&b'0') {
        (8, rest)
    } else {
        (10, rest)
    };
    let mut value: Option<u64> = Some(0);
    let mut count = 0;
    for &byte in digits {
        let Some(digit) = char::from(byte).to_digit(radix) else {
            break;
        };
        value = value
            .and_then(|value| value.checked_mul(u64::from(radix)))
            .and_then(|value| value.checked_add(u64::from(digit)));
        count += 1;
    }
    if count == 0 || count != digits.len() {
        return None;
    }
    Some(match value {
        None => u64::MAX,
        Some(value) if negative => value.wrapping_neg(),
        Some(value) => value,
    })
}

impl Default for StringMask {
    fn default() -> Self {
        Self::UTF8_ONLY
    }
}

/// How values are read and typed: the string mask, and whether their
/// bytes are UTF-8 (`-utf8`) or Latin-1, one character a byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Strings {
    /// The `string_mask`.
    pub mask: StringMask,
    /// UTF-8 input rather than Latin-1.
    pub utf8: bool,
}

/// The attributes OpenSSL's string table lists: dotted identifier, the
/// types allowed, least and most characters, and whether the string mask
/// leaves the types alone.
const RULES: [(&str, u32, usize, usize, bool); 20] = [
    ("2.5.4.6", PRINTABLE, 2, 2, true),
    ("2.5.4.3", DIRECTORY, 1, 64, false),
    ("2.5.4.10", DIRECTORY, 1, 64, false),
    ("2.5.4.11", DIRECTORY, 1, 64, false),
    ("2.5.4.7", DIRECTORY, 1, 128, false),
    ("2.5.4.8", DIRECTORY, 1, 128, false),
    ("1.2.840.113549.1.9.1", IA5, 1, 128, true),
    ("2.5.4.5", PRINTABLE, 1, 64, true),
    ("0.9.2342.19200300.100.1.25", IA5, 0, usize::MAX, true),
    ("2.5.4.46", PRINTABLE, 0, usize::MAX, true),
    ("1.3.6.1.4.1.311.60.2.1.3", PRINTABLE, 2, 2, true),
    ("2.5.4.42", DIRECTORY, 1, 32_768, false),
    ("2.5.4.4", DIRECTORY, 1, 32_768, false),
    ("2.5.4.43", DIRECTORY, 1, 32_768, false),
    ("2.5.4.41", DIRECTORY, 1, 32_768, false),
    ("2.5.4.98", PRINTABLE, 3, 3, true),
    ("2.5.4.99", PRINTABLE, 3, 3, true),
    // challengePassword: RFC 2985 section 5.4.1 makes it a
    // DirectoryString that SHOULD be a PrintableString, else a UTF8String;
    // the oracle's table allows any DirectoryString and an IA5String.
    (
        "1.2.840.113549.1.9.7",
        PRINTABLE | UTF8,
        1,
        usize::MAX,
        false,
    ),
    ("1.2.840.113549.1.9.2", PKCS9, 1, usize::MAX, false),
    ("1.2.840.113549.1.9.8", DIRECTORY, 1, usize::MAX, false),
];

/// Why a value does not fit its attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// Fewer characters than the attribute takes.
    TooShort,
    /// More characters than the attribute takes.
    TooLong,
    /// A character the string type cannot hold, or, with UTF-8 input,
    /// bytes that are not UTF-8.
    IllegalCharacters,
}

fn printable(c: char) -> bool {
    c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c)
}

/// The value `bytes`, read as Latin-1, gives attribute `oid` under the
/// default string mask, `utf8only`.
///
/// # Errors
///
/// [`EntryError`] when the value does not fit the attribute's string type
/// or size.
pub fn entry(oid: &ObjectIdentifier, bytes: &[u8]) -> Result<AttributeValue, EntryError> {
    entry_with(oid, bytes, Strings::default())
}

/// The value `bytes` gives attribute `oid`, read and typed as `strings`
/// says. The types allowed are the attribute's row of the string table
/// within the mask, a row the mask leaves alone, or a DirectoryString for
/// an attribute the table does not list; with none left, any
/// DirectoryString. The first type that holds every character wins, in the
/// order PrintableString, IA5String, TeletexString (Latin-1), BMPString,
/// UTF8String, UniversalString.
///
/// # Errors
///
/// [`EntryError`] when the value does not fit the attribute's string type
/// or size.
pub fn entry_with(
    oid: &ObjectIdentifier,
    bytes: &[u8],
    strings: Strings,
) -> Result<AttributeValue, EntryError> {
    let dotted = oid.to_string();
    let (types, least, most, fixed) = RULES.iter().find(|(id, ..)| *id == dotted).map_or(
        (DIRECTORY, 0, usize::MAX, false),
        |&(_, types, least, most, fixed)| (types, least, most, fixed),
    );
    let mut allowed = if fixed { types } else { types & strings.mask.0 };
    if allowed == 0 {
        allowed = DIRECTORY;
    }
    let text: String = if strings.utf8 {
        std::str::from_utf8(bytes)
            .map_err(|_| EntryError::IllegalCharacters)?
            .to_string()
    } else {
        bytes.iter().map(|&byte| char::from(byte)).collect()
    };
    let count = text.chars().count();
    if count < least {
        return Err(EntryError::TooShort);
    }
    if count > most {
        return Err(EntryError::TooLong);
    }
    let fits = |limit: u32| text.chars().all(|c| u32::from(c) <= limit);
    if allowed & PRINTABLE != 0 && text.chars().all(printable) {
        Ok(AttributeValue::Printable(text))
    } else if allowed & IA5 != 0 && fits(0x7f) {
        Ok(AttributeValue::Ia5(text))
    } else if allowed & T61 != 0 && fits(0xff) {
        Ok(AttributeValue::Teletex(
            text.chars().map(|c| u32::from(c) as u8).collect(),
        ))
    } else if allowed & BMP != 0 && fits(0xffff) {
        Ok(AttributeValue::Bmp(text))
    } else if allowed & UTF8 != 0 {
        Ok(AttributeValue::Utf8(text))
    } else if allowed & UNIVERSAL != 0 {
        Ok(AttributeValue::Universal(text))
    } else {
        Err(EntryError::IllegalCharacters)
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
    parse_name_with(text, role, Strings::default())
}

/// [`parse_name`] with values read and typed as `strings` says, as `req`
/// reads `-subj` under its `string_mask` and `-utf8`.
///
/// # Errors
///
/// The message, without the command's prefix.
pub fn parse_name_with(
    text: &[u8],
    role: &str,
    strings: Strings,
) -> Result<(Name, Vec<Note>), Vec<u8>> {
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
                let Ok(attribute) = entry_with(&oid, &value, strings) else {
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
    from_section_with(values, Strings::default())
}

/// [`from_section`] with values read and typed as `strings` says.
///
/// # Errors
///
/// [`SectionError`] for an unknown field or a value that does not fit.
pub fn from_section_with(
    values: &[(Vec<u8>, Vec<u8>)],
    strings: Strings,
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
        let attribute = entry_with(&oid, value, strings).map_err(SectionError::Entry)?;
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
    use super::{EntryError, Note, StringMask, Strings, entry, entry_with, parse_name};
    use oxi_ssl::x509::name::attribute;
    use oxi_ssl::x509::{AttributeValue, RequestAttribute};

    // The oracle writes an IA5String here, which pending.jsonl lists, so
    // the corpus cannot see oxi-ssl's choice.
    #[test]
    fn a_challenge_password_is_printable_else_utf8() {
        let strings = |mask: &[u8]| Strings {
            mask: StringMask::parse(mask).unwrap_or_default(),
            utf8: false,
        };
        let challenge = RequestAttribute::CHALLENGE_PASSWORD;
        assert_eq!(
            entry_with(&challenge, b"abc", strings(b"default")),
            Ok(AttributeValue::Printable("abc".into()))
        );
        assert_eq!(
            entry_with(&challenge, b"a@b", strings(b"default")),
            Ok(AttributeValue::Utf8("a@b".into()))
        );
        assert_eq!(
            entry_with(&challenge, b"a@b", strings(b"nombstr")),
            Err(EntryError::IllegalCharacters)
        );
    }

    #[test]
    fn a_mask_number_reads_as_strtoul_reads_it() {
        let mask = |text: &[u8]| StringMask::parse(text).map(|mask| mask.0);
        assert_eq!(mask(b"MASK:-1"), Some(u32::MAX));
        assert_eq!(mask(b"MASK:4294967298"), Some(2));
        assert_eq!(mask(b"MASK:99999999999999999999999"), Some(u32::MAX));
        assert_eq!(mask(b"MASK: +0x10"), Some(16));
        assert_eq!(mask(b"MASK:010"), Some(8));
        for bad in [
            &b"MASK:"[..],
            b"MASK:0x",
            b"MASK:08",
            b"MASK:5x",
            b"MASK:--1",
        ] {
            assert_eq!(mask(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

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
