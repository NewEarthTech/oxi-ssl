//! Names as `openssl` prints them under `-nameopt`
//! (openssl-namedisplay-options(1)), byte for byte as OpenSSL 4.1.1 and
//! 3.5.10 print them; docs/research/x509-oracle.md ("Names") has the rules
//! and the commands that show them.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use oxi_ssl_asn1::{ObjectIdentifier, Tag, Writer};

use super::{AttributeTypeAndValue, AttributeValue, Name, objects};

/// The flags of `-nameopt`: how each value is escaped, converted, typed or
/// dumped, the separators between RDNs and between the attributes of one,
/// and how attribute types are named.
///
/// Most flags are on or off. The separator and the field name are each one
/// setting that the last option naming one replaces. With every flag off
/// and no separator or field name set, the name prints in the old
/// `compat` form.
///
/// ```
/// use oxi_ssl_x509::name::NameFlags;
///
/// let flags = NameFlags::ONELINE.apply("-esc_msb,lname")?;
/// assert_eq!(flags, NameFlags::parse("oneline,-esc_msb,lname")?);
/// # Ok::<(), oxi_ssl_x509::name::NameOptionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NameFlags {
    bits: u16,
    separator: Option<Separator>,
    field: FieldName,
}

/// Escape the characters RFC 2253 makes special: `,+"\<>;` anywhere, `#`
/// first, and a space first or last.
const ESC_2253: u16 = 1;
/// Escape NUL, `(`, `)`, `*` and `\` as RFC 2254 does, `\XX`.
const ESC_2254: u16 = 1 << 1;
/// Escape control characters, below 0x20 and 0x7f, as `\XX`.
const ESC_CTRL: u16 = 1 << 2;
/// Escape octets of 0x80 and above as `\XX`.
const ESC_MSB: u16 = 1 << 3;
/// Quote a value that holds an RFC 2253 special rather than escape each.
const USE_QUOTE: u16 = 1 << 4;
/// Convert every value to UTF-8 first.
const UTF8: u16 = 1 << 5;
/// Print each content octet as one character, whatever the string type.
const IGNORE_TYPE: u16 = 1 << 6;
/// Print the string type and a colon before each value.
const SHOW_TYPE: u16 = 1 << 7;
/// Print every value as `#` and hexadecimal.
const DUMP_ALL: u16 = 1 << 8;
/// Print a value that is not a character string as `#` and hexadecimal.
const DUMP_NOSTR: u16 = 1 << 9;
/// Dump a value's DER encoding rather than its contents octets.
const DUMP_DER: u16 = 1 << 10;
/// Dump the values of attribute types OpenSSL has no name for.
const DUMP_UNKNOWN: u16 = 1 << 11;
/// Print the RDNs, and the attributes of each, last first.
const DN_REV: u16 = 1 << 12;
/// Pad attribute type names to a column.
const ALIGN: u16 = 1 << 13;
/// Put a space on each side of `=`.
const SPACE_EQ: u16 = 1 << 14;

/// The flags any escaping turns on, under which a backslash prints as
/// `\\`.
const ESCAPES: u16 = ESC_2253 | ESC_2254 | ESC_CTRL | ESC_MSB | USE_QUOTE;

/// The separators between RDNs and between the attributes of one RDN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Separator {
    /// `,` and `+` (`sep_comma_plus`).
    CommaPlus,
    /// `, ` and ` + ` (`sep_comma_plus_space`).
    CommaPlusSpace,
    /// `; ` and ` + ` (`sep_semi_plus_space`).
    SemicolonPlusSpace,
    /// Each RDN on its own indented line, ` + ` between attributes
    /// (`sep_multiline`).
    Multiline,
}

/// How an attribute type is named.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FieldName {
    /// The short name, such as `CN` (`sname`).
    #[default]
    Short,
    /// The long name, such as `commonName` (`lname`).
    Long,
    /// The dotted object identifier (`oid`).
    Oid,
    /// No name and no `=`, the value alone (`nofname`).
    None,
}

/// Where a name is printed, which settles what the flags leave to the
/// command: how far `sep_multiline` indents each RDN, and what the
/// `compat` form looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NameContext {
    /// After `subject=` or `issuer=` in `x509 -subject -issuer` and
    /// `req -subject`: multiline forms indent each RDN by four spaces (the
    /// command prints a newline after `subject=` first, see
    /// [`NameFlags::is_multiline`]), and `compat` prints the one-line form
    /// `/C=US/O=Org/CN=leaf`.
    Field,
    /// Anywhere else, multiline forms indented by the given number of
    /// spaces, and `compat` printing the one-line form with its first `/`
    /// dropped and `, ` for each `/` that one or two capital letters and `=`
    /// follow: `C=US, O=Org, CN=leaf`. `verify` (the subject line before
    /// each error, `-show_chain`) and `s_client` (`depth=N` lines) indent
    /// by 0; the `Subject:` and `Issuer:` lines of `x509 -text` and
    /// `req -text` by 12.
    Indented(usize),
}

impl NameContext {
    fn indent(self) -> usize {
        match self {
            Self::Field => 4,
            Self::Indented(indent) => indent,
        }
    }
}

/// What one `-nameopt` item does.
#[derive(Clone, Copy)]
enum Item {
    /// A named set, which replaces every flag.
    Set(NameFlags),
    /// One flag.
    Flag(u16),
    Separator(Separator),
    Field(FieldName),
}

/// Every `-nameopt` item, by name; names are matched without regard to
/// case.
const ITEMS: [(&str, Item); 27] = [
    ("compat", Item::Set(NameFlags::COMPAT)),
    ("RFC2253", Item::Set(NameFlags::RFC2253)),
    ("oneline", Item::Set(NameFlags::ONELINE)),
    ("multiline", Item::Set(NameFlags::MULTILINE)),
    ("esc_2253", Item::Flag(ESC_2253)),
    ("esc_2254", Item::Flag(ESC_2254)),
    ("esc_ctrl", Item::Flag(ESC_CTRL)),
    ("esc_msb", Item::Flag(ESC_MSB)),
    ("use_quote", Item::Flag(USE_QUOTE)),
    ("utf8", Item::Flag(UTF8)),
    ("ignore_type", Item::Flag(IGNORE_TYPE)),
    ("show_type", Item::Flag(SHOW_TYPE)),
    ("dump_all", Item::Flag(DUMP_ALL)),
    ("dump_nostr", Item::Flag(DUMP_NOSTR)),
    ("dump_der", Item::Flag(DUMP_DER)),
    ("dump_unknown", Item::Flag(DUMP_UNKNOWN)),
    ("sep_comma_plus", Item::Separator(Separator::CommaPlus)),
    (
        "sep_comma_plus_space",
        Item::Separator(Separator::CommaPlusSpace),
    ),
    (
        "sep_semi_plus_space",
        Item::Separator(Separator::SemicolonPlusSpace),
    ),
    ("sep_multiline", Item::Separator(Separator::Multiline)),
    ("dn_rev", Item::Flag(DN_REV)),
    ("nofname", Item::Field(FieldName::None)),
    ("sname", Item::Field(FieldName::Short)),
    ("lname", Item::Field(FieldName::Long)),
    ("oid", Item::Field(FieldName::Oid)),
    ("align", Item::Flag(ALIGN)),
    ("space_eq", Item::Flag(SPACE_EQ)),
];

/// A `-nameopt` value that names no flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NameOptionError {
    /// An item that is no flag or named set; `openssl` prints its usage
    /// hint and stops.
    Unknown(String),
    /// An empty item, as in `oneline,,lname`: `openssl` ignores the whole
    /// value, and so does [`NameOptions::push`].
    Empty,
}

impl fmt::Display for NameOptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(item) => write!(f, "unknown -nameopt option: {item}"),
            Self::Empty => f.write_str("empty -nameopt option"),
        }
    }
}

impl core::error::Error for NameOptionError {}

impl NameFlags {
    /// No flag: the old one-line form (`compat`), `/C=US/O=Org/CN=leaf`.
    pub const COMPAT: Self = Self {
        bits: 0,
        separator: None,
        field: FieldName::Short,
    };

    /// `RFC2253`: esc_2253, esc_ctrl, esc_msb, utf8, dump_nostr,
    /// dump_unknown, dump_der, sep_comma_plus, dn_rev and sname.
    pub const RFC2253: Self = Self {
        bits: ESC_2253 | ESC_CTRL | ESC_MSB | UTF8 | DUMP_NOSTR | DUMP_UNKNOWN | DUMP_DER | DN_REV,
        separator: Some(Separator::CommaPlus),
        field: FieldName::Short,
    };

    /// `oneline`: esc_2253, esc_ctrl, esc_msb, utf8, dump_nostr, dump_der,
    /// use_quote, sep_comma_plus_space, space_eq and sname.
    pub const ONELINE: Self = Self {
        bits: ESC_2253 | ESC_CTRL | ESC_MSB | UTF8 | DUMP_NOSTR | DUMP_DER | USE_QUOTE | SPACE_EQ,
        separator: Some(Separator::CommaPlusSpace),
        field: FieldName::Short,
    };

    /// `multiline`: esc_ctrl, esc_msb, sep_multiline, space_eq, lname and
    /// align.
    pub const MULTILINE: Self = Self {
        bits: ESC_CTRL | ESC_MSB | SPACE_EQ | ALIGN,
        separator: Some(Separator::Multiline),
        field: FieldName::Long,
    };

    /// What the commands print with no `-nameopt`. openssl-namedisplay-
    /// options(1) gives esc_ctrl, utf8, dump_unknown, dump_der,
    /// sep_comma_plus_space and sname, but both oracles print an unknown
    /// attribute type's value as text and dump a SEQUENCE value, which is
    /// esc_ctrl, utf8, dump_nostr, sep_comma_plus_space and sname.
    pub const DEFAULT: Self = Self {
        bits: ESC_CTRL | UTF8 | DUMP_NOSTR,
        separator: Some(Separator::CommaPlusSpace),
        field: FieldName::Short,
    };

    /// The flags of one `-nameopt` value on their own, as when it is the
    /// first on a command line.
    ///
    /// # Errors
    ///
    /// The first item that is empty or names nothing.
    pub fn parse(value: &str) -> Result<Self, NameOptionError> {
        Self::COMPAT.apply(value)
    }

    /// These flags with the items of one `-nameopt` value applied in turn:
    /// a comma-separated list of flags and named sets, each optionally
    /// after `-`, matched without regard to case and to white space around
    /// it. A named set replaces every flag; a flag turns on, a separator or
    /// field name replaces the one set; with `-`, a flag turns off, a
    /// separator or field name is cleared, and a named set clears each of
    /// its flags.
    ///
    /// # Errors
    ///
    /// The first item that is empty or names nothing.
    pub fn apply(self, value: &str) -> Result<Self, NameOptionError> {
        value.split(',').try_fold(self, |flags, item| {
            let item = item.trim();
            let (off, name) = match item.strip_prefix('-') {
                Some(name) => (true, name),
                None => (false, item),
            };
            if name.is_empty() {
                return Err(NameOptionError::Empty);
            }
            let Some(&(_, effect)) = ITEMS
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
            else {
                return Err(NameOptionError::Unknown(item.into()));
            };
            Ok(flags.with(effect, off))
        })
    }

    fn with(mut self, item: Item, off: bool) -> Self {
        match (item, off) {
            (Item::Set(set), false) => return set,
            (Item::Set(set), true) => {
                self.bits &= !set.bits;
                if set.separator.is_some() {
                    self.separator = None;
                }
                if set.field != FieldName::Short {
                    self.field = FieldName::Short;
                }
            }
            (Item::Flag(bit), false) => self.bits |= bit,
            (Item::Flag(bit), true) => self.bits &= !bit,
            (Item::Separator(separator), false) => self.separator = Some(separator),
            (Item::Separator(_), true) => self.separator = None,
            (Item::Field(field), false) => self.field = field,
            (Item::Field(_), true) => self.field = FieldName::Short,
        }
        self
    }

    /// Whether each RDN prints on its own line (`sep_multiline`), so that
    /// `x509` and `req` print a newline after `subject=`.
    pub fn is_multiline(self) -> bool {
        self.separator == Some(Separator::Multiline)
    }

    fn has(self, bit: u16) -> bool {
        self.bits & bit != 0
    }
}

/// The `-nameopt` options of one command line: the binaries' default until
/// the first, which replaces it; each later one applies to what the
/// earlier ones made.
///
/// ```
/// use oxi_ssl_x509::name::{NameFlags, NameOptions};
///
/// let mut options = NameOptions::new();
/// assert_eq!(options.flags(), NameFlags::DEFAULT);
/// options.push("lname")?;
/// options.push("sep_comma_plus")?;
/// assert_eq!(options.flags(), NameFlags::parse("lname,sep_comma_plus")?);
/// # Ok::<(), oxi_ssl_x509::name::NameOptionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameOptions {
    flags: NameFlags,
    given: bool,
}

impl Default for NameOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl NameOptions {
    /// No `-nameopt` yet: [`NameFlags::DEFAULT`].
    pub fn new() -> Self {
        Self {
            flags: NameFlags::DEFAULT,
            given: false,
        }
    }

    /// Applies one `-nameopt` value. A value with an empty item changes
    /// nothing but the first value's replacing the default, as in both
    /// oracles.
    ///
    /// # Errors
    ///
    /// [`NameOptionError::Unknown`] for an item that names nothing; the
    /// flags are left as they were.
    pub fn push(&mut self, value: &str) -> Result<(), NameOptionError> {
        let base = if self.given {
            self.flags
        } else {
            NameFlags::COMPAT
        };
        match base.apply(value) {
            Ok(flags) => self.flags = flags,
            Err(NameOptionError::Empty) => self.flags = base,
            Err(err) => return Err(err),
        }
        self.given = true;
        Ok(())
    }

    /// The flags the options make.
    pub fn flags(&self) -> NameFlags {
        self.flags
    }
}

/// The short and long name OpenSSL gives an object identifier, if it
/// knows one, as `-nameopt sname` and `lname` print an attribute type.
///
/// ```
/// use oxi_ssl_x509::name::{attribute, object_name};
///
/// assert_eq!(object_name(&attribute::COMMON_NAME), Some(("CN", "commonName")));
/// ```
pub fn object_name(oid: &ObjectIdentifier) -> Option<(&'static str, &'static str)> {
    objects::OBJECTS
        .binary_search_by(|(contents, _, _)| (*contents).cmp(oid.as_bytes()))
        .ok()
        .and_then(|index| objects::OBJECTS.get(index))
        .map(|&(_, short, long)| (short, long))
}

/// The object identifier a short or long name names, as OpenSSL looks one
/// up for `-subj`, configuration files and `ASN1:OID:`: a short name
/// first, then a long name, matched with case significant, so `CN` and
/// `commonName` name 2.5.4.3 and `cn` names nothing. No name in 4.1.1's
/// table is one object's short name and another's long name. Last come
/// the other names 4.1.1 lists for an object that prints under its own,
/// as `identified-organization` for 1.3 (`ORG`).
///
/// ```
/// use oxi_ssl_x509::name::{attribute, object_by_name};
///
/// assert_eq!(object_by_name("CN"), Some(attribute::COMMON_NAME));
/// assert_eq!(object_by_name("commonName"), Some(attribute::COMMON_NAME));
/// assert_eq!(object_by_name("cn"), None);
/// assert_eq!(object_by_name("identified-organization"), object_by_name("ORG"));
/// assert_eq!(
///     object_by_name("dstu4145be").map(|oid| oid.to_string()).as_deref(),
///     Some("1.2.804.2.1.1.1.1.3.1.1.1.1")
/// );
/// ```
pub fn object_by_name(name: &str) -> Option<ObjectIdentifier> {
    let contents = objects::OBJECTS
        .iter()
        .find(|(_, short, _)| *short == name)
        .or_else(|| objects::OBJECTS.iter().find(|(_, _, long)| *long == name))
        .map(|&(contents, _, _)| contents)
        .or_else(|| {
            objects::ALIASES
                .iter()
                .find(|(alias, _)| *alias == name)
                .map(|&(_, contents)| contents)
        })?;
    <ObjectIdentifier as oxi_ssl_asn1::Primitive>::decode(contents).ok()
}

impl Name {
    /// The name as `openssl` prints it under `flags` in `context`, as
    /// octets: without `utf8`, characters up to 0xff print as one octet
    /// each, and `ignore_type` prints content octets as they are.
    ///
    /// ```
    /// use oxi_ssl_x509::{AttributeValue, Name, name::{attribute, NameContext, NameFlags}};
    ///
    /// let name = Name::from_attributes([
    ///     (attribute::COUNTRY, AttributeValue::Printable("US".into())),
    ///     (attribute::COMMON_NAME, AttributeValue::Utf8("a,b".into())),
    /// ]);
    /// assert_eq!(name.print(NameFlags::DEFAULT, NameContext::Field), b"C=US, CN=a,b");
    /// assert_eq!(name.print(NameFlags::RFC2253, NameContext::Field), b"CN=a\\,b,C=US");
    /// assert_eq!(name.print(NameFlags::ONELINE, NameContext::Field), b"C = US, CN = \"a,b\"");
    /// assert_eq!(name.print(NameFlags::COMPAT, NameContext::Field), b"/C=US/CN=a,b");
    /// assert_eq!(name.print(NameFlags::COMPAT, NameContext::Indented(0)), b"C=US, CN=a,b");
    /// ```
    pub fn print(&self, flags: NameFlags, context: NameContext) -> Vec<u8> {
        let mut out = Vec::new();
        if flags == NameFlags::COMPAT {
            let oneline = self.oneline();
            match context {
                NameContext::Field => out = oneline,
                NameContext::Indented(_) => comma_form(&oneline, &mut out),
            }
            return out;
        }
        let (rdn_separator, attribute_separator): (&[u8], &[u8]) = match flags.separator {
            Some(Separator::CommaPlus) => (b",", b"+"),
            Some(Separator::CommaPlusSpace) | None => (b", ", b" + "),
            Some(Separator::SemicolonPlusSpace) => (b"; ", b" + "),
            Some(Separator::Multiline) => (b"\n", b" + "),
        };
        let indent = if flags.is_multiline() {
            context.indent()
        } else {
            0
        };
        out.resize(indent, b' ');
        let reversed = flags.has(DN_REV);
        let in_order = |count: usize| {
            (0..count).map(move |index| if reversed { count - 1 - index } else { index })
        };
        for (position, index) in in_order(self.rdns.len()).enumerate() {
            let Some(rdn) = self.rdns.get(index) else {
                continue;
            };
            if position > 0 {
                out.extend_from_slice(rdn_separator);
                if flags.is_multiline() {
                    out.resize(out.len() + indent, b' ');
                }
            }
            for (position, index) in in_order(rdn.attributes.len()).enumerate() {
                if position > 0 {
                    out.extend_from_slice(attribute_separator);
                }
                if let Some(attribute) = rdn.attributes.get(index) {
                    print_attribute(attribute, flags, &mut out);
                }
            }
        }
        out
    }

    /// The old one-line form: `/TYPE=value` for each RDN, `+` before each
    /// further attribute of one, short names, and each value's contents
    /// octets with `/` and `+` escaped by a backslash and octets outside
    /// 0x20 to 0x7e as `\xHH`.
    fn oneline(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for rdn in &self.rdns {
            for (index, attribute) in rdn.attributes.iter().enumerate() {
                out.push(if index == 0 { b'/' } else { b'+' });
                match object_name(&attribute.oid) {
                    Some((short, _)) => out.extend_from_slice(short.as_bytes()),
                    None => out.extend_from_slice(dotted(&attribute.oid).as_bytes()),
                }
                out.push(b'=');
                for &octet in &contents(&attribute.value) {
                    match octet {
                        b'/' | b'+' => out.extend_from_slice(&[b'\\', octet]),
                        0x20..=0x7e => out.push(octet),
                        _ => {
                            out.extend_from_slice(b"\\x");
                            push_hex(octet, &mut out);
                        }
                    }
                }
            }
        }
        out
    }
}

/// The one-line form without its first octet, and `, ` for each `/` that
/// one or two capital letters and `=` follow.
fn comma_form(oneline: &[u8], out: &mut Vec<u8>) {
    let rest = oneline.get(1..).unwrap_or_default();
    for (index, &octet) in rest.iter().enumerate() {
        let after = rest.get(index + 1..).unwrap_or_default();
        let capitals = after.iter().take_while(|c| c.is_ascii_uppercase()).count();
        if octet == b'/' && (1..=2).contains(&capitals) && after.get(capitals) == Some(&b'=') {
            out.extend_from_slice(b", ");
        } else {
            out.push(octet);
        }
    }
}

fn dotted(oid: &ObjectIdentifier) -> String {
    use alloc::string::ToString;
    oid.to_string()
}

fn push_hex(octet: u8, out: &mut Vec<u8>) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    out.push(DIGITS[usize::from(octet >> 4)]);
    out.push(DIGITS[usize::from(octet & 0x0f)]);
}

/// One attribute: its type's name, `=`, and its value.
fn print_attribute(attribute: &AttributeTypeAndValue, flags: NameFlags, out: &mut Vec<u8>) {
    let known = object_name(&attribute.oid);
    let (name, width) = match (flags.field, known) {
        (FieldName::None, _) => (None, 0),
        (FieldName::Short, Some((short, _))) => (Some(String::from(short)), 10),
        (FieldName::Long, Some((_, long))) => (Some(String::from(long)), 25),
        (FieldName::Short | FieldName::Long | FieldName::Oid, _) => {
            (Some(dotted(&attribute.oid)), 0)
        }
    };
    if let Some(name) = name {
        out.extend_from_slice(name.as_bytes());
        if flags.has(ALIGN) && name.len() < width {
            out.resize(out.len() + width - name.len(), b' ');
        }
        out.extend_from_slice(if flags.has(SPACE_EQ) { b" = " } else { b"=" });
    }
    print_value(&attribute.value, known.is_some(), flags, out);
}

/// The string type's name as `show_type` prints it, which is
/// `asn1parse`'s name for the tag.
fn type_name(value: &AttributeValue) -> &'static str {
    match value {
        AttributeValue::Utf8(_) => "UTF8STRING",
        AttributeValue::Printable(_) => "PRINTABLESTRING",
        AttributeValue::Ia5(_) => "IA5STRING",
        AttributeValue::Numeric(_) => "NUMERICSTRING",
        AttributeValue::Visible(_) => "VISIBLESTRING",
        AttributeValue::Teletex(_) => "T61STRING",
        AttributeValue::Bmp(_) => "BMPSTRING",
        AttributeValue::Universal(_) => "UNIVERSALSTRING",
        AttributeValue::Other(any) => universal_type_name(any.tag()),
    }
}

fn universal_type_name(tag: Tag) -> &'static str {
    const NAMES: [&str; 31] = [
        "EOC",
        "BOOLEAN",
        "INTEGER",
        "BIT STRING",
        "OCTET STRING",
        "NULL",
        "OBJECT",
        "OBJECT DESCRIPTOR",
        "EXTERNAL",
        "REAL",
        "ENUMERATED",
        "EMBEDDED PDV",
        "UTF8STRING",
        "RELATIVE OID",
        "TIME",
        "<ASN1 15>",
        "SEQUENCE",
        "SET",
        "NUMERICSTRING",
        "PRINTABLESTRING",
        "T61STRING",
        "VIDEOTEXSTRING",
        "IA5STRING",
        "UTCTIME",
        "GENERALIZEDTIME",
        "GRAPHICSTRING",
        "VISIBLESTRING",
        "GENERALSTRING",
        "UNIVERSALSTRING",
        "<ASN1 29>",
        "BMPSTRING",
    ];
    match tag.class() {
        oxi_ssl_asn1::Class::Universal => usize::try_from(tag.number())
            .ok()
            .and_then(|number| NAMES.get(number))
            .copied()
            .unwrap_or("UNKNOWN"),
        _ => "UNKNOWN",
    }
}

/// The value's contents octets as `openssl` holds them: a string's
/// contents, and the whole encoding of any other element.
fn contents(value: &AttributeValue) -> Vec<u8> {
    match value {
        AttributeValue::Other(_) => der(value),
        _ => {
            let encoded = der(value);
            let mut reader = oxi_ssl_asn1::Reader::new(&encoded);
            reader
                .read_element()
                .map(|element| element.contents().to_vec())
                .unwrap_or_default()
        }
    }
}

fn der(value: &AttributeValue) -> Vec<u8> {
    let mut writer = Writer::new();
    value.encode(&mut writer);
    writer.into_vec()
}

/// One value: its type when `show_type` asks, then its hexadecimal dump
/// or its characters, escaped.
fn print_value(value: &AttributeValue, known: bool, flags: NameFlags, out: &mut Vec<u8>) {
    if flags.has(SHOW_TYPE) {
        out.extend_from_slice(type_name(value).as_bytes());
        out.push(b':');
    }
    let string = !matches!(value, AttributeValue::Other(_));
    let dump = flags.has(DUMP_ALL)
        || (flags.has(DUMP_UNKNOWN) && !known)
        || (flags.has(DUMP_NOSTR) && !flags.has(IGNORE_TYPE) && !string);
    if dump {
        out.push(b'#');
        let octets = if flags.has(DUMP_DER) {
            der(value)
        } else {
            contents(value)
        };
        for octet in octets {
            push_hex(octet, out);
        }
        return;
    }
    let characters = characters(value, flags);
    let mut text = Vec::new();
    let mut quote = false;
    let last = characters.len().saturating_sub(1);
    for (index, &character) in characters.iter().enumerate() {
        let (first, last) = (index == 0, index == last);
        if flags.has(UTF8) {
            let mut buffer = [0; 4];
            let encoded = char::from_u32(character)
                .map_or(&[][..], |c| c.encode_utf8(&mut buffer).as_bytes());
            for &octet in encoded {
                quote |= escape(octet, first, last, flags, &mut text);
            }
        } else if character > 0xffff {
            text.extend_from_slice(b"\\W");
            for octet in character.to_be_bytes() {
                push_hex(octet, &mut text);
            }
        } else if let Ok(octet) = u8::try_from(character) {
            quote |= escape(octet, first, last, flags, &mut text);
        } else {
            text.extend_from_slice(b"\\U");
            for octet in character.to_be_bytes().get(2..).unwrap_or_default() {
                push_hex(*octet, &mut text);
            }
        }
    }
    if quote {
        out.push(b'"');
        out.extend_from_slice(&text);
        out.push(b'"');
    } else {
        out.extend_from_slice(&text);
    }
}

/// The value's characters: one per content octet under `ignore_type` and
/// for the one-octet string types (TeletexString read as Latin-1), and
/// the decoded characters of a UTF8String, BMPString or UniversalString.
fn characters(value: &AttributeValue, flags: NameFlags) -> Vec<u32> {
    let octets = || contents(value).into_iter().map(u32::from).collect();
    if flags.has(IGNORE_TYPE) {
        return octets();
    }
    match value {
        AttributeValue::Utf8(text)
        | AttributeValue::Bmp(text)
        | AttributeValue::Universal(text) => text.chars().map(u32::from).collect(),
        _ => octets(),
    }
}

/// Writes one octet escaped under `flags`, and says whether the value
/// needs quotes instead (`use_quote` with an RFC 2253 special other than
/// `"` and `\`, which are always escaped). A one-character value is only
/// last, so a lone `#` is not escaped.
fn escape(octet: u8, first: bool, last: bool, flags: NameFlags, out: &mut Vec<u8>) -> bool {
    if flags.has(ESC_2253) {
        let quotable = matches!(octet, b',' | b'+' | b'<' | b'>' | b';')
            || (octet == b' ' && (first || last))
            || (octet == b'#' && first && !last);
        if matches!(octet, b'"' | b'\\') {
            out.extend_from_slice(&[b'\\', octet]);
            return false;
        }
        if quotable {
            if flags.has(USE_QUOTE) {
                out.push(octet);
                return true;
            }
            out.extend_from_slice(&[b'\\', octet]);
            return false;
        }
    }
    let hex = (flags.has(ESC_2254) && matches!(octet, 0 | b'(' | b')' | b'*' | b'\\'))
        || (flags.has(ESC_CTRL) && (octet < 0x20 || octet == 0x7f))
        || (flags.has(ESC_MSB) && octet >= 0x80);
    if hex {
        out.push(b'\\');
        push_hex(octet, out);
    } else if octet == b'\\' && flags.bits & ESCAPES != 0 {
        out.extend_from_slice(b"\\\\");
    } else {
        out.push(octet);
    }
    false
}
