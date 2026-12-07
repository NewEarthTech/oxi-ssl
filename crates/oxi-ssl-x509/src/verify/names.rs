//! Distinguished-name comparison and the subject-name hash a hashed trust
//! directory files certificates under.
//!
//! RFC 5280 section 7.1 compares names after LDAP StringPrep (RFC 4518):
//! insignificant spaces dropped and case folded. The canonical form here is
//! the one whose SHA-1 gives `openssl x509 -hash` on every certificate of the
//! system trust store and on crafted names (docs/research/x509-oracle.md):
//! each RDN as a SET OF, with no enclosing SEQUENCE; each UTF8String,
//! PrintableString, IA5String, BMPString, UniversalString, VisibleString,
//! and TeletexString (read as Latin-1) rewritten as a UTF8String with
//! leading and trailing white space removed, inner runs of white space made
//! one space, and ASCII letters lowercased; a NumericString and any other
//! value as read.

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{Tag, Writer};
use oxi_ssl_hash::{Digest, Sha1};

use crate::{AttributeValue, Name};

impl Name {
    /// The name's canonical encoding (module docs): two names match, as
    /// path validation and `X509_NAME_cmp` compare them, when their
    /// canonical encodings are equal.
    pub fn canonical(&self) -> Vec<u8> {
        canonical(self)
    }
}

/// The canonical encoding of `name`: two names match when their canonical
/// encodings are equal.
pub(crate) fn canonical(name: &Name) -> Vec<u8> {
    let mut writer = Writer::new();
    for rdn in name.rdns() {
        writer.set_of(|w| {
            for attribute in rdn.attributes() {
                w.sequence(|w| {
                    w.write(attribute.oid());
                    canonical_value(w, attribute.value());
                });
            }
        });
    }
    writer.into_vec()
}

/// The canonical encoding of each RDN of `name` on its own: name
/// constraints compare directory names RDN by RDN.
pub(crate) fn canonical_rdns(name: &Name) -> Vec<Vec<u8>> {
    name.rdns()
        .iter()
        .map(|rdn| canonical(&Name::new(alloc::vec![rdn.clone()])))
        .collect()
}

fn canonical_value(writer: &mut Writer, value: &AttributeValue) {
    let folded = match value {
        AttributeValue::Numeric(_) => None,
        AttributeValue::Teletex(octets) => Some(octets.iter().map(|&b| char::from(b)).collect()),
        _ => value.as_str().map(String::from),
    };
    match folded {
        Some(text) => writer.element(Tag::UTF8_STRING, fold(&text).as_bytes()),
        None => {
            let mut raw = Writer::new();
            value.encode(&mut raw);
            let der = raw.into_vec();
            if let Ok(element) = oxi_ssl_asn1::Reader::new(&der).read_element() {
                writer.element(element.tag(), element.contents());
            }
        }
    }
}

/// White space trimmed, inner runs made one space, ASCII lowercased.
fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for c in text.trim_matches(is_space).chars() {
        if is_space(c) {
            pending_space = true;
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
}

/// The hash `openssl x509 -hash` prints for a name, and the stem of the
/// file names `openssl rehash` gives certificates in a hashed directory:
/// the first four octets of the SHA-1 of the canonical encoding, read
/// little-endian.
///
/// ```
/// use oxi_ssl_x509::{subject_hash, AttributeValue, Name, name::attribute};
///
/// let name = Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("Root".into()))]);
/// let same = Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Printable("  root ".into()))]);
/// assert_eq!(subject_hash(&name), subject_hash(&same));
/// ```
pub fn subject_hash(name: &Name) -> u32 {
    canonical_hash(&canonical(name))
}

/// [`subject_hash`] of the name whose canonical encoding is `canonical`.
pub(crate) fn canonical_hash(canonical: &[u8]) -> u32 {
    let digest = Sha1::digest(canonical);
    let mut first = [0u8; 4];
    first.copy_from_slice(digest.get(..4).unwrap_or(&[0; 4]));
    u32::from_le_bytes(first)
}

#[cfg(test)]
mod tests {
    use super::fold;

    #[test]
    fn fold_trims_collapses_and_lowercases_ascii() {
        assert_eq!(fold("  Foo \t  Bar\n"), "foo bar");
        assert_eq!(fold("ÉCOLE"), "École");
        assert_eq!(fold(""), "");
    }
}
