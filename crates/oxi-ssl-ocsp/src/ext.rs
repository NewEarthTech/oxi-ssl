//! Extension lists as OCSP carries them (RFC 6960 section 4.4), and the
//! nonce (RFC 8954).

use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Reader, Tag, Writer};
use oxi_ssl_x509::{Extension, Extensions};

use crate::{Error, oid};

/// Reads `Extensions ::= SEQUENCE OF Extension` inside its explicit tag,
/// as OpenSSL reads an OCSP extension list ([`Extensions::decode_list`]):
/// an extension may appear twice and its critical flag may be written out
/// as FALSE, and the list may be empty, which RFC 5280's `SIZE (1..MAX)`
/// forbids.
pub(crate) fn decode(reader: &mut Reader<'_>, max: usize) -> Result<Vec<Extension>, Error> {
    Ok(Extensions::decode_list(reader, max)?)
}

/// Writes a list inside `[number] EXPLICIT`, or nothing for an empty one.
pub(crate) fn encode(writer: &mut Writer, number: u32, list: &[Extension]) {
    if list.is_empty() {
        return;
    }
    writer.explicit(number, |w| Extensions::encode_list(w, list));
}

/// The first extension with `oid` in `list`, as OpenSSL looks one up.
pub(crate) fn find<'a>(list: &'a [Extension], oid: &ObjectIdentifier) -> Option<&'a Extension> {
    list.iter().find(|extension| extension.oid() == oid)
}

/// The nonce extension OpenSSL writes: `value` as an OCTET STRING inside
/// the extnValue (RFC 8954 section 2.1), not critical.
///
/// # Errors
///
/// [`Error::InvalidValue`] for an empty nonce.
pub fn nonce_extension(value: &[u8]) -> Result<Extension, Error> {
    if value.is_empty() {
        return Err(Error::InvalidValue);
    }
    let mut writer = Writer::new();
    writer.element(Tag::OCTET_STRING, value);
    Ok(Extension::new(oid::NONCE, false, writer.into_vec())?)
}
