//! `-certopt ext_parse`: an extension value with no printer shown as
//! OpenSSL 4.1.1 shows it, one line per BER element as `asn1parse -i`
//! lays them out, octet and bit strings dumped in hex
//! (docs/research/cli-x509.md, "`ext_parse`"). Kept apart from the
//! `asn1parse` command's printer until the two meet.

use oxi_ssl::asn1::ObjectIdentifier;
use oxi_ssl::x509::name::object_name;

/// How deep constructed elements may nest before the value counts as
/// malformed.
const MAX_DEPTH: usize = 64;

/// Appends the parse of `value` to `out`, and whether every element read;
/// on the first that does not, the lines so far stay and the oracle's
/// `Error in encoding` line follows.
pub(super) fn parse(out: &mut Vec<u8>, value: &[u8]) -> bool {
    let ok = elements(out, value, 0, 0).is_some_and(|end| end == value.len());
    if !ok {
        out.extend_from_slice(b"Error in encoding\n");
    }
    ok
}

/// One element's identifier and length octets.
struct Header {
    class: u8,
    constructed: bool,
    number: u32,
    /// The identifier and length octets' count.
    size: usize,
    /// `None` for the indefinite form.
    length: Option<usize>,
}

fn header(bytes: &[u8]) -> Option<Header> {
    let first = *bytes.first()?;
    let mut at = 1;
    let mut number = u32::from(first & 0x1f);
    if number == 0x1f {
        number = 0;
        loop {
            let byte = *bytes.get(at)?;
            at += 1;
            number = number
                .checked_mul(128)?
                .checked_add(u32::from(byte & 0x7f))?;
            if byte & 0x80 == 0 {
                break;
            }
        }
    }
    let first_length = *bytes.get(at)?;
    at += 1;
    let length = match first_length {
        0x80 => None,
        short if short < 0x80 => Some(usize::from(short)),
        long => {
            let count = usize::from(long & 0x7f);
            let octets = bytes.get(at..at.checked_add(count)?)?;
            at += count;
            Some(octets.iter().try_fold(0usize, |value, &octet| {
                value.checked_mul(256)?.checked_add(usize::from(octet))
            })?)
        }
    };
    Some(Header {
        class: first >> 6,
        constructed: first & 0x20 != 0,
        number,
        size: at,
        length,
    })
}

/// Prints the elements of `bytes`, which starts at `offset` of the value,
/// at `depth`, and gives where they end: the end of `bytes`, or just past
/// the end-of-contents of an indefinite length when `depth` is inside
/// one. `None` on the first element that does not read.
fn elements(out: &mut Vec<u8>, bytes: &[u8], offset: usize, depth: usize) -> Option<usize> {
    let mut at = 0;
    while at < bytes.len() {
        let rest = bytes.get(at..)?;
        let head = header(rest)?;
        // An element longer than what holds it prints no line.
        if let Some(length) = head.length {
            rest.get(head.size..head.size.checked_add(length)?)?;
        }
        let start = offset + at;
        let length_text = head
            .length
            .map_or_else(|| "inf ".to_string(), |l| format!("{l:4}"));
        let kind = if head.constructed { "cons" } else { "prim" };
        let line = format!(
            "{start:5}:d={depth:<2} hl={} l={length_text} {kind}: {:depth$}{:<18}",
            head.size,
            "",
            name(&head)
        );
        out.extend_from_slice(line.as_bytes());
        let body = rest.get(head.size..)?;
        match (head.constructed, head.length) {
            (true, Some(length)) => {
                out.push(b'\n');
                let contents = body.get(..length)?;
                if depth >= MAX_DEPTH
                    || elements(out, contents, start + head.size, depth + 1)? != length
                {
                    return None;
                }
                at += head.size + length;
            }
            (true, None) => {
                out.push(b'\n');
                if depth >= MAX_DEPTH {
                    return None;
                }
                let used = elements(out, body, start + head.size, depth + 1)?;
                at += head.size + used;
            }
            (false, length) => {
                let contents = body.get(..length?)?;
                value(out, &head, contents);
                at += head.size + contents.len();
                if head.class == 0 && head.number == 0 && head.size == 2 && depth > 0 {
                    return Some(at);
                }
            }
        }
    }
    Some(at)
}

/// The tag's name as OpenSSL prints it.
fn name(head: &Header) -> String {
    const UNIVERSAL: [&str; 31] = [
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
        "<ASN1 11>",
        "UTF8STRING",
        "<ASN1 13>",
        "<ASN1 14>",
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
    let number = head.number;
    match head.class {
        0 => usize::try_from(number)
            .ok()
            .and_then(|index| UNIVERSAL.get(index))
            .map_or_else(|| format!("<ASN1 {number}>"), |name| (*name).to_string()),
        1 => format!("appl [ {number} ]"),
        2 => format!("cont [ {number} ]"),
        _ => format!("priv [ {number} ]"),
    }
}

/// What follows a primitive element's name, and its line end.
fn value(out: &mut Vec<u8>, head: &Header, contents: &[u8]) {
    if head.class != 0 {
        out.push(b'\n');
        return;
    }
    match head.number {
        1 => match contents {
            [byte] => out.extend_from_slice(format!(":{byte}").as_bytes()),
            [first, ..] => {
                let hex: String = contents.iter().map(|byte| format!("{byte:02X}")).collect();
                out.extend_from_slice(format!(":BAD BOOLEAN:{first}:[{hex}]").as_bytes());
            }
            [] => out.extend_from_slice(b":BAD BOOLEAN"),
        },
        2 | 10 => {
            out.push(b':');
            out.extend_from_slice(integer(contents).as_bytes());
        }
        6 => {
            let text = <ObjectIdentifier as oxi_ssl::asn1::Primitive>::decode(contents)
                .ok()
                .map(|oid| {
                    object_name(&oid).map_or_else(|| oid.to_string(), |(_, long)| long.into())
                });
            match text {
                Some(text) => {
                    out.push(b':');
                    out.extend_from_slice(text.as_bytes());
                }
                None => out.extend_from_slice(b":BAD OBJECT"),
            }
        }
        12 | 18 | 19 | 20 | 22 | 23 | 24 | 26 => {
            out.push(b':');
            out.extend_from_slice(contents);
        }
        4 if !contents.is_empty() && contents.iter().all(|&b| printable(b)) => {
            out.push(b':');
            out.extend_from_slice(contents);
        }
        3 | 4 if !contents.is_empty() => {
            out.push(b'\n');
            super::hex_dump(out, contents, 6);
            return;
        }
        _ => {}
    }
    out.push(b'\n');
}

/// Whether OpenSSL shows an octet string with this byte as text.
fn printable(byte: u8) -> bool {
    matches!(byte, b' '..=b'~' | b'\n' | b'\r')
}

/// An INTEGER's value in upper-case hex, its sign first, without the sign
/// octet DER adds.
fn integer(contents: &[u8]) -> String {
    let negative = contents.first().is_some_and(|&first| first & 0x80 != 0);
    let mut magnitude: Vec<u8> = if negative {
        let mut bytes: Vec<u8> = contents.iter().map(|&byte| !byte).collect();
        for byte in bytes.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
        bytes
    } else {
        contents.to_vec()
    };
    while magnitude.len() > 1 && magnitude.first() == Some(&0) {
        magnitude.remove(0);
    }
    let hex: String = magnitude.iter().map(|byte| format!("{byte:02X}")).collect();
    if negative { format!("-{hex}") } else { hex }
}
