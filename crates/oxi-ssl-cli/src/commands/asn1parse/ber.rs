//! BER as `asn1parse` reads it: element headers by the oracle's lenient
//! rules, the line it prints for each element, and the values
//! `-strparse` digs into.
//!
//! oxi-ssl-asn1's [`Reader`](oxi_ssl::asn1::Reader) reads DER and refuses
//! the rest, but `asn1parse` exists to show BER and broken encodings, so
//! the walk here reads headers itself and hands typed contents, object
//! identifiers among them, to oxi-ssl-asn1 where its rules agree.
//!
//! A header is a tag and a length. A tag number past 30 takes base-128
//! octets, a leading `0x80` among them, up to 2^31 - 1; a length takes up
//! to eight significant octets after any number of leading zeros, at most
//! 2^63 - 1, or the indefinite form on a constructed element. A header
//! that runs past the data, or a length past what is left, is an error.

use std::fmt::Write as _;

use oxi_ssl::asn1::{ObjectIdentifier, Primitive};
use oxi_ssl::bignum::Uint;

use super::super::hexdump;

/// How deep constructed elements nest before the walk stops.
pub const MAX_DEPTH: usize = 128;

/// The longest OBJECT the oracle prints as an identifier, in contents
/// octets; a longer valid one prints as `:<INVALID>` and a hex dump of its
/// contents. The bound also keeps the decimal arcs, whose cost grows with
/// the square of an arc's length, cheap.
const MAX_OBJECT_TEXT: usize = 586;

/// The class of a tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Universal,
    Application,
    Context,
    Private,
}

/// One element's header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub class: Class,
    pub constructed: bool,
    pub number: u32,
    /// The contents' length; 0 for the indefinite form.
    pub len: usize,
    pub indefinite: bool,
    /// The bytes of the identifier and length octets.
    pub header_len: usize,
}

impl Header {
    /// Reads the header at the start of `data`, whose end is as far as
    /// the element may reach. `None` when the header is cut off or broken,
    /// or its length runs past the data.
    pub fn read(data: &[u8]) -> Option<Self> {
        let first = *data.first()?;
        let class = match first >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::Context,
            _ => Class::Private,
        };
        let constructed = first & 0x20 != 0;
        let mut at = 1;
        let number = if first & 0x1f == 0x1f {
            let mut number: u32 = 0;
            loop {
                let byte = *data.get(at)?;
                at += 1;
                number = (number << 7) | u32::from(byte & 0x7f);
                if byte & 0x80 == 0 {
                    break;
                }
                if number > (i32::MAX as u32) >> 7 {
                    return None;
                }
            }
            number
        } else {
            u32::from(first & 0x1f)
        };
        let length = *data.get(at)?;
        at += 1;
        let (len, indefinite) = match length {
            0x80 if constructed => (0, true),
            0x80 => return None,
            short if short < 0x80 => (usize::from(short), false),
            long => {
                let count = usize::from(long & 0x7f);
                let octets = data.get(at..at + count)?;
                at += count;
                let significant = octets
                    .iter()
                    .position(|&octet| octet != 0)
                    .map_or(&[][..], |start| &octets[start..]);
                if significant.len() > 8 {
                    return None;
                }
                let value = significant
                    .iter()
                    .fold(0u64, |value, &octet| value << 8 | u64::from(octet));
                if value > i64::MAX as u64 {
                    return None;
                }
                (usize::try_from(value).ok()?, false)
            }
        };
        if !indefinite && len > data.len() - at {
            return None;
        }
        Some(Self {
            class,
            constructed,
            number,
            len,
            indefinite,
            header_len: at,
        })
    }

    fn is_universal(&self, number: u32) -> bool {
        self.class == Class::Universal && self.number == number
    }
}

/// The whole encoding of the element at the start of `data`, through the
/// end-of-contents octets of an indefinite length.
pub fn element(data: &[u8]) -> Option<&[u8]> {
    let header = Header::read(data)?;
    let len = if header.indefinite {
        indefinite_len(data.get(header.header_len..)?, 0)?
    } else {
        header.len
    };
    data.get(..header.header_len + len)
}

/// The name `asn1parse` prints for a tag. A private tag's name ends in a
/// space, which shows when the name fills its column.
pub fn tag_name(header: &Header) -> String {
    let number = header.number;
    match header.class {
        Class::Context => format!("cont [ {number} ]"),
        Class::Application => format!("appl [ {number} ]"),
        Class::Private => format!("priv [ {number} ] "),
        Class::Universal => {
            universal_name(number).map_or_else(|| format!("<ASN1 {number}>"), str::to_string)
        }
    }
}

/// The name of a universal type the oracle's table has.
pub fn universal_name(number: u32) -> Option<&'static str> {
    Some(match number {
        0 => "EOC",
        1 => "BOOLEAN",
        2 => "INTEGER",
        3 => "BIT STRING",
        4 => "OCTET STRING",
        5 => "NULL",
        6 => "OBJECT",
        7 => "OBJECT DESCRIPTOR",
        8 => "EXTERNAL",
        9 => "REAL",
        10 => "ENUMERATED",
        12 => "UTF8STRING",
        16 => "SEQUENCE",
        17 => "SET",
        18 => "NUMERICSTRING",
        19 => "PRINTABLESTRING",
        20 => "T61STRING",
        21 => "VIDEOTEXSTRING",
        22 => "IA5STRING",
        23 => "UTCTIME",
        24 => "GENERALIZEDTIME",
        25 => "GRAPHICSTRING",
        26 => "VISIBLESTRING",
        27 => "GENERALSTRING",
        28 => "UNIVERSALSTRING",
        30 => "BMPSTRING",
        _ => return None,
    })
}

/// How much of the contents `-dump` and `-dlimit` show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dump {
    /// No dump: values the oracle has no text for print nothing.
    Off,
    /// The whole contents.
    All,
    /// The first so many bytes.
    First(usize),
}

/// What the oracle calls an object identifier: a name from `-oid` or its
/// own table, or the dotted form.
pub trait Names {
    /// The long name, or the short one when there is no long name, of
    /// the identifier whose contents octets are `contents`.
    fn name(&self, contents: &[u8]) -> Option<String>;
}

/// Writes the oracle's lines for `data`, the elements at depth 0, and
/// whether the walk ended without an error. An error line ends it:
/// `Error in encoding` or `BAD RECURSION DEPTH`.
pub fn print(data: &[u8], indent: bool, dump: Dump, names: &dyn Names, out: &mut Vec<u8>) -> bool {
    let mut walk = Walk {
        data,
        indent,
        dump,
        names,
        out,
    };
    walk.level(0, data.len(), 0).is_ok()
}

struct Walk<'a> {
    data: &'a [u8],
    indent: bool,
    dump: Dump,
    names: &'a dyn Names,
    out: &'a mut Vec<u8>,
}

/// How a level of the walk ended without an error.
struct Ended {
    /// Where the walk stopped.
    at: usize,
    /// Whether an end-of-contents element stopped it.
    eoc: bool,
}

impl Walk<'_> {
    /// The elements from `start` to `end` at `depth`, up to the first
    /// end-of-contents element.
    fn level(&mut self, start: usize, end: usize, depth: usize) -> Result<Ended, ()> {
        if depth > MAX_DEPTH {
            self.out.extend_from_slice(b"BAD RECURSION DEPTH\n");
            return Err(());
        }
        let mut at = start;
        while at < end {
            let rest = self.data.get(at..end).unwrap_or_default();
            let Some(header) = Header::read(rest) else {
                self.out.extend_from_slice(b"Error in encoding\n");
                return Err(());
            };
            self.line_start(at, depth, &header);
            let contents = at + header.header_len;
            if header.constructed {
                self.out.push(b'\n');
                if header.indefinite {
                    let mut inner = contents;
                    loop {
                        let ended = self.level(inner, end, depth + 1)?;
                        inner = ended.at;
                        if ended.eoc || inner >= end {
                            break;
                        }
                    }
                    at = inner;
                } else {
                    let stop = contents + header.len;
                    let mut inner = contents;
                    while inner < stop {
                        inner = self.level(inner, stop, depth + 1)?.at;
                    }
                    at = stop;
                }
            } else {
                let value = self
                    .data
                    .get(contents..contents + header.len)
                    .unwrap_or_default();
                self.value(&header, value);
                at = contents + header.len;
                if header.is_universal(0) {
                    return Ok(Ended { at, eoc: true });
                }
            }
        }
        Ok(Ended { at, eoc: false })
    }

    /// The offset, depth, header and contents lengths, form, and padded
    /// type name of an element.
    fn line_start(&mut self, at: usize, depth: usize, header: &Header) {
        let mut line = format!("{at:5}:d={depth:<2} hl={} l=", header.header_len);
        if header.indefinite {
            line.push_str("inf  ");
        } else {
            let _ = write!(line, "{:4} ", header.len);
        }
        line.push_str(if header.constructed {
            "cons: "
        } else {
            "prim: "
        });
        if self.indent {
            line.extend(std::iter::repeat_n(' ', depth));
        }
        let _ = write!(line, "{:<18}", tag_name(header));
        self.out.extend_from_slice(line.as_bytes());
    }

    /// What follows a primitive element's type name, through the end of
    /// its line and any dump.
    fn value(&mut self, header: &Header, value: &[u8]) {
        if header.class != Class::Universal {
            self.out.push(b'\n');
            return;
        }
        match header.number {
            1 => {
                let text = match value {
                    [byte] => format!(":{byte}"),
                    [] => ":BAD BOOLEAN:[]".to_string(),
                    [first, ..] => format!(":BAD BOOLEAN:{first}:[{}]", upper_hex(value)),
                };
                self.text(text.as_bytes());
            }
            2 | 10 => {
                let text = match integer_magnitude(value) {
                    Some((negative, magnitude)) => {
                        let sign = if negative { "-" } else { "" };
                        let digits = if magnitude.is_empty() {
                            "00".to_string()
                        } else {
                            upper_hex(&magnitude)
                        };
                        format!(":{sign}{digits}")
                    }
                    None => {
                        let name = if header.number == 2 {
                            "INTEGER"
                        } else {
                            "ENUMERATED"
                        };
                        format!(":BAD {name}:[{}]", upper_hex(value))
                    }
                };
                self.text(text.as_bytes());
            }
            4 => {
                if !value.is_empty() && value.iter().all(|&byte| printable(byte)) {
                    self.out.push(b':');
                    self.text(value);
                } else if value.is_empty() {
                    self.out.push(b'\n');
                } else if self.dump == Dump::Off {
                    let text = format!("[HEX DUMP]:{}", upper_hex(value));
                    self.text(text.as_bytes());
                } else {
                    self.dumped(value);
                }
            }
            6 if valid_oid(value) && value.len() > MAX_OBJECT_TEXT => {
                self.out.extend_from_slice(b":<INVALID>");
                self.text(hexdump(value, 0).as_bytes());
            }
            6 => {
                let text = if valid_oid(value) {
                    format!(
                        ":{}",
                        self.names.name(value).unwrap_or_else(|| dotted(value))
                    )
                } else {
                    format!(":BAD OBJECT:[{}]", upper_hex(value))
                };
                self.text(text.as_bytes());
            }
            12 | 18 | 19 | 20 | 22 | 23 | 24 | 26 => {
                self.out.push(b':');
                self.text(value);
            }
            30 => self.out.push(b'\n'),
            _ => self.dumped(value),
        }
    }

    /// `text`, then the end of the line.
    fn text(&mut self, text: &[u8]) {
        self.out.extend_from_slice(text);
        self.out.push(b'\n');
    }

    /// The end of the line, then the contents as a hex dump when `-dump`
    /// or `-dlimit` asks for one.
    fn dumped(&mut self, value: &[u8]) {
        self.out.push(b'\n');
        let shown = match self.dump {
            Dump::Off => return,
            Dump::All => value,
            Dump::First(limit) => value.get(..limit).unwrap_or(value),
        };
        if !shown.is_empty() {
            self.out.extend_from_slice(hexdump(shown, 6).as_bytes());
        }
    }
}

/// Whether the oracle prints an OCTET STRING's byte as text.
fn printable(byte: u8) -> bool {
    matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r')
}

/// `bytes` as upper-case hex.
pub fn upper_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02X}");
        out
    })
}

/// An INTEGER's sign and magnitude, without leading zeros, or `None` for
/// contents that are empty or not in their shortest form.
fn integer_magnitude(value: &[u8]) -> Option<(bool, Vec<u8>)> {
    let (&first, rest) = value.split_first()?;
    if let Some(&second) = rest.first()
        && ((first == 0 && second < 0x80) || (first == 0xff && second >= 0x80))
    {
        return None;
    }
    let negative = first & 0x80 != 0;
    let mut magnitude = value.to_vec();
    if negative {
        for byte in &mut magnitude {
            *byte = !*byte;
        }
        for byte in magnitude.iter_mut().rev() {
            let (sum, carry) = byte.overflowing_add(1);
            *byte = sum;
            if !carry {
                break;
            }
        }
    }
    let start = magnitude
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(magnitude.len());
    Some((negative, magnitude.split_off(start)))
}

/// Whether contents octets encode an object identifier as OpenSSL reads
/// one: at least one octet, no subidentifier starting with `0x80`, and a
/// last octet that ends its subidentifier.
pub fn valid_oid(contents: &[u8]) -> bool {
    let Some(&last) = contents.last() else {
        return false;
    };
    last & 0x80 == 0
        && contents
            .split_inclusive(|&octet| octet & 0x80 == 0)
            .all(|subidentifier| subidentifier.first() != Some(&0x80))
}

/// The dotted form of valid contents octets, every arc in decimal however
/// large.
pub fn dotted(contents: &[u8]) -> String {
    let mut out = String::new();
    for (index, subidentifier) in contents
        .split_inclusive(|&octet| octet & 0x80 == 0)
        .enumerate()
    {
        let value = arc(subidentifier);
        if index == 0 {
            let small = value.as_limbs().iter().skip(1).all(|&limb| limb == 0);
            let low = value.as_limbs().first().copied().unwrap_or(0);
            let (root, base) = match (small, low) {
                (true, 0..40) => (0, 0),
                (true, 40..80) => (1, 40),
                _ => (2, 80),
            };
            let mut rest = value.clone();
            rest.sub_assign(&Uint::from_u64(base, 1));
            let _ = write!(out, "{root}.{}", rest.to_decimal_vartime());
        } else {
            let _ = write!(out, ".{}", value.to_decimal_vartime());
        }
    }
    out
}

/// A subidentifier's value from its base-128 octets.
fn arc(octets: &[u8]) -> Uint {
    let bits = 7 * octets.len();
    let mut bytes = vec![0u8; bits.div_ceil(8)];
    for (index, &octet) in octets.iter().rev().enumerate() {
        for bit in 0..7 {
            if octet >> bit & 1 == 1 {
                let place = 7 * index + bit;
                let len = bytes.len();
                if let Some(byte) = bytes.get_mut(len - 1 - place / 8) {
                    *byte |= 1 << (place % 8);
                }
            }
        }
    }
    Uint::from_be_bytes(&bytes)
}

/// The identifier valid contents octets encode, when it fits oxi-ssl's
/// type, for looking its name up.
pub fn identifier(contents: &[u8]) -> Option<ObjectIdentifier> {
    if contents.len() > ObjectIdentifier::MAX_LEN {
        return None;
    }
    <ObjectIdentifier as Primitive>::decode(contents).ok()
}

/// What `-strparse` finds at an offset: the bytes to parse next, a type
/// it cannot look into, or nothing it can read. OpenSSL reads the element
/// as a value of any type: a constructed string's segments are joined
/// whatever their tags, a UTCTime must hold 13 bytes at least and a
/// GeneralizedTime 15, a BMPString an even count and a UniversalString a
/// multiple of 4, and a BIT STRING's unused bits are cleared.
#[derive(Debug, PartialEq, Eq)]
pub enum Dig {
    /// The bytes to parse next: a SEQUENCE's, a SET's, or a tagged
    /// element's whole encoding, or the contents of any other type.
    Bytes(Vec<u8>),
    /// A BOOLEAN, NULL, or OBJECT, which hold no bytes to parse.
    Opaque(&'static str),
    /// No element of its type starts there.
    Broken,
}

/// Reads the element at the start of `data` as OpenSSL reads a value of
/// any type, for `-strparse`.
pub fn dig(data: &[u8]) -> Dig {
    let Some(header) = Header::read(data) else {
        return Dig::Broken;
    };
    let whole = |header: &Header| -> Option<Vec<u8>> {
        let len = if header.indefinite {
            header.header_len + indefinite_len(data.get(header.header_len..)?, 0)?
        } else {
            header.header_len + header.len
        };
        data.get(..len).map(<[u8]>::to_vec)
    };
    if header.class != Class::Universal || matches!(header.number, 16 | 17) {
        if matches!(header.number, 16 | 17)
            && header.class == Class::Universal
            && !header.constructed
        {
            return Dig::Broken;
        }
        return whole(&header).map_or(Dig::Broken, Dig::Bytes);
    }
    let Some(contents) = contents(data, &header) else {
        return Dig::Broken;
    };
    match header.number {
        1 if !header.constructed && contents.len() == 1 => Dig::Opaque("BOOLEAN"),
        5 if !header.constructed && contents.is_empty() => Dig::Opaque("NULL"),
        6 if !header.constructed && valid_oid(&contents) => Dig::Opaque("OBJECT"),
        1 | 5 | 6 => Dig::Broken,
        2 | 10 => match integer_magnitude(&contents) {
            Some((_, magnitude)) if !header.constructed => Dig::Bytes(if magnitude.is_empty() {
                vec![0]
            } else {
                magnitude
            }),
            _ => Dig::Broken,
        },
        3 => match contents.split_first() {
            Some((&unused, bits)) if unused <= 7 => {
                let mut bits = bits.to_vec();
                if let Some(last) = bits.last_mut() {
                    *last &= 0xff << unused;
                }
                Dig::Bytes(bits)
            }
            _ => Dig::Broken,
        },
        30 if contents.len() % 2 != 0 => Dig::Broken,
        28 if contents.len() % 4 != 0 => Dig::Broken,
        23 if contents.len() < 13 => Dig::Broken,
        24 if contents.len() < 15 => Dig::Broken,
        _ => Dig::Bytes(contents),
    }
}

/// An element's contents, a constructed string's segments joined.
fn contents(data: &[u8], header: &Header) -> Option<Vec<u8>> {
    let body = data.get(header.header_len..)?;
    if !header.constructed {
        return body.get(..header.len).map(<[u8]>::to_vec);
    }
    collect(body, header, 0).map(|(joined, _)| joined)
}

/// The joined segments of constructed contents `body`, and how many bytes
/// they took, end-of-contents octets included. Only the two octets `00 00`
/// end contents: in a definite length they are an error, and indefinite
/// contents must end with them.
fn collect(body: &[u8], header: &Header, depth: usize) -> Option<(Vec<u8>, usize)> {
    if depth > MAX_DEPTH {
        return None;
    }
    let region = if header.indefinite {
        body
    } else {
        body.get(..header.len)?
    };
    let mut joined = Vec::new();
    let mut at = 0;
    loop {
        let rest = region.get(at..)?;
        if rest.is_empty() && !header.indefinite {
            return Some((joined, at));
        }
        if rest.starts_with(&[0, 0]) {
            return header.indefinite.then_some((joined, at + 2));
        }
        let segment = Header::read(rest)?;
        let inner = rest.get(segment.header_len..)?;
        let used = if segment.constructed {
            let (part, used) = collect(inner, &segment, depth + 1)?;
            joined.extend(part);
            used
        } else {
            joined.extend_from_slice(inner.get(..segment.len)?);
            segment.len
        };
        at += segment.header_len + used;
    }
}

/// The length of indefinite-length contents through their end-of-contents
/// octets, `00 00`.
fn indefinite_len(body: &[u8], depth: usize) -> Option<usize> {
    if depth > MAX_DEPTH {
        return None;
    }
    let mut at = 0;
    loop {
        let rest = body.get(at..)?;
        if rest.starts_with(&[0, 0]) {
            return Some(at + 2);
        }
        let header = Header::read(rest)?;
        let inner = if header.indefinite {
            indefinite_len(rest.get(header.header_len..)?, depth + 1)?
        } else {
            header.len
        };
        at += header.header_len + inner;
    }
}

#[cfg(test)]
mod tests {
    use super::{Dig, Dump, Header, Names, dig, dotted, integer_magnitude, print};

    struct NoNames;

    impl Names for NoNames {
        fn name(&self, _: &[u8]) -> Option<String> {
            None
        }
    }

    fn lines(der: &[u8], indent: bool, dump: Dump) -> (bool, String) {
        let mut out = Vec::new();
        let ok = print(der, indent, dump, &NoNames, &mut out);
        (ok, String::from_utf8_lossy(&out).into_owned())
    }

    #[test]
    fn headers_follow_the_oracles_rules() {
        let read = |hex: &[u8]| Header::read(hex).map(|h| (h.number, h.len, h.header_len));
        assert_eq!(read(&[0x04, 0x81, 0x00]), Some((4, 0, 3)));
        assert_eq!(
            read(&[0x04, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]),
            Some((4, 1, 11))
        );
        assert_eq!(read(&[0x1f, 0x80, 0x80, 0x01, 0x01, 0x00]), Some((1, 1, 5)));
        assert_eq!(
            read(&[0x9f, 0x84, 0xcc, 0xd8, 0x85, 0x52, 0x00]),
            Some((1_234_567_890, 0, 7))
        );
        assert_eq!(
            read(&[0x9f, 0x87, 0xff, 0xff, 0xff, 0x7f, 0x00]),
            Some((i32::MAX as u32, 0, 7))
        );
        assert_eq!(read(&[0x9f, 0x88, 0x80, 0x80, 0x80, 0x00, 0x00]), None);
        for broken in [
            &[0x04, 0x80][..],
            &[0x04, 0x80, 0, 0],
            &[0x04, 0x81],
            &[0x04, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x04, 0x88, 0x80, 0, 0, 0, 0, 0, 0, 0],
            &[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00],
            &[0x1f],
            &[0x30],
            &[],
        ] {
            assert_eq!(Header::read(broken), None, "{broken:02x?}");
        }
    }

    #[test]
    fn values_print_as_the_oracle_prints_them() {
        let one = |der: &[u8]| {
            let (_, text) = lines(der, false, Dump::Off);
            text.get(47..).unwrap_or_default().trim_end().to_string()
        };
        assert_eq!(one(&[0x01, 0x01, 0xff]), ":255");
        assert_eq!(one(&[0x01, 0x00]), ":BAD BOOLEAN:[]");
        assert_eq!(one(&[0x01, 0x02, 0xff, 0x00]), ":BAD BOOLEAN:255:[FF00]");
        assert_eq!(one(&[0x02, 0x02, 0xff, 0x7f]), ":-81");
        assert_eq!(one(&[0x02, 0x02, 0x00, 0x80]), ":80");
        assert_eq!(one(&[0x02, 0x01, 0x00]), ":00");
        assert_eq!(one(&[0x0a, 0x02, 0xff, 0x80]), ":BAD ENUMERATED:[FF80]");
        assert_eq!(one(&[0x06, 0x00]), ":BAD OBJECT:[]");
        assert_eq!(one(&[0x04, 0x02, 0x0a, 0x41]), ":\nA");
        assert_eq!(one(&[0x04, 0x02, 0x0b, 0x41]), "[HEX DUMP]:0B41");
    }

    #[test]
    fn integers_need_their_shortest_form() {
        assert_eq!(integer_magnitude(&[0xff, 0x00]), Some((true, vec![1, 0])));
        assert_eq!(integer_magnitude(&[0x80]), Some((true, vec![0x80])));
        assert_eq!(integer_magnitude(&[0x00, 0x01]), None);
        assert_eq!(integer_magnitude(&[]), None);
    }

    #[test]
    fn arcs_of_any_size_print_in_decimal() {
        assert_eq!(dotted(&[0x2a, 0x03, 0x04]), "1.2.3.4");
        assert_eq!(dotted(&[0x88, 0x37, 0x01]), "2.999.1");
        let big = [
            0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
            0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ];
        assert_eq!(
            dotted(&[[0x2a].as_slice(), &big].concat()),
            "1.2.10889035741470030830827987437816582766592"
        );
    }

    #[test]
    fn levels_end_where_the_oracle_ends_them() {
        let (ok, text) = lines(&[0x30, 0x80, 0x02, 0x01, 0x01], false, Dump::Off);
        assert!(ok, "{text}");
        let (ok, text) = lines(&[0x00, 0x00, 0x02, 0x01, 0x01], false, Dump::Off);
        assert!(ok && text.lines().count() == 1, "{text}");
        let (ok, text) = lines(&[0x30, 0x04, 0x00, 0x00, 0x02, 0x01], false, Dump::Off);
        assert!(!ok && text.ends_with("Error in encoding\n"), "{text}");
    }

    #[test]
    fn nesting_stops_past_128() {
        let mut der = Vec::new();
        for _ in 0..130 {
            der.extend_from_slice(&[0x30, 0x80]);
        }
        let (ok, text) = lines(&der, false, Dump::Off);
        assert!(!ok && text.ends_with("BAD RECURSION DEPTH\n"));
        assert_eq!(text.lines().count(), 130);
    }

    #[test]
    fn digging_takes_contents_or_whole_encodings() {
        assert_eq!(
            dig(&[0x30, 0x03, 0x02, 0x01, 0x01]),
            Dig::Bytes(vec![0x30, 0x03, 0x02, 0x01, 0x01])
        );
        assert_eq!(dig(&[0x03, 0x02, 0x07, 0xff]), Dig::Bytes(vec![0x80]));
        assert_eq!(
            dig(&[0x24, 0x80, 0x04, 0x01, 0x61, 0x04, 0x01, 0x62, 0x00, 0x00]),
            Dig::Bytes(b"ab".to_vec())
        );
        assert_eq!(dig(&[0x06, 0x01, 0x2a]), Dig::Opaque("OBJECT"));
        assert_eq!(dig(&[0x01, 0x02, 0x00, 0x00]), Dig::Broken);
        assert_eq!(dig(&[0x02, 0x01, 0xff]), Dig::Bytes(vec![0x01]));
        assert_eq!(dig(&[0x02, 0x01, 0x00]), Dig::Bytes(vec![0x00]));
        assert_eq!(dig(&[0x02, 0x02, 0x00, 0x01]), Dig::Broken);
        assert_eq!(dig(&[0x05, 0x00]), Dig::Opaque("NULL"));
        assert_eq!(dig(&[0x01, 0x01, 0xff]), Dig::Opaque("BOOLEAN"));
        assert_eq!(dig(&[0x22, 0x03, 0x02, 0x01, 0x05]), Dig::Broken);
        assert_eq!(dig(&[0x03, 0x02, 0x08, 0xff]), Dig::Broken);
        assert_eq!(dig(&[0x03, 0x02, 0x00, 0xff]), Dig::Bytes(vec![0xff]));
        assert_eq!(
            dig(&[
                0x23, 0x80, 0x03, 0x02, 0x00, 0x61, 0x04, 0x01, 0x62, 0x00, 0x00
            ]),
            Dig::Bytes(b"ab".to_vec())
        );
        assert_eq!(dig(&[0x10, 0x01, 0x00]), Dig::Broken);
        assert_eq!(dig(&[0x30, 0x80, 0x02, 0x01, 0x01]), Dig::Broken);
        assert_eq!(
            dig(&[0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00, 0x05]),
            Dig::Bytes(vec![0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00])
        );
        assert_eq!(
            dig(&[0x9f, 0x22, 0x01, 0x41]),
            Dig::Bytes(vec![0x9f, 0x22, 0x01, 0x41])
        );
        assert_eq!(dig(&[0x1f, 0x22, 0x01, 0x41]), Dig::Bytes(vec![0x41]));
        assert_eq!(dig(&[0x26, 0x03, 0x06, 0x01, 0x2a]), Dig::Broken);
        // A nested indefinite segment ends with its own two zero octets,
        // and an element with tag 0 but a length does not end anything:
        // both as the oracle's -strparse -out wrote them.
        assert_eq!(
            dig(&[
                0x24, 0x80, 0x24, 0x80, 0x04, 0x01, 0x61, 0x00, 0x00, 0x04, 0x01, 0x62, 0x00, 0x00
            ]),
            Dig::Bytes(b"ab".to_vec())
        );
        assert_eq!(
            dig(&[0x30, 0x80, 0x00, 0x01, 0xff, 0x00, 0x00]),
            Dig::Bytes(vec![0x30, 0x80, 0x00, 0x01, 0xff, 0x00, 0x00])
        );
    }

    #[test]
    fn digging_checks_lengths_as_d2i_does() {
        let utc = |len: u8| {
            let mut der = vec![0x17, len];
            der.extend(std::iter::repeat_n(b'0', usize::from(len)));
            dig(&der) != Dig::Broken
        };
        let generalized = |len: u8| {
            let mut der = vec![0x18, len];
            der.extend(std::iter::repeat_n(b'0', usize::from(len)));
            dig(&der) != Dig::Broken
        };
        assert_eq!(
            [utc(12), utc(13), generalized(14), generalized(15)],
            [false, true, false, true]
        );
        assert_eq!(dig(&[0x1e, 0x01, 0x41]), Dig::Broken);
        assert_eq!(dig(&[0x1e, 0x02, 0x00, 0x41]), Dig::Bytes(vec![0, 0x41]));
        assert_eq!(dig(&[0x1c, 0x02, 0x00, 0x41]), Dig::Broken);
        assert_eq!(
            dig(&[0x1c, 0x04, 0, 0, 0, 0x41]),
            Dig::Bytes(vec![0, 0, 0, 0x41])
        );
        // End-of-contents octets end indefinite contents and break
        // definite ones; a tag 0 element of another length is a segment.
        assert_eq!(dig(&[0x24, 0x02, 0x00, 0x00]), Dig::Broken);
        assert_eq!(
            dig(&[0x24, 0x03, 0x00, 0x01, 0x61]),
            Dig::Bytes(b"a".to_vec())
        );
        assert_eq!(dig(&[0x24, 0x80, 0x04, 0x01, 0x61]), Dig::Broken);
    }
}
