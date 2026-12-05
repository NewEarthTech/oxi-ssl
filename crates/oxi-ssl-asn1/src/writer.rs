use alloc::vec::Vec;
use core::ops::Range;

use zeroize::Zeroize;

use crate::reader::split_element;
use crate::{Class, Primitive, Tag};

/// Builds DER into a `Vec<u8>`.
///
/// Nested constructed elements take a closure that writes the contents, and
/// the writer fills in each length afterwards, so callers never compute one.
/// A closure's return value passes through, so a closure can return a
/// `Result` that the caller then propagates.
///
/// The writer may hold private keys. When its buffer fills, it copies into a
/// new allocation and zeroizes the old one, so growth leaves no copy behind in
/// freed memory, and it zeroizes its buffer on drop. The buffer that
/// [`Writer::into_vec`] returns is the caller's to zeroize.
///
/// ```
/// use oxi_ssl_asn1::{Null, ObjectIdentifier, Writer};
///
/// const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.1");
///
/// let mut writer = Writer::new();
/// writer.sequence(|w| {
///     w.write(&RSA_ENCRYPTION);
///     w.write(&Null);
/// });
/// assert_eq!(
///     writer.into_vec(),
///     [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00],
/// );
/// ```
#[derive(Default)]
pub struct Writer {
    out: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    pub const fn new() -> Self {
        Self { out: Vec::new() }
    }

    /// An empty writer whose buffer holds `capacity` bytes before it grows.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            out: Vec::with_capacity(capacity),
        }
    }

    /// The DER written so far.
    pub fn into_vec(mut self) -> Vec<u8> {
        core::mem::take(&mut self.out)
    }

    /// Writes a primitive element with tag `tag` and the given contents, as
    /// they are.
    pub fn element(&mut self, tag: Tag, contents: &[u8]) {
        self.with_length(tag, |w| w.extend(contents));
    }

    /// Writes a constructed element with tag `tag` whose contents `f` writes.
    pub fn constructed<R>(&mut self, tag: Tag, f: impl FnOnce(&mut Self) -> R) -> R {
        self.with_length(tag, f)
    }

    /// Writes a SEQUENCE or SEQUENCE OF whose components `f` writes.
    pub fn sequence<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        self.with_length(Tag::SEQUENCE, f)
    }

    /// Writes a SET OF whose components `f` writes, then sorts the components
    /// into the ascending order of their encodings that DER requires
    /// (X.690 11.6).
    pub fn set_of<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        self.sorted(Tag::SET, f)
    }

    /// Writes a constructed element with tag `tag` whose components `f`
    /// writes, sorted as a SET OF is.
    pub(crate) fn sorted<R>(&mut self, tag: Tag, f: impl FnOnce(&mut Self) -> R) -> R {
        self.with_length(tag, |w| {
            let start = w.out.len();
            let result = f(w);
            if let Some(components) = w.out.get_mut(start..) {
                sort_elements(components);
            }
            result
        })
    }

    /// Writes `[number] EXPLICIT` around the element that `f` writes.
    pub fn explicit<R>(&mut self, number: u32, f: impl FnOnce(&mut Self) -> R) -> R {
        self.with_length(Tag::context_constructed(number), f)
    }

    /// Writes a value of a primitive type under its universal tag.
    pub fn write<'a, T: Primitive<'a>>(&mut self, value: &T) {
        self.with_length(T::TAG, |w| w.encode(value));
    }

    /// Writes `[number] IMPLICIT T`.
    pub fn write_implicit<'a, T: Primitive<'a>>(&mut self, number: u32, value: &T) {
        self.with_length(T::TAG.implicit(number), |w| w.encode(value));
    }

    /// Writes an INTEGER from big-endian two's-complement bytes, dropping
    /// leading octets that only repeat the sign. Empty input writes zero.
    pub fn integer(&mut self, twos_complement: &[u8]) {
        let mut minimal = twos_complement;
        while let [first, rest @ ..] = minimal
            && let Some(&second) = rest.first()
            && ((*first == 0x00 && second < 0x80) || (*first == 0xff && second >= 0x80))
        {
            minimal = rest;
        }
        let contents = if minimal.is_empty() {
            &[0][..]
        } else {
            minimal
        };
        self.element(Tag::INTEGER, contents);
    }

    /// Writes a non-negative INTEGER from big-endian unsigned bytes, such as
    /// an RSA modulus. Empty input writes zero.
    pub fn unsigned_integer(&mut self, magnitude: &[u8]) {
        self.with_length(Tag::INTEGER, |w| {
            w.reserve(magnitude.len().saturating_add(1));
            push_unsigned(&mut w.out, magnitude);
        });
    }

    /// Writes the identifier, the contents that `f` writes, then the length
    /// octets, and rotates the length octets into place in front of the
    /// contents.
    fn with_length<R>(&mut self, tag: Tag, f: impl FnOnce(&mut Self) -> R) -> R {
        self.reserve(tag_len(tag));
        push_tag(&mut self.out, tag);
        let start = self.out.len();
        let result = f(self);
        let len = self.out.len() - start;
        let mut octets = [0u8; 1 + size_of::<usize>()];
        let count = if len < 0x80 {
            octets[0] = len as u8;
            1
        } else {
            let be = len.to_be_bytes();
            let skip = be.iter().take_while(|&&octet| octet == 0).count();
            let significant = be.get(skip..).unwrap_or_default();
            octets[0] = 0x80 | significant.len() as u8;
            for (slot, octet) in octets[1..].iter_mut().zip(significant) {
                *slot = *octet;
            }
            1 + significant.len()
        };
        self.extend(&octets[..count]);
        if let Some(element) = self.out.get_mut(start..) {
            element.rotate_right(count);
        }
        result
    }

    /// Appends the contents octets of `value`. `Primitive::encode` appends to
    /// a scratch vector, zeroized once copied. The scratch starts empty, so
    /// for this crate's types a reallocation there copies at most a leading
    /// sign or unused-bits octet, never the bytes of a value.
    fn encode<'a, T: Primitive<'a>>(&mut self, value: &T) {
        let mut contents = Vec::new();
        value.encode(&mut contents);
        self.extend(&contents);
        contents.zeroize();
    }

    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        self.out.extend_from_slice(bytes);
    }

    /// Makes room for `additional` more bytes without letting `Vec` move the
    /// buffer itself: a full buffer is copied into a new allocation at least
    /// twice its size, and the old one is zeroized before it is freed.
    fn reserve(&mut self, additional: usize) {
        if self.out.capacity() - self.out.len() >= additional {
            return;
        }
        let needed = self.out.len().saturating_add(additional);
        let mut grown = Vec::with_capacity(needed.max(self.out.capacity().saturating_mul(2)));
        grown.extend_from_slice(&self.out);
        self.out.zeroize();
        self.out = grown;
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.out.zeroize();
    }
}

/// Appends the minimal INTEGER contents for an unsigned big-endian value.
pub(crate) fn push_unsigned(out: &mut Vec<u8>, magnitude: &[u8]) {
    let mut digits = magnitude;
    while let [0, rest @ ..] = digits {
        digits = rest;
    }
    match digits.first() {
        None => out.push(0),
        Some(&top) if top >= 0x80 => out.push(0),
        Some(_) => {}
    }
    out.extend_from_slice(digits);
}

/// How many identifier octets `tag` takes.
pub(crate) const fn tag_len(tag: Tag) -> usize {
    let number = tag.number();
    if number < 31 {
        1
    } else {
        1 + (u32::BITS - number.leading_zeros()).div_ceil(7) as usize
    }
}

/// How many length octets a length of `len` takes in DER.
pub(crate) const fn length_len(len: usize) -> usize {
    if len < 0x80 {
        1
    } else {
        1 + (usize::BITS - len.leading_zeros()).div_ceil(8) as usize
    }
}

fn push_tag(out: &mut Vec<u8>, tag: Tag) {
    let class = match tag.class() {
        Class::Universal => 0x00,
        Class::Application => 0x40,
        Class::ContextSpecific => 0x80,
        Class::Private => 0xc0,
    };
    let form = if tag.is_constructed() { 0x20 } else { 0x00 };
    let number = tag.number();
    if number < 31 {
        out.push(class | form | number as u8);
        return;
    }
    out.push(class | form | 0x1f);
    let septets = (u32::BITS - number.leading_zeros()).div_ceil(7);
    for index in (0..septets).rev() {
        let septet = (number >> (7 * index)) as u8 & 0x7f;
        out.push(if index == 0 { septet } else { septet | 0x80 });
    }
}

/// Sorts the elements in `components` by encoding, in place. Every element
/// came from this writer, so each one splits off whole. The sorted copy is
/// sized once and zeroized after use.
fn sort_elements(components: &mut [u8]) {
    let mut ranges: Vec<Range<usize>> = Vec::new();
    let mut rest: &[u8] = components;
    let mut offset = 0;
    while !rest.is_empty() {
        let len = match split_element(rest) {
            Ok((_, _, after)) => rest.len() - after.len(),
            Err(_) => rest.len(),
        };
        ranges.push(offset..offset + len);
        offset += len;
        rest = rest.get(len..).unwrap_or_default();
    }
    let element = |range: &Range<usize>| components.get(range.clone()).unwrap_or_default();
    ranges.sort_unstable_by(|a, b| element(a).cmp(element(b)));
    let mut sorted = Vec::with_capacity(components.len());
    for range in &ranges {
        sorted.extend_from_slice(element(range));
    }
    components.copy_from_slice(&sorted);
    sorted.zeroize();
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::Writer;
    use crate::{BitString, Integer, Null, ObjectIdentifier, OctetString, Tag};

    /// DER built the plain way: each length worked out from the finished
    /// contents, with no buffer management.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let len = contents.len();
        let mut out = vec![tag];
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let significant: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|&octet| octet == 0)
                .collect();
            out.push(0x80 | significant.len() as u8);
            out.extend_from_slice(&significant);
        }
        out.extend_from_slice(contents);
        out
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    /// Lengths on each side of every change in the count of length octets up
    /// to three, and sizes that make the buffer grow inside an element.
    const LENGTHS: [usize; 14] = [
        0, 1, 2, 127, 128, 129, 255, 256, 257, 4095, 65_535, 65_536, 65_537, 300_000,
    ];

    #[test]
    fn nested_elements_match_the_plain_encoding_at_every_length() {
        for len in LENGTHS {
            let body = pattern(len);
            let mut writer = Writer::new();
            writer.sequence(|w| {
                w.write(&0u64);
                w.sequence(|w| w.write(&Null));
                w.explicit(0, |w| w.write(&OctetString::new(&body)));
                w.write_implicit(1, &OctetString::new(&body));
                w.element(Tag::BIT_STRING, &body);
            });
            let inner = [
                tlv(0x02, &[0]),
                tlv(0x30, &tlv(0x05, &[])),
                tlv(0xa0, &tlv(0x04, &body)),
                tlv(0x81, &body),
                tlv(0x03, &body),
            ]
            .concat();
            assert_eq!(writer.into_vec(), tlv(0x30, &inner), "length {len}");
        }
    }

    #[test]
    fn deep_nesting_matches_the_plain_encoding() {
        fn nest(w: &mut Writer, depth: usize, body: &[u8]) {
            if depth == 0 {
                w.write(&OctetString::new(body));
            } else {
                w.sequence(|w| nest(w, depth - 1, body));
            }
        }
        let body = pattern(70_000);
        let mut writer = Writer::new();
        nest(&mut writer, 40, &body);
        let mut expected = tlv(0x04, &body);
        for _ in 0..40 {
            expected = tlv(0x30, &expected);
        }
        assert_eq!(writer.into_vec(), expected);
    }

    #[test]
    fn set_of_sorts_components_by_encoding() {
        let long = pattern(300);
        let mut writer = Writer::new();
        writer.set_of(|w| {
            w.write(&OctetString::new(&long));
            w.write(&Null);
            w.write(&3u64);
            w.write(&OctetString::new(&[0xff]));
            w.write(&1u64);
        });
        let mut components = [
            tlv(0x04, &long),
            tlv(0x05, &[]),
            tlv(0x02, &[3]),
            tlv(0x04, &[0xff]),
            tlv(0x02, &[1]),
        ];
        components.sort();
        assert_eq!(writer.into_vec(), tlv(0x31, &components.concat()));
    }

    #[test]
    fn integers_bit_strings_and_identifiers_match_the_plain_encoding() {
        let magnitude = [vec![0x80], pattern(512)].concat();
        let bits = pattern(200);
        let oid = ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.2");
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.unsigned_integer(&magnitude);
            w.integer(&[0x00, 0x00, 0x80]);
            w.write(&Integer::new(&[0xff, 0x7f]).expect("minimal INTEGER"));
            w.write(&BitString::new(0, &bits).expect("valid BIT STRING"));
            w.write(&oid);
            w.write(&u64::MAX);
        });
        let inner = [
            tlv(0x02, &[vec![0x00], magnitude].concat()),
            tlv(0x02, &[0x00, 0x80]),
            tlv(0x02, &[0xff, 0x7f]),
            tlv(0x03, &[vec![0x00], bits].concat()),
            tlv(0x06, oid.as_bytes()),
            tlv(
                0x02,
                &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ]
        .concat();
        assert_eq!(writer.into_vec(), tlv(0x30, &inner));
    }
}
