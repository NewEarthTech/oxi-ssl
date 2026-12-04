use alloc::vec::Vec;

use crate::reader::split_element;
use crate::{Class, Primitive, Tag};

/// Builds DER into a `Vec<u8>`.
///
/// Nested constructed elements take a closure that writes the contents, and
/// the writer fills in each length afterwards, so callers never compute one.
/// A closure's return value passes through, so a closure can return a
/// `Result` that the caller then propagates.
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

    /// The DER written so far.
    pub fn into_vec(self) -> Vec<u8> {
        self.out
    }

    /// Writes a primitive element with tag `tag` and the given contents, as
    /// they are.
    pub fn element(&mut self, tag: Tag, contents: &[u8]) {
        self.with_length(tag, |w| w.out.extend_from_slice(contents));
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
        self.with_length(Tag::SET, |w| {
            let start = w.out.len();
            let result = f(w);
            let components = w.out.split_off(start);
            w.out.extend(sorted_elements(&components));
            result
        })
    }

    /// Writes `[number] EXPLICIT` around the element that `f` writes.
    pub fn explicit<R>(&mut self, number: u32, f: impl FnOnce(&mut Self) -> R) -> R {
        self.with_length(Tag::context_constructed(number), f)
    }

    /// Writes a value of a primitive type under its universal tag.
    pub fn write<'a, T: Primitive<'a>>(&mut self, value: &T) {
        self.with_length(T::TAG, |w| value.encode(&mut w.out));
    }

    /// Writes `[number] IMPLICIT T`.
    pub fn write_implicit<'a, T: Primitive<'a>>(&mut self, number: u32, value: &T) {
        self.with_length(T::TAG.implicit(number), |w| value.encode(&mut w.out));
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
        self.with_length(Tag::INTEGER, |w| push_unsigned(&mut w.out, magnitude));
    }

    fn with_length<R>(&mut self, tag: Tag, f: impl FnOnce(&mut Self) -> R) -> R {
        push_tag(&mut self.out, tag);
        let start = self.out.len();
        let result = f(self);
        let len = self.out.len() - start;
        if len < 0x80 {
            self.out.insert(start, len as u8);
        } else {
            let be = len.to_be_bytes();
            let skip = be.iter().take_while(|&&octet| octet == 0).count();
            let count = (be.len() - skip) as u8;
            let octets = core::iter::once(0x80 | count).chain(be.into_iter().skip(skip));
            self.out.splice(start..start, octets);
        }
        result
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

/// The elements of `components` sorted by encoding. Every element in
/// `components` came from this writer, so each one splits off whole.
fn sorted_elements(components: &[u8]) -> Vec<u8> {
    let mut elements = Vec::new();
    let mut rest = components;
    while !rest.is_empty() {
        let Ok((_, _, after)) = split_element(rest) else {
            elements.push(rest);
            break;
        };
        let (element, after) = rest.split_at(rest.len() - after.len());
        elements.push(element);
        rest = after;
    }
    elements.sort_unstable();
    elements.concat()
}
