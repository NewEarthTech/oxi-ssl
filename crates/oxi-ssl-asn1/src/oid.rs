use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::{Error, Primitive, Tag};

/// An OBJECT IDENTIFIER, held as its DER contents octets in a fixed buffer
/// so that a `const` can declare one:
///
/// ```
/// use oxi_ssl_asn1::ObjectIdentifier;
///
/// const ML_KEM_768: ObjectIdentifier = ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.2");
/// assert_eq!(ML_KEM_768.to_string(), "2.16.840.1.101.3.4.4.2");
/// ```
///
/// The contents octets are at most [`ObjectIdentifier::MAX_LEN`], and an
/// arc may be as large as they hold, past `u128::MAX` too:
///
/// ```
/// use oxi_ssl_asn1::ObjectIdentifier;
///
/// let text = "2.25.340282366920938463463374607431768211456";
/// let oid: ObjectIdentifier = text.parse().unwrap();
/// assert_eq!(oid.to_string(), text);
/// ```
///
/// DER makes the encoding unique, so two identifiers are equal when their
/// contents octets are.
#[derive(Clone)]
pub struct ObjectIdentifier {
    len: u8,
    bytes: [u8; Self::MAX_LEN],
}

impl ObjectIdentifier {
    /// The most contents octets an identifier holds. The longest identifiers
    /// in X.509 use stay under 40.
    pub const MAX_LEN: usize = 127;

    /// Parses dotted decimal text such as `"1.2.840.113549"` at compile time.
    ///
    /// # Panics
    ///
    /// When `text` is not a valid identifier. In a `const` that is a compile
    /// error. Parse text from input with [`str::parse`] instead.
    pub const fn from_dotted(text: &str) -> Self {
        let mut oid = Self::empty();
        match parse_dotted(text.as_bytes(), &mut oid.bytes) {
            Ok(len) => {
                oid.len = len as u8;
                oid
            }
            Err(_) => panic!("not a valid dotted object identifier"),
        }
    }

    /// Writes the DER contents octets of dotted decimal text, read by the
    /// rules of [`str::parse`], to the start of `out`, and returns how many
    /// it wrote. Unlike an identifier's, they may run past
    /// [`Self::MAX_LEN`]: `out` bounds them, and with them the work, which
    /// grows with the square of an arc's length. The octets of valid text
    /// never outnumber its characters, so an `out` as long as `text` always
    /// holds them.
    ///
    /// ```
    /// use oxi_ssl_asn1::ObjectIdentifier;
    ///
    /// let mut out = [0; 8];
    /// assert_eq!(ObjectIdentifier::encode_dotted("2.999.3", &mut out), Ok(3));
    /// assert_eq!(out[..3], [0x88, 0x37, 0x03]);
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::InvalidOid`] when `text` is not a valid identifier or its
    /// octets do not fit in `out`.
    pub const fn encode_dotted(text: &str, out: &mut [u8]) -> Result<usize, Error> {
        parse_dotted(text.as_bytes(), out)
    }

    /// The DER contents octets.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0; Self::MAX_LEN],
        }
    }
}

impl PartialEq for ObjectIdentifier {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for ObjectIdentifier {}

impl fmt::Display for ObjectIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let subidentifiers = self
            .as_bytes()
            .split_inclusive(|octet| octet & 0x80 == 0)
            .map(Decimal::from_septets);
        for (index, mut arc) in subidentifiers.enumerate() {
            if index == 0 {
                let root = arc.split_root();
                write!(f, "{root}.{arc}")?;
            } else {
                write!(f, ".{arc}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for ObjectIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectIdentifier({self})")
    }
}

impl FromStr for ObjectIdentifier {
    type Err = Error;

    /// Parses dotted decimal text: at least two arcs, a first arc of 0, 1,
    /// or 2, a second arc below 40 under 0 and 1, and no leading zeros.
    fn from_str(text: &str) -> Result<Self, Error> {
        let mut oid = Self::empty();
        oid.len = parse_dotted(text.as_bytes(), &mut oid.bytes)? as u8;
        Ok(oid)
    }
}

impl Primitive<'_> for ObjectIdentifier {
    const TAG: Tag = Tag::OBJECT_IDENTIFIER;

    fn decode(contents: &[u8]) -> Result<Self, Error> {
        if contents.last().is_none_or(|last| last & 0x80 != 0)
            || contents
                .split_inclusive(|octet| octet & 0x80 == 0)
                .any(|septets| septets.first() == Some(&0x80))
        {
            return Err(Error::InvalidOid);
        }
        let mut oid = Self::empty();
        let slot = oid
            .bytes
            .get_mut(..contents.len())
            .ok_or(Error::InvalidOid)?;
        slot.copy_from_slice(contents);
        oid.len = contents.len() as u8;
        Ok(oid)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

/// One arc in base 10^9 for printing, least significant limb first.
struct Decimal {
    limbs: [u32; LIMBS],
    used: usize,
}

const BILLION: u64 = 1_000_000_000;

/// Enough limbs for an arc of [`ObjectIdentifier::MAX_LEN`] septets, since
/// each limb holds at least 29 bits.
const LIMBS: usize = (ObjectIdentifier::MAX_LEN * 7).div_ceil(29);

impl Decimal {
    /// The value of one subidentifier's base-128 octets.
    fn from_septets(septets: &[u8]) -> Self {
        let mut arc = Self {
            limbs: [0; LIMBS],
            used: 1,
        };
        for &octet in septets {
            let mut carry = u64::from(octet & 0x7f);
            for limb in arc.limbs.iter_mut().take(arc.used) {
                let value = u64::from(*limb) << 7 | carry;
                *limb = (value % BILLION) as u32;
                carry = value / BILLION;
            }
            if carry != 0
                && let Some(limb) = arc.limbs.get_mut(arc.used)
            {
                *limb = carry as u32;
                arc.used += 1;
            }
        }
        arc
    }

    /// Takes the first arc out of the first subidentifier, which holds the
    /// first two (X.690 8.19.4): 0 below 40, 1 below 80, and 2 from 80 on,
    /// leaving the second.
    fn split_root(&mut self) -> u8 {
        let (root, base) = match (self.used, self.limbs[0]) {
            (1, 0..40) => (0, 0),
            (1, 40..80) => (1, 40),
            _ => (2, 80),
        };
        let mut borrow = base;
        for limb in self.limbs.iter_mut().take(self.used) {
            if *limb >= borrow {
                *limb -= borrow;
                break;
            }
            *limb = (u64::from(*limb) + BILLION - u64::from(borrow)) as u32;
            borrow = 1;
        }
        while self.used > 1 && self.limbs[self.used - 1] == 0 {
            self.used -= 1;
        }
        root
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut limbs = self.limbs[..self.used].iter().rev();
        if let Some(top) = limbs.next() {
            write!(f, "{top}")?;
        }
        limbs.try_for_each(|limb| write!(f, "{limb:09}"))
    }
}

/// Parses dotted decimal text into DER contents octets at the start of
/// `out`, and returns their count. A `const fn` cannot use `?` or
/// iterators, so each step matches on its result.
const fn parse_dotted(text: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let root = match text {
        [root @ b'0'..=b'2', b'.', ..] => *root - b'0',
        _ => return Err(Error::InvalidOid),
    };
    let mut pos = 2;
    let mut len = 0;
    loop {
        let start = len;
        (len, pos) = match parse_arc(text, pos, out, start) {
            Ok(end) => end,
            Err(error) => return Err(error),
        };
        if start == 0 {
            if root < 2 && (len > 1 || out[0] >= 40) {
                return Err(Error::InvalidOid);
            }
            len = match add_to_arc(out, len, root * 40) {
                Ok(len) => len,
                Err(error) => return Err(error),
            };
        }
        finish_arc(out, start, len);
        if pos == text.len() {
            return Ok(len);
        }
        if text[pos] != b'.' {
            return Err(Error::InvalidOid);
        }
        pos += 1;
    }
}

/// Reads the decimal arc that starts at `text[pos]` into base-128 septets,
/// least significant first, from `out[start]` on. Returns where the septets
/// end and the position after the digits.
const fn parse_arc(
    text: &[u8],
    mut pos: usize,
    out: &mut [u8],
    start: usize,
) -> Result<(usize, usize), Error> {
    if start >= out.len() {
        return Err(Error::InvalidOid);
    }
    out[start] = 0;
    let mut end = start + 1;
    let first = pos;
    while pos < text.len() && text[pos].is_ascii_digit() {
        if pos > first && text[first] == b'0' {
            return Err(Error::InvalidOid);
        }
        // Times ten plus a digit: each step's carry stays at most 10.
        let mut carry = (text[pos] - b'0') as u16;
        let mut index = start;
        while index < end {
            let value = out[index] as u16 * 10 + carry;
            out[index] = (value & 0x7f) as u8;
            carry = value >> 7;
            index += 1;
        }
        if carry != 0 {
            if end >= out.len() {
                return Err(Error::InvalidOid);
            }
            out[end] = carry as u8;
            end += 1;
        }
        pos += 1;
    }
    if pos == first {
        return Err(Error::InvalidOid);
    }
    Ok((end, pos))
}

/// Adds `value` to the septets in `out[..end]`, least significant first,
/// and returns where they end.
const fn add_to_arc(out: &mut [u8], mut end: usize, value: u8) -> Result<usize, Error> {
    let mut carry = value as u16;
    let mut index = 0;
    while carry != 0 && index < end {
        let sum = out[index] as u16 + carry;
        out[index] = (sum & 0x7f) as u8;
        carry = sum >> 7;
        index += 1;
    }
    if carry != 0 {
        if end >= out.len() {
            return Err(Error::InvalidOid);
        }
        out[end] = carry as u8;
        end += 1;
    }
    Ok(end)
}

/// Turns the septets in `out[start..end]`, least significant first, into a
/// subidentifier (X.690 8.19.2): most significant first, every octet but
/// the last with its top bit set.
const fn finish_arc(out: &mut [u8], start: usize, end: usize) {
    let (mut low, mut high) = (start, end - 1);
    while low < high {
        let septet = out[low];
        out[low] = out[high];
        out[high] = septet;
        low += 1;
        high -= 1;
    }
    let mut index = start;
    while index + 1 < end {
        out[index] |= 0x80;
        index += 1;
    }
}
