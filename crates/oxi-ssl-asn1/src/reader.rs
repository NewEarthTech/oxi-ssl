use core::fmt;

use crate::primitive::Redacted;
use crate::{Class, Error, Primitive, Tag};

/// One element read without interpreting its contents.
///
/// The contents may be a private key, so `Debug` prints only their length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Element<'a> {
    tag: Tag,
    contents: &'a [u8],
}

impl fmt::Debug for Element<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Element")
            .field("tag", &self.tag)
            .field("contents", &Redacted(self.contents))
            .finish()
    }
}

impl<'a> Element<'a> {
    /// The element's tag.
    pub const fn tag(&self) -> Tag {
        self.tag
    }

    /// The contents octets, without the identifier and length.
    pub const fn contents(&self) -> &'a [u8] {
        self.contents
    }
}

/// A cursor over DER input that reads one element at a time and copies
/// nothing.
///
/// Each read checks the DER rules for what it reads and leaves the cursor
/// where it was when it fails. Reading a constructed element returns a nested
/// `Reader` over its contents, one level deeper. A nested reader past
/// [`Reader::MAX_DEPTH`] fails with [`Error::NestingLimit`], so a parser that
/// recurses through this API has a bounded stack. A new reader over bytes
/// taken from an element starts again at depth zero.
///
/// ```
/// use oxi_ssl_asn1::{ObjectIdentifier, Reader};
///
/// // AlgorithmIdentifier { algorithm 2.16.840.1.101.3.4.4.2 } (ML-KEM-768)
/// let der = [0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
/// let mut input = Reader::new(&der);
/// let mut algorithm = input.read_sequence()?;
/// let oid: ObjectIdentifier = algorithm.read()?;
/// algorithm.finish()?;
/// input.finish()?;
/// assert_eq!(oid, ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.4.2"));
/// # Ok::<(), oxi_ssl_asn1::Error>(())
/// ```
///
/// The input may hold a private key, so `Debug` prints only how much of it
/// is left.
#[derive(Clone)]
pub struct Reader<'a> {
    input: &'a [u8],
    depth: usize,
}

impl fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("input", &Redacted(self.input))
            .field("depth", &self.depth)
            .finish()
    }
}

impl<'a> Reader<'a> {
    /// How many constructed elements a reader descends through before it
    /// returns [`Error::NestingLimit`].
    pub const MAX_DEPTH: usize = 64;

    /// A reader over `input`, at depth zero.
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, depth: 0 }
    }

    /// Whether every element has been read.
    pub const fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    /// The tag of the next element, or `None` at the end of the input.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::InvalidTag`] when the identifier octets
    /// are malformed.
    pub fn peek_tag(&self) -> Result<Option<Tag>, Error> {
        if self.input.is_empty() {
            return Ok(None);
        }
        parse_tag(self.input).map(|(tag, _)| Some(tag))
    }

    /// Reads the next element, whatever its tag.
    ///
    /// # Errors
    ///
    /// Any error in the identifier or length octets.
    pub fn read_element(&mut self) -> Result<Element<'a>, Error> {
        let (tag, contents, rest) = split_element(self.input)?;
        check_form(tag)?;
        self.input = rest;
        Ok(Element { tag, contents })
    }

    /// Reads a constructed element with tag `tag` and returns a reader over
    /// its contents.
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedTag`] when the next element has another tag,
    /// [`Error::NestingLimit`] past [`Reader::MAX_DEPTH`], or any error in the
    /// identifier or length octets.
    pub fn read_constructed(&mut self, tag: Tag) -> Result<Reader<'a>, Error> {
        let (contents, rest) = self.next_with_tag(tag)?;
        if self.depth >= Self::MAX_DEPTH {
            return Err(Error::NestingLimit);
        }
        self.input = rest;
        Ok(Reader {
            input: contents,
            depth: self.depth + 1,
        })
    }

    /// Like [`Reader::read_constructed`], but returns `None` without reading
    /// when the next element has another tag or there is none.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read_constructed`] once the tag matches.
    pub fn read_optional_constructed(&mut self, tag: Tag) -> Result<Option<Reader<'a>>, Error> {
        if self.peek_tag()? != Some(tag) {
            return Ok(None);
        }
        self.read_constructed(tag).map(Some)
    }

    /// Reads a SEQUENCE or SEQUENCE OF and returns a reader over its
    /// components.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read_constructed`].
    pub fn read_sequence(&mut self) -> Result<Reader<'a>, Error> {
        self.read_constructed(Tag::SEQUENCE)
    }

    /// Reads a SET or SET OF and returns a reader over its components. The
    /// reader does not check the DER order of the components, which depends
    /// on whether the type is SET or SET OF.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read_constructed`].
    pub fn read_set(&mut self) -> Result<Reader<'a>, Error> {
        self.read_constructed(Tag::SET)
    }

    /// Reads a SET OF and returns a reader over its components, once their
    /// encodings are in the ascending order DER requires (X.690 11.6). Equal
    /// encodings may repeat. A DER element never starts with another whole
    /// element, so comparing encodings as byte strings is the rule's
    /// comparison with the shorter one padded by zero octets.
    ///
    /// ```
    /// use oxi_ssl_asn1::{Error, Reader};
    ///
    /// let sorted = [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
    /// let mut set = Reader::new(&sorted).read_set_of()?;
    /// assert_eq!((set.read::<u64>()?, set.read::<u64>()?), (1, 2));
    ///
    /// let unsorted = [0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
    /// assert_eq!(Reader::new(&unsorted).read_set_of().err(), Some(Error::UnsortedSetOf));
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::UnsortedSetOf`] when a component's encoding sorts below the
    /// one before it, any error in a component's identifier or length
    /// octets, and the errors of [`Reader::read_constructed`].
    pub fn read_set_of(&mut self) -> Result<Reader<'a>, Error> {
        let (mut rest, _) = self.next_with_tag(Tag::SET)?;
        let mut previous: &[u8] = &[];
        while !rest.is_empty() {
            let (_, _, after) = split_element(rest)?;
            let encoding = rest
                .get(..rest.len() - after.len())
                .ok_or(Error::Truncated)?;
            if encoding < previous {
                return Err(Error::UnsortedSetOf);
            }
            previous = encoding;
            rest = after;
        }
        self.read_constructed(Tag::SET)
    }

    /// A reader over DER that `bytes` hold, such as the contents of an OCTET
    /// STRING or BIT STRING that encapsulates another element, one level
    /// deeper than this reader. The depth carries through every hop, so
    /// nested encapsulation stops at [`Reader::MAX_DEPTH`] as nested
    /// constructed elements do, where [`Reader::new`] would start again at
    /// zero.
    ///
    /// ```
    /// use oxi_ssl_asn1::{OctetString, Reader};
    ///
    /// // OCTET STRING { INTEGER 5 }, as an X.509 extension value holds DER.
    /// let der = [0x04, 0x03, 0x02, 0x01, 0x05];
    /// let mut outer = Reader::new(&der);
    /// let wrapped: OctetString = outer.read()?;
    /// let mut inner = outer.encapsulated(wrapped.as_bytes())?;
    /// assert_eq!(inner.read::<u64>()?, 5);
    /// inner.finish()?;
    /// # Ok::<(), oxi_ssl_asn1::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::NestingLimit`] when this reader is at [`Reader::MAX_DEPTH`].
    pub fn encapsulated(&self, bytes: &'a [u8]) -> Result<Reader<'a>, Error> {
        if self.depth >= Self::MAX_DEPTH {
            return Err(Error::NestingLimit);
        }
        Ok(Reader {
            input: bytes,
            depth: self.depth + 1,
        })
    }

    /// Reads `[number] EXPLICIT` and returns a reader over the element inside.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read_constructed`].
    pub fn read_explicit(&mut self, number: u32) -> Result<Reader<'a>, Error> {
        self.read_constructed(Tag::context_constructed(number))
    }

    /// Reads `[number] EXPLICIT ... OPTIONAL`.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read_constructed`] once the tag matches.
    pub fn read_optional_explicit(&mut self, number: u32) -> Result<Option<Reader<'a>>, Error> {
        self.read_optional_constructed(Tag::context_constructed(number))
    }

    /// Reads a value of a primitive type under its universal tag.
    ///
    /// ```
    /// use oxi_ssl_asn1::Reader;
    ///
    /// let mut input = Reader::new(&[0x02, 0x01, 0x03]);
    /// assert_eq!(input.read::<u64>(), Ok(3));
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::UnexpectedTag`] when the next element has another tag, the
    /// type's own error when the contents are not valid DER for it, or any
    /// error in the identifier or length octets.
    pub fn read<T: Primitive<'a>>(&mut self) -> Result<T, Error> {
        self.read_with_tag(T::TAG)
    }

    /// Reads `T OPTIONAL`: `None` without reading when the next element has
    /// another tag or there is none.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read`] once the tag matches.
    pub fn read_optional<T: Primitive<'a>>(&mut self) -> Result<Option<T>, Error> {
        self.read_optional_with_tag(T::TAG)
    }

    /// Reads `[number] IMPLICIT T`.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read`].
    pub fn read_implicit<T: Primitive<'a>>(&mut self, number: u32) -> Result<T, Error> {
        self.read_with_tag(T::TAG.implicit(number))
    }

    /// Reads `[number] IMPLICIT T OPTIONAL`.
    ///
    /// # Errors
    ///
    /// The errors of [`Reader::read`] once the tag matches.
    pub fn read_optional_implicit<T: Primitive<'a>>(
        &mut self,
        number: u32,
    ) -> Result<Option<T>, Error> {
        self.read_optional_with_tag(T::TAG.implicit(number))
    }

    /// Checks that every element has been read.
    ///
    /// # Errors
    ///
    /// [`Error::TrailingData`] when input remains.
    pub fn finish(self) -> Result<(), Error> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingData)
        }
    }

    fn read_with_tag<T: Primitive<'a>>(&mut self, tag: Tag) -> Result<T, Error> {
        let (contents, rest) = self.next_with_tag(tag)?;
        let value = T::decode(contents)?;
        self.input = rest;
        Ok(value)
    }

    fn read_optional_with_tag<T: Primitive<'a>>(&mut self, tag: Tag) -> Result<Option<T>, Error> {
        if self.peek_tag()? != Some(tag) {
            return Ok(None);
        }
        self.read_with_tag(tag).map(Some)
    }

    fn next_with_tag(&self, expected: Tag) -> Result<(&'a [u8], &'a [u8]), Error> {
        let (found, contents, rest) = split_element(self.input)?;
        check_form(found)?;
        if found != expected {
            return Err(Error::UnexpectedTag { expected, found });
        }
        Ok((contents, rest))
    }
}

/// Splits the first element off `input` into its tag, its contents, and the
/// input after it. Checks the identifier and length encodings but not whether
/// DER allows the tag's form.
pub(crate) fn split_element(input: &[u8]) -> Result<(Tag, &[u8], &[u8]), Error> {
    let (tag, rest) = parse_tag(input)?;
    let (len, rest) = parse_length(rest)?;
    let (contents, rest) = rest.split_at_checked(len).ok_or(Error::Truncated)?;
    Ok((tag, contents, rest))
}

pub(crate) fn parse_tag(input: &[u8]) -> Result<(Tag, &[u8]), Error> {
    let (&first, mut rest) = input.split_first().ok_or(Error::Truncated)?;
    let class = match first >> 6 {
        0 => Class::Universal,
        1 => Class::Application,
        2 => Class::ContextSpecific,
        _ => Class::Private,
    };
    let constructed = first & 0x20 != 0;
    let low = first & 0x1f;
    if low != 0x1f {
        return Ok((Tag::new(class, constructed, u32::from(low)), rest));
    }
    let mut number: u32 = 0;
    loop {
        let (&octet, next) = rest.split_first().ok_or(Error::Truncated)?;
        rest = next;
        if number == 0 && octet == 0x80 {
            return Err(Error::InvalidTag);
        }
        if number > u32::MAX >> 7 {
            return Err(Error::InvalidTag);
        }
        number = number << 7 | u32::from(octet & 0x7f);
        if octet & 0x80 == 0 {
            break;
        }
    }
    if number < 31 {
        return Err(Error::InvalidTag);
    }
    Ok((Tag::new(class, constructed, number), rest))
}

fn parse_length(input: &[u8]) -> Result<(usize, &[u8]), Error> {
    let (&first, rest) = input.split_first().ok_or(Error::Truncated)?;
    if first < 0x80 {
        return Ok((usize::from(first), rest));
    }
    if first == 0x80 {
        return Err(Error::IndefiniteLength);
    }
    let (octets, rest) = rest
        .split_at_checked(usize::from(first & 0x7f))
        .ok_or(Error::Truncated)?;
    if octets.first() == Some(&0) {
        return Err(Error::NonMinimalLength);
    }
    if octets.len() > size_of::<usize>() {
        return Err(Error::Truncated);
    }
    let len = octets
        .iter()
        .fold(0, |len, &octet| len << 8 | usize::from(octet));
    if len < 0x80 {
        return Err(Error::NonMinimalLength);
    }
    Ok((len, rest))
}

/// Rejects the reserved UNIVERSAL 0 and 15 (X.680 Table 1) and a universal
/// tag whose form DER fixes the other way (X.690 8.2 to 8.26 and 10.2): the
/// string types, ObjectDescriptor (7) among them, are primitive in DER, and
/// the time types (14, 31 to 34) and the internationalized identifiers (35,
/// 36) are primitive in every encoding.
pub(crate) fn check_form(tag: Tag) -> Result<(), Error> {
    if tag.class() != Class::Universal {
        return Ok(());
    }
    let constructed = match tag.number() {
        0 | 15 => return Err(Error::InvalidTag),
        1..=7 | 9 | 10 | 12..=14 | 18..=28 | 30..=36 => false,
        8 | 11 | 16 | 17 | 29 => true,
        _ => return Ok(()),
    };
    if constructed == tag.is_constructed() {
        Ok(())
    } else {
        Err(Error::InvalidTag)
    }
}
