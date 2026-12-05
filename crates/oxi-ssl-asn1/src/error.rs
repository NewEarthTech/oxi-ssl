use core::fmt;

use crate::Tag;

/// A way that input breaks the DER rules of X.690 sections 8, 10, and 11, or
/// does not match what the caller asked to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ends inside an identifier, inside a length, or before the
    /// end of the contents that a length declares.
    Truncated,
    /// The identifier octets are not DER: a number below 31 in the
    /// high-tag-number form, a redundant leading octet, a number above
    /// `u32::MAX`, the reserved UNIVERSAL 0 or 15, or a form that DER forbids
    /// for the universal type, such as a constructed OCTET STRING
    /// (X.690 8.1.2, 10.2).
    InvalidTag,
    /// The length is not encoded in the fewest octets (X.690 10.1).
    NonMinimalLength,
    /// The length is indefinite, which DER forbids (X.690 10.1), or, in BER,
    /// the length of a primitive element is indefinite (X.690 8.1.3.2).
    IndefiniteLength,
    /// The next element has another tag than the one the caller asked for.
    UnexpectedTag {
        /// The tag the caller asked for.
        expected: Tag,
        /// The tag in the input.
        found: Tag,
    },
    /// Bytes remain after the last element the caller read.
    TrailingData,
    /// INTEGER contents are empty or start with a redundant 0x00 or 0xFF
    /// octet (X.690 8.3.2).
    InvalidInteger,
    /// An INTEGER is too large, or negative, for the requested Rust type.
    IntegerOverflow,
    /// BOOLEAN contents are not the single octet 0x00 or 0xFF (X.690 11.1).
    InvalidBoolean,
    /// NULL contents are not empty (X.690 8.8).
    InvalidNull,
    /// OBJECT IDENTIFIER contents are empty, end inside a subidentifier, pad a
    /// subidentifier with a leading 0x80 octet, hold an arc above `u128::MAX`,
    /// or exceed [`ObjectIdentifier::MAX_LEN`](crate::ObjectIdentifier::MAX_LEN)
    /// (X.690 8.19).
    InvalidOid,
    /// BIT STRING contents are empty, give more than seven unused bits, give
    /// unused bits with no data, or set an unused bit (X.690 8.6, 11.2).
    InvalidBitString,
    /// String contents hold a character that the string type does not allow.
    InvalidString,
    /// A UTCTime or GeneralizedTime is not `YYMMDDHHMMSSZ` or
    /// `YYYYMMDDHHMMSSZ`, or names a date or time that does not exist
    /// (X.690 11.7, 11.8).
    InvalidTime,
    /// Constructed elements nest deeper than
    /// [`Reader::MAX_DEPTH`](crate::Reader::MAX_DEPTH).
    NestingLimit,
    /// The DER that [`ber_to_der`](crate::ber_to_der) would build is longer
    /// than the limit its caller set.
    TooLarge,
    /// The components of a SET OF are not in the ascending order of their
    /// encodings that DER requires (X.690 11.6).
    UnsortedSetOf,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("DER input ends before the element does"),
            Self::InvalidTag => f.write_str("DER identifier octets are not valid"),
            Self::NonMinimalLength => f.write_str("DER length is not in its shortest form"),
            Self::IndefiniteLength => f.write_str("DER does not allow an indefinite length"),
            Self::UnexpectedTag { expected, found } => {
                write!(f, "expected DER tag {expected}, found {found}")
            }
            Self::TrailingData => f.write_str("DER input continues after the last element"),
            Self::InvalidInteger => f.write_str("DER INTEGER is empty or not minimal"),
            Self::IntegerOverflow => f.write_str("DER INTEGER does not fit the requested type"),
            Self::InvalidBoolean => f.write_str("DER BOOLEAN is not 0x00 or 0xFF"),
            Self::InvalidNull => f.write_str("DER NULL has contents"),
            Self::InvalidOid => f.write_str("DER OBJECT IDENTIFIER is not valid"),
            Self::InvalidBitString => f.write_str("DER BIT STRING is not valid"),
            Self::InvalidString => f.write_str("DER string holds a character its type forbids"),
            Self::InvalidTime => f.write_str("DER time is not valid"),
            Self::NestingLimit => f.write_str("DER elements nest too deeply"),
            Self::TooLarge => f.write_str("DER from BER would exceed the size limit"),
            Self::UnsortedSetOf => f.write_str("DER SET OF components are not in sorted order"),
        }
    }
}

impl core::error::Error for Error {}
