//! The error type of this crate and the alert each error sends.

use crate::AlertDescription;

/// An error from this crate.
///
/// Errors on received data name the alert the connection ends with
/// ([`Error::alert`]). Errors a caller causes, such as sealing a record
/// that is too long, send `internal_error`: the peer did nothing wrong.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A record arrived that is not allowed where it arrived: an unknown
    /// content type, application data before record protection, a
    /// plaintext handshake or alert record after it, or a protected record
    /// whose inner content type is unknown or `change_cipher_spec` (§5).
    UnexpectedRecord,
    /// A `change_cipher_spec` record arrived outside the handshake, or with
    /// content other than the single byte 1 (§5, Appendix E.4).
    InvalidChangeCipherSpec,
    /// A handshake or alert record arrived with no content (§5.1, §5.4).
    EmptyRecord,
    /// A protected record's plaintext held no content type: it was all
    /// zeros (§5.4).
    MissingContentType,
    /// A record or its plaintext exceeded the length limits of §5: 2^14
    /// bytes of plaintext, 2^14 + 1 bytes of inner plaintext, or 2^14 + 256
    /// bytes of ciphertext.
    RecordOverflow,
    /// A protected record failed to decrypt (§5.2).
    BadRecordMac,
    /// The transport ended inside a record.
    TruncatedRecord,
    /// An alert record did not hold exactly one alert of level 1 or 2.
    MalformedAlert,
    /// A handshake message announced a length over the reassembler's limit.
    /// Both oracles refuse an oversized ClientHello with
    /// `illegal_parameter`.
    HandshakeMessageTooLarge,
    /// A handshake message was split across a key change, or across a
    /// record of another type (§5.1).
    IncompleteHandshakeMessage,
    /// A Finished message or a PSK binder did not verify (§4.5.3).
    BadFinished,
    /// The peer's records used up the 64-bit sequence number (§5.3).
    SequenceExhausted,
    /// This sealer may protect no more records: its key reached the AEAD's
    /// usage limit (§5.5) or the end of the sequence numbers (§5.3).
    KeyExhausted,
    /// The record asked of a sealer or of
    /// [`write_plaintext`](crate::write_plaintext) is one TLS 1.3 never
    /// sends: too long, an empty handshake or alert record, protected
    /// `change_cipher_spec`, or plaintext application data.
    InvalidRecord,
    /// A secret of the wrong length was given.
    WrongSecretLength,
    /// An HKDF-Expand-Label label is empty or longer than 249 bytes, or its
    /// context is longer than 255 bytes (§7.1).
    InvalidLabel,
    /// More output was asked of HKDF-Expand-Label than it can give: over
    /// 255 hash lengths or 65,535 bytes.
    OutputTooLong,
    /// The transcript has no hash yet: select a cipher suite first.
    HashNotSelected,
    /// A transcript hash, or a cipher suite selected for the transcript,
    /// uses a different hash function from the one already in use.
    WrongHash,
    /// The HelloRetryRequest rule was applied to a transcript that does not
    /// hold exactly one message, the first ClientHello (§4.1).
    HelloRetryOutOfOrder,
    /// The hash function cannot serve HKDF: it is an extendable-output
    /// function.
    UnsupportedHash,
}

impl Error {
    /// The alert to end the connection with.
    pub fn alert(self) -> AlertDescription {
        match self {
            Self::UnexpectedRecord
            | Self::InvalidChangeCipherSpec
            | Self::EmptyRecord
            | Self::MissingContentType
            | Self::MalformedAlert
            | Self::IncompleteHandshakeMessage => AlertDescription::UnexpectedMessage,
            Self::RecordOverflow => AlertDescription::RecordOverflow,
            Self::BadRecordMac => AlertDescription::BadRecordMac,
            Self::TruncatedRecord => AlertDescription::DecodeError,
            Self::HandshakeMessageTooLarge => AlertDescription::IllegalParameter,
            Self::BadFinished => AlertDescription::DecryptError,
            Self::SequenceExhausted
            | Self::KeyExhausted
            | Self::InvalidRecord
            | Self::WrongSecretLength
            | Self::InvalidLabel
            | Self::OutputTooLong
            | Self::HashNotSelected
            | Self::WrongHash
            | Self::HelloRetryOutOfOrder
            | Self::UnsupportedHash => AlertDescription::InternalError,
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::UnexpectedRecord => "unexpected record type",
            Self::InvalidChangeCipherSpec => "invalid change_cipher_spec record",
            Self::EmptyRecord => "empty handshake or alert record",
            Self::MissingContentType => "protected record has no content type",
            Self::RecordOverflow => "record too long",
            Self::BadRecordMac => "record failed to decrypt",
            Self::TruncatedRecord => "transport ended inside a record",
            Self::MalformedAlert => "malformed alert record",
            Self::HandshakeMessageTooLarge => "handshake message too large",
            Self::IncompleteHandshakeMessage => {
                "handshake message split across a key change or another record type"
            }
            Self::BadFinished => "Finished or PSK binder did not verify",
            Self::SequenceExhausted => "record sequence number exhausted",
            Self::KeyExhausted => "traffic key exhausted: update the key or close",
            Self::InvalidRecord => "record not allowed in TLS 1.3",
            Self::WrongSecretLength => "secret is not the hash's output length",
            Self::InvalidLabel => "HKDF-Expand-Label label or context too long",
            Self::OutputTooLong => "HKDF-Expand-Label output too long",
            Self::HashNotSelected => "transcript hash function not selected",
            Self::WrongHash => "transcript hash uses a different hash function",
            Self::HelloRetryOutOfOrder => "HelloRetryRequest does not follow the first ClientHello",
            Self::UnsupportedHash => "hash function cannot serve HKDF",
        })
    }
}

impl core::error::Error for Error {}
