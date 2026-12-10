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
    /// A handshake message arrived that the state machine does not expect
    /// next (§4, Appendix A): a message out of order, one skipped, or one
    /// TLS 1.3 does not send where it arrived, such as a KeyUpdate before
    /// Finished or a second HelloRetryRequest (§4.2.4).
    UnexpectedMessage,
    /// A handshake message does not parse (§3, §4): a length past the end
    /// of its message, a vector length outside its range, a field with a
    /// value the syntax does not allow, or bytes after its last field.
    DecodeError,
    /// An extension type appears twice in one extension block (§4.3).
    DuplicateExtension,
    /// An extension this crate knows appears in a message that may not
    /// carry it (§4.3).
    MisplacedExtension,
    /// The server sent an extension the client did not offer (§4.3).
    UnsolicitedExtension,
    /// A message lacks an extension the handshake needs (§9.2), such as a
    /// ClientHello without `signature_algorithms`.
    MissingExtension,
    /// The peers share no version (§4.3.1): a ClientHello that offers
    /// neither TLS 1.3 nor TLS 1.2 where the server takes it, or a
    /// ServerHello for a version the client did not offer, such as TLS 1.2
    /// to a client of TLS 1.3 only or one that sent 0-RTT data (RFC 9846
    /// Appendix D.3).
    NoCommonVersion,
    /// A legacy field holds a value TLS 1.3 forbids:
    /// `legacy_compression_methods` other than the single null method, a
    /// `legacy_compression_method` other than 0, or a
    /// `legacy_session_id_echo` that is not the client's
    /// `legacy_session_id` (§4.2.2, §4.2.3).
    InvalidLegacyField,
    /// ServerHello.random ends in a downgrade sentinel (§4.2.3).
    Downgrade,
    /// The server chose a cipher suite the client did not offer.
    UnofferedCipherSuite,
    /// The peer chose a group the receiver did not offer, or sent a key
    /// share for a group outside its own `supported_groups` (§4.3.8).
    UnofferedGroup,
    /// The peer signed with a signature scheme the receiver did not offer,
    /// or with one that does not fit its certificate's key (§4.5.2).
    UnofferedSignatureScheme,
    /// A ClientHello holds two key shares for one group (§4.3.8).
    DuplicateKeyShare,
    /// A key share fails its checks: the wrong length, an elliptic-curve
    /// point off its curve or not uncompressed, an X25519 or X448 result of
    /// all zeros (§7.4.2), or an ML-KEM encapsulation key that fails the
    /// modulus check (FIPS 203 §7.2).
    InvalidKeyShare,
    /// A HelloRetryRequest would change nothing in the ClientHello, or
    /// names a group the client already sent a share for (§4.2.4).
    HelloRetryUnchanged,
    /// A field holds a value the receiver must refuse that no other variant
    /// names, such as an ALPN protocol the client did not offer or a
    /// KeyUpdate request of 2 (§4.7.3).
    IllegalParameter,
    /// The peers share no cipher suite.
    NoCommonCipherSuite,
    /// The peers share no group the server can use.
    NoCommonGroup,
    /// The peers share no signature scheme a configured certificate can
    /// sign with.
    NoCommonSignatureScheme,
    /// Both peers named ALPN protocols and share none (RFC 7301 §3.2).
    NoApplicationProtocol,
    /// A certificate does not parse, or a chain's signatures do not
    /// verify.
    BadCertificate,
    /// A certificate's key, or the signature on a certificate, is of a kind
    /// this crate cannot check, such as an ML-KEM key in an end-entity
    /// certificate or, until X.509 part 2, an RSA signature on a chain.
    UnsupportedCertificate,
    /// The server's certificate in a TLS 1.2 suite whose key exchange its
    /// key signs, an ECDSA, Ed25519, or Ed448 one, has a keyUsage without
    /// digitalSignature (RFC 5246 §7.4.2, RFC 8422 §5.3).
    CertificateNotForSigning,
    /// No chain from the peer's certificate reaches a trust anchor.
    UnknownCa,
    /// A certificate of the peer's chain has expired or is not yet valid.
    CertificateExpired,
    /// A certificate failed a check no other error names, such as its
    /// revocation status, which OpenSSL's client ends with
    /// `certificate_unknown`.
    CertificateUnknown,
    /// A stapled OCSP response does not parse as an OCSPResponse (RFC 6066
    /// §8).
    BadCertificateStatusResponse,
    /// The server asked for a client certificate, requires one, and the
    /// client sent none (§4.5.1).
    CertificateRequired,
    /// A CertificateVerify signature does not verify (§4.5.2).
    BadSignature,
    /// The peer sent an alert that ends the connection. A `close_notify`
    /// after the handshake is not an error; see
    /// [`Connection::peer_closed`](crate::Connection::peer_closed).
    PeerAlert(AlertDescription),
    /// A key is of a kind no supported signature scheme signs with, such
    /// as an ML-KEM key, or a scheme that cannot sign a CertificateVerify,
    /// such as `rsa_pkcs1_sha256`.
    UnsupportedKey,
    /// A configuration cannot be built: an empty list, a certificate whose
    /// key is not its private key's, or a group or scheme that is named but
    /// not supported.
    InvalidConfig,
    /// The random generator failed.
    Random,
    /// A key exchange failed after its input passed its checks.
    KeyExchange,
    /// Application data was asked of or given to a connection that has not
    /// finished its handshake.
    HandshakeIncomplete,
    /// The connection has ended: it was closed or failed, and takes no
    /// more input or output.
    ConnectionClosed,
    /// A record arrived that is not allowed where it arrived: an unknown
    /// content type, application data before record protection, a
    /// plaintext handshake or alert record after it, a protected record
    /// whose inner content type is unknown or `change_cipher_spec` (§5), or,
    /// after the peer's first record and before the connection settles on
    /// TLS 1.3 or TLS 1.2, a header whose version does not start with 3.
    UnexpectedRecord,
    /// The peer's first bytes start no TLS record: a record header whose
    /// version does not start with 3, such as the start of an HTTP request
    /// (no TLS record has a version below 0x0300, Appendix D.5). The peer
    /// does not speak TLS, so no alert is sent, as both oracles send none;
    /// the alert this names is protocol_version.
    NotTls,
    /// A record header of a version other than 0x0303 once the connection
    /// chose TLS 1.2, but for an alert in the clear of a version starting
    /// with 3: both oracles refuse one with protocol_version at its header
    /// (RFC 5246 §6.2.1).
    RecordVersion,
    /// A TLS 1.3 record whose legacy_record_version is not 0x0303, once
    /// the reader opens with a key, of a type the reader takes at that point
    /// (§5.1): both oracles refuse one with decode_error before opening it.
    LegacyRecordVersion,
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
    /// A secret of the wrong length was given, or an empty shared secret.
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
    /// The client's `server_name` names no certificate the server holds,
    /// and the server has no default one (RFC 6066 §3).
    UnrecognizedName,
    /// The client sent more 0-RTT data than the server takes (§4.7.1).
    TooMuchEarlyData,
    /// 0-RTT data was given to a connection that cannot send it: it offered
    /// none, the server refused it, or the window for it has closed.
    EarlyDataUnavailable,
    /// A server asked for a client certificate after the handshake when it
    /// cannot: the client did not send `post_handshake_auth` (§4.3.6), the
    /// configuration has no post-handshake verifier, or an earlier request
    /// is still unanswered.
    PostHandshakeAuthUnavailable,
    /// A KeyUpdate was asked of a TLS 1.2 connection, which has none.
    KeyUpdateUnavailable,
    /// A client offered `TLS_FALLBACK_SCSV` with a highest version below
    /// the server's (RFC 7507 §3).
    InappropriateFallback,
    /// A TLS 1.2 ServerHello lacks `renegotiation_info`, or a hello carries
    /// one that is not empty in an initial handshake (RFC 5746 §3.4,
    /// §3.6). OpenSSL's client refuses a server without secure
    /// renegotiation by default (SSL_CTX_set_options(3)).
    InsecureRenegotiation,
    /// A TLS 1.2 server requires a client certificate and the client sent
    /// none; TLS 1.2 has no `certificate_required` alert, so this sends
    /// `handshake_failure`, as OpenSSL does (RFC 5246 §7.4.6).
    NoCertificate,
    /// A TLS 1.2 resumption without the extended master secret of the
    /// session it resumes: a ClientHello that offers a session but not the
    /// extension, or a ServerHello that resumes one without it (RFC 7627
    /// §5.3). Sends `handshake_failure`, as OpenSSL does.
    ExtendedMasterSecretRequired,
    /// A TLS 1.2 server's finite-field group is one the client does not
    /// take: neither an FFDHE group nor a MODP group of 2048 bits or more
    /// (RFC 7919 §3 leaves the rest to the client's policy). Sends
    /// `insufficient_security`, as RFC 7919 §3 says.
    InsufficientSecurity,
    /// A session file this client cannot resume
    /// ([`SavedSession::from_der`](crate::SavedSession::from_der)): not a
    /// session in OpenSSL's form, of another version, a suite or group the
    /// client does not know, a certificate that failed verification, or a
    /// TLS 1.2 session without the extended master secret. Local; ends no
    /// connection.
    InvalidSession,
    /// A server could not make a session ID, or a stateful ticket, that its
    /// session cache does not already hold: its session ID prefix leaves
    /// too few values free, as a prefix of 32 bytes leaves one
    /// ([`ServerConfigBuilder::session_id_prefix`](crate::ServerConfigBuilder::session_id_prefix)).
    /// Sends `internal_error`, as OpenSSL does.
    SessionIdUnavailable,
    /// A peer's finite-field public value is not in `[2, p - 2]`, or not
    /// in the subgroup of order `q` (SP 800-56A Rev. 3, section
    /// 5.6.2.3.1). Sends `handshake_failure`, as RFC 7919 §3 and §4 say.
    InvalidDhPublicKey,
}

impl Error {
    /// The alert to end the connection with.
    pub fn alert(self) -> AlertDescription {
        match self {
            Self::UnexpectedMessage => AlertDescription::UnexpectedMessage,
            Self::DecodeError => AlertDescription::DecodeError,
            Self::DuplicateExtension
            | Self::MisplacedExtension
            | Self::InvalidLegacyField
            | Self::Downgrade
            | Self::UnofferedCipherSuite
            | Self::UnofferedGroup
            | Self::UnofferedSignatureScheme
            | Self::DuplicateKeyShare
            | Self::InvalidKeyShare
            | Self::HelloRetryUnchanged
            | Self::IllegalParameter => AlertDescription::IllegalParameter,
            Self::UnsolicitedExtension => AlertDescription::UnsupportedExtension,
            Self::MissingExtension => AlertDescription::MissingExtension,
            Self::NoCommonVersion => AlertDescription::ProtocolVersion,
            Self::NoCommonCipherSuite | Self::NoCommonGroup | Self::NoCommonSignatureScheme => {
                AlertDescription::HandshakeFailure
            }
            Self::NoApplicationProtocol => AlertDescription::NoApplicationProtocol,
            Self::BadCertificate => AlertDescription::BadCertificate,
            Self::UnsupportedCertificate => AlertDescription::UnsupportedCertificate,
            Self::UnknownCa => AlertDescription::UnknownCa,
            Self::CertificateExpired => AlertDescription::CertificateExpired,
            Self::CertificateUnknown => AlertDescription::CertificateUnknown,
            Self::BadCertificateStatusResponse => AlertDescription::BadCertificateStatusResponse,
            Self::CertificateRequired => AlertDescription::CertificateRequired,
            Self::BadSignature => AlertDescription::DecryptError,
            Self::PeerAlert(description) => description,
            Self::UnsupportedKey
            | Self::InvalidConfig
            | Self::Random
            | Self::KeyExchange
            | Self::HandshakeIncomplete
            | Self::ConnectionClosed => AlertDescription::InternalError,
            Self::NotTls | Self::RecordVersion => AlertDescription::ProtocolVersion,
            Self::LegacyRecordVersion => AlertDescription::DecodeError,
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
            | Self::UnsupportedHash
            | Self::EarlyDataUnavailable
            | Self::PostHandshakeAuthUnavailable => AlertDescription::InternalError,
            Self::UnrecognizedName => AlertDescription::UnrecognizedName,
            Self::TooMuchEarlyData => AlertDescription::UnexpectedMessage,
            Self::KeyUpdateUnavailable => AlertDescription::InternalError,
            Self::InappropriateFallback => AlertDescription::InappropriateFallback,
            Self::InsecureRenegotiation
            | Self::NoCertificate
            | Self::ExtendedMasterSecretRequired
            | Self::InvalidDhPublicKey
            | Self::CertificateNotForSigning => AlertDescription::HandshakeFailure,
            Self::InsufficientSecurity => AlertDescription::InsufficientSecurity,
            Self::InvalidSession | Self::SessionIdUnavailable => AlertDescription::InternalError,
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::UnexpectedMessage => "unexpected handshake message",
            Self::DecodeError => "handshake message does not parse",
            Self::DuplicateExtension => "extension appears twice",
            Self::MisplacedExtension => "extension not allowed in this message",
            Self::UnsolicitedExtension => "server sent an extension the client did not offer",
            Self::MissingExtension => "required extension missing",
            Self::NoCommonVersion => "no common TLS version",
            Self::InvalidLegacyField => "legacy field holds a value TLS 1.3 forbids",
            Self::Downgrade => "ServerHello.random carries a downgrade sentinel",
            Self::UnofferedCipherSuite => "server chose a cipher suite the client did not offer",
            Self::UnofferedGroup => "group not offered",
            Self::UnofferedSignatureScheme => "signature scheme not offered or not the key's",
            Self::DuplicateKeyShare => "two key shares for one group",
            Self::InvalidKeyShare => "key share fails its checks",
            Self::HelloRetryUnchanged => "HelloRetryRequest changes nothing",
            Self::IllegalParameter => "illegal parameter",
            Self::NoCommonCipherSuite => "no common cipher suite",
            Self::NoCommonGroup => "no common group",
            Self::NoCommonSignatureScheme => "no common signature scheme",
            Self::NoApplicationProtocol => "no common ALPN protocol",
            Self::BadCertificate => "certificate does not parse or verify",
            Self::UnsupportedCertificate => "certificate key not supported",
            Self::CertificateNotForSigning => "certificate key usage does not allow signing",
            Self::UnknownCa => "certificate chain reaches no trust anchor",
            Self::CertificateExpired => "certificate expired or not yet valid",
            Self::CertificateUnknown => "certificate failed a check, such as its status",
            Self::BadCertificateStatusResponse => "stapled OCSP response does not parse",
            Self::CertificateRequired => "client certificate required",
            Self::BadSignature => "CertificateVerify signature does not verify",
            Self::PeerAlert(_) => "peer sent an alert",
            Self::UnsupportedKey => "key not supported",
            Self::InvalidConfig => "invalid configuration",
            Self::Random => "random generator failed",
            Self::KeyExchange => "key exchange failed",
            Self::HandshakeIncomplete => "handshake not complete",
            Self::ConnectionClosed => "connection closed",
            Self::UnexpectedRecord => "unexpected record type",
            Self::NotTls => "peer does not speak TLS",
            Self::RecordVersion => "record of another version",
            Self::LegacyRecordVersion => "TLS 1.3 record of another legacy version",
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
            Self::UnrecognizedName => "server name not recognized",
            Self::TooMuchEarlyData => "more 0-RTT data than the server takes",
            Self::EarlyDataUnavailable => "0-RTT data cannot be sent",
            Self::PostHandshakeAuthUnavailable => "post-handshake authentication not available",
            Self::KeyUpdateUnavailable => "TLS 1.2 has no KeyUpdate",
            Self::InappropriateFallback => "client fell back to a lower version than the server's",
            Self::InsecureRenegotiation => "secure renegotiation not offered or not empty",
            Self::NoCertificate => "client certificate required",
            Self::ExtendedMasterSecretRequired => {
                "resumption without the session's extended master secret"
            }
            Self::InsufficientSecurity => "server's DH group is not one the client takes",
            Self::InvalidSession => "session file this client cannot resume",
            Self::SessionIdUnavailable => "no session ID free of the session cache's",
            Self::InvalidDhPublicKey => "peer's DH public value out of range or subgroup",
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::AlertDescription as A;

    /// Every variant and the alert RFC 9846 assigns it (§5, §5.1, §5.4,
    /// §6.2), which the oracles send for the record-layer ones: an
    /// oversized ClientHello 47, a ciphertext over 2^14 + 256 bytes 22, a
    /// bad tag 20, and an unknown, `change_cipher_spec`, or empty inner type
    /// 10.
    #[test]
    fn each_error_sends_its_alert() {
        let table = [
            (Error::UnexpectedMessage, A::UnexpectedMessage),
            (Error::DecodeError, A::DecodeError),
            (Error::DuplicateExtension, A::IllegalParameter),
            (Error::MisplacedExtension, A::IllegalParameter),
            (Error::UnsolicitedExtension, A::UnsupportedExtension),
            (Error::MissingExtension, A::MissingExtension),
            (Error::NoCommonVersion, A::ProtocolVersion),
            (Error::InvalidLegacyField, A::IllegalParameter),
            (Error::Downgrade, A::IllegalParameter),
            (Error::UnofferedCipherSuite, A::IllegalParameter),
            (Error::UnofferedGroup, A::IllegalParameter),
            (Error::UnofferedSignatureScheme, A::IllegalParameter),
            (Error::DuplicateKeyShare, A::IllegalParameter),
            (Error::InvalidKeyShare, A::IllegalParameter),
            (Error::HelloRetryUnchanged, A::IllegalParameter),
            (Error::IllegalParameter, A::IllegalParameter),
            (Error::NoCommonCipherSuite, A::HandshakeFailure),
            (Error::NoCommonGroup, A::HandshakeFailure),
            (Error::NoCommonSignatureScheme, A::HandshakeFailure),
            (Error::NoApplicationProtocol, A::NoApplicationProtocol),
            (Error::BadCertificate, A::BadCertificate),
            (Error::UnsupportedCertificate, A::UnsupportedCertificate),
            (Error::CertificateNotForSigning, A::HandshakeFailure),
            (Error::UnknownCa, A::UnknownCa),
            (Error::CertificateExpired, A::CertificateExpired),
            (Error::CertificateUnknown, A::CertificateUnknown),
            (
                Error::BadCertificateStatusResponse,
                A::BadCertificateStatusResponse,
            ),
            (Error::CertificateRequired, A::CertificateRequired),
            (Error::BadSignature, A::DecryptError),
            (Error::PeerAlert(A::BadRecordMac), A::BadRecordMac),
            (Error::UnsupportedKey, A::InternalError),
            (Error::InvalidConfig, A::InternalError),
            (Error::Random, A::InternalError),
            (Error::KeyExchange, A::InternalError),
            (Error::HandshakeIncomplete, A::InternalError),
            (Error::ConnectionClosed, A::InternalError),
            (Error::UnexpectedRecord, A::UnexpectedMessage),
            (Error::NotTls, A::ProtocolVersion),
            (Error::RecordVersion, A::ProtocolVersion),
            (Error::LegacyRecordVersion, A::DecodeError),
            (Error::InvalidChangeCipherSpec, A::UnexpectedMessage),
            (Error::EmptyRecord, A::UnexpectedMessage),
            (Error::MissingContentType, A::UnexpectedMessage),
            (Error::RecordOverflow, A::RecordOverflow),
            (Error::BadRecordMac, A::BadRecordMac),
            (Error::TruncatedRecord, A::DecodeError),
            (Error::MalformedAlert, A::UnexpectedMessage),
            (Error::HandshakeMessageTooLarge, A::IllegalParameter),
            (Error::IncompleteHandshakeMessage, A::UnexpectedMessage),
            (Error::BadFinished, A::DecryptError),
            (Error::SequenceExhausted, A::InternalError),
            (Error::KeyExhausted, A::InternalError),
            (Error::InvalidRecord, A::InternalError),
            (Error::WrongSecretLength, A::InternalError),
            (Error::InvalidLabel, A::InternalError),
            (Error::OutputTooLong, A::InternalError),
            (Error::HashNotSelected, A::InternalError),
            (Error::WrongHash, A::InternalError),
            (Error::HelloRetryOutOfOrder, A::InternalError),
            (Error::UnsupportedHash, A::InternalError),
            (Error::UnrecognizedName, A::UnrecognizedName),
            (Error::TooMuchEarlyData, A::UnexpectedMessage),
            (Error::EarlyDataUnavailable, A::InternalError),
            (Error::PostHandshakeAuthUnavailable, A::InternalError),
            (Error::KeyUpdateUnavailable, A::InternalError),
            (Error::InappropriateFallback, A::InappropriateFallback),
            (Error::InsecureRenegotiation, A::HandshakeFailure),
            (Error::NoCertificate, A::HandshakeFailure),
            (Error::ExtendedMasterSecretRequired, A::HandshakeFailure),
            (Error::InsufficientSecurity, A::InsufficientSecurity),
            (Error::InvalidDhPublicKey, A::HandshakeFailure),
            (Error::InvalidSession, A::InternalError),
            (Error::SessionIdUnavailable, A::InternalError),
        ];
        for (error, alert) in table {
            assert_eq!(error.alert(), alert, "{error:?}");
        }
        assert_eq!(table.len(), 73, "a row per variant");
    }
}
