//! The alert protocol (RFC 9846 §6): alert levels and descriptions with
//! their wire codes.

use crate::Error;

/// The legacy severity of an alert. TLS 1.3 takes the severity from the
/// description, so only `close_notify` and `user_canceled` are ever sent
/// with [`AlertLevel::Warning`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlertLevel {
    /// `warning(1)`.
    Warning,
    /// `fatal(2)`.
    Fatal,
    /// A level TLS 1.3 does not define. The description alone decides
    /// what an alert means (§6), so such a level is kept and ignored.
    Unknown(u8),
}

impl AlertLevel {
    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Self::Warning => 1,
            Self::Fatal => 2,
            Self::Unknown(code) => code,
        }
    }

    /// The level with wire code `code`: a named one, or
    /// [`AlertLevel::Unknown`].
    pub const fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Warning,
            2 => Self::Fatal,
            _ => Self::Unknown(code),
        }
    }
}

/// Defines [`AlertDescription`] with its wire codes, so the enum, `code`,
/// and `from_code` come from one table.
macro_rules! alert_descriptions {
    ($($(#[$doc:meta])* $name:ident = $code:literal,)*) => {
        /// What an alert reports (RFC 9846 §6 and Appendix B.2).
        ///
        /// A peer may send a code this list does not name, such as one of the
        /// reserved TLS 1.2 codes; it arrives as [`AlertDescription::Unknown`]
        /// and, like every alert but the two closure alerts, is an error
        /// alert.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum AlertDescription {
            $($(#[$doc])* $name,)*
            /// A code this list does not name.
            Unknown(u8),
        }

        impl AlertDescription {
            /// The wire code.
            pub const fn code(self) -> u8 {
                match self {
                    $(Self::$name => $code,)*
                    Self::Unknown(code) => code,
                }
            }

            /// The description with wire code `code`: a named one, or
            /// [`AlertDescription::Unknown`].
            pub const fn from_code(code: u8) -> Self {
                match code {
                    $($code => Self::$name,)*
                    _ => Self::Unknown(code),
                }
            }
        }
    };
}

alert_descriptions! {
    /// `close_notify(0)`: the sender will send no more data.
    CloseNotify = 0,
    /// `unexpected_message(10)`.
    UnexpectedMessage = 10,
    /// `bad_record_mac(20)`: a record failed to decrypt.
    BadRecordMac = 20,
    /// `record_overflow(22)`: a record exceeded the length limits.
    RecordOverflow = 22,
    /// `handshake_failure(40)`.
    HandshakeFailure = 40,
    /// `bad_certificate(42)`.
    BadCertificate = 42,
    /// `unsupported_certificate(43)`.
    UnsupportedCertificate = 43,
    /// `certificate_revoked(44)`.
    CertificateRevoked = 44,
    /// `certificate_expired(45)`.
    CertificateExpired = 45,
    /// `certificate_unknown(46)`.
    CertificateUnknown = 46,
    /// `illegal_parameter(47)`.
    IllegalParameter = 47,
    /// `unknown_ca(48)`.
    UnknownCa = 48,
    /// `access_denied(49)`.
    AccessDenied = 49,
    /// `decode_error(50)`: a message could not be parsed.
    DecodeError = 50,
    /// `decrypt_error(51)`: a signature, Finished, or binder did not verify.
    DecryptError = 51,
    /// `protocol_version(70)`.
    ProtocolVersion = 70,
    /// `insufficient_security(71)`.
    InsufficientSecurity = 71,
    /// `internal_error(80)`.
    InternalError = 80,
    /// `inappropriate_fallback(86)`.
    InappropriateFallback = 86,
    /// `user_canceled(90)`: the handshake is being canceled; a
    /// `close_notify` follows.
    UserCanceled = 90,
    /// `no_renegotiation` (RFC 5246 §7.2.2), a warning in TLS 1.2.
    NoRenegotiation = 100,
    /// `missing_extension(109)`.
    MissingExtension = 109,
    /// `unsupported_extension(110)`.
    UnsupportedExtension = 110,
    /// `unrecognized_name(112)`.
    UnrecognizedName = 112,
    /// `bad_certificate_status_response(113)`.
    BadCertificateStatusResponse = 113,
    /// `unknown_psk_identity(115)`.
    UnknownPskIdentity = 115,
    /// `certificate_required(116)`.
    CertificateRequired = 116,
    /// `general_error(117)`, added by RFC 9846.
    GeneralError = 117,
    /// `no_application_protocol(120)`.
    NoApplicationProtocol = 120,
}

impl AlertDescription {
    /// Whether this is a closure alert (§6.1), `close_notify` or
    /// `user_canceled`. Every other alert, an unknown one included, is an
    /// error alert that ends the connection (§6.2).
    pub fn is_closure(self) -> bool {
        matches!(self, Self::CloseNotify | Self::UserCanceled)
    }
}

/// One alert message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Alert {
    /// The legacy severity.
    pub level: AlertLevel,
    /// What the alert reports.
    pub description: AlertDescription,
}

impl Alert {
    /// A warning-level alert, such as TLS 1.2's `no_renegotiation` (RFC
    /// 5246 §7.2).
    pub fn warning(description: AlertDescription) -> Self {
        Self {
            level: AlertLevel::Warning,
            description,
        }
    }

    /// The alert TLS 1.3 sends for `description`: warning level for the
    /// closure alerts and fatal for every other (§6).
    pub fn new(description: AlertDescription) -> Self {
        let level = if description.is_closure() {
            AlertLevel::Warning
        } else {
            AlertLevel::Fatal
        };
        Self { level, description }
    }

    /// The two bytes of the alert on the wire.
    pub fn encode(self) -> [u8; 2] {
        [self.level.code(), self.description.code()]
    }

    /// Parses the content of one alert record.
    ///
    /// # Errors
    ///
    /// [`Error::MalformedAlert`] unless the content is exactly two bytes:
    /// a record holds exactly one alert (§5.1), and both oracles answer a
    /// three-byte alert record with `unexpected_message`, as this error
    /// does. Any level is read: TLS 1.3 takes an alert's meaning from its
    /// description, and both oracles treat `[7, 0]` as `close_notify` and
    /// `[7, 40]` as the fatal `handshake_failure` (§6).
    pub fn parse(content: &[u8]) -> Result<Self, Error> {
        let &[level, description] = content else {
            return Err(Error::MalformedAlert);
        };
        Ok(Self {
            level: AlertLevel::from_code(level),
            description: AlertDescription::from_code(description),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Alert, AlertDescription, AlertLevel};
    use crate::Error;

    #[test]
    fn every_code_round_trips() {
        for code in 0..=u8::MAX {
            assert_eq!(AlertDescription::from_code(code).code(), code);
        }
    }

    #[test]
    fn named_codes_are_the_rfc_9846_codes() {
        let named = [
            0, 10, 20, 22, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 70, 71, 80, 86, 90, 100,
            109, 110, 112, 113, 115, 116, 117, 120,
        ];
        let codes: Vec<u8> = (0..=u8::MAX)
            .filter(|&code| {
                !matches!(
                    AlertDescription::from_code(code),
                    AlertDescription::Unknown(_)
                )
            })
            .collect();
        assert_eq!(codes, named);
    }

    #[test]
    fn a_reserved_code_is_an_unknown_error_alert() {
        let description = AlertDescription::from_code(21);
        assert_eq!(description, AlertDescription::Unknown(21));
        assert!(!description.is_closure());
    }

    #[test]
    fn closure_alerts_are_sent_as_warnings_and_errors_as_fatal() {
        assert_eq!(Alert::new(AlertDescription::CloseNotify).encode(), [1, 0]);
        assert_eq!(Alert::new(AlertDescription::UserCanceled).encode(), [1, 90]);
        assert_eq!(Alert::new(AlertDescription::BadRecordMac).encode(), [2, 20]);
    }

    #[test]
    fn parse_reads_level_and_description() {
        assert_eq!(
            Alert::parse(&[2, 51]),
            Ok(Alert {
                level: AlertLevel::Fatal,
                description: AlertDescription::DecryptError
            })
        );
    }

    #[test]
    fn parse_refuses_any_length_but_two() {
        for content in [&[][..], &[1], &[1, 0, 0], &[2, 40, 2, 40]] {
            assert_eq!(
                Alert::parse(content),
                Err(Error::MalformedAlert),
                "{content:?}"
            );
        }
    }

    #[test]
    fn parse_keeps_an_unknown_level_and_reads_the_description() {
        for level in [0, 3, 7, 255] {
            assert_eq!(
                Alert::parse(&[level, 40]),
                Ok(Alert {
                    level: AlertLevel::Unknown(level),
                    description: AlertDescription::HandshakeFailure
                })
            );
        }
    }
}
