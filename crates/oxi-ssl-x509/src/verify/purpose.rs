//! Purposes: what the target certificate is for, as `openssl verify
//! -purpose` names it, and the extended key usage, key usage, and basic
//! constraints each one checks (openssl-verification-options(1), "Checks
//! Implied by Specific Predefined Policies").

use oxi_ssl_asn1::ObjectIdentifier;

use crate::verify::Facts;
use crate::{Certificate, ExtendedKeyUsage, KeyUsage};

/// The intended use of the target certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Purpose {
    /// `sslclient`: a TLS client.
    SslClient,
    /// `sslserver`: a TLS server.
    SslServer,
    /// `nssslserver`: a TLS server whose key also enciphers.
    NsSslServer,
    /// `smimesign`: S/MIME signing.
    SmimeSign,
    /// `smimeencrypt`: S/MIME encryption.
    SmimeEncrypt,
    /// `crlsign`: signing CRLs.
    CrlSign,
    /// `ocsphelper`: an OCSP responder (its own checks live in OCSP).
    OcspHelper,
    /// `timestampsign`: an RFC 3161 time-stamping authority.
    TimestampSign,
    /// `codesign`: code signing.
    CodeSign,
    /// `any`: no purpose checks.
    Any,
}

/// The server-gated-cryptography identifiers `sslserver` accepts in place
/// of serverAuth: Microsoft's and Netscape's.
const SGC: [ObjectIdentifier; 2] = [
    ObjectIdentifier::from_dotted("1.3.6.1.4.1.311.10.3.3"),
    ObjectIdentifier::from_dotted("2.16.840.1.113730.4.1"),
];

/// One purpose's checks.
struct Row {
    purpose: Purpose,
    name: &'static str,
    /// The usage any present extendedKeyUsage must list (anyExtendedKeyUsage
    /// also passes), on the target and on every CA.
    eku: Option<ObjectIdentifier>,
    /// When the target has keyUsage, at least one of these bits.
    leaf_key_usage: u16,
}

const TABLE: [Row; 10] = [
    Row {
        purpose: Purpose::SslClient,
        name: "sslclient",
        eku: Some(ExtendedKeyUsage::CLIENT_AUTH),
        leaf_key_usage: KeyUsage::DIGITAL_SIGNATURE | KeyUsage::KEY_AGREEMENT,
    },
    Row {
        purpose: Purpose::SslServer,
        name: "sslserver",
        eku: Some(ExtendedKeyUsage::SERVER_AUTH),
        leaf_key_usage: KeyUsage::DIGITAL_SIGNATURE
            | KeyUsage::KEY_ENCIPHERMENT
            | KeyUsage::KEY_AGREEMENT,
    },
    Row {
        purpose: Purpose::NsSslServer,
        name: "nssslserver",
        eku: Some(ExtendedKeyUsage::SERVER_AUTH),
        leaf_key_usage: KeyUsage::KEY_ENCIPHERMENT,
    },
    Row {
        purpose: Purpose::SmimeSign,
        name: "smimesign",
        eku: Some(ExtendedKeyUsage::EMAIL_PROTECTION),
        leaf_key_usage: KeyUsage::DIGITAL_SIGNATURE | KeyUsage::CONTENT_COMMITMENT,
    },
    Row {
        purpose: Purpose::SmimeEncrypt,
        name: "smimeencrypt",
        eku: Some(ExtendedKeyUsage::EMAIL_PROTECTION),
        leaf_key_usage: KeyUsage::KEY_ENCIPHERMENT,
    },
    Row {
        purpose: Purpose::CrlSign,
        name: "crlsign",
        eku: None,
        leaf_key_usage: KeyUsage::CRL_SIGN,
    },
    Row {
        purpose: Purpose::OcspHelper,
        name: "ocsphelper",
        eku: None,
        leaf_key_usage: u16::MAX,
    },
    Row {
        purpose: Purpose::TimestampSign,
        name: "timestampsign",
        eku: None,
        leaf_key_usage: KeyUsage::DIGITAL_SIGNATURE | KeyUsage::CONTENT_COMMITMENT,
    },
    Row {
        purpose: Purpose::CodeSign,
        name: "codesign",
        eku: None,
        leaf_key_usage: KeyUsage::DIGITAL_SIGNATURE,
    },
    Row {
        purpose: Purpose::Any,
        name: "any",
        eku: None,
        leaf_key_usage: u16::MAX,
    },
];

impl Purpose {
    /// The purpose's row; the table lists the purposes in declaration
    /// order, which `purpose_rows_follow_declaration_order` checks.
    fn row(self) -> &'static Row {
        &TABLE[self as usize]
    }

    /// Every purpose, in the order `openssl verify -purpose` lists them.
    pub fn all() -> impl Iterator<Item = Self> {
        TABLE.iter().map(|row| row.purpose)
    }

    /// The purpose `openssl verify -purpose` names `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        TABLE
            .iter()
            .find(|row| row.name == name)
            .map(|row| row.purpose)
    }

    /// The name `openssl verify -purpose` takes.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// Whether the target certificate suits this purpose.
    pub(crate) fn leaf_allows(self, leaf: &Facts<'_>) -> bool {
        let row = self.row();
        let eku = leaf.extended_key_usage.as_ref();
        if !eku_allows(row.eku.as_ref(), eku, self, false) {
            return false;
        }
        let netscape = |bits: u8| leaf.netscape_cert_type.is_none_or(|t| t & bits != 0);
        let netscape_ok = match self {
            Self::SslClient => netscape(NS_SSL_CLIENT),
            Self::SslServer | Self::NsSslServer => netscape(NS_SSL_SERVER),
            Self::SmimeSign | Self::SmimeEncrypt => netscape(NS_SMIME | NS_SSL_CLIENT),
            _ => true,
        };
        if !netscape_ok {
            return false;
        }
        let usage = leaf.key_usage.map(KeyUsage::bits);
        match self {
            Self::Any | Self::OcspHelper => true,
            Self::NsSslServer => {
                usage.is_none_or(|bits| bits & row.leaf_key_usage != 0)
                    && Self::SslServer.leaf_allows(leaf)
            }
            Self::CrlSign => usage.is_none_or(|bits| bits & KeyUsage::CRL_SIGN != 0),
            Self::TimestampSign => {
                let allowed = KeyUsage::DIGITAL_SIGNATURE | KeyUsage::CONTENT_COMMITMENT;
                let usage_ok = usage.is_none_or(|bits| bits & allowed != 0 && bits & !allowed == 0);
                let eku_ok = leaf.extended_key_usage_critical
                    && eku
                        .is_some_and(|list| list.0.as_slice() == [ExtendedKeyUsage::TIME_STAMPING]);
                usage_ok && eku_ok
            }
            Self::CodeSign => {
                let forbidden = KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN;
                let usage_ok = leaf.key_usage_critical
                    && usage.is_some_and(|bits| {
                        bits & KeyUsage::DIGITAL_SIGNATURE != 0 && bits & forbidden == 0
                    });
                let eku_ok = eku.is_some_and(|list| {
                    list.0.contains(&ExtendedKeyUsage::CODE_SIGNING)
                        && !list.0.contains(&ExtendedKeyUsage::ANY)
                        && !list.0.contains(&ExtendedKeyUsage::SERVER_AUTH)
                });
                usage_ok && eku_ok
            }
            _ => usage.is_none_or(|bits| bits & row.leaf_key_usage != 0),
        }
    }

    /// Whether a CA certificate suits this purpose: it counts as a CA
    /// ([`Facts::ca_mark`]), a Netscape certificate type that alone makes it
    /// one names the purpose's CA bit (openssl-verification-options(1): "a
    /// workaround if the basicConstraints extension is absent"), and its
    /// extendedKeyUsage, when present, lists the purpose's usage. `any`
    /// checks nothing. Both oracles apply this to the trust anchor too, and
    /// neither needs basicConstraints for `crlsign`, whatever the man page
    /// says (docs/research/x509-oracle.md).
    pub(crate) fn ca_allows(self, ca: &Facts<'_>) -> bool {
        if self == Self::Any {
            return true;
        }
        let Some(mark) = ca.ca_mark() else {
            return false;
        };
        let netscape = |bits: u8| ca.netscape_cert_type.is_some_and(|t| t & bits != 0);
        let netscape_ok = mark != CaMark::Netscape
            || match self {
                Self::SslClient | Self::SslServer | Self::NsSslServer => netscape(NS_SSL_CA),
                Self::SmimeSign | Self::SmimeEncrypt => netscape(NS_SMIME_CA),
                _ => true,
            };
        let eku = ca.extended_key_usage.as_ref();
        netscape_ok && eku_allows(self.row().eku.as_ref(), eku, self, true)
    }

    /// How `certificate` alone suits this purpose, as an end entity or,
    /// with `as_ca`, as a CA, by the checks path validation applies, rated
    /// as OpenSSL's `X509_check_purpose` rates it for `x509 -purpose`.
    pub fn check(self, certificate: &Certificate, as_ca: bool) -> PurposeFit {
        let facts = Facts::new(
            certificate,
            false,
            super::names::canonical(certificate.subject()),
        );
        // OpenSSL judges nothing when a known extension's DER does not
        // decode; a value that decodes but breaks the profile, such as an
        // address of the wrong length, it judges as it is.
        let undecodable = facts.malformed
            || certificate.extensions().iter().any(|extension| {
                matches!(
                    crate::views::check_known(extension),
                    Err(crate::Error::Der(_))
                )
            });
        if undecodable {
            return PurposeFit::Undecodable;
        }
        if as_ca {
            if self == Self::Any {
                return PurposeFit::Yes;
            }
            // OpenSSL takes a version 1 certificate for a CA only when it
            // signs itself, and answers a plain yes for the TLS purposes
            // whatever made the certificate a CA.
            let mark = match facts.ca_mark() {
                Some(CaMark::Version1) if !facts.apparently_self_signed() => None,
                mark => mark,
            };
            let tls = matches!(self, Self::SslClient | Self::SslServer | Self::NsSslServer);
            return match (self.ca_allows(&facts), mark) {
                (true, Some(CaMark::BasicConstraints)) => PurposeFit::Yes,
                (true, Some(_)) if tls => PurposeFit::Yes,
                (true, Some(CaMark::Version1)) => PurposeFit::PossibleCa(PossibleCa::Version1),
                (true, Some(CaMark::KeyCertSign)) => {
                    PurposeFit::PossibleCa(PossibleCa::KeyCertSign)
                }
                (true, Some(CaMark::Netscape)) => PurposeFit::PossibleCa(PossibleCa::Netscape),
                _ => PurposeFit::No,
            };
        }
        if !self.leaf_allows(&facts) {
            return PurposeFit::No;
        }
        let smime_bit_missing = facts
            .netscape_cert_type
            .is_some_and(|bits| bits & NS_SMIME == 0);
        if matches!(self, Self::SmimeSign | Self::SmimeEncrypt) && smime_bit_missing {
            return PurposeFit::SmimeAsSslClient;
        }
        PurposeFit::Yes
    }

    /// The usage a trust anchor's trust settings are read for: the
    /// extended key usage the purpose stands for, anyExtendedKeyUsage with
    /// no purpose or `any`, and none for `crlsign` and `ocsphelper`, whose
    /// anchors both oracles never check against trust settings.
    pub(crate) fn trust_usage(purpose: Option<Self>) -> Option<ObjectIdentifier> {
        match purpose {
            None | Some(Self::Any) => Some(ExtendedKeyUsage::ANY),
            Some(Self::SslServer | Self::NsSslServer) => Some(ExtendedKeyUsage::SERVER_AUTH),
            Some(Self::SslClient) => Some(ExtendedKeyUsage::CLIENT_AUTH),
            Some(Self::SmimeSign | Self::SmimeEncrypt) => Some(ExtendedKeyUsage::EMAIL_PROTECTION),
            Some(Self::TimestampSign) => Some(ExtendedKeyUsage::TIME_STAMPING),
            Some(Self::CodeSign) => Some(ExtendedKeyUsage::CODE_SIGNING),
            Some(Self::CrlSign | Self::OcspHelper) => None,
        }
    }
}

/// How a certificate suits a purpose ([`Purpose::check`]), with the
/// number `x509 -purpose` prints after `WARNING code=` for the answers
/// that are not a plain yes or no ([`PurposeFit::code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurposeFit {
    /// It does not (0).
    No,
    /// It does (1).
    Yes,
    /// An S/MIME end entity whose Netscape certificate type names an SSL
    /// client and not S/MIME, which openssl-verification-options(1)
    /// tolerates with a warning (2).
    SmimeAsSslClient,
    /// A CA by a mark other than basicConstraints.
    PossibleCa(PossibleCa),
    /// An extension does not decode, so nothing can be judged; OpenSSL
    /// answers yes with a warning (-1).
    Undecodable,
}

/// What makes a certificate without basicConstraints a CA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PossibleCa {
    /// A version 1 certificate (3).
    Version1,
    /// A keyUsage with keyCertSign (4).
    KeyCertSign,
    /// A Netscape certificate type with a CA bit (5).
    Netscape,
}

impl PurposeFit {
    /// The value OpenSSL's `X509_check_purpose` returns for this answer.
    pub fn code(self) -> i32 {
        match self {
            Self::No => 0,
            Self::Yes => 1,
            Self::SmimeAsSslClient => 2,
            Self::PossibleCa(PossibleCa::Version1) => 3,
            Self::PossibleCa(PossibleCa::KeyCertSign) => 4,
            Self::PossibleCa(PossibleCa::Netscape) => 5,
            Self::Undecodable => -1,
        }
    }
}

/// Why a certificate counts as a CA, as openssl-verification-options(1)
/// ("Basic Constraints") and both oracles read it: basicConstraints with
/// cA when present; without it, a keyUsage (which then has keyCertSign), a
/// Netscape certificate type with a CA bit, or version 1, in that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaMark {
    BasicConstraints,
    KeyCertSign,
    Netscape,
    Version1,
}

impl Facts<'_> {
    /// Why this certificate counts as a CA, or `None`: a keyUsage without
    /// keyCertSign, basicConstraints without cA, or a version 3
    /// certificate with none of the marks.
    pub(crate) fn ca_mark(&self) -> Option<CaMark> {
        if self
            .key_usage
            .is_some_and(|usage| !usage.contains(KeyUsage::KEY_CERT_SIGN))
        {
            return None;
        }
        match self.basic_constraints {
            Some(bc) => bc.ca.then_some(CaMark::BasicConstraints),
            None if self.key_usage.is_some() => Some(CaMark::KeyCertSign),
            None if self
                .netscape_cert_type
                .is_some_and(|t| t & (NS_SSL_CA | NS_SMIME_CA | NS_OBJECT_CA) != 0) =>
            {
                Some(CaMark::Netscape)
            }
            None if self.certificate.version() != crate::Version::V3 => Some(CaMark::Version1),
            None => None,
        }
    }
}

/// An extendedKeyUsage, when present, must list `needed`; a CA's may list
/// anyExtendedKeyUsage instead, a target's may not (RFC 5280 section
/// 4.2.1.12 lets an application that needs a particular purpose refuse
/// anyExtendedKeyUsage, and OpenSSL does on the target). `sslserver` also
/// takes the SGC identifiers.
fn eku_allows(
    needed: Option<&ObjectIdentifier>,
    eku: Option<&ExtendedKeyUsage>,
    purpose: Purpose,
    ca: bool,
) -> bool {
    let (Some(needed), Some(eku)) = (needed, eku) else {
        return true;
    };
    eku.0.iter().any(|usage| {
        usage == needed
            || (ca && *usage == ExtendedKeyUsage::ANY)
            || (matches!(purpose, Purpose::SslServer | Purpose::NsSslServer) && SGC.contains(usage))
    })
}

/// Netscape certificate type bits, in the first octet.
const NS_SSL_CLIENT: u8 = 0x80;
const NS_SSL_SERVER: u8 = 0x40;
const NS_SMIME: u8 = 0x20;
const NS_SSL_CA: u8 = 0x04;
const NS_SMIME_CA: u8 = 0x02;
const NS_OBJECT_CA: u8 = 0x01;

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::DateTime;
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;

    use super::{PossibleCa, Purpose, PurposeFit, TABLE};
    use crate::name::attribute;
    use crate::{
        Algorithm, AttributeValue, BasicConstraints, Certificate, CertificateBuilder, Extension,
        KeyUsage, Name, SerialNumber, Validity,
    };

    /// A certificate signed by a fixed Ed25519 key with `extensions`.
    fn certificate(extensions: &[Extension]) -> Certificate {
        let key = PrivateKey::from(SigningKey::from_seed(&[7; 32]));
        let name =
            Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("c".into()))]);
        let date = |year| DateTime::new(year, 1, 1, 0, 0, 0).expect("date");
        let validity = Validity::new(date(2026), date(2036));
        let mut builder = CertificateBuilder::new(
            SerialNumber::from(1),
            name.clone(),
            validity,
            name,
            &key.public_key(),
        );
        for extension in extensions {
            builder = builder.extension(extension.clone());
        }
        let algorithm = Algorithm::for_key(key.algorithm(), None).expect("Ed25519");
        builder.sign_deterministic(&key, algorithm).expect("signs")
    }

    fn key_usage(bits: u16) -> Extension {
        Extension::from_value(true, &KeyUsage::new(bits).expect("key usage"))
    }

    #[test]
    fn a_ca_suits_as_a_ca_and_a_leaf_as_a_leaf() {
        let ca = certificate(&[
            Extension::from_value(
                true,
                &BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                },
            ),
            key_usage(KeyUsage::KEY_CERT_SIGN),
        ]);
        let leaf = certificate(&[key_usage(KeyUsage::DIGITAL_SIGNATURE)]);
        assert_eq!(Purpose::SslServer.check(&ca, true), PurposeFit::Yes);
        assert_eq!(Purpose::SslServer.check(&ca, false), PurposeFit::No);
        assert_eq!(Purpose::SslServer.check(&leaf, true), PurposeFit::No);
        assert_eq!(Purpose::SslServer.check(&leaf, false), PurposeFit::Yes);
    }

    #[test]
    fn a_key_usage_alone_makes_a_possible_ca_with_a_warning() {
        let possible = certificate(&[key_usage(KeyUsage::KEY_CERT_SIGN)]);
        let fit = Purpose::CodeSign.check(&possible, true);
        assert_eq!(fit, PurposeFit::PossibleCa(PossibleCa::KeyCertSign));
        assert_eq!(fit.code(), 4);
        assert_eq!(Purpose::SslServer.check(&possible, true), PurposeFit::Yes);
        assert_eq!(Purpose::Any.check(&possible, true), PurposeFit::Yes);
    }

    #[test]
    fn purpose_rows_follow_declaration_order() {
        for (index, row) in TABLE.iter().enumerate() {
            assert_eq!(row.purpose as usize, index, "{}", row.name);
            assert_eq!(Purpose::from_name(row.name), Some(row.purpose));
        }
    }
}
