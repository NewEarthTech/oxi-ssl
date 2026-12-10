//! How a certificate chain suits what the peer offered, as OpenSSL's
//! SSL_check_chain(3) judges it, and the extended certificates a side
//! chooses among by that judgment: the chains `s_server -xcert` and
//! `s_client -xcert` give, each checked when a certificate is needed, the
//! check reported, and those found valid whose key signs with a scheme the
//! peer takes alone offered to the usual choice.
//!
//! The rules are the ones `s_server` and `s_client` 4.1.1 print
//! (docs/research/cli-s-client-server.md, "Extended certificates"): the
//! end-entity key's curve must be one the peer listed; in TLS 1.3 a scheme
//! both sides take must sign with the key itself, and in TLS 1.2 the
//! end-entity certificate's own signature must use a scheme the peer
//! offered unless the certificate is self-issued (an EdDSA or RSASSA-PSS
//! signature never does, as 4.1.1 names no scheme for one), whatever its
//! key signs with. The authorities' signatures and curves, and on a client
//! the requested names, compared as RFC 5280 §7.1 compares names, and the
//! certificate types, count only under `-strict`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Reader};
use oxi_ssl_pkcs::{KeyAlgorithm, PrivateKey, SubjectPublicKeyInfo};
use oxi_ssl_x509::{Certificate, Name};

use crate::codec::CodeSet;
use crate::config::CertifiedKey;
use crate::signature::SchemeKey;
use crate::{Error, SignatureScheme};

/// How a certificate chain suits a peer's offer: SSL_check_chain(3)'s
/// flags, each `true` where its condition holds.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChainCheck {
    /// The chain can be used: its end-entity signature and key
    /// parameters suit the peer; under `-strict`, every other flag but the
    /// two sign flags too. In TLS 1.2 a chain is valid whose key signs
    /// with no scheme the peer takes; it is never chosen.
    pub valid: bool,
    /// The end-entity key's family (RSA, RSASSA-PSS, EC, Ed25519, Ed448,
    /// each ML-DSA and SLH-DSA parameter set) has a scheme both sides take.
    pub sign: bool,
    /// The end-entity certificate suits the peer: in TLS 1.3 a scheme both
    /// sides take signs with its key, which needs [`sign`](Self::sign); in
    /// TLS 1.2 its own signature uses a scheme the peer offered, or it is
    /// self-issued, whether or not its key can sign.
    pub end_entity_signature: bool,
    /// Each authority above it, but a self-issued one, is signed with a
    /// scheme the peer offered.
    pub authority_signatures: bool,
    /// An EC end-entity key is on a curve the peer listed.
    pub end_entity_parameters: bool,
    /// Each authority's EC key is on a curve the peer listed.
    pub authority_parameters: bool,
    /// The peer's schemes name the end-entity key's family.
    pub explicit_sign: bool,
    /// On a client, an issuer in the chain is one the CertificateRequest
    /// named, as RFC 5280 §7.1 compares names, or it named none; always on
    /// a server.
    pub issuer_name: bool,
    /// On a client, an RSA or EC key's certificate type is one the
    /// CertificateRequest asked for (none in TLS 1.3); always on a server.
    pub certificate_type: bool,
}

/// Receives the check of each extended certificate as the handshake makes
/// it, in the order the certificates were given; an error ends the
/// handshake with that error's alert, as `-xchain_build` ends one whose
/// chain does not build.
pub trait ChainChecks: Send + Sync {
    /// The check of the extended certificate at `index`.
    ///
    /// # Errors
    ///
    /// The error to end the handshake with.
    fn checked(&self, index: usize, check: &ChainCheck) -> Result<(), Error>;
}

/// An extended certificate: the certified key a handshake sends, and the
/// authorities given with it, which its check judges whatever chain is
/// sent, as `-xchain` gives them and before a chain is completed.
pub struct ExtendedCertificate {
    certified: CertifiedKey,
    given: Vec<Certificate>,
}

impl ExtendedCertificate {
    /// `certified`, its check judging its end-entity certificate and the
    /// authorities `given` with it.
    pub fn new(certified: CertifiedKey, given: Vec<Certificate>) -> Self {
        Self { certified, given }
    }

    /// The certified key a handshake sends.
    pub(crate) fn certified(&self) -> &CertifiedKey {
        &self.certified
    }
}

/// Extended certificates and the receiver of their checks.
#[derive(Clone)]
pub(crate) struct Extended {
    pub(crate) certificates: Arc<[ExtendedCertificate]>,
    pub(crate) checks: Arc<dyn ChainChecks>,
}

impl core::fmt::Debug for Extended {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Extended")
            .field("certificates", &self.certificates.len())
            .finish_non_exhaustive()
    }
}

impl Extended {
    /// Checks each certificate against `offer`, reports each check, and
    /// returns the indices of those found valid whose key signs with a
    /// scheme the peer takes, the last of each key family kept where two
    /// share one, as OpenSSL keeps one certificate per kind of key.
    ///
    /// # Errors
    ///
    /// The error a report returned.
    pub(crate) fn select(&self, offer: &Offer<'_>) -> Result<Vec<usize>, Error> {
        let mut valid: Vec<usize> = Vec::new();
        for (index, extended) in self.certificates.iter().enumerate() {
            let check = check(extended, offer);
            self.checks.checked(index, &check)?;
            if check.valid && check.sign {
                let family = Family::of_private(extended.certified.key());
                valid.retain(|&kept| {
                    Family::of_private(self.certificates[kept].certified.key()) != family
                });
                valid.push(index);
            }
        }
        Ok(valid)
    }
}

/// What the peer offered that a chain is judged against.
pub(crate) struct Offer<'a> {
    pub(crate) tls13: bool,
    /// The signature schemes both sides take for the handshake.
    pub(crate) schemes: &'a [SignatureScheme],
    /// The codes the peer takes in certificates: its
    /// `signature_algorithms`.
    pub(crate) cert_schemes: &'a CodeSet,
    /// The groups the peer listed, if it listed any.
    pub(crate) groups: Option<&'a CodeSet>,
    /// On a client, the authorities the CertificateRequest named.
    pub(crate) authorities: Option<&'a [Vec<u8>]>,
    /// On a client, the certificate types the CertificateRequest asked
    /// for: none in TLS 1.3.
    pub(crate) certificate_types: Option<&'a [u8]>,
    /// `-strict`.
    pub(crate) strict: bool,
}

/// The kind of key a signature scheme or a certificate's key belongs to,
/// as OpenSSL keeps one certificate for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Rsa,
    RsaPss,
    Ec,
    Ed25519,
    Ed448,
    MlDsa(oxi_ssl_pkey::ml_dsa::ParameterSet),
    SlhDsa(oxi_ssl_pkey::slh_dsa::ParameterSet),
    Other,
}

impl Family {
    fn of_private(key: &PrivateKey) -> Self {
        match key {
            PrivateKey::Rsa(_) => Self::Rsa,
            PrivateKey::RsaPss { .. } => Self::RsaPss,
            PrivateKey::Ec { .. } => Self::Ec,
            PrivateKey::Ed25519(_) => Self::Ed25519,
            PrivateKey::Ed448(_) => Self::Ed448,
            PrivateKey::MlDsa(key) => Self::MlDsa(key.parameter_set()),
            PrivateKey::SlhDsa(key) => Self::SlhDsa(key.parameter_set()),
            _ => Self::Other,
        }
    }

    fn of_scheme(scheme: SignatureScheme) -> Self {
        match scheme.key() {
            SchemeKey::RsaPkcs1 | SchemeKey::RsaPssRsae => Self::Rsa,
            SchemeKey::RsaPssPss => Self::RsaPss,
            SchemeKey::Ecdsa(_) | SchemeKey::EcdsaBrainpool => Self::Ec,
            SchemeKey::Ed25519 => Self::Ed25519,
            SchemeKey::Ed448 => Self::Ed448,
            SchemeKey::MlDsa(set) => Self::MlDsa(set),
            SchemeKey::SlhDsa(set) => Self::SlhDsa(set),
            _ => Self::Other,
        }
    }

    /// The TLS 1.2 certificate type a CertificateRequest must ask for a
    /// key of this family (RFC 5246 §7.4.4, RFC 8422 §5.5): `rsa_sign` for
    /// RSA, `ecdsa_sign` for EC; no other family is checked, an RSASSA-PSS
    /// key's neither, as both oracles send one under `-strict` to a TLS
    /// 1.3 request, which names no type.
    fn certificate_type(self) -> Option<u8> {
        match self {
            Self::Rsa => Some(1),
            Self::Ec => Some(64),
            _ => None,
        }
    }
}

/// The schemes both sides take, in `offered`'s order: those `allowed`
/// holds that sign handshakes in the version, TLS 1.3's (`tls13`) or TLS
/// 1.2's.
pub(crate) fn shared_schemes(
    offered: impl IntoIterator<Item = u16>,
    allowed: &[SignatureScheme],
    tls13: bool,
) -> Vec<SignatureScheme> {
    offered
        .into_iter()
        .filter_map(SignatureScheme::from_code)
        .filter(|scheme| allowed.contains(scheme))
        .filter(|scheme| {
            if tls13 {
                scheme.is_supported()
            } else {
                scheme.is_supported_tls12()
            }
        })
        .collect()
}

/// How `extended` suits `offer`: its end-entity certificate and the
/// authorities given with it.
pub(crate) fn check(extended: &ExtendedCertificate, offer: &Offer<'_>) -> ChainCheck {
    let certified = &extended.certified;
    let key = certified.key();
    let family = Family::of_private(key);
    let Some(leaf) = certified.chain().first() else {
        return ChainCheck::default();
    };
    let authorities = extended.given.as_slice();
    let sign = offer
        .schemes
        .iter()
        .any(|&scheme| Family::of_scheme(scheme) == family);
    let end_entity_signature = if offer.tls13 {
        sign && offer
            .schemes
            .iter()
            .any(|scheme| certified.schemes().contains(scheme))
    } else {
        self_issued(leaf) || signed_as_offered(leaf, offer.cert_schemes)
    };
    let authority_signatures = authorities.iter().all(|authority| {
        self_issued(authority) || signed_as_offered(authority, offer.cert_schemes)
    });
    let end_entity_parameters = curve_listed(leaf, offer.groups);
    let authority_parameters = authorities
        .iter()
        .all(|authority| curve_listed(authority, offer.groups));
    let issuer_name = match offer.authorities {
        Some(names) if !names.is_empty() => {
            let requested: Vec<Vec<u8>> = names.iter().filter_map(|name| canonical(name)).collect();
            core::iter::once(leaf)
                .chain(authorities)
                .any(|certificate| requested.contains(&certificate.issuer().canonical()))
        }
        _ => true,
    };
    let certificate_type = match (offer.certificate_types, family.certificate_type()) {
        (Some(types), Some(kind)) => types.contains(&kind),
        _ => true,
    };
    let valid = end_entity_signature
        && end_entity_parameters
        && (!offer.strict
            || (authority_signatures && authority_parameters && issuer_name && certificate_type));
    ChainCheck {
        valid,
        sign,
        end_entity_signature,
        authority_signatures,
        end_entity_parameters,
        authority_parameters,
        explicit_sign: sign,
        issuer_name,
        certificate_type,
    }
}

/// The canonical form (RFC 5280 §7.1, [`Name::canonical`]) of the name a
/// request lists, read as BER, as the request's names are; `None` for one
/// the X.509 reader refuses, such as a PrintableString holding `@`, which
/// then matches no issuer.
fn canonical(name: &[u8]) -> Option<Vec<u8>> {
    let der = oxi_ssl_asn1::ber_to_der(name, &[], name.len()).ok()?;
    Some(Name::from_der(&der).ok()?.canonical())
}

/// Whether `certificate`'s subject and issuer names match (RFC 5280
/// §6.1).
fn self_issued(certificate: &Certificate) -> bool {
    certificate.subject() == certificate.issuer()
}

/// Whether `certificate` is signed with a scheme among `offered`, as
/// 4.1.1 matches a certificate's signature: by its key and digest, and
/// never for an EdDSA or RSASSA-PSS signature, which it names no scheme
/// for, however the peer's list reads.
fn signed_as_offered(certificate: &Certificate, offered: &CodeSet) -> bool {
    certificate_schemes(certificate)
        .iter()
        .filter(|scheme| {
            !scheme.is_pss() && !matches!(scheme.key(), SchemeKey::Ed25519 | SchemeKey::Ed448)
        })
        .any(|scheme| offered.contains(scheme.code()))
}

/// Whether `certificate`'s key, if it is an EC key, is on a curve among
/// `groups`, when the peer listed any.
fn curve_listed(certificate: &Certificate, groups: Option<&CodeSet>) -> bool {
    match (key_curve(certificate), groups) {
        (KeyCurve::NotEc, _) | (_, None) => true,
        (KeyCurve::Group(code), Some(groups)) => groups.contains(code),
        (KeyCurve::Unnamed, Some(_)) => false,
    }
}

/// The TLS signature schemes that name `certificate`'s signature
/// algorithm: an ECDSA scheme of the digest on any curve, as TLS 1.2
/// names them and OpenSSL matches a certificate's signature in either
/// version.
pub(crate) fn certificate_schemes(certificate: &Certificate) -> Vec<SignatureScheme> {
    use oxi_ssl_x509::SignatureAlgorithm;
    let (key, digest, pss) = match certificate.signature_algorithm() {
        SignatureAlgorithm::Known(algorithm) | SignatureAlgorithm::KnownWithoutNull(algorithm) => {
            (algorithm.key(), algorithm.digest(), false)
        }
        SignatureAlgorithm::RsaPss(parameters) => {
            (Some(KeyAlgorithm::Rsa), Some(parameters.digest), true)
        }
        _ => return Vec::new(),
    };
    SignatureScheme::ALL
        .iter()
        .copied()
        .filter(|scheme| match (scheme.key(), key) {
            (SchemeKey::Ecdsa(_), Some(KeyAlgorithm::Ec)) => scheme.digest() == digest,
            (SchemeKey::RsaPkcs1, Some(KeyAlgorithm::Rsa)) => !pss && scheme.digest() == digest,
            (SchemeKey::RsaPssRsae | SchemeKey::RsaPssPss, Some(KeyAlgorithm::Rsa)) => {
                pss && scheme.digest() == digest
            }
            (SchemeKey::Ed25519, Some(KeyAlgorithm::Ed25519))
            | (SchemeKey::Ed448, Some(KeyAlgorithm::Ed448)) => true,
            (SchemeKey::MlDsa(set), Some(KeyAlgorithm::MlDsa(key))) => set == key,
            (SchemeKey::SlhDsa(set), Some(KeyAlgorithm::SlhDsa(key))) => set == key,
            _ => false,
        })
        .collect()
}

/// The curve of a certificate's key, which the peer's groups must list.
pub(crate) enum KeyCurve {
    /// Not an EC key.
    NotEc,
    /// An EC key on the curve of this TLS group code.
    Group(u16),
    /// An EC key on a curve no TLS group names, or with explicit
    /// parameters.
    Unnamed,
}

/// The TLS 1.2 groups of the named curves (RFC 8422 §5.1.1, RFC 7027 §2),
/// by the object identifier of the curve.
const CURVE_GROUPS: [(ObjectIdentifier, u16); 7] = [
    (ObjectIdentifier::from_dotted("1.3.132.0.10"), 22),
    (ObjectIdentifier::from_dotted("1.2.840.10045.3.1.7"), 23),
    (ObjectIdentifier::from_dotted("1.3.132.0.34"), 24),
    (ObjectIdentifier::from_dotted("1.3.132.0.35"), 25),
    (ObjectIdentifier::from_dotted("1.3.36.3.3.2.8.1.1.7"), 26),
    (ObjectIdentifier::from_dotted("1.3.36.3.3.2.8.1.1.11"), 27),
    (ObjectIdentifier::from_dotted("1.3.36.3.3.2.8.1.1.13"), 28),
];

/// The curve of `certificate`'s key, read from its SubjectPublicKeyInfo,
/// so a curve oxi-ssl has no arithmetic for is told apart from a key that
/// is not EC.
pub(crate) fn key_curve(certificate: &Certificate) -> KeyCurve {
    let Ok(info) = SubjectPublicKeyInfo::from_der(certificate.subject_public_key_info()) else {
        return KeyCurve::NotEc;
    };
    if *info.algorithm.oid() != KeyAlgorithm::Ec.oid() {
        return KeyCurve::NotEc;
    }
    let named: Option<ObjectIdentifier> = info
        .algorithm
        .parameters()
        .and_then(|der| Reader::new(der).read().ok());
    named
        .and_then(|oid| CURVE_GROUPS.iter().find(|(curve, _)| *curve == oid))
        .map_or(KeyCurve::Unnamed, |&(_, code)| KeyCurve::Group(code))
}
