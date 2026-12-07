//! The object identifiers OCSP uses (RFC 6960 section 4.4 and appendix
//! B, RFC 8954, RFC 5280 section 4.2.1.12).

use oxi_ssl_asn1::ObjectIdentifier;
use oxi_ssl_hash::Algorithm as Digest;

/// id-pkix-ocsp-basic: the BasicOCSPResponse response type.
pub const BASIC_RESPONSE: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1.1");
/// id-pkix-ocsp-nonce (RFC 6960 section 4.4.1, RFC 8954).
pub const NONCE: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1.2");
/// id-pkix-ocsp-crl: CRL references (section 4.4.2).
pub const CRL_ID: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1.3");
/// id-pkix-ocsp-response: acceptable response types (section 4.4.3).
pub const ACCEPTABLE_RESPONSES: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1.4");
/// id-pkix-ocsp-nocheck: the responder's certificate needs no revocation
/// check (section 4.2.2.2.1).
pub const NO_CHECK: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1.5");
/// id-pkix-ocsp-archive-cutoff (section 4.4.4).
pub const ARCHIVE_CUTOFF: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1.6");
/// id-pkix-ocsp-service-locator (section 4.4.6).
pub const SERVICE_LOCATOR: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.48.1.7");
/// id-kp-OCSPSigning: the extended key usage a delegated responder needs
/// (RFC 5280 section 4.2.1.12).
pub const OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.6.1.5.5.7.3.9");
/// id-ce-invalidityDate, a SingleResponse extension (section 4.4.7).
pub const INVALIDITY_DATE: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.29.24");
/// id-ce-holdInstructionCode (RFC 5280 section 5.3.2), which `openssl
/// ocsp -index` adds to a certificate on hold.
pub const HOLD_INSTRUCTION: ObjectIdentifier = ObjectIdentifier::from_dotted("2.5.29.23");

/// The digests a CertID names, by object identifier: those both oracles
/// hash a CertID with that oxi-ssl computes too. Both oracles also take
/// SM3, which oxi-ssl lacks; neither takes SHAKE or MD4.
const DIGESTS: [(Digest, ObjectIdentifier, &str); 15] = [
    (
        Digest::Sha1,
        ObjectIdentifier::from_dotted("1.3.14.3.2.26"),
        "sha1",
    ),
    (
        Digest::Sha224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.4"),
        "sha224",
    ),
    (
        Digest::Sha256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.1"),
        "sha256",
    ),
    (
        Digest::Sha384,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.2"),
        "sha384",
    ),
    (
        Digest::Sha512,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.3"),
        "sha512",
    ),
    (
        Digest::Sha512_224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.5"),
        "sha512-224",
    ),
    (
        Digest::Sha512_256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.6"),
        "sha512-256",
    ),
    (
        Digest::Sha3_224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.7"),
        "sha3-224",
    ),
    (
        Digest::Sha3_256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.8"),
        "sha3-256",
    ),
    (
        Digest::Sha3_384,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.9"),
        "sha3-384",
    ),
    (
        Digest::Sha3_512,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.10"),
        "sha3-512",
    ),
    (
        Digest::Md5,
        ObjectIdentifier::from_dotted("1.2.840.113549.2.5"),
        "md5",
    ),
    (
        Digest::Ripemd160,
        ObjectIdentifier::from_dotted("1.3.36.3.2.1"),
        "ripemd160",
    ),
    (
        Digest::Blake2b512,
        ObjectIdentifier::from_dotted("1.3.6.1.4.1.1722.12.2.1.16"),
        "blake2b512",
    ),
    (
        Digest::Blake2s256,
        ObjectIdentifier::from_dotted("1.3.6.1.4.1.1722.12.2.2.8"),
        "blake2s256",
    ),
];

/// The object identifier of a CertID digest, or `None` for one OCSP does
/// not name.
pub fn digest_oid(digest: Digest) -> Option<ObjectIdentifier> {
    DIGESTS
        .iter()
        .find(|(d, _, _)| *d == digest)
        .map(|(_, oid, _)| oid.clone())
}

/// The digest `oid` names.
pub fn digest_of(oid: &ObjectIdentifier) -> Option<Digest> {
    DIGESTS
        .iter()
        .find(|(_, o, _)| o == oid)
        .map(|(d, _, _)| *d)
}

/// The short name `openssl ocsp` prints for a digest identifier.
pub(crate) fn digest_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    DIGESTS
        .iter()
        .find(|(_, o, _)| o == oid)
        .map(|(_, _, name)| *name)
}
