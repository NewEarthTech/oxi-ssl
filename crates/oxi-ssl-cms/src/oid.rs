//! The object identifiers of CMS's content types and attributes.

use oxi_ssl_asn1::ObjectIdentifier;

/// `id-data` (RFC 5652 section 4).
pub const DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.1");
/// `id-signedData` (RFC 5652 section 5.1).
pub const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.2");
/// `id-envelopedData` (RFC 5652 section 6.1).
pub const ENVELOPED_DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.3");
/// PKCS #7's `signedAndEnvelopedData` (RFC 2315 section 11), which CMS
/// dropped.
pub const SIGNED_AND_ENVELOPED_DATA: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.7.4");
/// `id-digestedData` (RFC 5652 section 7).
pub const DIGESTED_DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.5");
/// `id-encryptedData` (RFC 5652 section 8).
pub const ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.7.6");
/// `id-ct-authData` (RFC 5652 section 9).
pub const AUTHENTICATED_DATA: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.1.2");
/// `id-ct-authEnvelopedData` (RFC 5083).
pub const AUTH_ENVELOPED_DATA: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.1.23");

/// `id-contentType` (RFC 5652 section 11.1).
pub const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.3");
/// `id-messageDigest` (RFC 5652 section 11.2).
pub const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.4");
/// `id-signingTime` (RFC 5652 section 11.3).
pub const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.5");
/// `id-countersignature` (RFC 5652 section 11.4).
pub const COUNTERSIGNATURE: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.6");
/// `smimeCapabilities` (RFC 8551 section 2.5.2).
pub const SMIME_CAPABILITIES: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.15");
/// `id-aa-CMSAlgorithmProtection` (RFC 6211 section 2).
pub const CMS_ALGORITHM_PROTECTION: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.52");
/// `id-aa-signingCertificate` (RFC 2634 section 5.4).
pub const SIGNING_CERTIFICATE: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.2.12");
/// `id-aa-signingCertificateV2` (RFC 5035 section 3).
pub const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.2.47");
/// `id-ct-receipt` (RFC 2634 section 2.8): a signed receipt's content.
pub const RECEIPT: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.1.1");
/// `id-aa-msgSigDigest` (RFC 2634 section 2.10).
pub const MSG_SIG_DIGEST: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.2.5");
/// `id-aa-receiptRequest` (RFC 2634 section 2.7).
pub const RECEIPT_REQUEST: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.2.1");

/// `rsaEncryption` (RFC 8017 appendix C), the signatureAlgorithm OpenSSL
/// writes for an RSASSA-PKCS1-v1_5 signer (RFC 3370 section 3.2).
pub const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.1");

/// The S/MIME capabilities OpenSSL 4.1.1 lists by default: AES-256-CBC,
/// AES-192-CBC, AES-128-CBC, and DES-EDE3-CBC, strongest first.
pub(crate) const DEFAULT_CAPABILITIES: [ObjectIdentifier; 4] = [
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.42"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.22"),
    ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.1.2"),
    ObjectIdentifier::from_dotted("1.2.840.113549.3.7"),
];

/// `rsaesOaep` (RFC 8017 appendix C, RFC 3560 section 2.2).
pub const RSAES_OAEP: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.7");
/// `id-mgf1` (RFC 8017 appendix B.2.1).
pub const MGF1: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.8");
/// `id-pSpecified` (RFC 8017 appendix A.2.1), the OAEP label source.
pub const P_SPECIFIED: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.9");
/// `id-ecPublicKey` (RFC 5480 section 2.1.1).
pub const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.10045.2.1");
/// `id-X25519` (RFC 8410 section 3).
pub const X25519: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.101.110");
/// `id-X448` (RFC 8410 section 3).
pub const X448: ObjectIdentifier = ObjectIdentifier::from_dotted("1.3.101.111");
/// `id-ori-kem` (RFC 9629 section 3): KEMRecipientInfo.
pub const ORI_KEM: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.13.3");
/// `id-alg-PWRI-KEK` (RFC 3211 section 2.2): the password recipient's key
/// wrap.
pub const PWRI_KEK: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.3.9");
/// `id-PBKDF2` (RFC 8018 appendix A.2).
pub const PBKDF2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.12");
/// `id-alg-CMS3DESwrap` (RFC 3217 section 3), which OpenSSL writes to wrap
/// a Triple-DES key by agreement or KEM and oxi-ssl does not support.
pub const CMS_3DES_WRAP: ObjectIdentifier =
    ObjectIdentifier::from_dotted("1.2.840.113549.1.9.16.3.6");
