//! The certificate (RFC 5280 section 4.1): its DER, the places of its three
//! parts in it, and its fields as typed values.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use oxi_ssl_asn1::{BitString, Element, Integer, Reader, Tag, Writer};
use oxi_ssl_pkcs::{PublicKey, SubjectPublicKeyInfo};
use oxi_ssl_rand::Rng;

use crate::algorithm::der_error;
use crate::{Error, Extensions, Name, SignatureAlgorithm, Validity};

/// The PEM label RFC 7468 gives a certificate.
pub const PEM_LABEL: &str = "CERTIFICATE";

/// The labels a certificate is read under. `X509 CERTIFICATE` is the older
/// name RFC 7468 section 5.3 says parsers may accept; `TRUSTED CERTIFICATE`
/// is OpenSSL's certificate followed by its trust settings.
const PEM_LABELS: [&str; 3] = [PEM_LABEL, "X509 CERTIFICATE", "TRUSTED CERTIFICATE"];

/// The version field (RFC 5280 section 4.1.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    /// v1: no unique identifiers, no extensions. DER leaves it out.
    V1,
    /// v2: unique identifiers allowed.
    V2,
    /// v3: extensions allowed.
    V3,
}

/// A serial number, held as the minimal two's-complement bytes of its
/// INTEGER.
///
/// A certificate read from input may carry a zero, negative, or long serial
/// number, which RFC 5280 section 4.1.2.2 asks users to handle; a
/// certificate built here must carry a positive one of at most 20 octets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SerialNumber(Vec<u8>);

/// RFC 5280 section 4.1.2.2.
const MAX_SERIAL_OCTETS: usize = 20;

impl SerialNumber {
    /// The serial number whose big-endian magnitude is `magnitude`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSerialNumber`] when it is zero or its INTEGER takes
    /// more than 20 octets.
    pub fn from_unsigned(magnitude: &[u8]) -> Result<Self, Error> {
        let mut writer = Writer::new();
        writer.unsigned_integer(magnitude);
        let der = writer.into_vec();
        let contents = der.get(2..).unwrap_or_default().to_vec();
        let serial = Self(contents);
        if serial.is_issuable() {
            Ok(serial)
        } else {
            Err(Error::InvalidSerialNumber)
        }
    }

    /// A serial number drawn the way `openssl req -x509` 4.1.1 draws one:
    /// 159 random bits, a positive INTEGER of at most 20 octets. A draw of
    /// zero is drawn again.
    ///
    /// # Errors
    ///
    /// [`Error::Signing`] when `rng` fails.
    pub fn generate(rng: &mut impl Rng) -> Result<Self, Error> {
        loop {
            let mut bytes = [0u8; MAX_SERIAL_OCTETS];
            rng.fill_bytes(&mut bytes).map_err(|_| Error::Signing)?;
            if let Some(top) = bytes.first_mut() {
                *top &= 0x7f;
            }
            if let Ok(serial) = Self::from_unsigned(&bytes) {
                return Ok(serial);
            }
        }
    }

    pub(crate) fn from_integer(integer: Integer<'_>) -> Self {
        Self(integer.as_bytes().to_vec())
    }

    /// The INTEGER's contents octets: minimal big-endian two's complement.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the value is above zero.
    pub fn is_positive(&self) -> bool {
        self.0.first().is_some_and(|&top| top < 0x80) && self.0.iter().any(|&octet| octet != 0)
    }

    /// Whether a CA may issue a certificate with it: positive and at most 20
    /// octets.
    fn is_issuable(&self) -> bool {
        self.is_positive() && self.0.len() <= MAX_SERIAL_OCTETS
    }

    pub(crate) fn encode(&self, writer: &mut Writer) -> Result<(), Error> {
        if !self.is_issuable() {
            return Err(Error::InvalidSerialNumber);
        }
        writer.element(Tag::INTEGER, &self.0);
        Ok(())
    }
}

impl From<u64> for SerialNumber {
    /// The serial number `value`, which [`CertificateBuilder`] refuses when
    /// it is zero.
    ///
    /// [`CertificateBuilder`]: crate::CertificateBuilder
    fn from(value: u64) -> Self {
        let mut writer = Writer::new();
        writer.write(&value);
        Self(writer.into_vec().get(2..).unwrap_or_default().to_vec())
    }
}

/// A unique identifier: the bits of a `[1]` or `[2] IMPLICIT BIT STRING`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UniqueIdentifier {
    unused_bits: u8,
    bytes: Vec<u8>,
}

impl UniqueIdentifier {
    fn from_bits(bits: BitString<'_>) -> Self {
        Self {
            unused_bits: bits.unused_bits(),
            bytes: bits.as_bytes().to_vec(),
        }
    }

    fn bits(&self) -> Option<BitString<'_>> {
        BitString::new(self.unused_bits, &self.bytes).ok()
    }
}

/// An X.509 certificate.
///
/// It owns the DER it was read from. The TBSCertificate, the
/// signatureAlgorithm, and the signatureValue are known by their places in
/// those bytes, so [`Certificate::to_der`] gives back exactly the bytes
/// read, and a signature is checked over the TBS as read, never over a
/// re-encoding. The fields are parsed once into typed values.
///
/// ```
/// use oxi_ssl_asn1::DateTime;
/// use oxi_ssl_pkcs::PrivateKey;
/// use oxi_ssl_pkey::ml_dsa::{ParameterSet, SigningKey};
/// use oxi_ssl_x509::{Algorithm, AttributeValue, Certificate, CertificateBuilder, Name, Validity};
/// use oxi_ssl_x509::name::attribute;
///
/// let key = PrivateKey::from(SigningKey::from_seed(ParameterSet::MlDsa44, &[7; 32]));
/// let name = Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("ca".into()))]);
/// let validity = Validity::new(
///     DateTime::new(2026, 1, 1, 0, 0, 0)?,
///     DateTime::new(2036, 1, 1, 0, 0, 0)?,
/// );
/// let algorithm = Algorithm::for_key(key.algorithm(), None).expect("ML-DSA-44");
/// let certificate = CertificateBuilder::new(1.into(), name.clone(), validity, name, &key.public_key())
///     .sign_deterministic(&key, algorithm)?;
///
/// let read = Certificate::from_der(certificate.to_der())?;
/// assert_eq!(read.to_der(), certificate.to_der());
/// read.verify_issued_by(&read)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    der: Vec<u8>,
    tbs: Range<usize>,
    signature_algorithm_der: Range<usize>,
    signature_value: Range<usize>,
    signature_unused_bits: u8,
    version: Version,
    serial_number: SerialNumber,
    tbs_signature_der: Vec<u8>,
    tbs_signature: SignatureAlgorithm,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: Vec<u8>,
    issuer_unique_id: Option<UniqueIdentifier>,
    subject_unique_id: Option<UniqueIdentifier>,
    extensions: Extensions,
    signature_algorithm: SignatureAlgorithm,
}

impl Certificate {
    /// Parses DER that holds one certificate and nothing after it.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the DER breaks X.690 or the certificate
    /// structure; [`Error::UnsupportedVersion`], [`Error::ExplicitDefault`],
    /// [`Error::FieldNotInVersion`], [`Error::DuplicateExtension`],
    /// [`Error::InvalidAlgorithmParameters`], and [`Error::InvalidValue`]
    /// for the RFC 5280 rules they name.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        // A truncated or overlong input is refused before it is copied.
        let mut whole = Reader::new(der);
        whole.read_element()?;
        whole.finish()?;
        Self::parse(der.to_vec())
    }

    /// Reads the first certificate in PEM text: the first block labelled
    /// `CERTIFICATE`, `X509 CERTIFICATE`, or `TRUSTED CERTIFICATE`, decoded
    /// alone, as `openssl x509 -in` reads it, so a broken block after it does
    /// not matter. Other blocks are skipped. A trusted certificate's trust
    /// settings, when present, must be one DER element after the
    /// certificate; they are not kept.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when the block does not decode,
    /// [`Error::MissingPemBlock`] when the text holds no certificate block,
    /// and the errors of [`Certificate::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        let first = PEM_LABELS
            .iter()
            .filter_map(|label| {
                let begin = alloc::format!("-----BEGIN {label}-----");
                text.windows(begin.len())
                    .position(|window| window == begin.as_bytes())
                    .map(|at| (at, *label))
            })
            .min();
        let (_, label) = first.ok_or(Error::MissingPemBlock)?;
        Self::from_block(&oxi_ssl_pem::decode_labeled(text, label)?)
    }

    /// Reads every certificate block of PEM text, in order, such as a CA
    /// bundle. Blocks with other labels are skipped.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when the text does not decode, and the errors of
    /// [`Certificate::from_der`] for the first block that fails.
    pub fn from_pem_all(text: &[u8]) -> Result<Vec<Self>, Error> {
        oxi_ssl_pem::decode_all(text)?
            .iter()
            .filter(|block| PEM_LABELS.contains(&pem_label(block)))
            .map(Self::from_block)
            .collect()
    }

    /// Every certificate block of PEM text, each with the trust settings
    /// element a `TRUSTED CERTIFICATE` block carries after the
    /// certificate (empty when it carries none).
    pub(crate) fn from_pem_all_trusted(text: &[u8]) -> Result<Vec<(Self, Vec<u8>)>, Error> {
        oxi_ssl_pem::decode_all(text)?
            .iter()
            .filter(|block| PEM_LABELS.contains(&pem_label(block)))
            .map(Self::from_block_trusted)
            .collect()
    }

    /// The certificate in one PEM block with a certificate label.
    fn from_block(block: &oxi_ssl_pem::Pem) -> Result<Self, Error> {
        Self::from_block_trusted(block).map(|(certificate, _)| certificate)
    }

    /// The certificate in one PEM block with a certificate label, and its
    /// trust settings. A `TRUSTED CERTIFICATE` block holds the certificate
    /// and then, unless `openssl x509 -trustout` had no trust to write, one
    /// element of trust settings.
    fn from_block_trusted(block: &oxi_ssl_pem::Pem) -> Result<(Self, Vec<u8>), Error> {
        let contents = pem_contents(block);
        if pem_label(block) != "TRUSTED CERTIFICATE" {
            return Ok((Self::from_der(contents)?, Vec::new()));
        }
        let mut reader = Reader::new(contents);
        let element = reader.read_element()?;
        let settings = if reader.is_empty() {
            Vec::new()
        } else {
            encode_element(&reader.read_element()?)
        };
        reader.finish()?;
        Ok((Self::parse(encode_element(&element))?, settings))
    }

    pub(crate) fn parse(der: Vec<u8>) -> Result<Self, Error> {
        let mut top = Reader::new(&der);
        let certificate = read_sequence_element(&mut top)?;
        let mut fields = top.encapsulated(certificate.contents())?;
        top.finish()?;
        let tbs_element = read_sequence_element(&mut fields)?;
        let algorithm_element = read_sequence_element(&mut fields)?;
        let signature: BitString = fields.read()?;
        let tbs = Tbs::parse(fields.encapsulated(tbs_element.contents())?)?;
        let signature_algorithm = SignatureAlgorithm::decode_whole(
            fields.encapsulated(&encode_element(&algorithm_element))?,
        )?;
        fields.finish()?;

        let place = |slice: &[u8]| {
            der.subslice_range(slice)
                .map(|range| range.start..range.end)
                .ok_or(Error::Der(oxi_ssl_asn1::Error::Truncated))
        };
        let body_start = place(certificate.contents())?.start;
        let tbs_end = place(tbs_element.contents())?.end;
        let algorithm_end = place(algorithm_element.contents())?.end;
        let signature_value = place(signature.as_bytes())?;
        let signature_unused_bits = signature.unused_bits();

        Ok(Self {
            tbs: body_start..tbs_end,
            signature_algorithm_der: tbs_end..algorithm_end,
            signature_value,
            signature_unused_bits,
            version: tbs.version,
            serial_number: tbs.serial_number,
            tbs_signature_der: tbs.signature_der,
            tbs_signature: tbs.signature,
            issuer: tbs.issuer,
            validity: tbs.validity,
            subject: tbs.subject,
            subject_public_key_info: tbs.subject_public_key_info,
            issuer_unique_id: tbs.issuer_unique_id,
            subject_unique_id: tbs.subject_unique_id,
            extensions: tbs.extensions,
            signature_algorithm,
            der,
        })
    }

    /// The DER, exactly as read or as signed.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// The DER, given up.
    pub fn into_der(self) -> Vec<u8> {
        self.der
    }

    /// The DER in a `CERTIFICATE` PEM block, written the way OpenSSL writes
    /// it.
    pub fn to_pem(&self) -> String {
        let mut pem = oxi_ssl_pem::encode(PEM_LABEL, &self.der);
        core::mem::take(&mut *pem)
    }

    /// The TBSCertificate as read: the bytes the signature covers.
    pub fn tbs_der(&self) -> &[u8] {
        self.der.get(self.tbs.clone()).unwrap_or_default()
    }

    /// The version.
    pub fn version(&self) -> Version {
        self.version
    }

    /// The serial number.
    pub fn serial_number(&self) -> &SerialNumber {
        &self.serial_number
    }

    /// The signature field inside the TBSCertificate.
    pub fn tbs_signature(&self) -> &SignatureAlgorithm {
        &self.tbs_signature
    }

    /// The issuer's name.
    pub fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// The validity period.
    pub fn validity(&self) -> &Validity {
        &self.validity
    }

    /// The subject's name.
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// The subjectPublicKeyInfo DER, as read.
    pub fn subject_public_key_info(&self) -> &[u8] {
        &self.subject_public_key_info
    }

    /// The subject's public key, decoded by oxi-ssl-pkcs.
    ///
    /// # Errors
    ///
    /// [`Error::PublicKey`] when oxi-ssl has no key type for the algorithm,
    /// such as RSA until the next key-file unit, or the key is not valid.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        PublicKey::from_der(&self.subject_public_key_info).map_err(Error::PublicKey)
    }

    /// The issuerUniqueID, a v2 and v3 field RFC 5280 tells CAs not to
    /// write.
    pub fn issuer_unique_id(&self) -> Option<BitString<'_>> {
        self.issuer_unique_id
            .as_ref()
            .and_then(UniqueIdentifier::bits)
    }

    /// The subjectUniqueID, a v2 and v3 field RFC 5280 tells CAs not to
    /// write.
    pub fn subject_unique_id(&self) -> Option<BitString<'_>> {
        self.subject_unique_id
            .as_ref()
            .and_then(UniqueIdentifier::bits)
    }

    /// The extensions, in order; empty for v1 and v2.
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// The signatureAlgorithm field after the TBSCertificate.
    pub fn signature_algorithm(&self) -> &SignatureAlgorithm {
        &self.signature_algorithm
    }

    /// The signatureAlgorithm DER, as read.
    pub(crate) fn signature_algorithm_der(&self) -> &[u8] {
        self.der
            .get(self.signature_algorithm_der.clone())
            .unwrap_or_default()
    }

    /// The signature field's DER inside the TBSCertificate, as read.
    pub(crate) fn tbs_signature_der(&self) -> &[u8] {
        &self.tbs_signature_der
    }

    /// The signatureValue's bytes.
    pub fn signature_value(&self) -> &[u8] {
        self.der
            .get(self.signature_value.clone())
            .unwrap_or_default()
    }

    /// Whether the signatureValue BIT STRING ends in unused bits, which no
    /// algorithm here makes.
    pub(crate) fn signature_has_unused_bits(&self) -> bool {
        self.signature_unused_bits != 0
    }
}

/// The TBSCertificate's fields.
struct Tbs {
    version: Version,
    serial_number: SerialNumber,
    signature_der: Vec<u8>,
    signature: SignatureAlgorithm,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: Vec<u8>,
    issuer_unique_id: Option<UniqueIdentifier>,
    subject_unique_id: Option<UniqueIdentifier>,
    extensions: Extensions,
}

impl Tbs {
    /// Reads the TBSCertificate's contents (RFC 5280 section 4.1).
    fn parse(mut fields: Reader<'_>) -> Result<Self, Error> {
        let version = match fields.read_optional_explicit(0)? {
            Some(mut explicit) => {
                let number = explicit.read::<u64>()?;
                explicit.finish()?;
                match number {
                    0 => return Err(Error::ExplicitDefault),
                    1 => Version::V2,
                    2 => Version::V3,
                    _ => return Err(Error::UnsupportedVersion),
                }
            }
            None => Version::V1,
        };
        let serial_number = SerialNumber::from_integer(fields.read()?);
        let signature_der = encode_element(&read_sequence_element(&mut fields)?);
        let signature = SignatureAlgorithm::decode_whole(fields.encapsulated(&signature_der)?)?;
        let issuer = Name::decode(&mut fields)?;
        let validity = Validity::decode(&mut fields)?;
        let subject = Name::decode(&mut fields)?;
        let subject_public_key_info = encode_element(&read_sequence_element(&mut fields)?);
        let mut spki = fields.encapsulated(&subject_public_key_info)?;
        SubjectPublicKeyInfo::decode(&mut spki).map_err(der_error)?;
        spki.finish()?;
        let issuer_unique_id = fields
            .read_optional_implicit::<BitString>(1)?
            .map(UniqueIdentifier::from_bits);
        let subject_unique_id = fields
            .read_optional_implicit::<BitString>(2)?
            .map(UniqueIdentifier::from_bits);
        let extensions = match fields.read_optional_explicit(3)? {
            Some(mut explicit) => {
                let extensions = Extensions::decode(&mut explicit)?;
                explicit.finish()?;
                Some(extensions)
            }
            None => None,
        };
        fields.finish()?;
        let unique_ids = issuer_unique_id.is_some() || subject_unique_id.is_some();
        let allowed = match version {
            Version::V1 => !unique_ids && extensions.is_none(),
            Version::V2 => extensions.is_none(),
            Version::V3 => true,
        };
        if !allowed {
            return Err(Error::FieldNotInVersion);
        }
        Ok(Self {
            version,
            serial_number,
            signature_der,
            signature,
            issuer,
            validity,
            subject,
            subject_public_key_info,
            issuer_unique_id,
            subject_unique_id,
            extensions: extensions.unwrap_or_default(),
        })
    }
}

/// Reads the next element, which must be a SEQUENCE.
fn read_sequence_element<'a>(reader: &mut Reader<'a>) -> Result<Element<'a>, Error> {
    let element = reader.read_element()?;
    if element.tag() == Tag::SEQUENCE {
        Ok(element)
    } else {
        Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
            expected: Tag::SEQUENCE,
            found: element.tag(),
        }))
    }
}

/// The DER of an element read whole. DER fixes the encoding of a tag and a
/// length, so this is the element's bytes as read.
fn encode_element(element: &Element<'_>) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.element(element.tag(), element.contents());
    writer.into_vec()
}

fn pem_label(block: &oxi_ssl_pem::Pem) -> &str {
    block.label()
}

fn pem_contents(block: &oxi_ssl_pem::Pem) -> &[u8] {
    block.contents()
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_rand::{Error as RandError, Rng};

    use super::SerialNumber;
    use crate::{Certificate, Error};

    /// Gives `draws` in turn, one per call, and fails after them.
    struct Draws(Vec<[u8; 20]>);

    impl Rng for Draws {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
            if self.0.is_empty() {
                return Err(RandError::EntropyUnavailable);
            }
            dest.copy_from_slice(&self.0.remove(0));
            Ok(())
        }
    }

    #[test]
    fn serial_numbers_are_positive_and_at_most_20_octets() {
        assert_eq!(
            SerialNumber::from_unsigned(&[]),
            Err(Error::InvalidSerialNumber)
        );
        assert_eq!(
            SerialNumber::from_unsigned(&[0, 0]),
            Err(Error::InvalidSerialNumber)
        );
        let padded = SerialNumber::from_unsigned(&[0x80]).expect("positive");
        assert_eq!(padded.as_bytes(), [0x00, 0x80]);
        assert_eq!(
            SerialNumber::from_unsigned(&[0x7f; 20]).map(|serial| serial.as_bytes().len()),
            Ok(20)
        );
        assert_eq!(
            SerialNumber::from_unsigned(&[0x80; 20]),
            Err(Error::InvalidSerialNumber),
            "21 content octets"
        );
        assert!(!SerialNumber::from(0).is_positive());
        assert_eq!(SerialNumber::from(4096).as_bytes(), [0x10, 0x00]);
    }

    #[test]
    fn a_serial_is_positive_only_with_a_clear_top_bit_and_a_set_bit() {
        assert!(!SerialNumber(alloc::vec![0x80, 0x01]).is_positive());
        assert!(!SerialNumber(alloc::vec![0x00]).is_positive());
        assert!(SerialNumber(alloc::vec![0x00, 0x80]).is_positive());
        assert!(SerialNumber(alloc::vec![0x7f]).is_positive());
    }

    /// `openssl x509 -trustout` with no `-addtrust` writes the certificate
    /// alone under the trusted label; both oracles read it back.
    const TRUSTED_WITHOUT_SETTINGS: &str = "-----BEGIN TRUSTED CERTIFICATE-----
MIIBUTCCAQOgAwIBAgIBATAFBgMrZXAwMDELMAkGA1UEBhMCVVMxEDAOBgNVBAoM
B294aS1zc2wxDzANBgNVBAMMBmxhYmVsczAeFw0yNjAxMDEwMDAwMDBaFw0zNjAx
MDEwMDAwMDBaMDAxCzAJBgNVBAYTAlVTMRAwDgYDVQQKDAdveGktc3NsMQ8wDQYD
VQQDDAZsYWJlbHMwKjAFBgMrZXADIQADoQe/884Qvh1w3RjnS8CZZ+TWMJulDV8d
3IZkElUxuKNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQU/YGm22TW+vf3
AsB5cagsJcHcPJAwDgYDVR0PAQH/BAQDAgGGMAUGAytlcANBAKman0dFkmxeaMMv
KMU+9aSI1HTjuGlkajue8rNbFDICPPFFEOY2HOgdYYD8aAKwC3lKFZLY+mHYWXqP
JcZb6gM=
-----END TRUSTED CERTIFICATE-----
";

    #[test]
    fn a_trusted_certificate_may_have_no_trust_settings() {
        let certificate =
            Certificate::from_pem(TRUSTED_WITHOUT_SETTINGS.as_bytes()).expect("reads");
        assert_eq!(certificate.to_der().len(), 0x155);
        let mut trailing = certificate.to_der().to_vec();
        trailing.extend([0x30, 0x00]);
        let with_settings = oxi_ssl_pem::encode("TRUSTED CERTIFICATE", &trailing);
        assert_eq!(
            Certificate::from_pem(with_settings.as_bytes()),
            Ok(certificate.clone())
        );
        trailing.extend([0x05, 0x00]);
        let two_trailers = oxi_ssl_pem::encode("TRUSTED CERTIFICATE", &trailing);
        assert!(Certificate::from_pem(two_trailers.as_bytes()).is_err());
    }

    #[test]
    fn from_pem_reads_the_first_certificate_block_alone() {
        let mut text = alloc::string::String::from(
            "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n",
        );
        text.push_str(TRUSTED_WITHOUT_SETTINGS);
        text.push_str("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n");
        assert!(Certificate::from_pem(text.as_bytes()).is_ok());
        assert!(Certificate::from_pem_all(text.as_bytes()).is_err());
    }

    #[test]
    fn generate_clears_the_top_bit_and_draws_zero_again() {
        let mut rng = Draws(alloc::vec![[0; 20], [0xff; 20]]);
        let serial = SerialNumber::generate(&mut rng).expect("second draw");
        let mut expected = [0xff; 20];
        expected[0] = 0x7f;
        assert_eq!(serial.as_bytes(), expected);
        assert_eq!(SerialNumber::generate(&mut rng), Err(Error::Signing));
    }
}
