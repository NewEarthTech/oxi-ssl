//! Certificate signing requests (PKCS #10, RFC 2986): parse one and write
//! it back byte for byte, check its self-signature, and build and sign new
//! ones.

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{ObjectIdentifier, Reader, Tag, Writer};
use oxi_ssl_pkcs::{PrivateKey, PublicKey, SubjectPublicKeyInfo};
use oxi_ssl_rand::Rng;

use crate::algorithm::der_error;
use crate::sign::{Randomness, sign};
use crate::signed::{Envelope, assemble, encode_element, first_pem_block, read_sequence_element};
use crate::{Any, AttributeValue, Error, Extension, Extensions, Name, SignatureAlgorithm};

/// The PEM label RFC 7468 section 7 gives a certificate request.
pub const REQUEST_PEM_LABEL: &str = "CERTIFICATE REQUEST";

/// The labels a request is read under: RFC 7468's, and the older `NEW
/// CERTIFICATE REQUEST` that section 7 says parsers may accept.
const REQUEST_PEM_LABELS: [&str; 2] = [REQUEST_PEM_LABEL, "NEW CERTIFICATE REQUEST"];

/// One attribute of a certificate request, typed for the three PKCS #9
/// attributes requests carry (RFC 2985 sections 5.4.1, 5.4.2 and 5.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestAttribute {
    /// extensionRequest (1.2.840.113549.1.9.14): the extensions the subject
    /// asks to have in its certificate, none when read from an empty
    /// SEQUENCE. Single-valued.
    ExtensionRequest(Extensions),
    /// challengePassword (1.2.840.113549.1.9.7): a DirectoryString.
    /// Single-valued.
    ChallengePassword(AttributeValue),
    /// unstructuredName (1.2.840.113549.1.9.2): one or more IA5Strings or
    /// DirectoryStrings.
    UnstructuredName(Vec<AttributeValue>),
    /// Any other attribute, its values kept as read; also a
    /// challengePassword or unstructuredName read with a value of a type
    /// PKCS #9 does not give it, such as the SEQUENCE Go's deprecated
    /// `CertificateRequest.Attributes` writes or an IA5String password.
    Other {
        /// The attribute type.
        oid: ObjectIdentifier,
        /// Its values, at least one.
        values: Vec<Any>,
    },
}

impl RequestAttribute {
    /// extensionRequest.
    pub const EXTENSION_REQUEST: ObjectIdentifier =
        ObjectIdentifier::from_dotted("1.2.840.113549.1.9.14");
    /// challengePassword.
    pub const CHALLENGE_PASSWORD: ObjectIdentifier =
        ObjectIdentifier::from_dotted("1.2.840.113549.1.9.7");
    /// unstructuredName.
    pub const UNSTRUCTURED_NAME: ObjectIdentifier =
        ObjectIdentifier::from_dotted("1.2.840.113549.1.9.2");

    /// The attribute type.
    pub fn oid(&self) -> &ObjectIdentifier {
        match self {
            Self::ExtensionRequest(_) => &Self::EXTENSION_REQUEST,
            Self::ChallengePassword(_) => &Self::CHALLENGE_PASSWORD,
            Self::UnstructuredName(_) => &Self::UNSTRUCTURED_NAME,
            Self::Other { oid, .. } => oid,
        }
    }

    /// Reads one `Attribute ::= SEQUENCE { type, values SET SIZE (1..MAX)
    /// OF ANY }`, its values in any order: the signature covers the bytes
    /// as read, so their order changes nothing.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let oid: ObjectIdentifier = fields.read()?;
        let mut set = fields.read_set()?;
        fields.finish()?;
        let mut values = Vec::new();
        while !set.is_empty() {
            values.push(set.read_element()?);
        }
        if values.is_empty() {
            return Err(Error::InvalidValue);
        }
        let single = match values.as_slice() {
            [value] => Ok(*value),
            _ => Err(Error::InvalidValue),
        };
        let typed = match &oid {
            oid if *oid == Self::EXTENSION_REQUEST => {
                let single = single?;
                let extensions = if single.tag() == Tag::SEQUENCE && single.contents().is_empty() {
                    Extensions::default()
                } else {
                    let der = encode_element(&single);
                    let mut value = set.encapsulated(&der)?;
                    let extensions = Extensions::decode(&mut value)?;
                    value.finish()?;
                    extensions
                };
                Some(Self::ExtensionRequest(extensions))
            }
            oid if *oid == Self::CHALLENGE_PASSWORD => {
                directory_string(&set, &single?, false).map(Self::ChallengePassword)
            }
            oid if *oid == Self::UNSTRUCTURED_NAME => values
                .iter()
                .map(|value| directory_string(&set, value, true))
                .collect::<Option<_>>()
                .map(Self::UnstructuredName),
            _ => None,
        };
        Ok(typed.unwrap_or_else(|| Self::Other {
            oid,
            values: values
                .iter()
                .map(|value| Any::new(value.tag(), value.contents()))
                .collect(),
        }))
    }

    fn encode(&self, writer: &mut Writer) -> Result<(), Error> {
        writer.sequence(|w| {
            w.write(self.oid());
            w.set_of(|w| match self {
                Self::ExtensionRequest(extensions) => {
                    if extensions.is_empty() {
                        return Err(Error::InvalidValue);
                    }
                    extensions.encode(w);
                    Ok(())
                }
                Self::ChallengePassword(value) => {
                    check_directory_string(value, false)?;
                    value.encode(w);
                    Ok(())
                }
                Self::UnstructuredName(values) => {
                    if values.is_empty() {
                        return Err(Error::InvalidValue);
                    }
                    for value in values {
                        check_directory_string(value, true)?;
                        value.encode(w);
                    }
                    Ok(())
                }
                Self::Other { values, .. } => {
                    if values.is_empty() {
                        return Err(Error::InvalidValue);
                    }
                    values.iter().for_each(|value| value.encode(w));
                    Ok(())
                }
            })
        })
    }
}

/// A DirectoryString (PrintableString, TeletexString, UniversalString,
/// UTF8String or BMPString), or with `ia5` also an IA5String, as PKCS #9's
/// PKCS9String allows (RFC 2985 section 5.2.1); `None` for a value of
/// another type or one that does not decode as its type.
fn directory_string(
    outer: &Reader<'_>,
    element: &oxi_ssl_asn1::Element<'_>,
    ia5: bool,
) -> Option<AttributeValue> {
    let der = encode_element(element);
    let mut reader = outer.encapsulated(&der).ok()?;
    let value = AttributeValue::decode(&mut reader).ok()?;
    reader.finish().ok()?;
    check_directory_string(&value, ia5).ok()?;
    Some(value)
}

fn check_directory_string(value: &AttributeValue, ia5: bool) -> Result<(), Error> {
    match value {
        AttributeValue::Printable(_)
        | AttributeValue::Teletex(_)
        | AttributeValue::Universal(_)
        | AttributeValue::Utf8(_)
        | AttributeValue::Bmp(_) => Ok(()),
        AttributeValue::Ia5(_) if ia5 => Ok(()),
        _ => Err(Error::InvalidValue),
    }
}

/// A certificate signing request (PKCS #10).
///
/// It owns the DER it was read from, and knows the
/// CertificationRequestInfo, the signatureAlgorithm and the signature by
/// their places in it, so [`CertificateRequest::to_der`] gives back the
/// bytes read and the self-signature is checked over the info as read.
///
/// ```
/// use oxi_ssl_pkcs::PrivateKey;
/// use oxi_ssl_pkey::ml_dsa::{ParameterSet, SigningKey};
/// use oxi_ssl_x509::{Algorithm, AttributeValue, CertificateRequest, CertificateRequestBuilder, Name};
/// use oxi_ssl_x509::name::attribute;
///
/// let key = PrivateKey::from(SigningKey::from_seed(ParameterSet::MlDsa65, &[9; 32]));
/// let subject = Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8("leaf".into()))]);
/// let algorithm = Algorithm::for_key(key.algorithm(), None).expect("ML-DSA-65");
/// let request = CertificateRequestBuilder::new(subject).sign_deterministic(&key, algorithm)?;
///
/// let read = CertificateRequest::from_der(request.to_der())?;
/// read.verify_self_signature()?;
/// assert_eq!(read.public_key()?, key.public_key());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRequest {
    der: Vec<u8>,
    envelope: Envelope,
    subject: Name,
    subject_public_key_info: Vec<u8>,
    attributes: Vec<RequestAttribute>,
}

impl CertificateRequest {
    /// Parses DER that holds one request and nothing after it.
    ///
    /// What the self-signature covers is read as written, as `openssl req
    /// -verify` and `openssl x509 -req` read it: attributes and values in
    /// any order, no attributes field at all, an empty extensionRequest,
    /// and a challengePassword or unstructuredName of a type PKCS #9 does
    /// not give it, which reads as [`RequestAttribute::Other`].
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the DER breaks X.690 or RFC 2986's structure;
    /// [`Error::UnsupportedVersion`] for a version other than v1 (0);
    /// [`Error::InvalidValue`] for an attribute with no value, a
    /// single-valued attribute (challengePassword, extensionRequest) with
    /// more than one, or an attribute type given twice, so a CA never has
    /// to choose which set of extensions to copy; and the errors of
    /// [`Extensions`] for the requested extensions.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut whole = Reader::new(der);
        whole.read_element()?;
        whole.finish()?;
        Self::parse(der.to_vec())
    }

    /// Reads the first request in PEM text: the first block labelled
    /// `CERTIFICATE REQUEST` or `NEW CERTIFICATE REQUEST`, decoded alone, as
    /// `openssl req -in` reads it.
    ///
    /// # Errors
    ///
    /// [`Error::Pem`] when the block does not decode,
    /// [`Error::MissingPemBlock`] when the text holds no request block, and
    /// the errors of [`CertificateRequest::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_der(&first_pem_block(text, &REQUEST_PEM_LABELS)?)
    }

    fn parse(der: Vec<u8>) -> Result<Self, Error> {
        let (envelope, mut fields) = Envelope::parse(&der)?;
        if fields.read::<u64>()? != 0 {
            return Err(Error::UnsupportedVersion);
        }
        let subject = Name::decode(&mut fields)?;
        let subject_public_key_info = encode_element(&read_sequence_element(&mut fields)?);
        let mut spki = fields.encapsulated(&subject_public_key_info)?;
        SubjectPublicKeyInfo::decode(&mut spki).map_err(der_error)?;
        spki.finish()?;
        let attributes = decode_attributes(&mut fields)?;
        fields.finish()?;
        Ok(Self {
            der,
            envelope,
            subject,
            subject_public_key_info,
            attributes,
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

    /// The DER in a `CERTIFICATE REQUEST` PEM block, as `openssl req`
    /// writes it.
    pub fn to_pem(&self) -> String {
        let mut pem = oxi_ssl_pem::encode(REQUEST_PEM_LABEL, &self.der);
        core::mem::take(&mut *pem)
    }

    /// The CertificationRequestInfo as read: the bytes the signature
    /// covers.
    pub fn info_der(&self) -> &[u8] {
        self.envelope.body(&self.der)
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
    /// [`Error::PublicKey`] when oxi-ssl has no key type for the algorithm
    /// or the key is not valid.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        PublicKey::from_der(&self.subject_public_key_info).map_err(Error::PublicKey)
    }

    /// The attributes, in the order read.
    pub fn attributes(&self) -> &[RequestAttribute] {
        &self.attributes
    }

    /// The extensions the extensionRequest attribute asks for, when the
    /// request has one.
    pub fn requested_extensions(&self) -> Option<&Extensions> {
        self.attributes
            .iter()
            .find_map(|attribute| match attribute {
                RequestAttribute::ExtensionRequest(extensions) => Some(extensions),
                _ => None,
            })
    }

    /// The challengePassword, when the request has one.
    pub fn challenge_password(&self) -> Option<&AttributeValue> {
        self.attributes
            .iter()
            .find_map(|attribute| match attribute {
                RequestAttribute::ChallengePassword(value) => Some(value),
                _ => None,
            })
    }

    /// The signatureAlgorithm.
    pub fn signature_algorithm(&self) -> &SignatureAlgorithm {
        self.envelope.algorithm()
    }

    /// The signature's bytes.
    pub fn signature_value(&self) -> &[u8] {
        self.envelope.signature(&self.der)
    }

    /// Checks the self-signature with the request's own public key, over
    /// the CertificationRequestInfo as read, as `openssl req -verify` does.
    ///
    /// # Errors
    ///
    /// [`Error::PublicKey`] when the key does not decode, and the errors
    /// of [`Certificate::verify_signature`](crate::Certificate::verify_signature)
    /// other than the algorithm mismatch, which a request cannot have.
    pub fn verify_self_signature(&self) -> Result<(), Error> {
        self.envelope.verify(&self.der, None, &self.public_key()?)
    }
}

/// Reads `[0] IMPLICIT SET OF Attribute`, when the field is there: each
/// attribute in the order written, no type twice.
fn decode_attributes(fields: &mut Reader<'_>) -> Result<Vec<RequestAttribute>, Error> {
    let mut attributes: Vec<RequestAttribute> = Vec::new();
    let Some(mut set) = fields.read_optional_constructed(Tag::context_constructed(0))? else {
        return Ok(attributes);
    };
    let mut types = alloc::collections::BTreeSet::new();
    while !set.is_empty() {
        let attribute = RequestAttribute::decode(&mut set)?;
        if !types.insert(attribute.oid().as_bytes().to_vec()) {
            return Err(Error::InvalidValue);
        }
        attributes.push(attribute);
    }
    Ok(attributes)
}

/// Builds a CertificationRequestInfo and signs it with the subject's own
/// key, which gives the request its subjectPublicKeyInfo.
///
/// With no attributes the request carries the empty attributes field
/// (`A0 00`) that `openssl req -new` writes. Attributes are written as a
/// SET OF, in DER order, whatever order they were added in.
#[derive(Clone, Debug)]
pub struct CertificateRequestBuilder {
    subject: Name,
    attributes: Vec<RequestAttribute>,
}

impl CertificateRequestBuilder {
    /// A request for `subject` with no attributes.
    pub fn new(subject: Name) -> Self {
        Self {
            subject,
            attributes: Vec::new(),
        }
    }

    /// Adds an attribute.
    pub fn attribute(mut self, attribute: RequestAttribute) -> Self {
        self.attributes.push(attribute);
        self
    }

    /// Asks for `extensions`, in the order given, in an extensionRequest
    /// attribute.
    ///
    /// # Errors
    ///
    /// [`Error::DuplicateExtension`] when two share an identifier.
    pub fn extensions(self, extensions: Vec<Extension>) -> Result<Self, Error> {
        Ok(
            self.attribute(RequestAttribute::ExtensionRequest(Extensions::new(
                extensions,
            )?)),
        )
    }

    /// The CertificationRequestInfo DER for `key`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for an attribute type added twice, an
    /// attribute with no value, a string type its attribute does not allow,
    /// an empty extensionRequest, or a [`RequestAttribute::Other`] of one of
    /// the three typed attributes, and the error of the extension's view
    /// for a known extension whose value its reader refuses.
    pub fn info_der(&self, key: &PublicKey) -> Result<Vec<u8>, Error> {
        let mut types = alloc::collections::BTreeSet::new();
        for attribute in &self.attributes {
            if !types.insert(attribute.oid().as_bytes().to_vec()) {
                return Err(Error::InvalidValue);
            }
            if let RequestAttribute::Other { oid, .. } = attribute
                && [
                    RequestAttribute::EXTENSION_REQUEST,
                    RequestAttribute::CHALLENGE_PASSWORD,
                    RequestAttribute::UNSTRUCTURED_NAME,
                ]
                .contains(oid)
            {
                return Err(Error::InvalidValue);
            }
            if let RequestAttribute::ExtensionRequest(extensions) = attribute {
                for extension in extensions {
                    crate::views::check_known(extension)?;
                }
            }
        }
        let spki = key.to_der();
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&0u64);
            self.subject.encode(w);
            let mut reader = Reader::new(&spki);
            let element = reader.read_element()?;
            w.element(element.tag(), element.contents());
            let mut attributes = Writer::new();
            for attribute in &self.attributes {
                attribute.encode(&mut attributes)?;
            }
            let encoded = attributes.into_vec();
            let mut elements = split(&encoded)?;
            elements.sort_by_key(|element| element.0);
            w.constructed(Tag::context_constructed(0), |w| {
                for (_, element) in &elements {
                    w.element(element.tag(), element.contents());
                }
            });
            Ok::<(), Error>(())
        })?;
        Ok(writer.into_vec())
    }

    /// Signs with fresh randomness from `rng`, as
    /// [`CertificateBuilder::sign`](crate::CertificateBuilder::sign) does.
    ///
    /// # Errors
    ///
    /// The errors of [`CertificateRequestBuilder::info_der`] and of
    /// [`CertificateBuilder::sign`](crate::CertificateBuilder::sign).
    pub fn sign(
        &self,
        key: &PrivateKey,
        algorithm: impl Into<SignatureAlgorithm>,
        rng: &mut dyn Rng,
    ) -> Result<CertificateRequest, Error> {
        self.sign_with(key, &algorithm.into(), Randomness::Drawn(rng))
    }

    /// Signs deterministically, as
    /// [`CertificateBuilder::sign_deterministic`](crate::CertificateBuilder::sign_deterministic)
    /// does.
    ///
    /// # Errors
    ///
    /// The errors of [`CertificateRequestBuilder::info_der`] and of
    /// [`CertificateBuilder::sign_deterministic`](crate::CertificateBuilder::sign_deterministic).
    pub fn sign_deterministic(
        &self,
        key: &PrivateKey,
        algorithm: impl Into<SignatureAlgorithm>,
    ) -> Result<CertificateRequest, Error> {
        self.sign_with(key, &algorithm.into(), Randomness::Deterministic)
    }

    fn sign_with(
        &self,
        key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
        randomness: Randomness<'_>,
    ) -> Result<CertificateRequest, Error> {
        let info = self.info_der(&key.public_key())?;
        let signature = sign(algorithm, key, &info, randomness)?;
        CertificateRequest::parse(assemble(&info, algorithm, &signature)?)
    }
}

/// The DER elements of `der`, each with its whole encoding, which DER
/// sorts a SET OF by.
fn split(der: &[u8]) -> Result<Vec<(&[u8], oxi_ssl_asn1::Element<'_>)>, Error> {
    let mut reader = Reader::new(der);
    let mut elements = Vec::new();
    let mut rest = der;
    while !reader.is_empty() {
        let element = reader.read_element()?;
        let length = encode_element(&element).len();
        let (encoding, after) = rest.split_at_checked(length).ok_or(Error::InvalidValue)?;
        elements.push((encoding, element));
        rest = after;
    }
    Ok(elements)
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use oxi_ssl_asn1::{ObjectIdentifier, Tag, Writer};
    use oxi_ssl_pkcs::PrivateKey;
    use oxi_ssl_pkey::ed25519::SigningKey;

    use super::{CertificateRequest, CertificateRequestBuilder, RequestAttribute};
    use crate::name::attribute;
    use crate::{
        Algorithm, Any, AttributeValue, BasicConstraints, CertificateBuilder, CopyExtensions,
        Error, Extension, KeyUsage, Name, SubjectAltName, Validity,
    };

    fn key() -> PrivateKey {
        PrivateKey::from(SigningKey::from_seed(&[5; 32]))
    }

    fn name(text: &str) -> Name {
        Name::from_attributes([(attribute::COMMON_NAME, AttributeValue::Utf8(text.into()))])
    }

    fn signed(builder: &CertificateRequestBuilder) -> Result<CertificateRequest, Error> {
        let key = key();
        builder.sign_deterministic(
            &key,
            Algorithm::for_key(key.algorithm(), None).expect("Ed25519"),
        )
    }

    /// The CertificationRequestInfo of a request with these attribute
    /// encodings (the contents of `[0]`) and version, signed by [`key`].
    fn crafted(version: u64, attributes: Option<&[u8]>) -> Vec<u8> {
        let key = key();
        let mut info = Writer::new();
        info.sequence(|w| {
            w.write(&version);
            name("x").encode(w);
            let spki = key.public_key().to_der();
            let mut reader = oxi_ssl_asn1::Reader::new(&spki);
            let element = reader.read_element().expect("spki");
            w.element(element.tag(), element.contents());
            if let Some(attributes) = attributes {
                w.element(Tag::context_constructed(0), attributes);
            }
        });
        let info = info.into_vec();
        let algorithm = Algorithm::for_key(key.algorithm(), None).expect("Ed25519");
        let signature = crate::sign::sign(
            &algorithm.into(),
            &key,
            &info,
            crate::sign::Randomness::Deterministic,
        )
        .expect("sign");
        crate::signed::assemble(&info, &algorithm.into(), &signature).expect("assemble")
    }

    fn attribute(oid: &ObjectIdentifier, values: &[&[u8]]) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(oid);
            w.constructed(Tag::SET, |w| {
                for value in values {
                    let mut reader = oxi_ssl_asn1::Reader::new(value);
                    let element = reader.read_element().expect("value");
                    w.element(element.tag(), element.contents());
                }
            });
        });
        writer.into_vec()
    }

    const PW: &[u8] = &[0x0c, 0x02, b'p', b'w'];
    const PX: &[u8] = &[0x0c, 0x02, b'p', b'x'];

    #[test]
    fn a_request_without_attributes_writes_an_empty_attributes_field() {
        let request = signed(&CertificateRequestBuilder::new(name("x"))).expect("sign");
        let info = request.info_der();
        assert!(info.ends_with(&[0xa0, 0x00]));
        assert_eq!(request.attributes(), []);
        assert_eq!(request.verify_self_signature(), Ok(()));
        let read = CertificateRequest::from_der(request.to_der()).expect("reads");
        assert_eq!(read, request);
        assert_eq!(
            CertificateRequest::from_pem(request.to_pem().as_bytes()),
            Ok(request)
        );
    }

    #[test]
    fn attributes_are_written_in_der_order_and_read_typed() {
        let san = Extension::from_value(
            false,
            &SubjectAltName(vec![crate::GeneralName::DnsName("a.example".into())]),
        );
        let request = signed(
            &CertificateRequestBuilder::new(name("x"))
                .attribute(RequestAttribute::ChallengePassword(AttributeValue::Utf8(
                    "secret".into(),
                )))
                .attribute(RequestAttribute::UnstructuredName(vec![
                    AttributeValue::Ia5("acme".into()),
                ]))
                .extensions(vec![san.clone()])
                .expect("one extension"),
        )
        .expect("sign");
        let oids: Vec<&ObjectIdentifier> = request
            .attributes()
            .iter()
            .map(RequestAttribute::oid)
            .collect();
        assert_eq!(
            oids,
            [
                &RequestAttribute::UNSTRUCTURED_NAME,
                &RequestAttribute::CHALLENGE_PASSWORD,
                &RequestAttribute::EXTENSION_REQUEST
            ]
        );
        assert_eq!(
            request.challenge_password(),
            Some(&AttributeValue::Utf8("secret".into()))
        );
        assert_eq!(
            request
                .requested_extensions()
                .map(|e| e.iter().cloned().collect::<Vec<_>>()),
            Some(vec![san])
        );
    }

    #[test]
    fn the_builder_refuses_attributes_that_break_their_rules() {
        let builder = |attribute: RequestAttribute| {
            signed(&CertificateRequestBuilder::new(name("x")).attribute(attribute)).map(|_| ())
        };
        assert_eq!(
            builder(RequestAttribute::ExtensionRequest(
                crate::Extensions::default()
            )),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            builder(RequestAttribute::UnstructuredName(Vec::new())),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            builder(RequestAttribute::ChallengePassword(AttributeValue::Ia5(
                "pw".into()
            ))),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            builder(RequestAttribute::Other {
                oid: ObjectIdentifier::from_dotted("1.2.3.4"),
                values: Vec::new()
            }),
            Err(Error::InvalidValue)
        );
        for oid in [
            RequestAttribute::CHALLENGE_PASSWORD,
            RequestAttribute::UNSTRUCTURED_NAME,
            RequestAttribute::EXTENSION_REQUEST,
        ] {
            assert_eq!(
                builder(RequestAttribute::Other {
                    oid,
                    values: vec![Any::new(Tag::IA5_STRING, b"pw")]
                }),
                Err(Error::InvalidValue),
                "the reader's Other for a typed attribute is not written"
            );
        }
        let twice = CertificateRequestBuilder::new(name("x"))
            .attribute(RequestAttribute::ChallengePassword(AttributeValue::Utf8(
                "a".into(),
            )))
            .attribute(RequestAttribute::ChallengePassword(AttributeValue::Utf8(
                "b".into(),
            )));
        assert_eq!(signed(&twice).map(|_| ()), Err(Error::InvalidValue));
    }

    #[test]
    fn the_reader_takes_what_the_signature_covers_and_refuses_what_a_ca_cannot_copy() {
        let cp = &RequestAttribute::CHALLENGE_PASSWORD;
        let un = &RequestAttribute::UNSTRUCTURED_NAME;
        let er = &RequestAttribute::EXTENSION_REQUEST;
        let read = |version, attributes: Option<&[u8]>| {
            CertificateRequest::from_der(&crafted(version, attributes))
                .map(|request| request.attributes().to_vec())
        };
        let one = attribute(cp, &[PW]);
        assert_eq!(
            read(0, Some(&one)),
            Ok(vec![RequestAttribute::ChallengePassword(
                AttributeValue::Utf8("pw".into())
            )])
        );
        assert_eq!(read(1, Some(&one)), Err(Error::UnsupportedVersion));
        assert_eq!(read(0, None), Ok(vec![]), "attributes absent");
        assert_eq!(read(0, Some(&attribute(cp, &[]))), Err(Error::InvalidValue));
        assert_eq!(read(0, Some(&attribute(un, &[]))), Err(Error::InvalidValue));
        let other = ObjectIdentifier::from_dotted("1.2.3.4");
        assert_eq!(
            read(0, Some(&attribute(&other, &[]))),
            Err(Error::InvalidValue)
        );
        assert_eq!(
            read(0, Some(&attribute(cp, &[PW, PX]))),
            Err(Error::InvalidValue)
        );
        let names = |values: &[&[u8]]| {
            vec![RequestAttribute::UnstructuredName(
                values
                    .iter()
                    .map(|value| AttributeValue::Utf8(String::from_utf8_lossy(&value[2..]).into()))
                    .collect(),
            )]
        };
        assert_eq!(
            read(0, Some(&attribute(un, &[PW, PX]))),
            Ok(names(&[PW, PX]))
        );
        assert_eq!(
            read(0, Some(&attribute(un, &[PX, PW]))),
            Ok(names(&[PX, PW])),
            "values out of DER order, in the order written"
        );
        let mut twice = one.clone();
        twice.extend(&one);
        assert_eq!(read(0, Some(&twice)), Err(Error::InvalidValue));
        let mut out_of_order = attribute(cp, &[PW]);
        out_of_order.extend(attribute(un, &[PW]));
        assert_eq!(
            read(0, Some(&out_of_order)).map(|attributes| attributes
                .iter()
                .map(|attribute| attribute.oid().clone())
                .collect::<Vec<_>>()),
            Ok(vec![cp.clone(), un.clone()]),
            "attributes out of DER order, in the order written"
        );
        // A password of a type PKCS #9 does not give it reads as Other, as
        // written: an INTEGER, an IA5String (Python's _tag), and the
        // SEQUENCE { SEQUENCE { type, PrintableString } } Go's deprecated
        // Attributes field writes.
        let go = [
            0x30, 0x13, 0x30, 0x11, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09,
            0x07, 0x13, 0x04, b's', b'e', b'c', b'r',
        ];
        for value in [&[2, 1, 1][..], &[0x16, 0x02, b'p', b'w'], &go[..]] {
            let mut reader = oxi_ssl_asn1::Reader::new(value);
            let element = reader.read_element().expect("value");
            assert_eq!(
                read(0, Some(&attribute(cp, &[value]))),
                Ok(vec![RequestAttribute::Other {
                    oid: cp.clone(),
                    values: vec![Any::new(element.tag(), element.contents())]
                }]),
                "{value:02x?}"
            );
        }
        assert!(matches!(
            read(0, Some(&attribute(un, &[PW, &[2, 1, 1]]))).as_deref(),
            Ok([RequestAttribute::Other { .. }])
        ));
        assert_eq!(
            read(0, Some(&attribute(er, &[&[0x30, 0]]))),
            Ok(vec![RequestAttribute::ExtensionRequest(
                crate::Extensions::default()
            )]),
            "an empty extensionRequest"
        );
        let ku = Extension::from_value(
            true,
            &KeyUsage::new(KeyUsage::DIGITAL_SIGNATURE).expect("ku"),
        );
        let mut extensions = Writer::new();
        extensions.sequence(|w| {
            w.sequence(|w| {
                w.write(ku.oid());
                w.write(&true);
                w.write(&oxi_ssl_asn1::OctetString::new(ku.value()));
            });
        });
        let extensions = extensions.into_vec();
        assert!(read(0, Some(&attribute(er, &[&extensions]))).is_ok());
        assert_eq!(
            read(0, Some(&attribute(er, &[&extensions, &extensions]))),
            Err(Error::InvalidValue),
            "a CA cannot tell which set to copy"
        );
        let mut two_requests = attribute(er, &[&extensions]);
        two_requests.extend(attribute(er, &[&[0x30, 0]]));
        assert_eq!(read(0, Some(&two_requests)), Err(Error::InvalidValue));
        let other = attribute(&ObjectIdentifier::from_dotted("1.2.3.4"), &[&[2, 1, 1]]);
        let request = CertificateRequest::from_der(&crafted(0, Some(&other))).expect("reads");
        assert_eq!(
            request.attributes(),
            [RequestAttribute::Other {
                oid: ObjectIdentifier::from_dotted("1.2.3.4"),
                values: vec![Any::new(Tag::INTEGER, &[1])]
            }]
        );
        for attributes in [None, Some(&out_of_order[..]), Some(&attribute(cp, &[&go]))] {
            let der = crafted(0, attributes);
            let request = CertificateRequest::from_der(&der).expect("reads");
            assert_eq!(request.to_der(), der, "written back as read");
            assert_eq!(request.verify_self_signature(), Ok(()));
        }
    }

    #[test]
    fn a_changed_request_fails_its_self_signature() {
        let request = signed(&CertificateRequestBuilder::new(name("x"))).expect("sign");
        let mut der = request.to_der().to_vec();
        let last = der.len() - 1;
        der[last] ^= 1;
        let changed = CertificateRequest::from_der(&der).expect("still DER");
        assert_eq!(
            changed.verify_self_signature(),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn a_certificate_takes_only_the_subject_and_key_unless_asked() {
        let ca = PrivateKey::from(SigningKey::from_seed(&[1; 32]));
        let ku = Extension::from_value(
            true,
            &KeyUsage::new(KeyUsage::DIGITAL_SIGNATURE).expect("ku"),
        );
        let bc = Extension::from_value(
            true,
            &BasicConstraints {
                ca: true,
                path_len_constraint: None,
            },
        );
        let request = signed(
            &CertificateRequestBuilder::new(name("leaf"))
                .extensions(vec![bc.clone(), ku.clone()])
                .expect("extensions"),
        )
        .expect("sign");
        let validity = Validity::new(
            oxi_ssl_asn1::DateTime::new(2026, 1, 1, 0, 0, 0).expect("date"),
            oxi_ssl_asn1::DateTime::new(2036, 1, 1, 0, 0, 0).expect("date"),
        );
        let algorithm = Algorithm::for_key(ca.algorithm(), None).expect("Ed25519");
        let builder = || {
            CertificateBuilder::from_request(2.into(), name("ca"), validity, &request)
                .expect("request")
        };
        let plain = builder().sign_deterministic(&ca, algorithm).expect("sign");
        assert_eq!(plain.subject(), request.subject());
        assert_eq!(
            plain.subject_public_key_info(),
            request.subject_public_key_info()
        );
        assert!(plain.extensions().is_empty());
        let not_ca = Extension::from_value(
            false,
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        );
        let extensions = |mode| {
            builder()
                .extension(not_ca.clone())
                .copy_request_extensions(&request, mode)
                .sign_deterministic(&ca, algorithm)
                .expect("sign")
                .extensions()
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            extensions(CopyExtensions::Copy),
            [ku.clone(), not_ca.clone()],
            "the request's own first, then the builder's"
        );
        assert_eq!(extensions(CopyExtensions::CopyAll), [bc, ku]);
        let mut der = request.to_der().to_vec();
        let last = der.len() - 1;
        der[last] ^= 1;
        let forged = CertificateRequest::from_der(&der).expect("reads");
        assert_eq!(
            CertificateBuilder::from_request(2.into(), name("ca"), validity, &forged).map(|_| ()),
            Err(Error::InvalidSignature)
        );
    }
}
