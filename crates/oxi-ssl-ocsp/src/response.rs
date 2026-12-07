//! OCSPResponse and BasicOCSPResponse (RFC 6960 section 4.2.1): read from
//! BER and DER and written back byte for byte, and built.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_asn1::{
    BitString, DateTime, GeneralizedTime, Null, ObjectIdentifier, OctetString, Reader, Tag, Writer,
};
use oxi_ssl_x509::{Certificate, CrlReason, Extension, Name, SignatureAlgorithm};

use crate::ber;
use crate::cert_id::{CertId, encode_element};
use crate::{Error, Limits, ext, oid};

/// The responseStatus of an OCSPResponse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseStatus {
    /// successful (0): the response bytes hold the answer.
    Successful,
    /// malformedRequest (1).
    MalformedRequest,
    /// internalError (2).
    InternalError,
    /// tryLater (3).
    TryLater,
    /// sigRequired (5).
    SigRequired,
    /// unauthorized (6).
    Unauthorized,
    /// A value RFC 6960 does not name, 4 or 7 to 255, which OpenSSL reads
    /// and prints as "(UNKNOWN)". [`ResponseStatus::from_code`] gives the
    /// named statuses their own variants.
    Unnamed(u8),
}

impl ResponseStatus {
    /// The status with ENUMERATED value `code`.
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Successful,
            1 => Self::MalformedRequest,
            2 => Self::InternalError,
            3 => Self::TryLater,
            5 => Self::SigRequired,
            6 => Self::Unauthorized,
            other => Self::Unnamed(other),
        }
    }

    /// The ENUMERATED value.
    pub fn code(self) -> u8 {
        match self {
            Self::Successful => 0,
            Self::MalformedRequest => 1,
            Self::InternalError => 2,
            Self::TryLater => 3,
            Self::SigRequired => 5,
            Self::Unauthorized => 6,
            Self::Unnamed(code) => code,
        }
    }

    /// The name `openssl ocsp` prints for it.
    pub fn name(self) -> &'static str {
        match Self::from_code(self.code()) {
            Self::Successful => "successful",
            Self::MalformedRequest => "malformedrequest",
            Self::InternalError => "internalerror",
            Self::TryLater => "trylater",
            Self::SigRequired => "sigrequired",
            Self::Unauthorized => "unauthorized",
            Self::Unnamed(_) => "(UNKNOWN)",
        }
    }
}

/// Who signed a response (RFC 6960 section 4.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponderId {
    /// byName: the responder certificate's subject.
    ByName(Name),
    /// byKey: the SHA-1 hash of the responder's public key BIT STRING
    /// (`-resp_key_id`).
    ByKey(Vec<u8>),
}

impl ResponderId {
    /// The ID that names `certificate`, by subject or by key hash.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when the certificate's key does not read.
    pub fn of(certificate: &Certificate, by_key: bool) -> Result<Self, Error> {
        if by_key {
            Ok(Self::ByKey(crate::cert_id::key_hash(certificate)?))
        } else {
            Ok(Self::ByName(certificate.subject().clone()))
        }
    }

    /// Whether `certificate` is the one this ID names: its subject matches
    /// the name as `X509_NAME_cmp` matches names ([`Name::canonical`]), or
    /// its key hashes to the key hash.
    pub fn names(&self, certificate: &Certificate) -> bool {
        match self {
            Self::ByName(name) => certificate.subject().canonical() == name.canonical(),
            Self::ByKey(hash) => {
                crate::cert_id::key_hash(certificate).is_ok_and(|own| own == *hash)
            }
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        if let Some(mut inner) = reader.read_optional_explicit(1)? {
            let name = Name::decode(&mut inner)?;
            inner.finish()?;
            return Ok(Self::ByName(name));
        }
        let mut inner = reader.read_explicit(2)?;
        let hash: OctetString<'_> = inner.read()?;
        inner.finish()?;
        Ok(Self::ByKey(hash.as_bytes().to_vec()))
    }

    fn encode(&self, writer: &mut Writer) {
        match self {
            Self::ByName(name) => writer.explicit(1, |w| name.encode(w)),
            Self::ByKey(hash) => writer.explicit(2, |w| w.write(&OctetString::new(hash))),
        }
    }
}

/// The reasons RFC 5280 section 5.3.1 names, by code.
const NAMED_REASONS: [CrlReason; 10] = [
    CrlReason::Unspecified,
    CrlReason::KeyCompromise,
    CrlReason::CaCompromise,
    CrlReason::AffiliationChanged,
    CrlReason::Superseded,
    CrlReason::CessationOfOperation,
    CrlReason::CertificateHold,
    CrlReason::RemoveFromCrl,
    CrlReason::PrivilegeWithdrawn,
    CrlReason::AaCompromise,
];

/// A revocationReason (RFC 6960 section 4.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationReason {
    /// A CRLReason RFC 5280 section 5.3.1 names.
    Named(CrlReason),
    /// A code it does not name, 7 or 11 to 255, which OpenSSL reads and
    /// prints as "(UNKNOWN)". [`RevocationReason::from_code`] gives the
    /// named reasons their own variant.
    Unnamed(u8),
}

impl RevocationReason {
    /// The reason with ENUMERATED value `code`.
    pub fn from_code(code: u8) -> Self {
        NAMED_REASONS
            .iter()
            .find(|reason| reason.code() == code)
            .map_or(Self::Unnamed(code), |reason| Self::Named(*reason))
    }

    /// The ENUMERATED value.
    pub fn code(self) -> u8 {
        match self {
            Self::Named(reason) => reason.code(),
            Self::Unnamed(code) => code,
        }
    }

    /// The name OpenSSL prints for the reason: `keyCompromise`,
    /// `cACompromise`, `removeFromCRL`, and the rest, or `(UNKNOWN)` for a
    /// code RFC 5280 does not name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Named(reason) => match reason {
                CrlReason::Unspecified => "unspecified",
                CrlReason::KeyCompromise => "keyCompromise",
                CrlReason::CaCompromise => "cACompromise",
                CrlReason::AffiliationChanged => "affiliationChanged",
                CrlReason::Superseded => "superseded",
                CrlReason::CessationOfOperation => "cessationOfOperation",
                CrlReason::CertificateHold => "certificateHold",
                CrlReason::RemoveFromCrl => "removeFromCRL",
                CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
                CrlReason::AaCompromise => "aACompromise",
            },
            Self::Unnamed(_) => "(UNKNOWN)",
        }
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self::from_code(read_enumerated(reader)?))
    }
}

impl From<CrlReason> for RevocationReason {
    fn from(reason: CrlReason) -> Self {
        Self::Named(reason)
    }
}

/// Reads an ENUMERATED whose value fits one octet.
fn read_enumerated(reader: &mut Reader<'_>) -> Result<u8, Error> {
    let element = reader.read_element()?;
    if element.tag() != Tag::ENUMERATED {
        return Err(Error::Der(oxi_ssl_asn1::Error::UnexpectedTag {
            expected: Tag::ENUMERATED,
            found: element.tag(),
        }));
    }
    oxi_ssl_asn1::Integer::new(element.contents())?;
    match element.contents() {
        [code] if *code < 0x80 => Ok(*code),
        [0, code] => Ok(*code),
        _ => Err(Error::InvalidValue),
    }
}

/// Writes an ENUMERATED of one octet's value.
fn write_enumerated(writer: &mut Writer, value: u8) {
    if value < 0x80 {
        writer.element(Tag::ENUMERATED, &[value]);
    } else {
        writer.element(Tag::ENUMERATED, &[0, value]);
    }
}

/// A certificate's status in a SingleResponse (RFC 6960 section 4.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertStatus {
    /// good: not revoked, as far as the responder knows.
    Good,
    /// revoked, at `time`, for `reason` when the responder gives one.
    Revoked {
        /// revocationTime.
        time: DateTime,
        /// revocationReason.
        reason: Option<RevocationReason>,
    },
    /// unknown: the responder knows nothing of the certificate.
    Unknown,
}

impl CertStatus {
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        match reader.peek_tag()? {
            Some(tag) if tag == Tag::context(0) => {
                reader.read_implicit::<Null>(0)?;
                Ok(Self::Good)
            }
            Some(tag) if tag == Tag::context(2) => {
                reader.read_implicit::<Null>(2)?;
                Ok(Self::Unknown)
            }
            _ => {
                let mut info = reader.read_constructed(Tag::context_constructed(1))?;
                let time = info.read::<GeneralizedTime>()?.date_time();
                let reason = match info.read_optional_explicit(0)? {
                    Some(mut inner) => {
                        let reason = RevocationReason::decode(&mut inner)?;
                        inner.finish()?;
                        Some(reason)
                    }
                    None => None,
                };
                info.finish()?;
                Ok(Self::Revoked { time, reason })
            }
        }
    }

    fn encode(&self, writer: &mut Writer) {
        match self {
            Self::Good => writer.write_implicit(0, &Null),
            Self::Unknown => writer.write_implicit(2, &Null),
            Self::Revoked { time, reason } => {
                writer.constructed(Tag::context_constructed(1), |w| {
                    w.write(&GeneralizedTime::new(*time));
                    if let Some(reason) = reason {
                        w.explicit(0, |w| write_enumerated(w, reason.code()));
                    }
                });
            }
        }
    }
}

/// One certificate's answer (RFC 6960 section 4.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleResponse {
    cert_id: CertId,
    status: CertStatus,
    this_update: DateTime,
    next_update: Option<DateTime>,
    extensions: Vec<Extension>,
}

impl SingleResponse {
    /// The status of the certificate `cert_id` names, as of `this_update`.
    pub fn new(cert_id: CertId, status: CertStatus, this_update: DateTime) -> Self {
        Self {
            cert_id,
            status,
            this_update,
            next_update: None,
            extensions: Vec::new(),
        }
    }

    /// Sets nextUpdate, when newer status will be available (`-nmin`,
    /// `-ndays`).
    #[must_use]
    pub fn with_next_update(mut self, next_update: DateTime) -> Self {
        self.next_update = Some(next_update);
        self
    }

    /// Adds a singleExtension, such as an invalidity date.
    #[must_use]
    pub fn with_extension(mut self, extension: Extension) -> Self {
        self.extensions.push(extension);
        self
    }

    /// certID.
    pub fn cert_id(&self) -> &CertId {
        &self.cert_id
    }

    /// certStatus, as the responder gave it. A caller deciding whether to
    /// trust a certificate takes [`Verified::status`](crate::Verified::status)
    /// instead, which checks the response and the times first.
    pub fn cert_status(&self) -> &CertStatus {
        &self.status
    }

    /// thisUpdate.
    pub fn this_update(&self) -> DateTime {
        self.this_update
    }

    /// nextUpdate.
    pub fn next_update(&self) -> Option<DateTime> {
        self.next_update
    }

    /// singleExtensions, in order.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    fn decode(reader: &mut Reader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let cert_id = CertId::decode(&mut fields)?;
        let status = CertStatus::decode(&mut fields)?;
        let this_update = fields.read::<GeneralizedTime>()?.date_time();
        let next_update = match fields.read_optional_explicit(0)? {
            Some(mut inner) => {
                let time = inner.read::<GeneralizedTime>()?.date_time();
                inner.finish()?;
                Some(time)
            }
            None => None,
        };
        let extensions = match fields.read_optional_explicit(1)? {
            Some(mut inner) => {
                let list = ext::decode(&mut inner, limits.max_extensions)?;
                inner.finish()?;
                list
            }
            None => Vec::new(),
        };
        fields.finish()?;
        Ok(Self {
            cert_id,
            status,
            this_update,
            next_update,
            extensions,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            self.cert_id.encode(w);
            self.status.encode(w);
            w.write(&GeneralizedTime::new(self.this_update));
            if let Some(next_update) = self.next_update {
                w.explicit(0, |w| w.write(&GeneralizedTime::new(next_update)));
            }
            ext::encode(w, 1, &self.extensions);
        });
    }
}

/// A BasicOCSPResponse (RFC 6960 section 4.2.1): the signed ResponseData,
/// the signature, and the certificates that help check it.
///
/// It owns the bytes it was read from and gives them back
/// ([`BasicResponse::to_der`]). Read from BER, its fields come from the
/// DER rewriting, and its signature is checked over what both oracles
/// check it over (the module `ber`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicResponse {
    bytes: Vec<u8>,
    signed: Vec<u8>,
    version: Option<u64>,
    responder_id: ResponderId,
    produced_at: DateTime,
    responses: Vec<SingleResponse>,
    extensions: Vec<Extension>,
    signature_algorithm: SignatureAlgorithm,
    signature: Vec<u8>,
    unused_bits: u8,
    certificates: Vec<Certificate>,
}

impl BasicResponse {
    /// Reads a BasicOCSPResponse from BER or DER within the default
    /// [`Limits`].
    ///
    /// # Errors
    ///
    /// The errors of [`BasicResponse::from_der_with`].
    pub fn from_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_der_with(bytes, &Limits::default())
    }

    /// Reads a BasicOCSPResponse from BER or DER within `limits`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] and the other limits' errors, [`Error::Der`]
    /// for input that is not one BasicOCSPResponse, and [`Error::X509`]
    /// for a name, algorithm, or certificate inside that does not read.
    pub fn from_der_with(bytes: &[u8], limits: &Limits) -> Result<Self, Error> {
        if bytes.len() > limits.max_len {
            return Err(Error::TooLarge);
        }
        let mut response = match Self::parse(bytes, limits) {
            Err(Error::Der(error)) => {
                let der = ber::der(bytes).map_err(|_| Error::Der(error))?;
                if der.as_slice() == bytes {
                    return Err(Error::Der(error));
                }
                Self::parse(&der, limits)?
            }
            result => result?,
        };
        let tbs = ber::children(&ber::whole(bytes)?, 0)?
            .first()
            .map(|tlv| tlv.whole)
            .ok_or(Error::Der(oxi_ssl_asn1::Error::Truncated))?;
        response.signed = ber::response_data(tbs)?;
        response.bytes = bytes.to_vec();
        Ok(response)
    }

    fn parse(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        let mut top = Reader::new(der);
        let mut basic = top.read_sequence()?;
        top.finish()?;
        let mut tbs = basic.read_sequence()?;
        let version = match tbs.read_optional_explicit(0)? {
            Some(mut inner) => {
                let version: u64 = inner.read()?;
                inner.finish()?;
                Some(version)
            }
            None => None,
        };
        let responder_id = ResponderId::decode(&mut tbs)?;
        let produced_at = tbs.read::<GeneralizedTime>()?.date_time();
        let mut list = tbs.read_sequence()?;
        let mut responses = Vec::new();
        while !list.is_empty() {
            if responses.len() == limits.max_responses {
                return Err(Error::TooManyResponses);
            }
            responses.push(SingleResponse::decode(&mut list, limits)?);
        }
        let extensions = match tbs.read_optional_explicit(1)? {
            Some(mut inner) => {
                let list = ext::decode(&mut inner, limits.max_extensions)?;
                inner.finish()?;
                list
            }
            None => Vec::new(),
        };
        tbs.finish()?;
        let signature_algorithm = SignatureAlgorithm::decode(&mut basic)?;
        let signature: BitString<'_> = basic.read()?;
        let certificates = match basic.read_optional_explicit(0)? {
            Some(mut inner) => {
                let list = read_certificates(&mut inner, limits.max_certificates)?;
                inner.finish()?;
                list
            }
            None => Vec::new(),
        };
        basic.finish()?;
        Ok(Self {
            bytes: Vec::new(),
            signed: Vec::new(),
            version,
            responder_id,
            produced_at,
            responses,
            extensions,
            signature_algorithm,
            signature: signature.as_bytes().to_vec(),
            unused_bits: signature.unused_bits(),
            certificates,
        })
    }

    /// The BasicOCSPResponse as read or built.
    pub fn to_der(&self) -> &[u8] {
        &self.bytes
    }

    /// The bytes the signature covers: the ResponseData's DER as both
    /// oracles write it back from what they read.
    pub fn signed_data(&self) -> &[u8] {
        &self.signed
    }

    /// version, when written out; absent means v1.
    pub fn version(&self) -> Option<u64> {
        self.version
    }

    /// responderID.
    pub fn responder_id(&self) -> &ResponderId {
        &self.responder_id
    }

    /// producedAt.
    pub fn produced_at(&self) -> DateTime {
        self.produced_at
    }

    /// The SingleResponses, in order.
    pub fn responses(&self) -> &[SingleResponse] {
        &self.responses
    }

    /// responseExtensions, in order.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The nonce extension's value as read: the extnValue octets, which
    /// OpenSSL compares whole.
    pub fn nonce(&self) -> Option<&[u8]> {
        ext::find(&self.extensions, &oid::NONCE).map(Extension::value)
    }

    /// signatureAlgorithm.
    pub fn signature_algorithm(&self) -> &SignatureAlgorithm {
        &self.signature_algorithm
    }

    /// The signature BIT STRING's bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// certs: the certificates that help find and check the responder.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// The first SingleResponse whose CertID matches `id`, as OpenSSL
    /// 4.1.1 finds a status ([`CertId::matches`]).
    pub fn find(&self, id: &CertId) -> Option<&SingleResponse> {
        self.responses
            .iter()
            .find(|single| single.cert_id.matches(id))
    }

    /// Checks the signature with `key`, over [`BasicResponse::signed_data`].
    ///
    /// # Errors
    ///
    /// [`Error::SignatureFailure`] when it does not verify,
    /// [`Error::KeyMismatch`] for a key of another kind, and
    /// [`Error::UnsupportedAlgorithm`].
    pub fn verify_signature(&self, key: &oxi_ssl_pkcs::PublicKey) -> Result<(), Error> {
        if self.unused_bits != 0 {
            return Err(Error::SignatureFailure);
        }
        crate::signature::verify(
            &self.signature_algorithm,
            key,
            &self.signed,
            &self.signature,
        )
    }

    /// Assembles a response from the DER of its ResponseData and a
    /// signature over it.
    pub(crate) fn assemble(
        tbs: &[u8],
        algorithm: &SignatureAlgorithm,
        signature: &[u8],
        certificates: &[Certificate],
    ) -> Result<Self, Error> {
        let bits = BitString::new(0, signature)?;
        let mut writer = Writer::new();
        writer.sequence(|w| {
            crate::cert_id::write_raw(w, tbs);
            algorithm.encode(w);
            w.write(&bits);
            if !certificates.is_empty() {
                w.explicit(0, |w| {
                    w.sequence(|w| {
                        for certificate in certificates {
                            crate::cert_id::write_raw(w, certificate.to_der());
                        }
                    });
                });
            }
        });
        Self::from_der_with(&writer.into_vec(), &Limits::unbounded())
    }
}

/// Reads `SEQUENCE OF Certificate`.
pub(crate) fn read_certificates(
    reader: &mut Reader<'_>,
    max: usize,
) -> Result<Vec<Certificate>, Error> {
    let mut sequence = reader.read_sequence()?;
    let mut list = Vec::new();
    while !sequence.is_empty() {
        if list.len() == max {
            return Err(Error::TooManyCertificates);
        }
        let element = sequence.read_element()?;
        list.push(Certificate::from_der(&encode_element(&element))?);
    }
    Ok(list)
}

/// The response bytes of a successful response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseBytes {
    /// id-pkix-ocsp-basic.
    Basic(Box<BasicResponse>),
    /// id-pkix-ocsp-basic whose BasicOCSPResponse does not read. Both
    /// oracles read the OCSPResponse around it all the same: they write it
    /// back, print its status and type, and fail only where they need the
    /// basic response ("Error parsing response").
    UnreadableBasic {
        /// The response OCTET STRING's contents.
        response: Vec<u8>,
        /// Why the BasicOCSPResponse does not read.
        error: Error,
    },
    /// Another response type, kept as read.
    Other {
        /// responseType.
        response_type: ObjectIdentifier,
        /// The response OCTET STRING's contents.
        response: Vec<u8>,
    },
}

/// An OCSPResponse (RFC 6960 section 4.2.1): a status and, when it is
/// `successful`, the response bytes.
///
/// It owns the bytes it was read from and gives them back
/// ([`OcspResponse::to_der`]).
///
/// ```
/// use oxi_ssl_ocsp::{OcspResponse, ResponseStatus};
///
/// let response = OcspResponse::error(ResponseStatus::Unauthorized)?;
/// assert_eq!(response.to_der(), [0x30, 0x03, 0x0a, 0x01, 0x06]);
/// let read = OcspResponse::from_der(response.to_der())?;
/// assert_eq!(read.status(), ResponseStatus::Unauthorized);
/// assert!(read.basic().is_err());
/// # Ok::<(), oxi_ssl_ocsp::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OcspResponse {
    bytes: Vec<u8>,
    status: ResponseStatus,
    body: Option<ResponseBytes>,
}

impl OcspResponse {
    /// Reads an OCSPResponse from BER or DER within the default
    /// [`Limits`].
    ///
    /// # Errors
    ///
    /// The errors of [`OcspResponse::from_der_with`].
    pub fn from_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_der_with(bytes, &Limits::default())
    }

    /// Reads an OCSPResponse from BER or DER within `limits`, and the
    /// BasicOCSPResponse it carries. A BasicOCSPResponse that does not read
    /// leaves [`ResponseBytes::UnreadableBasic`], whose error
    /// [`OcspResponse::basic`] gives, as both oracles read the basic
    /// response only when they use it.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] past `limits.max_len`, and [`Error::Der`] for
    /// input that is not one OCSPResponse.
    pub fn from_der_with(bytes: &[u8], limits: &Limits) -> Result<Self, Error> {
        if bytes.len() > limits.max_len {
            return Err(Error::TooLarge);
        }
        let mut response = match Self::parse(bytes, limits) {
            Err(Error::Der(error)) => {
                let der = ber::der(bytes).map_err(|_| Error::Der(error))?;
                if der.as_slice() == bytes {
                    return Err(Error::Der(error));
                }
                Self::parse(&der, limits)?
            }
            result => result?,
        };
        response.bytes = bytes.to_vec();
        Ok(response)
    }

    fn parse(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        let mut top = Reader::new(der);
        let mut fields = top.read_sequence()?;
        top.finish()?;
        let status = ResponseStatus::from_code(read_enumerated(&mut fields)?);
        let body = match fields.read_optional_explicit(0)? {
            Some(mut inner) => {
                let mut bytes = inner.read_sequence()?;
                inner.finish()?;
                let response_type: ObjectIdentifier = bytes.read()?;
                let response: OctetString<'_> = bytes.read()?;
                bytes.finish()?;
                Some(if response_type == oid::BASIC_RESPONSE {
                    match BasicResponse::from_der_with(response.as_bytes(), limits) {
                        Ok(basic) => ResponseBytes::Basic(Box::new(basic)),
                        Err(error) => ResponseBytes::UnreadableBasic {
                            response: response.as_bytes().to_vec(),
                            error,
                        },
                    }
                } else {
                    ResponseBytes::Other {
                        response_type,
                        response: response.as_bytes().to_vec(),
                    }
                })
            }
            None => None,
        };
        fields.finish()?;
        Ok(Self {
            bytes: Vec::new(),
            status,
            body,
        })
    }

    /// A successful response carrying `basic`.
    pub fn successful(basic: BasicResponse) -> Self {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.element(Tag::ENUMERATED, &[0]);
            w.explicit(0, |w| {
                w.sequence(|w| {
                    w.write(&oid::BASIC_RESPONSE);
                    w.write(&OctetString::new(basic.to_der()));
                });
            });
        });
        Self {
            bytes: writer.into_vec(),
            status: ResponseStatus::Successful,
            body: Some(ResponseBytes::Basic(Box::new(basic))),
        }
    }

    /// A response that carries only an error status, such as
    /// `unauthorized`, which a responder sends for a CA it does not serve.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for `successful`, which needs response
    /// bytes.
    pub fn error(status: ResponseStatus) -> Result<Self, Error> {
        if status == ResponseStatus::Successful {
            return Err(Error::InvalidValue);
        }
        let mut writer = Writer::new();
        writer.sequence(|w| write_enumerated(w, status.code()));
        Ok(Self {
            bytes: writer.into_vec(),
            status: ResponseStatus::from_code(status.code()),
            body: None,
        })
    }

    /// The response as read or built.
    pub fn to_der(&self) -> &[u8] {
        &self.bytes
    }

    /// The response, consumed into its bytes.
    pub fn into_der(self) -> Vec<u8> {
        self.bytes
    }

    /// responseStatus.
    pub fn status(&self) -> ResponseStatus {
        self.status
    }

    /// responseBytes.
    pub fn response_bytes(&self) -> Option<&ResponseBytes> {
        self.body.as_ref()
    }

    /// The BasicOCSPResponse, as `openssl ocsp` takes it from a response.
    ///
    /// # Errors
    ///
    /// [`Error::NotSuccessful`] for another status, [`Error::NoResponseData`]
    /// for a successful response without bytes,
    /// [`Error::NotBasicResponse`] for another response type, and the error
    /// of a BasicOCSPResponse that does not read.
    pub fn basic(&self) -> Result<&BasicResponse, Error> {
        if self.status != ResponseStatus::Successful {
            return Err(Error::NotSuccessful(self.status));
        }
        match &self.body {
            Some(ResponseBytes::Basic(basic)) => Ok(basic),
            Some(ResponseBytes::UnreadableBasic { error, .. }) => Err(*error),
            Some(ResponseBytes::Other { .. }) => Err(Error::NotBasicResponse),
            None => Err(Error::NoResponseData),
        }
    }
}

/// The DER of a SingleResponse, for a builder.
pub(crate) fn encode_single(single: &SingleResponse, writer: &mut Writer) {
    single.encode(writer);
}

/// The DER of a ResponderID, for a builder.
pub(crate) fn encode_responder_id(id: &ResponderId, writer: &mut Writer) {
    id.encode(writer);
}
