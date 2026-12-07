//! OCSPRequest (RFC 6960 section 4.1.1): read from BER and DER and written
//! back byte for byte, built, and signed.

use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, Reader, Writer};
use oxi_ssl_pkcs::{PrivateKey, PublicKey};
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::{Certificate, Extension, GeneralName, SignatureAlgorithm};

use crate::ber;
use crate::cert_id::{CertId, write_raw};
use crate::response::read_certificates;
use crate::signature;
use crate::{Error, Limits, ext, oid};
use oxi_ssl_x509::Randomness;

/// One certificate a request asks about: its CertID and any
/// singleRequestExtensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    cert_id: CertId,
    extensions: Vec<Extension>,
}

impl Request {
    /// A request for the certificate `cert_id` names.
    pub fn new(cert_id: CertId) -> Self {
        Self {
            cert_id,
            extensions: Vec::new(),
        }
    }

    /// Adds a singleRequestExtension.
    #[must_use]
    pub fn with_extension(mut self, extension: Extension) -> Self {
        self.extensions.push(extension);
        self
    }

    /// reqCert.
    pub fn cert_id(&self) -> &CertId {
        &self.cert_id
    }

    /// singleRequestExtensions, in order.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    fn decode(reader: &mut Reader<'_>, limits: &Limits) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let cert_id = CertId::decode(&mut fields)?;
        let extensions = match fields.read_optional_explicit(0)? {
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
            extensions,
        })
    }

    fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            self.cert_id.encode(w);
            ext::encode(w, 0, &self.extensions);
        });
    }
}

/// A signed request's optionalSignature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSignature {
    algorithm: SignatureAlgorithm,
    value: Vec<u8>,
    unused_bits: u8,
    certificates: Vec<Certificate>,
}

impl RequestSignature {
    /// signatureAlgorithm.
    pub fn algorithm(&self) -> &SignatureAlgorithm {
        &self.algorithm
    }

    /// The signature BIT STRING's bytes.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// certs: the requestor's certificate and any others it sent.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }
}

/// An OCSPRequest: the certificates asked about, the extensions (the
/// nonce among them), and, when signed, the requestor's name and
/// signature.
///
/// It owns the bytes it was read from and gives them back
/// ([`OcspRequest::to_der`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OcspRequest {
    bytes: Vec<u8>,
    signed: Vec<u8>,
    version: Option<u64>,
    requestor_name: Option<GeneralName>,
    requests: Vec<Request>,
    extensions: Vec<Extension>,
    signature: Option<RequestSignature>,
}

impl OcspRequest {
    /// Reads a request from BER or DER within the default [`Limits`].
    ///
    /// # Errors
    ///
    /// The errors of [`OcspRequest::from_der_with`].
    pub fn from_der(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_der_with(bytes, &Limits::default())
    }

    /// Reads a request from BER or DER within `limits`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] and the other limits' errors, [`Error::Der`]
    /// for input that is not one OCSPRequest, and [`Error::X509`] for a
    /// name, algorithm, or certificate inside that does not read.
    pub fn from_der_with(bytes: &[u8], limits: &Limits) -> Result<Self, Error> {
        if bytes.len() > limits.max_len {
            return Err(Error::TooLarge);
        }
        let mut request = match Self::parse(bytes, limits) {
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
        request.signed = ber::tbs_request(tbs)?;
        request.bytes = bytes.to_vec();
        Ok(request)
    }

    fn parse(der: &[u8], limits: &Limits) -> Result<Self, Error> {
        let mut top = Reader::new(der);
        let mut fields = top.read_sequence()?;
        top.finish()?;
        let mut tbs = fields.read_sequence()?;
        let version = match tbs.read_optional_explicit(0)? {
            Some(mut inner) => {
                let version: u64 = inner.read()?;
                inner.finish()?;
                Some(version)
            }
            None => None,
        };
        let requestor_name = match tbs.read_optional_explicit(1)? {
            Some(mut inner) => {
                let name = GeneralName::decode(&mut inner)?;
                inner.finish()?;
                Some(name)
            }
            None => None,
        };
        let mut list = tbs.read_sequence()?;
        let mut requests = Vec::new();
        while !list.is_empty() {
            if requests.len() == limits.max_responses {
                return Err(Error::TooManyResponses);
            }
            requests.push(Request::decode(&mut list, limits)?);
        }
        let extensions = match tbs.read_optional_explicit(2)? {
            Some(mut inner) => {
                let list = ext::decode(&mut inner, limits.max_extensions)?;
                inner.finish()?;
                list
            }
            None => Vec::new(),
        };
        tbs.finish()?;
        let signature = match fields.read_optional_explicit(0)? {
            Some(mut inner) => {
                let mut sequence = inner.read_sequence()?;
                inner.finish()?;
                let algorithm = SignatureAlgorithm::decode(&mut sequence)?;
                let value: BitString<'_> = sequence.read()?;
                let certificates = match sequence.read_optional_explicit(0)? {
                    Some(mut certs) => {
                        let list = read_certificates(&mut certs, limits.max_certificates)?;
                        certs.finish()?;
                        list
                    }
                    None => Vec::new(),
                };
                sequence.finish()?;
                Some(RequestSignature {
                    algorithm,
                    value: value.as_bytes().to_vec(),
                    unused_bits: value.unused_bits(),
                    certificates,
                })
            }
            None => None,
        };
        fields.finish()?;
        Ok(Self {
            bytes: Vec::new(),
            signed: Vec::new(),
            version,
            requestor_name,
            requests,
            extensions,
            signature,
        })
    }

    /// The request as read or built.
    pub fn to_der(&self) -> &[u8] {
        &self.bytes
    }

    /// The request, consumed into its bytes.
    pub fn into_der(self) -> Vec<u8> {
        self.bytes
    }

    /// The bytes a signature covers: the TBSRequest's DER as OpenSSL
    /// writes it back from what it read.
    pub fn signed_data(&self) -> &[u8] {
        &self.signed
    }

    /// version, when written out; absent means v1.
    pub fn version(&self) -> Option<u64> {
        self.version
    }

    /// requestorName.
    pub fn requestor_name(&self) -> Option<&GeneralName> {
        self.requestor_name.as_ref()
    }

    /// requestList, in order.
    pub fn requests(&self) -> &[Request] {
        &self.requests
    }

    /// The CertIDs asked about, in order.
    pub fn cert_ids(&self) -> impl Iterator<Item = &CertId> {
        self.requests.iter().map(Request::cert_id)
    }

    /// requestExtensions, in order.
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// The nonce extension's value as read: the extnValue octets, which
    /// OpenSSL compares whole.
    pub fn nonce(&self) -> Option<&[u8]> {
        ext::find(&self.extensions, &oid::NONCE).map(Extension::value)
    }

    /// The nonce extension, as a responder copies it into its response.
    pub fn nonce_extension(&self) -> Option<&Extension> {
        ext::find(&self.extensions, &oid::NONCE)
    }

    /// optionalSignature.
    pub fn signature(&self) -> Option<&RequestSignature> {
        self.signature.as_ref()
    }

    /// Checks a signed request's signature with `key`, over
    /// [`OcspRequest::signed_data`].
    ///
    /// # Errors
    ///
    /// [`Error::SignatureFailure`] for an unsigned request or one whose
    /// signature does not verify, and the errors of the algorithm.
    pub fn verify_signature(&self, key: &PublicKey) -> Result<(), Error> {
        let signature = self.signature.as_ref().ok_or(Error::SignatureFailure)?;
        if signature.unused_bits != 0 {
            return Err(Error::SignatureFailure);
        }
        signature::verify(&signature.algorithm, key, &self.signed, &signature.value)
    }
}

/// Builds a request, as `openssl ocsp -issuer -cert -serial` does, and
/// signs it, as `-signer` does.
///
/// ```
/// use oxi_ssl_ocsp::{OcspRequest, RequestBuilder};
///
/// let request = RequestBuilder::new().nonce(&[7; 16])?.build()?;
/// let read = OcspRequest::from_der(request.to_der())?;
/// assert_eq!(read.nonce(), request.nonce());
/// assert_eq!(read.requests().len(), 0);
/// # Ok::<(), oxi_ssl_ocsp::Error>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct RequestBuilder {
    requests: Vec<Request>,
    extensions: Vec<Extension>,
}

impl RequestBuilder {
    /// An empty request.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks about the certificate `cert_id` names, after those added
    /// before.
    #[must_use]
    pub fn cert_id(mut self, cert_id: CertId) -> Self {
        self.requests.push(Request::new(cert_id));
        self
    }

    /// Adds a single request with its own extensions.
    #[must_use]
    pub fn request(mut self, request: Request) -> Self {
        self.requests.push(request);
        self
    }

    /// Adds the nonce extension with `value`, as `-nonce` adds 16 random
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidValue`] for an empty nonce.
    pub fn nonce(mut self, value: &[u8]) -> Result<Self, Error> {
        self.extensions.push(ext::nonce_extension(value)?);
        Ok(self)
    }

    /// Adds a nonce of 16 bytes from `rng`, as `openssl ocsp` does.
    ///
    /// # Errors
    ///
    /// [`Error::Signing`] when `rng` fails.
    pub fn random_nonce(self, rng: &mut dyn Rng) -> Result<Self, Error> {
        let mut value = [0; 16];
        rng.fill_bytes(&mut value).map_err(|_| Error::Signing)?;
        self.nonce(&value)
    }

    /// Adds a request extension.
    #[must_use]
    pub fn extension(mut self, extension: Extension) -> Self {
        self.extensions.push(extension);
        self
    }

    /// The TBSRequest's DER, with `requestor` as requestorName.
    fn tbs_der(&self, requestor: Option<&GeneralName>) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            if let Some(name) = requestor {
                w.explicit(1, |w| name.encode(w));
            }
            w.sequence(|w| self.requests.iter().for_each(|request| request.encode(w)));
            ext::encode(w, 2, &self.extensions);
        });
        writer.into_vec()
    }

    /// The unsigned request.
    ///
    /// # Errors
    ///
    /// None in practice: the request it writes reads back.
    pub fn build(&self) -> Result<OcspRequest, Error> {
        let mut writer = Writer::new();
        writer.sequence(|w| write_raw(w, &self.tbs_der(None)));
        OcspRequest::from_der_with(&writer.into_vec(), &Limits::unbounded())
    }

    /// The request signed by `signer` with `key` under `algorithm`, with
    /// the signer's subject as requestorName and `certificates` (the
    /// signer's own and `-sign_other`'s, or none for `-no_certs`) in the
    /// signature, with fresh randomness from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::KeyMismatch`] when `key` is not the signer's, and the
    /// signing errors of [`BasicResponseBuilder::sign`](crate::BasicResponseBuilder::sign).
    pub fn sign(
        &self,
        signer: &Certificate,
        key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
        certificates: &[Certificate],
        rng: &mut dyn Rng,
    ) -> Result<OcspRequest, Error> {
        self.sign_with(signer, key, algorithm, certificates, Randomness::Drawn(rng))
    }

    /// [`RequestBuilder::sign`] with the deterministic signature variants.
    ///
    /// # Errors
    ///
    /// The errors of [`RequestBuilder::sign`], and [`Error::UnsupportedKey`]
    /// for RSA.
    pub fn sign_deterministic(
        &self,
        signer: &Certificate,
        key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
        certificates: &[Certificate],
    ) -> Result<OcspRequest, Error> {
        self.sign_with(
            signer,
            key,
            algorithm,
            certificates,
            Randomness::Deterministic,
        )
    }

    fn sign_with(
        &self,
        signer: &Certificate,
        key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
        certificates: &[Certificate],
        randomness: Randomness<'_>,
    ) -> Result<OcspRequest, Error> {
        if signer.public_key()? != key.public_key() {
            return Err(Error::KeyMismatch);
        }
        let requestor = GeneralName::DirectoryName(signer.subject().clone());
        let tbs = self.tbs_der(Some(&requestor));
        let value = signature::sign(algorithm, key, &tbs, randomness)?;
        let bits = BitString::new(0, &value)?;
        let mut writer = Writer::new();
        writer.sequence(|w| {
            write_raw(w, &tbs);
            w.explicit(0, |w| {
                w.sequence(|w| {
                    algorithm.encode(w);
                    w.write(&bits);
                    if !certificates.is_empty() {
                        w.explicit(0, |w| {
                            w.sequence(|w| {
                                for certificate in certificates {
                                    write_raw(w, certificate.to_der());
                                }
                            });
                        });
                    }
                });
            });
        });
        OcspRequest::from_der_with(&writer.into_vec(), &Limits::unbounded())
    }
}
