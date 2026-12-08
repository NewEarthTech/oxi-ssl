//! Building and signing responses, and answering a request from a status
//! source the way `openssl ocsp -index` does.

use alloc::vec::Vec;

use oxi_ssl_asn1::{DateTime, GeneralizedTime, Writer};
use oxi_ssl_hash::Algorithm as Digest;
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_rand::Rng;
use oxi_ssl_x509::{
    Certificate, Extension, SerialNumber, SignatureAlgorithm, date_time_from_unix,
    unix_from_date_time,
};

use crate::response::{encode_responder_id, encode_single};
use crate::signature;
use crate::{
    BasicResponse, CertId, CertStatus, Error, OcspRequest, OcspResponse, ResponderId,
    ResponseStatus, SingleResponse, default_signature_algorithm, ext,
};
use oxi_ssl_x509::Randomness;

/// Builds a BasicOCSPResponse and signs it.
///
/// Fields are written in RFC 6960's order and as `openssl ocsp` writes
/// them: version left out (v1), the SingleResponses in the order added,
/// the response extensions after them, and the certificates after the
/// signature. Nothing here reads a clock: producedAt, thisUpdate, and
/// nextUpdate are the caller's.
#[derive(Clone, Debug)]
pub struct BasicResponseBuilder {
    responder_id: ResponderId,
    produced_at: DateTime,
    responses: Vec<SingleResponse>,
    extensions: Vec<Extension>,
    certificates: Vec<Certificate>,
}

impl BasicResponseBuilder {
    /// A response from `responder_id`, produced at `produced_at`, that
    /// answers for nothing yet.
    pub fn new(responder_id: ResponderId, produced_at: DateTime) -> Self {
        Self {
            responder_id,
            produced_at,
            responses: Vec::new(),
            extensions: Vec::new(),
            certificates: Vec::new(),
        }
    }

    /// Answers for one more certificate.
    #[must_use]
    pub fn response(mut self, single: SingleResponse) -> Self {
        self.responses.push(single);
        self
    }

    /// Adds a response extension, such as the request's nonce.
    #[must_use]
    pub fn extension(mut self, extension: Extension) -> Self {
        self.extensions.push(extension);
        self
    }

    /// Carries one more certificate, after those added before: the
    /// responder's own first, as `openssl ocsp` writes it, then
    /// `-rother`'s.
    #[must_use]
    pub fn certificate(mut self, certificate: Certificate) -> Self {
        self.certificates.push(certificate);
        self
    }

    /// The ResponseData's DER.
    pub fn tbs_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            encode_responder_id(&self.responder_id, w);
            w.write(&GeneralizedTime::new(self.produced_at));
            w.sequence(|w| {
                self.responses
                    .iter()
                    .for_each(|single| encode_single(single, w))
            });
            ext::encode(w, 1, &self.extensions);
        });
        writer.into_vec()
    }

    /// Signs with `key` under `algorithm` and fresh randomness from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::KeyMismatch`] for a key that does not fit `algorithm`,
    /// [`Error::UnsupportedAlgorithm`], and [`Error::Signing`] when the
    /// algorithm or `rng` fails.
    pub fn sign(
        &self,
        key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
        rng: &mut dyn Rng,
    ) -> Result<BasicResponse, Error> {
        self.sign_with(key, algorithm, Randomness::Drawn(rng))
    }

    /// Signs with the deterministic variants: RFC 6979 ECDSA, and ML-DSA
    /// and SLH-DSA without fresh randomness, as `-rsigopt nonce-type:1`
    /// and `-rsigopt deterministic:1` sign. Ed25519 and Ed448 are
    /// deterministic anyway.
    ///
    /// # Errors
    ///
    /// The errors of [`BasicResponseBuilder::sign`], and
    /// [`Error::UnsupportedKey`] for RSA, whose signing is blinded.
    pub fn sign_deterministic(
        &self,
        key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
    ) -> Result<BasicResponse, Error> {
        self.sign_with(key, algorithm, Randomness::Deterministic)
    }

    fn sign_with(
        &self,
        key: &PrivateKey,
        algorithm: &SignatureAlgorithm,
        randomness: Randomness<'_>,
    ) -> Result<BasicResponse, Error> {
        let tbs = self.tbs_der();
        let value = signature::sign(algorithm, key, &tbs, randomness)?;
        BasicResponse::assemble(&tbs, algorithm, &value, &self.certificates)
    }
}

/// Where a responder looks a certificate up: the part of `openssl ocsp
/// -index` that reads the index file.
pub trait StatusSource {
    /// What `ca` says of the certificate it issued with serial number
    /// `serial`: a status and its
    /// singleExtensions, or `None` to leave the certificate out of the
    /// response, as `-index` leaves out an entry marked expired.
    fn status(
        &self,
        ca: &Certificate,
        serial: &SerialNumber,
    ) -> Option<(CertStatus, Vec<Extension>)>;
}

/// Answers requests as `openssl ocsp -index -CA -rsigner -rkey` does.
///
/// For each CertID it finds the CA among `cas` whose name and key hash to
/// the CertID's hashes and asks the [`StatusSource`]; a CertID no CA
/// matches is `unknown`. The response copies the request's nonce, names
/// the responder by subject (or by key hash), carries the responder's
/// certificate, and uses one time for producedAt and every thisUpdate.
///
/// As both oracles answer, a request that asks about no certificate gets
/// `malformedRequest`, and one with a CertID under a hash algorithm
/// oxi-ssl cannot compute gets no response at all
/// ([`Error::UnsupportedDigest`]), where the oracles answer
/// `internalError`.
#[derive(Clone, Debug)]
pub struct Responder<'a> {
    cas: &'a [Certificate],
    signer: &'a Certificate,
    key: &'a PrivateKey,
    algorithm: SignatureAlgorithm,
    by_key: bool,
    certificates: Vec<Certificate>,
    cert_id_digest: Option<Digest>,
    next_update: Option<u64>,
    bad_signature: bool,
}

impl<'a> Responder<'a> {
    /// A responder for `cas` that signs as `signer` with `key`, under the
    /// algorithm 4.1.1 picks for the key ([`default_signature_algorithm`]).
    ///
    /// # Errors
    ///
    /// [`Error::KeyMismatch`] when `key` is not the signer's, and the
    /// errors of [`default_signature_algorithm`].
    pub fn new(
        cas: &'a [Certificate],
        signer: &'a Certificate,
        key: &'a PrivateKey,
    ) -> Result<Self, Error> {
        if signer.public_key()? != key.public_key() {
            return Err(Error::KeyMismatch);
        }
        Ok(Self {
            cas,
            signer,
            key,
            algorithm: default_signature_algorithm(key, None)?,
            by_key: false,
            certificates: alloc::vec![signer.clone()],
            cert_id_digest: None,
            next_update: None,
            bad_signature: false,
        })
    }

    /// Signs under `algorithm` (`-rmd`, `-rsigopt`).
    #[must_use]
    pub fn algorithm(mut self, algorithm: SignatureAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Names the responder by key hash (`-resp_key_id`).
    #[must_use]
    pub fn by_key(mut self) -> Self {
        self.by_key = true;
        self
    }

    /// Carries `certificates` in place of the responder's own: empty for
    /// `-resp_no_certs`, the responder's and `-rother`'s otherwise.
    #[must_use]
    pub fn certificates(mut self, certificates: Vec<Certificate>) -> Self {
        self.certificates = certificates;
        self
    }

    /// Answers with CertIDs hashed under `digest` (`-rcid`) rather than
    /// the request's.
    #[must_use]
    pub fn cert_id_digest(mut self, digest: Digest) -> Self {
        self.cert_id_digest = Some(digest);
        self
    }

    /// Sets nextUpdate `seconds` after the time of the response (`-nmin`,
    /// `-ndays`).
    #[must_use]
    pub fn next_update_after(mut self, seconds: u64) -> Self {
        self.next_update = Some(seconds);
        self
    }

    /// Flips the lowest bit of the signature's last octet after signing,
    /// as `-badsig` does, so the response no longer verifies: for testing
    /// a client.
    #[must_use]
    pub fn bad_signature(mut self) -> Self {
        self.bad_signature = true;
        self
    }

    /// The response to `request` at time `now`, signed with fresh
    /// randomness from `rng`: `malformedRequest` for a request that asks
    /// about no certificate.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedDigest`] for a CertID whose hash algorithm
    /// oxi-ssl cannot compute, and the errors of
    /// [`BasicResponseBuilder::sign`].
    pub fn respond(
        &self,
        request: &OcspRequest,
        source: &dyn StatusSource,
        now: DateTime,
        rng: &mut dyn Rng,
    ) -> Result<OcspResponse, Error> {
        self.answer(request, source, now, Randomness::Drawn(rng))
    }

    /// [`Responder::respond`] signed with the deterministic variants.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedDigest`] as for [`Responder::respond`], and the
    /// errors of [`BasicResponseBuilder::sign_deterministic`].
    pub fn respond_deterministic(
        &self,
        request: &OcspRequest,
        source: &dyn StatusSource,
        now: DateTime,
    ) -> Result<OcspResponse, Error> {
        self.answer(request, source, now, Randomness::Deterministic)
    }

    /// The response to `request`, signed with `randomness`.
    fn answer(
        &self,
        request: &OcspRequest,
        source: &dyn StatusSource,
        now: DateTime,
        randomness: Randomness<'_>,
    ) -> Result<OcspResponse, Error> {
        if request.requests().is_empty() {
            return OcspResponse::error(ResponseStatus::MalformedRequest);
        }
        let builder = self.builder(request, source, now)?;
        let basic = builder.sign_with(self.key, &self.algorithm, randomness)?;
        Ok(OcspResponse::successful(self.finish(basic)?))
    }

    /// The signed response, its signature corrupted for `-badsig`.
    fn finish(&self, basic: BasicResponse) -> Result<BasicResponse, Error> {
        if !self.bad_signature {
            return Ok(basic);
        }
        let mut value = basic.signature().to_vec();
        if let Some(last) = value.last_mut() {
            *last ^= 1;
        }
        BasicResponse::assemble(
            basic.signed_data(),
            basic.signature_algorithm(),
            &value,
            basic.certificates(),
        )
    }

    fn builder(
        &self,
        request: &OcspRequest,
        source: &dyn StatusSource,
        now: DateTime,
    ) -> Result<BasicResponseBuilder, Error> {
        let next_update = self
            .next_update
            .map(|seconds| later(now, seconds))
            .transpose()?;
        let mut builder =
            BasicResponseBuilder::new(ResponderId::of(self.signer, self.by_key)?, now);
        for id in request.cert_ids() {
            let (cert_id, answer) = match issuer_of(self.cas, id)? {
                Some(ca) => {
                    let Some(answer) = source.status(ca, id.serial_number()) else {
                        continue;
                    };
                    let cert_id = match self.cert_id_digest {
                        Some(digest) => id.rehash(digest, ca)?,
                        None => id.clone(),
                    };
                    (cert_id, answer)
                }
                None => (id.clone(), (CertStatus::Unknown, Vec::new())),
            };
            let (status, extensions) = answer;
            let mut single = SingleResponse::new(cert_id, status, now);
            if let Some(next_update) = next_update {
                single = single.with_next_update(next_update);
            }
            for extension in extensions {
                single = single.with_extension(extension);
            }
            builder = builder.response(single);
        }
        if let Some(nonce) = request.nonce_extension() {
            builder = builder.extension(nonce.clone());
        }
        for certificate in &self.certificates {
            builder = builder.certificate(certificate.clone());
        }
        Ok(builder)
    }
}

/// The CA among `cas` that issued the certificate `id` names, if one did.
///
/// # Errors
///
/// The errors of [`CertId::is_issued_by`], whether or not there is a CA to
/// hash: a hash algorithm oxi-ssl cannot compute among them.
fn issuer_of<'c>(cas: &'c [Certificate], id: &CertId) -> Result<Option<&'c Certificate>, Error> {
    id.digest().ok_or(Error::UnsupportedDigest)?;
    for ca in cas {
        if id.is_issued_by(ca)? {
            return Ok(Some(ca));
        }
    }
    Ok(None)
}

/// `time` plus `seconds`.
fn later(time: DateTime, seconds: u64) -> Result<DateTime, Error> {
    let seconds = i64::try_from(seconds).map_err(|_| Error::InvalidValue)?;
    let later = unix_from_date_time(time)
        .checked_add(seconds)
        .ok_or(Error::InvalidValue)?;
    Ok(date_time_from_unix(later)?)
}
