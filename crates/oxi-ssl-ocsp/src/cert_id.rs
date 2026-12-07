//! CertID (RFC 6960 section 4.1.1): which certificate a request asks
//! about and a SingleResponse answers for.

use alloc::vec::Vec;

use oxi_ssl_asn1::{
    BitString, Element, Integer, Null, ObjectIdentifier, OctetString, Reader, Tag, Writer,
};
use oxi_ssl_hash::{Algorithm as Digest, Hasher};
use oxi_ssl_x509::{Certificate, SerialNumber};

use crate::{Error, oid};

/// A certificate's identifier: the hash algorithm, the hashes of its
/// issuer's name and public key, and its serial number.
///
/// `openssl ocsp` writes SHA-1 identifiers unless told otherwise, with
/// NULL parameters, as [`CertId::new`] does for every digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertId {
    hash_algorithm: ObjectIdentifier,
    hash_parameters: Option<Vec<u8>>,
    issuer_name_hash: Vec<u8>,
    issuer_key_hash: Vec<u8>,
    serial_number: SerialNumber,
}

/// The hash of `data` under a CertID digest.
fn hash(digest: Digest, data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut hasher = Hasher::new(digest);
    hasher.update(data);
    let mut out = alloc::vec![0; digest.output_len()];
    hasher
        .finalize_into(&mut out)
        .map_err(|_| Error::UnsupportedDigest)?;
    Ok(out)
}

/// The subjectPublicKey BIT STRING's value in a certificate: what
/// issuerKeyHash and a responder ID by key hash hash.
pub(crate) fn public_key_bits(certificate: &Certificate) -> Result<Vec<u8>, Error> {
    let mut outer = Reader::new(certificate.subject_public_key_info());
    let mut spki = outer.read_sequence()?;
    spki.read_element()?;
    let bits: BitString<'_> = spki.read()?;
    Ok(bits.as_bytes().to_vec())
}

/// The SHA-1 hash of a certificate's public key, which a responder ID by
/// key names (RFC 6960 section 4.2.1).
pub fn key_hash(certificate: &Certificate) -> Result<Vec<u8>, Error> {
    hash(Digest::Sha1, &public_key_bits(certificate)?)
}

impl CertId {
    /// The identifier of the certificate with `serial` that `issuer`
    /// issued, hashed with `digest`: `-issuer` with `-serial`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedDigest`] for a digest OCSP has no identifier
    /// for, such as SHAKE256, and [`Error::Der`] when the issuer's key
    /// does not read.
    pub fn new(digest: Digest, issuer: &Certificate, serial: &SerialNumber) -> Result<Self, Error> {
        Self::with_serial(digest, issuer, serial.clone())
    }

    fn with_serial(
        digest: Digest,
        issuer: &Certificate,
        serial: SerialNumber,
    ) -> Result<Self, Error> {
        let oid = oid::digest_oid(digest).ok_or(Error::UnsupportedDigest)?;
        let mut writer = Writer::new();
        writer.write(&Null);
        Ok(Self {
            hash_algorithm: oid,
            hash_parameters: Some(writer.into_vec()),
            issuer_name_hash: hash(digest, &issuer.subject().to_der())?,
            issuer_key_hash: hash(digest, &public_key_bits(issuer)?)?,
            serial_number: serial,
        })
    }

    /// The identifier of `certificate`, which `issuer` issued: `-issuer`
    /// with `-cert`.
    ///
    /// # Errors
    ///
    /// The errors of [`CertId::new`].
    pub fn for_certificate(
        digest: Digest,
        certificate: &Certificate,
        issuer: &Certificate,
    ) -> Result<Self, Error> {
        Self::new(digest, issuer, certificate.serial_number())
    }

    /// The hash algorithm's object identifier.
    pub fn hash_algorithm(&self) -> &ObjectIdentifier {
        &self.hash_algorithm
    }

    /// The hash algorithm's parameters element, as read.
    pub fn hash_parameters(&self) -> Option<&[u8]> {
        self.hash_parameters.as_deref()
    }

    /// The digest the hash algorithm names, or `None` for one oxi-ssl does
    /// not compute.
    pub fn digest(&self) -> Option<Digest> {
        oid::digest_of(&self.hash_algorithm)
    }

    /// issuerNameHash.
    pub fn issuer_name_hash(&self) -> &[u8] {
        &self.issuer_name_hash
    }

    /// issuerKeyHash.
    pub fn issuer_key_hash(&self) -> &[u8] {
        &self.issuer_key_hash
    }

    /// The serial number, as read: zero, negative, and long ones
    /// included.
    pub fn serial_number(&self) -> &SerialNumber {
        &self.serial_number
    }

    /// Whether `other` names the same certificate, as OpenSSL 4.1.1 finds
    /// a status: the same hash algorithm, whatever its parameters, the
    /// same two hashes, and the same serial number.
    pub fn matches(&self, other: &Self) -> bool {
        self.same_issuer(other) && self.serial_number == other.serial_number
    }

    /// Whether `other` names a certificate of the same issuer under the
    /// same hash algorithm.
    pub fn same_issuer(&self, other: &Self) -> bool {
        self.hash_algorithm == other.hash_algorithm
            && self.issuer_name_hash == other.issuer_name_hash
            && self.issuer_key_hash == other.issuer_key_hash
    }

    /// Whether `issuer`'s name and key hash to this identifier's hashes,
    /// under its own hash algorithm.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedDigest`] when oxi-ssl cannot compute the hash
    /// algorithm, and [`Error::Der`] when the issuer's key does not read.
    pub fn is_issued_by(&self, issuer: &Certificate) -> Result<bool, Error> {
        let digest = self.digest().ok_or(Error::UnsupportedDigest)?;
        Ok(
            hash(digest, &issuer.subject().to_der())? == self.issuer_name_hash
                && hash(digest, &public_key_bits(issuer)?)? == self.issuer_key_hash,
        )
    }

    /// This identifier hashed again with `digest`, for `issuer`: `-rcid`.
    pub(crate) fn rehash(&self, digest: Digest, issuer: &Certificate) -> Result<Self, Error> {
        Self::with_serial(digest, issuer, self.serial_number.clone())
    }

    /// Reads one CertID.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let mut algorithm = fields.read_sequence()?;
        let hash_algorithm: ObjectIdentifier = algorithm.read()?;
        let hash_parameters = if algorithm.is_empty() {
            None
        } else {
            Some(encode_element(&algorithm.read_element()?))
        };
        algorithm.finish()?;
        let issuer_name_hash: OctetString<'_> = fields.read()?;
        let issuer_key_hash: OctetString<'_> = fields.read()?;
        let serial: Integer<'_> = fields.read()?;
        fields.finish()?;
        Ok(Self {
            hash_algorithm,
            hash_parameters,
            issuer_name_hash: issuer_name_hash.as_bytes().to_vec(),
            issuer_key_hash: issuer_key_hash.as_bytes().to_vec(),
            serial_number: SerialNumber::from_integer(serial),
        })
    }

    /// Writes the CertID.
    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            w.sequence(|w| {
                w.write(&self.hash_algorithm);
                if let Some(parameters) = &self.hash_parameters {
                    write_raw(w, parameters);
                }
            });
            w.write(&OctetString::new(&self.issuer_name_hash));
            w.write(&OctetString::new(&self.issuer_key_hash));
            w.element(Tag::INTEGER, self.serial_number.as_bytes());
        });
    }
}

/// The DER of an element read whole.
pub(crate) fn encode_element(element: &Element<'_>) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.element(element.tag(), element.contents());
    writer.into_vec()
}

/// Writes `der`, one DER element, as it is.
pub(crate) fn write_raw(writer: &mut Writer, der: &[u8]) {
    let mut reader = Reader::new(der);
    if let Ok(element) = reader.read_element() {
        writer.element(element.tag(), element.contents());
    }
}
