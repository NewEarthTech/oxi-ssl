//! Elliptic-curve keys in key files: the named-curve parameters and the
//! point in a SubjectPublicKeyInfo (RFC 5480), and ECPrivateKey (RFC 5915,
//! SEC 1 v2 appendix C.4) inside a PrivateKeyInfo or on its own.

use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, OctetString, Reader, Tag, Writer};
use oxi_ssl_pkey::ec::{self, Curve};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{AlgorithmIdentifier, Error};

/// How a key file writes an elliptic-curve point (SEC 1 v2, section 2.3.3,
/// and X9.62). OpenSSL keeps the form a key was read in and writes the key
/// back in it; a generated key uses the uncompressed form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PointFormat {
    /// `04 || X || Y`.
    #[default]
    Uncompressed,
    /// `02 || X` or `03 || X`, the prefix giving the parity of Y.
    Compressed,
    /// `06 || X || Y` or `07 || X || Y`, X9.62's hybrid form, whose prefix
    /// gives the parity of Y as well.
    Hybrid,
}

const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

/// The curve that the parameters of an id-ecPublicKey algorithm identifier
/// name.
pub(crate) fn named_curve(algorithm: &AlgorithmIdentifier<'_>) -> Result<Curve, Error> {
    let der = algorithm.parameters().ok_or(Error::InvalidParameters)?;
    curve_from_parameters(Reader::new(der).read_element()?)
}

fn curve_from_parameters(parameters: oxi_ssl_asn1::Element<'_>) -> Result<Curve, Error> {
    match parameters.tag() {
        Tag::OBJECT_IDENTIFIER => CURVES
            .into_iter()
            .find(|curve| curve.oid() == parameters.contents())
            .ok_or(Error::UnsupportedCurve),
        Tag::SEQUENCE => Err(Error::ExplicitParameters),
        _ => Err(Error::InvalidParameters),
    }
}

/// Writes the named-curve parameters.
pub(crate) fn write_parameters(writer: &mut Writer, curve: Curve) {
    writer.element(Tag::OBJECT_IDENTIFIER, curve.oid());
}

/// The PEM label of EC parameters.
const EC_PARAMETERS_LABEL: &str = "EC PARAMETERS";

/// EC domain parameters on their own, as `openssl ecparam` and `pkeyparam`
/// read and write them: SEC 1's ECParameters, of which RFC 5480 allows
/// only the named curve.
///
/// ```text
/// ECParameters ::= CHOICE {
///   namedCurve      OBJECT IDENTIFIER,
///   implicitCurve   NULL,
///   specifiedCurve  SpecifiedECDomain }
/// ```
///
/// ```
/// use oxi_ssl_pkcs::EcParameters;
/// use oxi_ssl_pkey::ec::Curve;
///
/// let params = EcParameters::from_pem(
///     b"-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n",
/// )?;
/// assert_eq!(params.curve(), Curve::P256);
/// assert_eq!(EcParameters::new(Curve::P256).to_der(), [6, 8, 42, 134, 72, 206, 61, 3, 1, 7]);
/// # Ok::<(), oxi_ssl_pkcs::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EcParameters {
    curve: Curve,
}

impl EcParameters {
    /// The parameters that name `curve`.
    pub fn new(curve: Curve) -> Self {
        Self { curve }
    }

    /// The curve they name.
    pub fn curve(&self) -> Curve {
        self.curve
    }

    /// Reads DER that holds ECParameters and nothing after them.
    ///
    /// # Errors
    ///
    /// [`Error::Der`] when `der` is not one element,
    /// [`Error::ExplicitParameters`] for a specified curve, which RFC 5480
    /// forbids, [`Error::UnsupportedCurve`] for a curve oxi-ssl does not
    /// implement, and [`Error::InvalidParameters`] for anything else, the
    /// implicit curve among them.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(der);
        let curve = curve_from_parameters(reader.read_element()?)?;
        reader.finish()?;
        Ok(Self { curve })
    }

    /// Reads the first `EC PARAMETERS` block of PEM text that decodes.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has no such block,
    /// [`Error::Pem`] when none decodes, and the errors of
    /// [`EcParameters::from_der`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_der(crate::key::pem_block(text, EC_PARAMETERS_LABEL)?.contents())
    }

    /// The DER: the curve's object identifier.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        write_parameters(&mut writer, self.curve);
        writer.into_vec()
    }

    /// [`EcParameters::to_der`] in an `EC PARAMETERS` PEM block, as
    /// OpenSSL writes it.
    pub fn to_pem(&self) -> alloc::string::String {
        let mut pem = oxi_ssl_pem::encode(EC_PARAMETERS_LABEL, &self.to_der());
        core::mem::take(&mut *pem)
    }
}

/// Decodes a point in any of the three forms.
pub(crate) fn decode_point(
    curve: Curve,
    bytes: &[u8],
) -> Result<(ec::PublicKey, PointFormat), Error> {
    let (format, key) = match bytes.first() {
        Some(0x04) => (
            PointFormat::Uncompressed,
            ec::PublicKey::from_sec1(curve, bytes),
        ),
        Some(0x02 | 0x03) => (
            PointFormat::Compressed,
            ec::PublicKey::from_sec1(curve, bytes),
        ),
        Some(&prefix @ (0x06 | 0x07)) => {
            let mut uncompressed = bytes.to_vec();
            if let Some(first) = uncompressed.first_mut() {
                *first = 0x04;
            }
            let parity = bytes.last().map(|y| y & 1);
            let key = ec::PublicKey::from_sec1(curve, &uncompressed)
                .ok()
                .filter(|_| parity == Some(prefix & 1));
            (PointFormat::Hybrid, key.ok_or(ec::Error::InvalidPublicKey))
        }
        _ => return Err(Error::InvalidPublicKey),
    };
    key.map(|key| (key, format))
        .map_err(|_| Error::InvalidPublicKey)
}

/// Encodes a point in `format`.
pub(crate) fn encode_point(key: &ec::PublicKey, format: PointFormat) -> Vec<u8> {
    let mut point = key.to_sec1(format == PointFormat::Compressed);
    if format == PointFormat::Hybrid {
        let parity = point.last().map_or(0, |y| y & 1);
        if let Some(first) = point.first_mut() {
            *first = 0x06 | parity;
        }
    }
    point
}

/// The parts of an ECPrivateKey that a key file carries besides the scalar.
pub(crate) struct DecodedPrivateKey {
    pub(crate) key: ec::PrivateKey,
    pub(crate) point_format: PointFormat,
    pub(crate) public_key_included: bool,
}

/// Reads an ECPrivateKey (RFC 5915, SEC 1 v2 appendix C.4):
///
/// ```text
/// ECPrivateKey ::= SEQUENCE {
///   version        INTEGER { ecPrivkeyVer1(1) },
///   privateKey     OCTET STRING,
///   parameters [0] ECParameters {{ NamedCurve }} OPTIONAL,
///   publicKey  [1] BIT STRING OPTIONAL
/// }
/// ```
///
/// Inside a PrivateKeyInfo the algorithm identifier names the curve, given
/// as `curve`, and the parameters, when present, must name the same one. A
/// bare SEC1 key has no other place to name its curve, so with `curve`
/// `None` the parameters must be present. The scalar may be shorter than
/// the order's length, as OpenSSL accepts, or longer by leading zero
/// octets, and a public key, when present, must be the scalar's.
pub(crate) fn decode_private_key(
    curve: Option<Curve>,
    reader: &mut Reader<'_>,
) -> Result<DecodedPrivateKey, Error> {
    let mut fields = reader.read_sequence()?;
    if fields.read::<u64>()? != 1 {
        return Err(Error::UnsupportedVersion);
    }
    let scalar = fields.read::<OctetString>()?.as_bytes();
    let named = match fields.read_optional_explicit(0)? {
        Some(mut parameters) => {
            let named = curve_from_parameters(parameters.read_element()?)?;
            parameters.finish()?;
            Some(named)
        }
        None => None,
    };
    let curve = match (curve, named) {
        (Some(curve), Some(named)) if curve != named => return Err(Error::InvalidParameters),
        (Some(curve), _) | (None, Some(curve)) => curve,
        (None, None) => return Err(Error::InvalidParameters),
    };
    let public = match fields.read_optional_explicit(1)? {
        Some(mut field) => {
            let bits: BitString = field.read()?;
            field.finish()?;
            Some(bits)
        }
        None => None,
    };
    fields.finish()?;

    let key = ec::PrivateKey::from_bytes(curve, &fixed_length(curve, scalar)?)
        .map_err(|_| Error::InvalidPrivateKey)?;
    let Some(bits) = public else {
        return Ok(DecodedPrivateKey {
            key,
            point_format: PointFormat::Uncompressed,
            public_key_included: false,
        });
    };
    if bits.unused_bits() != 0 {
        return Err(Error::InvalidPublicKey);
    }
    let (public_key, point_format) = decode_point(curve, bits.as_bytes())?;
    if public_key != *key.public_key() {
        return Err(Error::KeyMismatch);
    }
    Ok(DecodedPrivateKey {
        key,
        point_format,
        public_key_included: true,
    })
}

/// The scalar at the curve's order length: a shorter one gains leading
/// zeros, a longer one must start with zeros that it loses. The check on the
/// extra octets reads them all, whatever their values.
fn fixed_length(curve: Curve, scalar: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let len = curve.order_len();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    if let Some(padding) = len.checked_sub(scalar.len()) {
        out.resize(padding, 0);
        out.extend_from_slice(scalar);
        return Ok(out);
    }
    let (excess, tail) = scalar.split_at(scalar.len() - len);
    let high = excess.iter().fold(0u8, |acc, octet| acc | octet);
    if !bool::from(high.ct_eq(&0)) {
        return Err(Error::InvalidPrivateKey);
    }
    out.extend_from_slice(tail);
    Ok(out)
}

/// Writes the ECPrivateKey the way OpenSSL 4.1 does: version 1, the scalar at
/// the order's length, the named curve when `with_parameters` (in a bare
/// SEC1 key, not in PKCS#8, whose algorithm identifier names the curve),
/// and the public key in `point_format` unless left out.
pub(crate) fn encode_private_key(
    writer: &mut Writer,
    key: &ec::PrivateKey,
    point_format: PointFormat,
    public_key_included: bool,
    with_parameters: bool,
) {
    writer.sequence(|w| {
        w.write(&1u64);
        w.element(Tag::OCTET_STRING, key.to_bytes().as_bytes());
        if with_parameters {
            w.explicit(0, |w| write_parameters(w, key.curve()));
        }
        if public_key_included {
            let point = encode_point(key.public_key(), point_format);
            w.explicit(1, |w| {
                if let Ok(bits) = BitString::new(0, &point) {
                    w.write(&bits);
                }
            });
        }
    });
}
