//! Diffie-Hellman keys and parameters in key files: PKCS #3's DHParameter
//! for DH keys (`dhKeyAgreement`, `DH PARAMETERS`) and X9.42's
//! DomainParameters for DHX keys (`dhpublicnumber`, `X9.42 DH PARAMETERS`;
//! RFC 3279, section 2.3.3), each written as OpenSSL 4.1 writes it.

use alloc::string::String;
use alloc::vec::Vec;

use oxi_ssl_asn1::{BitString, Integer, Reader, Tag, Writer, ber_to_der};
use oxi_ssl_bignum::Uint;
use oxi_ssl_pkey::dh;

use crate::{DecodeOptions, Error, KeyAlgorithm};

pub(crate) const DH_PARAMETERS_LABEL: &str = "DH PARAMETERS";
pub(crate) const X942_PARAMETERS_LABEL: &str = "X9.42 DH PARAMETERS";

/// The largest privateValueLength read or written: OpenSSL holds it in a
/// 32-bit signed integer and refuses a larger one.
const MAX_PRIVATE_VALUE_LENGTH: u64 = (1 << 31) - 1;

/// The most DER a parameters file's BER may rewrite to.
const MAX_PARAMETERS_DER: usize = 1 << 16;

mod sealed {
    pub trait Sealed {}
    impl Sealed for oxi_ssl_pkey::dh::Params {}
    impl Sealed for oxi_ssl_pkey::dh::PublicKey {}
    impl Sealed for oxi_ssl_pkey::dh::PrivateKey {}
}

/// A Diffie-Hellman value with domain parameters: [`dh::Params`] itself, a
/// public key, or a private key.
pub trait DhValue: sealed::Sealed {
    /// The domain parameters.
    fn dh_params(&self) -> &dh::Params;
}

impl DhValue for dh::Params {
    fn dh_params(&self) -> &dh::Params {
        self
    }
}

impl DhValue for dh::PublicKey {
    fn dh_params(&self) -> &dh::Params {
        self.params()
    }
}

impl DhValue for dh::PrivateKey {
    fn dh_params(&self) -> &dh::Params {
        self.params()
    }
}

/// A DH key or parameters in the PKCS #3 form, which writes `p` and `g`
/// and an optional privateValueLength:
///
/// ```text
/// DHParameter ::= SEQUENCE {
///   prime               INTEGER,  -- p
///   base                INTEGER,  -- g
///   privateValueLength  INTEGER OPTIONAL }
/// ```
///
/// OpenSSL writes privateValueLength for a key made with `priv_len` set,
/// keeps it when it rewrites a file, and leaves out a value of 0. It reads
/// no other meaning into it here: a key made from such parameters takes
/// OpenSSL's default length.
///
/// The form has no `q`, so it holds only parameters that need none written:
/// those without `q`, and the named groups', whose `q` a reader finds from
/// `p` and `g`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pkcs3<T> {
    inner: T,
    private_value_length: Option<u32>,
}

impl<T: DhValue> Pkcs3<T> {
    /// `inner` with no privateValueLength.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] when the parameters carry a `q` that is
    /// no named group's, which this form would drop: a key read back would
    /// lose its subgroup check, and a peer's key of small order would then
    /// pass (Lim and Lee, 1997). Such parameters take [`X942`].
    pub fn new(inner: T) -> Result<Self, Error> {
        if needs_q_written(inner.dh_params()) {
            return Err(Error::InvalidParameters);
        }
        Ok(Self {
            inner,
            private_value_length: None,
        })
    }

    /// The same value written with privateValueLength `bits`, or without
    /// one for 0.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] above 2^31 − 1, which OpenSSL cannot
    /// hold.
    pub fn with_private_value_length(mut self, bits: u32) -> Result<Self, Error> {
        if u64::from(bits) > MAX_PRIVATE_VALUE_LENGTH {
            return Err(Error::InvalidParameters);
        }
        self.private_value_length = (bits != 0).then_some(bits);
        Ok(self)
    }

    /// The key or parameters.
    pub fn get(&self) -> &T {
        &self.inner
    }

    /// The privateValueLength written with the parameters, if any.
    pub fn private_value_length(&self) -> Option<u32> {
        self.private_value_length
    }

    fn encode_parameters(&self, writer: &mut Writer) {
        let params = self.inner.dh_params();
        writer.sequence(|w| {
            w.unsigned_integer(&params.p());
            w.unsigned_integer(&params.g());
            if let Some(bits) = self.private_value_length {
                w.write(&u64::from(bits));
            }
        });
    }
}

/// A DHX key or parameters in the X9.42 form, which writes `q` and keeps
/// what else a file held:
///
/// ```text
/// DomainParameters ::= SEQUENCE {
///   p                INTEGER,  -- odd prime, p = j q + 1
///   g                INTEGER,  -- generator
///   q                INTEGER,  -- factor of p - 1
///   j                INTEGER OPTIONAL,
///   validationParms  ValidationParms OPTIONAL }
/// ValidationParms ::= SEQUENCE {
///   seed         BIT STRING,
///   pgenCounter  INTEGER }
/// ```
///
/// `j` and validationParms are kept as read and written back, as OpenSSL
/// does; a `j` that is not `(p - 1) / q` is refused, which OpenSSL loads
/// and refuses only under `-check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X942<T> {
    inner: T,
    /// The DER of `j` and validationParms as read, empty when absent.
    extras: Vec<u8>,
}

impl<T: DhValue> X942<T> {
    /// `inner`, whose parameters must know `q`: a named group's or ones
    /// read with `q`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] when `q` is not known.
    pub fn new(inner: T) -> Result<Self, Error> {
        if inner.dh_params().q().is_none() {
            return Err(Error::InvalidParameters);
        }
        Ok(Self {
            inner,
            extras: Vec::new(),
        })
    }

    /// `inner` with validationParms: the domain parameter `seed` and the
    /// `counter` at which `p` was found, as OpenSSL writes the parameters
    /// it generates (FIPS 186-4 Appendix A.1.1.2), with no `j`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] when `q` is not known.
    pub fn with_validation(inner: T, seed: &[u8], counter: u32) -> Result<Self, Error> {
        let mut parameters = Self::new(inner)?;
        let mut writer = Writer::new();
        writer.sequence(|w| {
            if let Ok(seed) = BitString::new(0, seed) {
                w.write(&seed);
            }
            w.write(&u64::from(counter));
        });
        parameters.extras = writer.into_vec();
        Ok(parameters)
    }

    /// The key or parameters.
    pub fn get(&self) -> &T {
        &self.inner
    }

    fn encode_parameters(&self, writer: &mut Writer) {
        let params = self.inner.dh_params();
        writer.sequence(|w| {
            w.unsigned_integer(&params.p());
            w.unsigned_integer(&params.g());
            w.unsigned_integer(&params.q().unwrap_or_default());
            let mut extras = Reader::new(&self.extras);
            while let Ok(element) = extras.read_element() {
                w.element(element.tag(), element.contents());
            }
        });
    }
}

impl X942<dh::Params> {
    /// `key`, made on these parameters, in the X9.42 form with their `j`:
    /// a key OpenSSL 4.1.1 generates from a parameters file carries `j`
    /// and drops validationParms.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] when `key` is on other parameters.
    pub fn key(&self, key: dh::PrivateKey) -> Result<X942<dh::PrivateKey>, Error> {
        if key.params() != &self.inner {
            return Err(Error::InvalidParameters);
        }
        let mut j = Writer::new();
        let mut extras = Reader::new(&self.extras);
        while let Ok(element) = extras.read_element() {
            if element.tag() == Tag::INTEGER {
                j.element(Tag::INTEGER, element.contents());
            }
        }
        Ok(X942 {
            inner: key,
            extras: j.into_vec(),
        })
    }
}

/// Domain parameters as a parameters file holds them: PKCS #3's `DH
/// PARAMETERS`, as `openssl genpkey -genparam -algorithm DH` writes them,
/// or X9.42's `X9.42 DH PARAMETERS`, as `-algorithm DHX` does.
///
/// ```
/// use oxi_ssl_pkcs::{DhParameters, Pkcs3};
/// use oxi_ssl_pkey::dh::Group;
///
/// let parameters = DhParameters::Pkcs3(Pkcs3::new(Group::Ffdhe2048.params())?);
/// let pem = parameters.to_pem();
/// assert!(pem.starts_with("-----BEGIN DH PARAMETERS-----\n"));
/// let read = DhParameters::from_pem(pem.as_bytes())?;
/// assert_eq!(read.params().group(), Some(Group::Ffdhe2048));
/// # Ok::<(), oxi_ssl_pkcs::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhParameters {
    /// PKCS #3 parameters, for DH keys.
    Pkcs3(Pkcs3<dh::Params>),
    /// X9.42 parameters, for DHX keys.
    X942(X942<dh::Params>),
}

impl DhParameters {
    /// The parameters.
    pub fn params(&self) -> &dh::Params {
        match self {
            Self::Pkcs3(parameters) => parameters.get(),
            Self::X942(parameters) => parameters.get(),
        }
    }

    /// The algorithm of the keys these parameters are for: DH or DHX.
    pub fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::Pkcs3(_) => KeyAlgorithm::Dh,
            Self::X942(_) => KeyAlgorithm::Dhx,
        }
    }

    /// Reads PKCS #3 DHParameter DER with the default [`DecodeOptions`].
    ///
    /// # Errors
    ///
    /// The errors of [`DhParameters::from_der_with`].
    pub fn from_pkcs3_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_der_with(KeyAlgorithm::Dh, der, &DecodeOptions::default())
    }

    /// Reads X9.42 DomainParameters DER with the default [`DecodeOptions`].
    ///
    /// # Errors
    ///
    /// The errors of [`DhParameters::from_der_with`].
    pub fn from_x942_der(der: &[u8]) -> Result<Self, Error> {
        Self::from_der_with(KeyAlgorithm::Dhx, der, &DecodeOptions::default())
    }

    /// Reads the DER of `algorithm`'s parameters, [`KeyAlgorithm::Dh`]'s
    /// DHParameter or [`KeyAlgorithm::Dhx`]'s DomainParameters. BER is
    /// accepted, as for a key.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for another algorithm, [`Error::Der`]
    /// when `der` is not the structure, [`Error::InvalidParameters`] for a
    /// negative value, a privateValueLength above 2^31 − 1, or a `j` that
    /// is not `(p - 1) / q`, and [`Error::Dh`] for parameters the DH
    /// module refuses, `p` longer than `options.max_dh_modulus_bits`
    /// included, refused before any arithmetic. The structure is read
    /// whole before any value is checked, so the last two errors say that
    /// `der` is the structure and its values are refused.
    pub fn from_der_with(
        algorithm: KeyAlgorithm,
        der: &[u8],
        options: &DecodeOptions,
    ) -> Result<Self, Error> {
        let der = ber_to_der(der, &[], MAX_PARAMETERS_DER)?;
        let mut reader = Reader::new(&der);
        let parameters = decode(algorithm, &mut reader, options)?;
        reader.finish()?;
        Ok(parameters)
    }

    /// Reads the first `DH PARAMETERS` or `X9.42 DH PARAMETERS` block of
    /// PEM text, with the default [`DecodeOptions`].
    ///
    /// # Errors
    ///
    /// The errors of [`DhParameters::from_pem_with`].
    pub fn from_pem(text: &[u8]) -> Result<Self, Error> {
        Self::from_pem_with(text, &DecodeOptions::default())
    }

    /// Reads the first `DH PARAMETERS` block of PEM text that decodes, or
    /// when there is none the first `X9.42 DH PARAMETERS` block.
    ///
    /// # Errors
    ///
    /// [`Error::MissingPemBlock`] when the text has neither, [`Error::Pem`]
    /// when no block of the label read decodes, and the errors of
    /// [`DhParameters::from_der_with`].
    pub fn from_pem_with(text: &[u8], options: &DecodeOptions) -> Result<Self, Error> {
        let (algorithm, block) = match crate::key::pem_block(text, DH_PARAMETERS_LABEL) {
            Ok(block) => (KeyAlgorithm::Dh, block),
            Err(Error::MissingPemBlock) => (
                KeyAlgorithm::Dhx,
                crate::key::pem_block(text, X942_PARAMETERS_LABEL)?,
            ),
            Err(err) => return Err(err),
        };
        Self::from_der_with(algorithm, block.contents(), options)
    }

    /// Writes the parameters' DER.
    pub fn encode(&self, writer: &mut Writer) {
        match self {
            Self::Pkcs3(parameters) => parameters.encode_parameters(writer),
            Self::X942(parameters) => parameters.encode_parameters(writer),
        }
    }

    /// The parameters' DER.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }

    /// The DER in a `DH PARAMETERS` or `X9.42 DH PARAMETERS` PEM block.
    pub fn to_pem(&self) -> String {
        let label = match self {
            Self::Pkcs3(_) => DH_PARAMETERS_LABEL,
            Self::X942(_) => X942_PARAMETERS_LABEL,
        };
        let mut pem = oxi_ssl_pem::encode(label, &self.to_der());
        core::mem::take(&mut *pem)
    }
}

/// The magnitude of a non-negative INTEGER, or [`Error::InvalidParameters`].
fn magnitude<'a>(integer: Integer<'a>) -> Result<&'a [u8], Error> {
    if integer.is_negative() {
        return Err(Error::InvalidParameters);
    }
    let bytes = integer.as_bytes();
    Ok(bytes.strip_prefix(&[0]).unwrap_or(bytes))
}

/// Refuses a `p` longer than `options` allow, before any arithmetic.
fn bounded<'a>(p: &'a [u8], options: &DecodeOptions) -> Result<&'a [u8], Error> {
    let bits = p
        .first()
        .map_or(0, |&top| 8 * p.len() - top.leading_zeros() as usize);
    if bits > options.max_dh_modulus_bits.min(dh::MAX_MODULUS_BITS) {
        return Err(Error::Dh(dh::Error::ModulusTooLarge));
    }
    Ok(p)
}

/// Reads `algorithm`'s parameters element: the whole structure first, so
/// that [`Error::Der`] alone says the element is not the structure, then
/// its values, which fail with [`Error::InvalidParameters`] or
/// [`Error::Dh`].
pub(crate) fn decode(
    algorithm: KeyAlgorithm,
    reader: &mut Reader<'_>,
    options: &DecodeOptions,
) -> Result<DhParameters, Error> {
    let mut fields = reader.read_sequence()?;
    let p = fields.read::<Integer>()?;
    let g = fields.read::<Integer>()?;
    match algorithm {
        KeyAlgorithm::Dh => {
            let length = fields.read_optional::<Integer>()?;
            fields.finish()?;
            let p = bounded(magnitude(p)?, options)?;
            let g = magnitude(g)?;
            let length = length.map(private_value_length).transpose()?;
            let params = dh::Params::new(p, g, None).map_err(Error::Dh)?;
            Pkcs3::new(params)?
                .with_private_value_length(length.unwrap_or(0))
                .map(DhParameters::Pkcs3)
        }
        KeyAlgorithm::Dhx => {
            let q = fields.read::<Integer>()?;
            // j and validationParms are written back as read; the input is
            // DER, so writing each element again gives the same bytes.
            let mut extras = Writer::new();
            let j = match fields.peek_tag()? {
                Some(Tag::INTEGER) => {
                    let element = fields.read_element()?;
                    extras.element(Tag::INTEGER, element.contents());
                    Some(Integer::new(element.contents())?)
                }
                _ => None,
            };
            let counter = if fields.peek_tag()? == Some(Tag::SEQUENCE) {
                let element = fields.read_element()?;
                let mut validation = fields.encapsulated(element.contents())?;
                validation.read::<BitString>()?;
                let counter = validation.read::<Integer>()?;
                validation.finish()?;
                extras.element(Tag::SEQUENCE, element.contents());
                Some(counter)
            } else {
                None
            };
            let extras = extras.into_vec();
            fields.finish()?;
            let (p, g, q) = (
                bounded(magnitude(p)?, options)?,
                magnitude(g)?,
                magnitude(q)?,
            );
            let j = j.map(magnitude).transpose()?;
            counter.map(magnitude).transpose()?;
            let params = dh::Params::new(p, g, Some(q)).map_err(Error::Dh)?;
            if let Some(j) = j
                && !j_fits(p, q, j)
            {
                return Err(Error::InvalidParameters);
            }
            let mut parameters = X942::new(params)?;
            parameters.extras = extras;
            Ok(DhParameters::X942(parameters))
        }
        _ => Err(Error::UnknownAlgorithm),
    }
}

/// Whether `j q = p - 1`.
fn j_fits(p: &[u8], q: &[u8], j: &[u8]) -> bool {
    let mut p_minus_1 = Uint::from_be_bytes(p);
    p_minus_1.sub_assign(&Uint::one(1));
    let product = Uint::from_be_bytes(j).mul(&Uint::from_be_bytes(q));
    let width = product.nlimbs().max(p_minus_1.nlimbs());
    match (product.resize(width), p_minus_1.resize(width)) {
        (Ok(product), Ok(p_minus_1)) => product == p_minus_1,
        _ => false,
    }
}

/// A privateValueLength of at most four octets; [`Pkcs3::with_private_value_length`]
/// refuses one above 2^31 − 1.
fn private_value_length(length: Integer<'_>) -> Result<u32, Error> {
    let bytes = magnitude(length)?;
    if bytes.len() > 4 {
        return Err(Error::InvalidParameters);
    }
    Ok(bytes
        .iter()
        .fold(0u32, |acc, &byte| (acc << 8) | u32::from(byte)))
}

/// Whether `params` carry a `q` that is no named group's, which only the
/// X9.42 form writes.
fn needs_q_written(params: &dh::Params) -> bool {
    params.group().is_none() && params.q().is_some()
}

/// A DH or DHX key as a key file holds it.
pub(crate) enum DhForm<T> {
    Pkcs3(Pkcs3<T>),
    X942(X942<T>),
}

impl<T: DhValue> DhForm<T> {
    /// `value` in the form that writes all of its parameters: X9.42 when
    /// they carry a `q` that is no named group's, PKCS #3 otherwise.
    pub(crate) fn of(value: T) -> Self {
        if needs_q_written(value.dh_params()) {
            Self::X942(X942 {
                inner: value,
                extras: Vec::new(),
            })
        } else {
            Self::Pkcs3(Pkcs3 {
                inner: value,
                private_value_length: None,
            })
        }
    }
}

/// Reads the private value, `INTEGER` inside the privateKey OCTET STRING,
/// on `parameters`.
pub(crate) fn decode_private_key(
    parameters: DhParameters,
    private_key: &[u8],
    depth: &Reader<'_>,
) -> Result<DhForm<dh::PrivateKey>, Error> {
    let mut reader = depth.encapsulated(private_key)?;
    let x = reader.read::<Integer>()?;
    reader.finish()?;
    if x.is_negative() {
        return Err(Error::InvalidPrivateKey);
    }
    let bytes = x.as_bytes();
    let bytes = bytes.strip_prefix(&[0]).unwrap_or(bytes);
    let key = |params: &dh::Params| {
        dh::PrivateKey::from_bytes(params, bytes).map_err(|_| Error::InvalidPrivateKey)
    };
    Ok(match parameters {
        DhParameters::Pkcs3(parameters) => DhForm::Pkcs3(Pkcs3 {
            inner: key(parameters.get())?,
            private_value_length: parameters.private_value_length,
        }),
        DhParameters::X942(parameters) => DhForm::X942(X942 {
            inner: key(parameters.get())?,
            extras: parameters.extras,
        }),
    })
}

/// Reads the public value, `INTEGER` inside the subjectPublicKey BIT
/// STRING, on `parameters`.
pub(crate) fn decode_public_key(
    parameters: DhParameters,
    bytes: &[u8],
    depth: &Reader<'_>,
) -> Result<DhForm<dh::PublicKey>, Error> {
    let mut reader = depth.encapsulated(bytes)?;
    let y = reader.read::<Integer>()?;
    reader.finish()?;
    if y.is_negative() {
        return Err(Error::Dh(dh::Error::InvalidPublicKey(
            dh::PublicKeyProblem::TooSmall,
        )));
    }
    let key = |params: &dh::Params| dh::PublicKey::new(params, y.as_bytes()).map_err(Error::Dh);
    Ok(match parameters {
        DhParameters::Pkcs3(parameters) => DhForm::Pkcs3(Pkcs3 {
            inner: key(parameters.get())?,
            private_value_length: parameters.private_value_length,
        }),
        DhParameters::X942(parameters) => DhForm::X942(X942 {
            inner: key(parameters.get())?,
            extras: parameters.extras,
        }),
    })
}

/// The public key of a private key, in the same form.
pub(crate) fn public_of_pkcs3(key: &Pkcs3<dh::PrivateKey>) -> Pkcs3<dh::PublicKey> {
    Pkcs3 {
        inner: key.inner.public_key().clone(),
        private_value_length: key.private_value_length,
    }
}

/// The public key of a private key, in the same form.
pub(crate) fn public_of_x942(key: &X942<dh::PrivateKey>) -> X942<dh::PublicKey> {
    X942 {
        inner: key.inner.public_key().clone(),
        extras: key.extras.clone(),
    }
}

/// Writes the parameters of a PKCS #3 value.
pub(crate) fn encode_pkcs3_parameters<T: DhValue>(writer: &mut Writer, value: &Pkcs3<T>) {
    value.encode_parameters(writer);
}

/// Writes the parameters of an X9.42 value.
pub(crate) fn encode_x942_parameters<T: DhValue>(writer: &mut Writer, value: &X942<T>) {
    value.encode_parameters(writer);
}

/// Writes the private value as an INTEGER inside the privateKey OCTET
/// STRING.
pub(crate) fn encode_private_key(writer: &mut Writer, key: &dh::PrivateKey) {
    let x = key.to_bytes();
    writer.constructed(Tag::OCTET_STRING, |w| w.unsigned_integer(x.as_bytes()));
}

/// The subjectPublicKey contents: the INTEGER `y`.
pub(crate) fn public_key_bytes(key: &dh::PublicKey) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.unsigned_integer(&key.to_bytes());
    writer.into_vec()
}

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::{BitString, Writer};
    use oxi_ssl_pkey::dh::{self, Group};

    use super::{DhParameters, Pkcs3, X942};
    use crate::{DecodeOptions, Error, KeyAlgorithm};

    fn pkcs3(p: &[u8], length: Option<u64>) -> alloc::vec::Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.unsigned_integer(p);
            w.unsigned_integer(&[2]);
            if let Some(length) = length {
                w.write(&length);
            }
        });
        writer.into_vec()
    }

    #[test]
    fn the_options_bound_the_modulus() {
        let der = pkcs3(&Group::Ffdhe3072.params().p(), None);
        let read = |bits| {
            let options = DecodeOptions {
                max_dh_modulus_bits: bits,
                ..DecodeOptions::default()
            };
            DhParameters::from_der_with(KeyAlgorithm::Dh, &der, &options).err()
        };
        assert_eq!(read(3071), Some(Error::Dh(dh::Error::ModulusTooLarge)));
        assert_eq!(read(3072), None);
    }

    #[test]
    fn private_value_lengths_stop_at_2_to_the_31_minus_1() {
        let p = Group::Ffdhe2048.params().p();
        let longest = DhParameters::from_pkcs3_der(&pkcs3(&p, Some((1 << 31) - 1)));
        let Ok(DhParameters::Pkcs3(parameters)) = longest else {
            panic!("reads 2^31 - 1");
        };
        assert_eq!(parameters.private_value_length(), Some((1 << 31) - 1));
        // 2^32 takes five octets, which a 32-bit read would wrap to 0.
        for length in [1 << 31, 1 << 32, (1 << 32) + 7, 1 << 40] {
            assert_eq!(
                DhParameters::from_pkcs3_der(&pkcs3(&p, Some(length))).err(),
                Some(Error::InvalidParameters),
                "{length}"
            );
        }
        assert_eq!(
            Pkcs3::new(Group::Ffdhe2048.params())
                .and_then(|form| form.with_private_value_length(1 << 31))
                .err(),
            Some(Error::InvalidParameters)
        );
    }

    /// A DomainParameters of `dh_2048_224`'s values, with the INTEGERs
    /// `inside` added to validationParms and `after` after it.
    fn x942(inside: &[u8], after: &[u8]) -> alloc::vec::Vec<u8> {
        let params = Group::Dh2048_224.params();
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.unsigned_integer(&params.p());
            w.unsigned_integer(&params.g());
            w.unsigned_integer(&params.q().unwrap_or_default());
            w.sequence(|w| {
                w.write(&BitString::new(0, &[0x5e; 28]).expect("a seed"));
                w.unsigned_integer(&[7]);
                for value in inside {
                    w.unsigned_integer(&[*value]);
                }
            });
            for value in after {
                w.unsigned_integer(&[*value]);
            }
        });
        writer.into_vec()
    }

    #[test]
    fn fields_past_the_last_are_refused() {
        let trailing = Some(Error::Der(oxi_ssl_asn1::Error::TrailingData));
        let p = Group::Ffdhe2048.params().p();
        let mut pkcs3_trailing = Writer::new();
        pkcs3_trailing.sequence(|w| {
            w.unsigned_integer(&p);
            w.unsigned_integer(&[2]);
            w.unsigned_integer(&[1, 0]);
            w.unsigned_integer(&[7]);
        });
        assert_eq!(
            DhParameters::from_pkcs3_der(&pkcs3_trailing.into_vec()).err(),
            trailing
        );
        assert!(DhParameters::from_x942_der(&x942(&[], &[])).is_ok());
        assert_eq!(
            DhParameters::from_x942_der(&x942(&[], &[9])).err(),
            trailing
        );
        assert_eq!(
            DhParameters::from_x942_der(&x942(&[9], &[])).err(),
            trailing
        );
    }

    /// Parameters with `q` take only the X9.42 form, which writes it, and
    /// parameters without `q` only PKCS #3; `ffdhe2048`'s `p` with `g = 4`
    /// is no named group.
    #[test]
    fn each_form_takes_the_parameters_it_can_write() {
        let p = Group::Ffdhe2048.params().p();
        let q = Group::Ffdhe2048.params().q().unwrap_or_default();
        let without_q = dh::Params::new(&p, &[4], None).expect("g = 4");
        let with_q = dh::Params::new(&p, &[4], Some(&q)).expect("g = 4 has order q");
        assert_eq!(
            (without_q.group(), without_q.q(), with_q.group()),
            (None, None, None)
        );
        assert_eq!(
            X942::new(without_q.clone()).err(),
            Some(Error::InvalidParameters)
        );
        assert!(Pkcs3::new(without_q).is_ok());
        assert_eq!(
            Pkcs3::new(with_q.clone()).err(),
            Some(Error::InvalidParameters)
        );
        assert!(X942::new(with_q).is_ok());
        assert!(Pkcs3::new(Group::Dh2048_224.params()).is_ok());
    }
}
