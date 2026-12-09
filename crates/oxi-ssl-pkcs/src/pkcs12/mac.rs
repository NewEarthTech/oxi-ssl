//! The MAC that protects a PKCS #12 file's integrity: HMAC keyed through
//! appendix B of RFC 7292 (`MacData`, section 4), or PBMAC1 (RFC 9579).

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU32;

use oxi_ssl_asn1::{Integer, Null, ObjectIdentifier, OctetString, Reader, Tag, Writer};
use oxi_ssl_hash::{Algorithm, Digest, Hmac, pbkdf2};
use oxi_ssl_rand::Rng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use super::kdf::{self, ID_MAC};
use super::scheme::MAX_ITERATIONS;
use super::{Error, password};
use crate::{AlgorithmIdentifier, Pbkdf2Prf};

/// `id-PBMAC1` (RFC 8018, appendix A.5).
const PBMAC1: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.14");
/// `id-PBKDF2` (RFC 8018, appendix A.2).
const PBKDF2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.12");

/// The digests OpenSSL 4.1.1's `pkcs12 -macalg` takes that oxi-ssl has, with
/// their identifiers; 4.1.1 also takes SM3. OpenSSL writes each with NULL
/// parameters.
const DIGESTS: [(Algorithm, &str); 15] = [
    (Algorithm::Sha1, "1.3.14.3.2.26"),
    (Algorithm::Sha224, "2.16.840.1.101.3.4.2.4"),
    (Algorithm::Sha256, "2.16.840.1.101.3.4.2.1"),
    (Algorithm::Sha384, "2.16.840.1.101.3.4.2.2"),
    (Algorithm::Sha512, "2.16.840.1.101.3.4.2.3"),
    (Algorithm::Sha512_224, "2.16.840.1.101.3.4.2.5"),
    (Algorithm::Sha512_256, "2.16.840.1.101.3.4.2.6"),
    (Algorithm::Sha3_224, "2.16.840.1.101.3.4.2.7"),
    (Algorithm::Sha3_256, "2.16.840.1.101.3.4.2.8"),
    (Algorithm::Sha3_384, "2.16.840.1.101.3.4.2.9"),
    (Algorithm::Sha3_512, "2.16.840.1.101.3.4.2.10"),
    (Algorithm::Md5, "1.2.840.113549.2.5"),
    (Algorithm::Ripemd160, "1.3.36.3.2.1"),
    (Algorithm::Blake2b512, "1.3.6.1.4.1.1722.12.2.1.16"),
    (Algorithm::Blake2s256, "1.3.6.1.4.1.1722.12.2.2.8"),
];

/// The identifier of a MAC digest, or `None` for a digest the PKCS #12 MAC
/// does not run over.
fn digest_oid(digest: Algorithm) -> Option<ObjectIdentifier> {
    DIGESTS
        .iter()
        .find(|(known, _)| *known == digest)
        .map(|(_, dotted)| ObjectIdentifier::from_dotted(dotted))
}

fn digest_from_oid(oid: &ObjectIdentifier) -> Option<Algorithm> {
    DIGESTS
        .iter()
        .find(|(_, dotted)| ObjectIdentifier::from_dotted(dotted) == *oid)
        .map(|&(digest, _)| digest)
}

/// Runs `$body` with `$d` the [`Digest`] type of a MAC digest.
macro_rules! with_mac_digest {
    ($digest:expr, $d:ident => $body:expr) => {
        match $digest {
            Algorithm::Sha1 => with_mac_digest!(@run oxi_ssl_hash::Sha1, $d, $body),
            Algorithm::Sha224 => with_mac_digest!(@run oxi_ssl_hash::Sha224, $d, $body),
            Algorithm::Sha256 => with_mac_digest!(@run oxi_ssl_hash::Sha256, $d, $body),
            Algorithm::Sha384 => with_mac_digest!(@run oxi_ssl_hash::Sha384, $d, $body),
            Algorithm::Sha512 => with_mac_digest!(@run oxi_ssl_hash::Sha512, $d, $body),
            Algorithm::Sha512_224 => with_mac_digest!(@run oxi_ssl_hash::Sha512_224, $d, $body),
            Algorithm::Sha512_256 => with_mac_digest!(@run oxi_ssl_hash::Sha512_256, $d, $body),
            Algorithm::Sha3_224 => with_mac_digest!(@run oxi_ssl_hash::Sha3_224, $d, $body),
            Algorithm::Sha3_256 => with_mac_digest!(@run oxi_ssl_hash::Sha3_256, $d, $body),
            Algorithm::Sha3_384 => with_mac_digest!(@run oxi_ssl_hash::Sha3_384, $d, $body),
            Algorithm::Sha3_512 => with_mac_digest!(@run oxi_ssl_hash::Sha3_512, $d, $body),
            Algorithm::Md5 => with_mac_digest!(@run oxi_ssl_hash::Md5, $d, $body),
            Algorithm::Ripemd160 => with_mac_digest!(@run oxi_ssl_hash::Ripemd160, $d, $body),
            Algorithm::Blake2b512 => with_mac_digest!(@run oxi_ssl_hash::Blake2b512, $d, $body),
            Algorithm::Blake2s256 => with_mac_digest!(@run oxi_ssl_hash::Blake2s256, $d, $body),
            _ => Err(Error::UnsupportedMac),
        }
    };
    (@run $digest:ty, $d:ident, $body:expr) => {{
        type $d = $digest;
        $body
    }};
}

/// HMAC-`D` of `data` under `key`, written into `out`, which must be the
/// digest's length.
fn hmac<D: Digest>(key: &[u8], data: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut mac = Hmac::<D>::default();
    mac.set_key(key);
    mac.update(data);
    let mut tag = Zeroizing::new(D::ZEROED_OUTPUT);
    mac.finalize_into(&mut tag);
    out.copy_from_slice((*tag).as_ref());
    Ok(())
}

/// Whether two MACs are equal, compared in constant time over their bytes.
/// Kept non-generic and out of line so that a constant-time scan can start
/// at it.
#[inline(never)]
fn macs_equal(computed: &[u8], stored: &[u8]) -> Choice {
    computed.ct_eq(stored)
}

/// The key derivation and MAC of PBMAC1 (RFC 9579): PBKDF2 over the
/// password's bytes, then HMAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pbmac1Parameters {
    /// The PBKDF2 salt.
    pub salt: Vec<u8>,
    /// The PBKDF2 iteration count.
    pub iterations: NonZeroU32,
    /// The PBKDF2 key length, which RFC 9579 makes the parameters state,
    /// as OpenSSL 4.1 reads it: 0 when they leave it out, and -1 for a
    /// value that does not fit 64 bits. OpenSSL writes the HMAC's output
    /// length, 16 bytes for MD5 among them, and verifies only from 20 to 64
    /// bytes. oxi-ssl derives no key of 0 or more than 64 bytes.
    pub key_len: i64,
    /// The PBKDF2 pseudorandom function.
    pub prf: Pbkdf2Prf,
    /// The HMAC of the message authentication scheme.
    pub hmac: Pbkdf2Prf,
}

/// How the MAC is computed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacAlgorithm {
    /// HMAC over the digest, keyed through appendix B with ID 3 from the
    /// BMPString password, the MacData's salt, and its iteration count.
    Hmac(Algorithm),
    /// PBMAC1. The MacData's own salt and iteration count are ignored, as
    /// RFC 9579 says.
    Pbmac1(Pbmac1Parameters),
}

/// The MacData of a PFX, but for the MAC itself: what [`MacData`] holds and
/// what a file is written with.
///
/// ```text
/// MacData ::= SEQUENCE {
///   mac         DigestInfo,
///   macSalt     OCTET STRING,
///   iterations  INTEGER DEFAULT 1 }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacParameters {
    /// The MAC algorithm, the DigestInfo's digestAlgorithm.
    pub algorithm: MacAlgorithm,
    /// The macSalt.
    pub salt: Vec<u8>,
    /// The iterations, left out when written as 1.
    pub iterations: NonZeroU32,
}

/// The MacData of a PFX as read: its parameters and the MAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacData {
    /// The algorithm, salt, and iteration count.
    pub parameters: MacParameters,
    /// The MAC, the DigestInfo's digest.
    pub mac: Vec<u8>,
}

impl MacParameters {
    /// The iteration count the MAC's key derivation runs.
    pub fn work(&self) -> NonZeroU32 {
        match &self.algorithm {
            MacAlgorithm::Hmac(_) => self.iterations,
            MacAlgorithm::Pbmac1(parameters) => parameters.iterations,
        }
    }

    /// The length of the MAC.
    pub fn mac_len(&self) -> usize {
        match &self.algorithm {
            MacAlgorithm::Hmac(digest) => digest.output_len(),
            MacAlgorithm::Pbmac1(parameters) => parameters.hmac.digest().output_len(),
        }
    }

    /// The MAC of `data` under `password`: appendix B's key from the
    /// BMPString password, or PBKDF2's from the password's bytes, an absent
    /// password giving the empty string. The key lives in a wiped buffer.
    /// A PBMAC1 key length of 0 or above 64 bytes is refused before the key
    /// is allocated, so a length read from a file bounds every derivation,
    /// a written file's among them. Kept out of line so that a
    /// constant-time scan can start at it; the hashes run through their
    /// generic code, which the scan follows.
    #[inline(never)]
    pub(crate) fn compute(&self, password: Option<&[u8]>, data: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = vec![0u8; self.mac_len()];
        match &self.algorithm {
            MacAlgorithm::Hmac(digest) => {
                let password = password::Bmp::new(password);
                let mut key = Zeroizing::new(vec![0u8; digest.output_len()]);
                kdf::derive(
                    *digest,
                    ID_MAC,
                    password.as_bytes(),
                    &self.salt,
                    self.iterations.get(),
                    &mut key,
                )
                .ok_or(Error::UnsupportedMac)?;
                with_mac_digest!(*digest, D => hmac::<D>(&key, data, &mut out))?;
            }
            MacAlgorithm::Pbmac1(parameters) => {
                let key_len = usize::try_from(parameters.key_len)
                    .ok()
                    .filter(|len| (1..=MAX_PBMAC1_KEY_LEN).contains(len))
                    .ok_or(Error::InvalidParameters)?;
                let mut key = Zeroizing::new(vec![0u8; key_len]);
                with_mac_digest!(parameters.prf.digest(), D => pbkdf2::derive::<D>(
                    password.unwrap_or_default(),
                    &parameters.salt,
                    parameters.iterations.get(),
                    &mut key,
                )
                .map_err(|_| Error::UnsupportedMac))?;
                with_mac_digest!(parameters.hmac.digest(), D => hmac::<D>(&key, data, &mut out))?;
            }
        }
        Ok(out)
    }

    /// Writes the MacData with `mac` as its digest.
    pub(crate) fn encode(&self, mac: &[u8], writer: &mut Writer) {
        writer.sequence(|w| {
            w.sequence(|w| {
                w.sequence(|w| match &self.algorithm {
                    MacAlgorithm::Hmac(digest) => {
                        if let Some(oid) = digest_oid(*digest) {
                            w.write(&oid);
                        }
                        w.write(&Null);
                    }
                    MacAlgorithm::Pbmac1(parameters) => {
                        w.write(&PBMAC1);
                        w.sequence(|w| {
                            w.sequence(|w| {
                                w.write(&PBKDF2);
                                w.sequence(|w| {
                                    w.write(&OctetString::new(&parameters.salt));
                                    w.write(&u64::from(parameters.iterations.get()));
                                    write_i64(w, parameters.key_len);
                                    if parameters.prf != Pbkdf2Prf::HMAC_SHA1 {
                                        w.sequence(|w| {
                                            w.write(&parameters.prf.oid());
                                            w.write(&Null);
                                        });
                                    }
                                });
                            });
                            w.sequence(|w| {
                                w.write(&parameters.hmac.oid());
                                w.write(&Null);
                            });
                        });
                    }
                });
                w.write(&OctetString::new(mac));
            });
            w.write(&OctetString::new(&self.salt));
            if self.iterations.get() != 1 {
                w.write(&u64::from(self.iterations.get()));
            }
        });
    }
}

/// The PBMAC1 key lengths OpenSSL 4.1 verifies a MAC under.
const MIN_PBMAC1_KEY_LEN: usize = 20;
const MAX_PBMAC1_KEY_LEN: usize = 64;

/// An INTEGER as OpenSSL reads one into a C `long`: its value when it
/// fits 64 bits, else -1.
fn integer_i64(integer: &Integer<'_>) -> i64 {
    let bytes = integer.as_bytes();
    if bytes.len() > 8 {
        return -1;
    }
    let fill = if integer.is_negative() { 0xff } else { 0 };
    let mut wide = [fill; 8];
    wide[8 - bytes.len()..].copy_from_slice(bytes);
    i64::from_be_bytes(wide)
}

/// Writes `value` as an INTEGER: its shortest two's-complement bytes.
fn write_i64(writer: &mut Writer, value: i64) {
    let bytes = value.to_be_bytes();
    let start = (0..7)
        .find(|&i| {
            let (byte, next) = (bytes[i], bytes[i + 1]);
            !(byte == 0 && next < 0x80 || byte == 0xff && next >= 0x80)
        })
        .unwrap_or(7);
    if let Ok(integer) = Integer::new(&bytes[start..]) {
        writer.write(&integer);
    }
}

/// An iteration count read as OpenSSL reads one: 1 to 2^31 − 1.
fn iteration_count(count: u64) -> Result<NonZeroU32, Error> {
    u32::try_from(count)
        .ok()
        .filter(|&count| count <= MAX_ITERATIONS)
        .and_then(NonZeroU32::new)
        .ok_or(Error::InvalidParameters)
}

/// A PRF or HMAC identifier with absent or NULL parameters.
fn hmac_from(algorithm: &AlgorithmIdentifier<'_>) -> Result<Pbkdf2Prf, Error> {
    if !matches!(algorithm.parameters(), None | Some([0x05, 0x00])) {
        return Err(Error::InvalidParameters);
    }
    Pbkdf2Prf::all()
        .find(|prf| prf.oid() == *algorithm.oid())
        .ok_or(Error::UnsupportedMac)
}

impl MacData {
    /// Reads a MacData.
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut fields = reader.read_sequence()?;
        let mut digest_info = fields.read_sequence()?;
        let algorithm = AlgorithmIdentifier::decode(&mut digest_info)?;
        let mac = digest_info.read::<OctetString>()?.as_bytes().to_vec();
        digest_info.finish()?;
        let salt = fields.read::<OctetString>()?.as_bytes().to_vec();
        let iterations = match fields.read_optional::<u64>() {
            Ok(Some(count)) => iteration_count(count)?,
            Ok(None) => NonZeroU32::MIN,
            Err(_) => return Err(Error::InvalidParameters),
        };
        fields.finish()?;
        let algorithm = if *algorithm.oid() == PBMAC1 {
            MacAlgorithm::Pbmac1(decode_pbmac1(&algorithm)?)
        } else {
            if !matches!(algorithm.parameters(), None | Some([0x05, 0x00])) {
                return Err(Error::InvalidParameters);
            }
            MacAlgorithm::Hmac(digest_from_oid(algorithm.oid()).ok_or(Error::UnsupportedMac)?)
        };
        Ok(Self {
            parameters: MacParameters {
                algorithm,
                salt,
                iterations,
            },
            mac,
        })
    }

    /// Whether the MAC of `data` under `password` is the one stored,
    /// compared in constant time. A PBMAC1 key length outside 20 to 64
    /// bytes is refused first, as OpenSSL 4.1 refuses it, though it writes
    /// a 16-byte one for HMAC-MD5 and RFC 9579 requires the length to be
    /// given at all.
    pub(crate) fn verify(&self, password: Option<&[u8]>, data: &[u8]) -> Result<Choice, Error> {
        if let MacAlgorithm::Pbmac1(parameters) = &self.parameters.algorithm
            && !usize::try_from(parameters.key_len)
                .is_ok_and(|len| (MIN_PBMAC1_KEY_LEN..=MAX_PBMAC1_KEY_LEN).contains(&len))
        {
            return Err(Error::InvalidParameters);
        }
        let computed = Zeroizing::new(self.parameters.compute(password, data)?);
        Ok(macs_equal(&computed, &self.mac))
    }
}

/// Reads PBMAC1-params (RFC 9579, appendix B) with PBKDF2:
///
/// ```text
/// PBMAC1-params ::= SEQUENCE {
///   keyDerivationFunc AlgorithmIdentifier {{PBMAC1-KDFs}},
///   messageAuthScheme AlgorithmIdentifier {{PBMAC1-MACs}} }
/// ```
fn decode_pbmac1(algorithm: &AlgorithmIdentifier<'_>) -> Result<Pbmac1Parameters, Error> {
    let mut outer = Reader::new(algorithm.parameters().ok_or(Error::InvalidParameters)?);
    let mut fields = outer.read_sequence()?;
    outer.finish()?;
    let kdf = AlgorithmIdentifier::decode(&mut fields)?;
    let scheme = AlgorithmIdentifier::decode(&mut fields)?;
    fields.finish()?;
    if *kdf.oid() != PBKDF2 {
        return Err(Error::UnsupportedMac);
    }
    let mut outer = Reader::new(kdf.parameters().ok_or(Error::InvalidParameters)?);
    let mut kdf_fields = outer.read_sequence()?;
    outer.finish()?;
    if kdf_fields.peek_tag()? == Some(Tag::SEQUENCE) {
        return Err(Error::UnsupportedMac);
    }
    let salt = kdf_fields.read::<OctetString>()?.as_bytes().to_vec();
    let iterations = iteration_count(
        kdf_fields
            .read::<u64>()
            .map_err(|_| Error::InvalidParameters)?,
    )?;
    // RFC 9579, section 5: the key length must be given. OpenSSL 4.1 reads
    // a file without it, and prints it as 0, and one past 64 bits as -1,
    // but verifies neither ([`MacData::verify`]).
    let key_len = kdf_fields
        .read_optional::<Integer<'_>>()
        .map_err(|_| Error::InvalidParameters)?
        .map_or(0, |len| integer_i64(&len));
    let prf = if kdf_fields.is_empty() {
        Pbkdf2Prf::HMAC_SHA1
    } else {
        hmac_from(&AlgorithmIdentifier::decode(&mut kdf_fields)?)?
    };
    kdf_fields.finish()?;
    Ok(Pbmac1Parameters {
        salt,
        iterations,
        key_len,
        prf,
        hmac: hmac_from(&scheme)?,
    })
}

/// How to protect a file's integrity when writing it, with the salt drawn
/// when the file is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacOptions {
    /// HMAC keyed through appendix B, as `-macalg`, `-iter` (or
    /// `-nomaciter`), and `-macsaltlen` set it. The default is OpenSSL
    /// 4.1's: SHA-256, 2,048 iterations, and a 16-byte salt.
    Hmac {
        /// The digest.
        digest: Algorithm,
        /// The iteration count.
        iterations: NonZeroU32,
        /// The salt length.
        salt_len: usize,
    },
    /// PBMAC1 with PBKDF2, as `-pbmac1_pbkdf2` writes it: the PBKDF2 key as
    /// long as the HMAC's output, and the MacData's salt and iteration count
    /// those of PBKDF2.
    Pbmac1 {
        /// The PBKDF2 pseudorandom function, `-pbmac1_pbkdf2_md`.
        prf: Pbkdf2Prf,
        /// The HMAC, `-macalg`.
        hmac: Pbkdf2Prf,
        /// The iteration count.
        iterations: NonZeroU32,
        /// The salt length.
        salt_len: usize,
    },
}

/// OpenSSL's MAC iteration count and salt length.
const DEFAULT_ITERATIONS: NonZeroU32 = match NonZeroU32::new(2048) {
    Some(count) => count,
    None => NonZeroU32::MIN,
};
const DEFAULT_SALT_LEN: usize = 16;

impl Default for MacOptions {
    fn default() -> Self {
        Self::Hmac {
            digest: Algorithm::Sha256,
            iterations: DEFAULT_ITERATIONS,
            salt_len: DEFAULT_SALT_LEN,
        }
    }
}

impl MacOptions {
    /// The digests the appendix B MAC runs over: those OpenSSL 4.1.1's
    /// `-macalg` takes, but for SM3.
    pub fn digests() -> impl Iterator<Item = Algorithm> {
        DIGESTS.iter().map(|&(digest, _)| digest)
    }

    /// Parameters for these options, with the salt drawn from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::UnsupportedMac`] for a digest the MAC does not run over,
    /// [`Error::InvalidParameters`] for an iteration count above 2^31 − 1,
    /// and [`Error::Rng`] when `rng` fails.
    pub fn generate(&self, rng: &mut impl Rng) -> Result<MacParameters, Error> {
        let (iterations, salt_len) = match *self {
            Self::Hmac {
                digest,
                iterations,
                salt_len,
            } => {
                digest_oid(digest).ok_or(Error::UnsupportedMac)?;
                (iterations, salt_len)
            }
            Self::Pbmac1 {
                iterations,
                salt_len,
                ..
            } => (iterations, salt_len),
        };
        if iterations.get() > MAX_ITERATIONS {
            return Err(Error::InvalidParameters);
        }
        let mut salt = vec![0u8; salt_len];
        rng.fill_bytes(&mut salt).map_err(Error::Rng)?;
        let algorithm = match *self {
            Self::Hmac { digest, .. } => MacAlgorithm::Hmac(digest),
            Self::Pbmac1 { prf, hmac, .. } => MacAlgorithm::Pbmac1(Pbmac1Parameters {
                salt: salt.clone(),
                iterations,
                key_len: i64::try_from(hmac.digest().output_len())
                    .map_err(|_| Error::UnsupportedMac)?,
                prf,
                hmac,
            }),
        };
        Ok(MacParameters {
            algorithm,
            salt,
            iterations,
        })
    }
}
