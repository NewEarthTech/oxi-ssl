//! RSA keys in key files: RSAPublicKey and RSAPrivateKey (RFC 8017,
//! appendix A.1), and the RSASSA-PSS-params an RSA-PSS key may carry
//! (RFC 4055, section 3.1; RFC 8017, appendix A.2.3).

use alloc::vec::Vec;
use oxi_ssl_asn1::{Integer, Null, ObjectIdentifier, Reader, Tag, Writer};
use oxi_ssl_hash::Algorithm;
use oxi_ssl_pkey::rsa::{RsaPrivateKey, RsaPublicKey};

use crate::{AlgorithmIdentifier, Error};

/// The parameters of an RSA-PSS key, RSASSA-PSS-params: the hash of the
/// message, the hash inside MGF1, and the shortest salt a signature may
/// use, at most 2^31 − 1 bytes. The trailer field is always 1.
///
/// An RSA-PSS key's identifier either leaves the parameters out, so the key
/// signs with any hash and salt, or carries them, and then they restrict
/// its signatures (RFC 4055, section 3.1). `Option<RsaPssParameters>` tells
/// the two apart; the default value is RFC 4055's defaults, SHA-1 for both
/// hashes and a 20-byte salt, which is written as an empty SEQUENCE, as
/// `genpkey -pkeyopt rsa_pss_keygen_md:sha1` writes it.
///
/// ```
/// use oxi_ssl_hash::Algorithm;
/// use oxi_ssl_pkcs::RsaPssParameters;
///
/// let parameters = RsaPssParameters::new(Algorithm::Sha256, Algorithm::Sha256, 32)?;
/// assert_eq!(parameters.digest(), Algorithm::Sha256);
/// assert!(RsaPssParameters::new(Algorithm::Shake128, Algorithm::Sha256, 32).is_err());
/// # Ok::<(), oxi_ssl_pkcs::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RsaPssParameters {
    digest: Algorithm,
    mgf1_digest: Algorithm,
    salt_length: u64,
}

impl Default for RsaPssParameters {
    fn default() -> Self {
        Self {
            digest: Algorithm::Sha1,
            mgf1_digest: Algorithm::Sha1,
            salt_length: DEFAULT_SALT_LENGTH,
        }
    }
}

const DEFAULT_SALT_LENGTH: u64 = 20;

/// The longest saltLength read or written. OpenSSL holds the field in a
/// 32-bit signed integer: it reads any value but writes a longer one back as
/// another number or not at all, so a longer one has no meaning both sides
/// share. No RSA key can use a salt longer than its modulus anyway.
const MAX_SALT_LENGTH: u64 = (1 << 31) - 1;

/// `id-mgf1` (RFC 8017, appendix B.2.1).
const ID_MGF1: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.1.8");

/// The hash identifiers RSASSA-PSS-params name (RFC 4055 section 2.1,
/// RFC 8017 appendix B.1, NIST CSOR).
const DIGESTS: [(Algorithm, ObjectIdentifier); 11] = [
    (
        Algorithm::Sha1,
        ObjectIdentifier::from_dotted("1.3.14.3.2.26"),
    ),
    (
        Algorithm::Sha224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.4"),
    ),
    (
        Algorithm::Sha256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.1"),
    ),
    (
        Algorithm::Sha384,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.2"),
    ),
    (
        Algorithm::Sha512,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.3"),
    ),
    (
        Algorithm::Sha512_224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.5"),
    ),
    (
        Algorithm::Sha512_256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.6"),
    ),
    (
        Algorithm::Sha3_224,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.7"),
    ),
    (
        Algorithm::Sha3_256,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.8"),
    ),
    (
        Algorithm::Sha3_384,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.9"),
    ),
    (
        Algorithm::Sha3_512,
        ObjectIdentifier::from_dotted("2.16.840.1.101.3.4.2.10"),
    ),
];

fn digest_oid(digest: Algorithm) -> Option<&'static ObjectIdentifier> {
    DIGESTS
        .iter()
        .find(|(known, _)| *known == digest)
        .map(|(_, oid)| oid)
}

impl RsaPssParameters {
    /// Parameters with `digest` for the message, `mgf1_digest` inside MGF1,
    /// and a salt of at least `salt_length` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameters`] when either hash has no identifier for
    /// RSASSA-PSS, SHAKE128 and SHAKE256, or the salt length is above
    /// 2^31 − 1.
    pub fn new(digest: Algorithm, mgf1_digest: Algorithm, salt_length: u64) -> Result<Self, Error> {
        if digest_oid(digest).is_none() || digest_oid(mgf1_digest).is_none() {
            return Err(Error::InvalidParameters);
        }
        if salt_length > MAX_SALT_LENGTH {
            return Err(Error::InvalidParameters);
        }
        Ok(Self {
            digest,
            mgf1_digest,
            salt_length,
        })
    }

    /// The hash of the message.
    pub fn digest(&self) -> Algorithm {
        self.digest
    }

    /// The hash MGF1 runs.
    pub fn mgf1_digest(&self) -> Algorithm {
        self.mgf1_digest
    }

    /// The shortest salt a signature may use, in bytes.
    pub fn salt_length(&self) -> u64 {
        self.salt_length
    }

    /// Reads the DER of the parameters element, which `depth` holds as an
    /// AlgorithmIdentifier's parameters:
    ///
    /// ```text
    /// RSASSA-PSS-params ::= SEQUENCE {
    ///   hashAlgorithm      [0] HashAlgorithm      DEFAULT sha1,
    ///   maskGenAlgorithm   [1] MaskGenAlgorithm   DEFAULT mgf1SHA1,
    ///   saltLength         [2] INTEGER            DEFAULT 20,
    ///   trailerField       [3] TrailerField       DEFAULT trailerFieldBC
    /// }
    /// ```
    ///
    /// A field written out with its default value is read, as BER allows,
    /// and left out when written. A hash identifier may carry NULL
    /// parameters or none (RFC 4055, section 2.1). A saltLength above
    /// 2^31 − 1 is refused.
    pub(crate) fn decode(der: &[u8], depth: &Reader<'_>) -> Result<Self, Error> {
        let mut outer = depth.encapsulated(der)?;
        let mut fields = outer.read_sequence()?;
        outer.finish()?;
        let digest = match fields.read_optional_explicit(0)? {
            Some(mut field) => {
                let digest = decode_digest(&mut field)?;
                field.finish()?;
                digest
            }
            None => Algorithm::Sha1,
        };
        let mgf1_digest = match fields.read_optional_explicit(1)? {
            Some(mut field) => {
                let mgf = AlgorithmIdentifier::decode(&mut field)?;
                field.finish()?;
                if *mgf.oid() != ID_MGF1 {
                    return Err(Error::InvalidParameters);
                }
                let parameters = mgf.parameters().ok_or(Error::InvalidParameters)?;
                let mut inner = fields.encapsulated(parameters)?;
                let digest = decode_digest(&mut inner)?;
                inner.finish()?;
                digest
            }
            None => Algorithm::Sha1,
        };
        let salt_length = match fields.read_optional_explicit(2)? {
            Some(mut field) => {
                let salt = field.read::<u64>()?;
                field.finish()?;
                salt
            }
            None => DEFAULT_SALT_LENGTH,
        };
        if salt_length > MAX_SALT_LENGTH {
            return Err(Error::InvalidParameters);
        }
        if let Some(mut field) = fields.read_optional_explicit(3)? {
            let trailer = field.read::<u64>()?;
            field.finish()?;
            if trailer != 1 {
                return Err(Error::InvalidParameters);
            }
        }
        fields.finish()?;
        Ok(Self {
            digest,
            mgf1_digest,
            salt_length,
        })
    }

    /// Writes the parameters element in DER: each field that differs from
    /// its default, hashes with NULL parameters, as OpenSSL writes them.
    pub(crate) fn encode(&self, writer: &mut Writer) {
        writer.sequence(|w| {
            if self.digest != Algorithm::Sha1 {
                w.explicit(0, |w| encode_digest(w, self.digest));
            }
            if self.mgf1_digest != Algorithm::Sha1 {
                w.explicit(1, |w| {
                    w.sequence(|w| {
                        w.write(&ID_MGF1);
                        encode_digest(w, self.mgf1_digest);
                    });
                });
            }
            if self.salt_length != DEFAULT_SALT_LENGTH {
                w.explicit(2, |w| w.write(&self.salt_length));
            }
        });
    }
}

fn decode_digest(reader: &mut Reader<'_>) -> Result<Algorithm, Error> {
    let identifier = AlgorithmIdentifier::decode(reader)?;
    if !matches!(identifier.parameters(), None | Some([0x05, 0x00])) {
        return Err(Error::InvalidParameters);
    }
    DIGESTS
        .iter()
        .find(|(_, oid)| oid == identifier.oid())
        .map(|(digest, _)| *digest)
        .ok_or(Error::InvalidParameters)
}

fn encode_digest(writer: &mut Writer, digest: Algorithm) {
    if let Some(oid) = digest_oid(digest) {
        writer.sequence(|w| {
            w.write(oid);
            w.write(&Null);
        });
    }
}

/// The magnitude of a non-negative INTEGER, or `error` for a negative one.
fn non_negative<'a>(integer: Integer<'a>, error: Error) -> Result<&'a [u8], Error> {
    if integer.is_negative() {
        return Err(error);
    }
    Ok(integer.as_bytes())
}

/// Reads `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent
/// INTEGER }`.
pub(crate) fn decode_public_key(reader: &mut Reader<'_>) -> Result<RsaPublicKey, Error> {
    let mut fields = reader.read_sequence()?;
    let n = non_negative(fields.read::<Integer>()?, Error::InvalidPublicKey)?;
    let e = non_negative(fields.read::<Integer>()?, Error::InvalidPublicKey)?;
    fields.finish()?;
    RsaPublicKey::new(n, e).map_err(Error::Rsa)
}

/// Writes the RSAPublicKey.
pub(crate) fn encode_public_key(writer: &mut Writer, key: &RsaPublicKey) {
    writer.sequence(|w| encode_public_fields(w, key));
}

/// Reads an RSAPrivateKey (RFC 8017, appendix A.1.2) as OpenSSL reads a key
/// file, with the RSA module's [`RsaPrivateKey::read_components`]:
///
/// ```text
/// RSAPrivateKey ::= SEQUENCE {
///   version           Version,
///   modulus           INTEGER,  -- n
///   publicExponent    INTEGER,  -- e
///   privateExponent   INTEGER,  -- d
///   prime1            INTEGER,  -- p
///   prime2            INTEGER,  -- q
///   exponent1         INTEGER,  -- d mod (p-1)
///   exponent2         INTEGER,  -- d mod (q-1)
///   coefficient       INTEGER,  -- (inverse of q) mod p
///   otherPrimeInfos   OtherPrimeInfos OPTIONAL
/// }
/// OtherPrimeInfos ::= SEQUENCE SIZE(1..MAX) OF OtherPrimeInfo
/// OtherPrimeInfo ::= SEQUENCE {
///   prime             INTEGER,  -- ri
///   exponent          INTEGER,  -- di
///   coefficient       INTEGER   -- ti
/// }
/// ```
///
/// Version 0 has two primes and no otherPrimeInfos, and version 1 at least
/// one OtherPrimeInfo; any other pairing is [`Error::UnsupportedVersion`].
/// A key whose values do not fit together is kept, with its first problem
/// ([`RsaPrivateKey::problem`]), as OpenSSL keeps it. A negative value is
/// refused, and so is a part longer than the modulus allows
/// ([`Error::InvalidPrivateKey`]), before any arithmetic: the RSA module
/// multiplies the primes before it compares their product with n, which
/// took half a minute for primes of 64 KB.
pub(crate) fn decode_private_key(reader: &mut Reader<'_>) -> Result<RsaPrivateKey, Error> {
    let mut fields = reader.read_sequence()?;
    let version = fields.read::<u64>()?;
    let mut parts = [&[][..]; 8];
    for part in &mut parts {
        *part = non_negative(fields.read::<Integer>()?, Error::InvalidPrivateKey)?;
    }
    let mut others: Vec<[&[u8]; 3]> = Vec::new();
    let listed = match fields.read_optional_constructed(Tag::SEQUENCE)? {
        Some(mut infos) => {
            while !infos.is_empty() {
                let mut info = infos.read_sequence()?;
                let mut triplet = [&[][..]; 3];
                for value in &mut triplet {
                    *value = non_negative(info.read::<Integer>()?, Error::InvalidPrivateKey)?;
                }
                info.finish()?;
                others.push(triplet);
            }
            true
        }
        None => false,
    };
    fields.finish()?;
    match (version, listed) {
        (0, false) => {}
        (1, true) if !others.is_empty() => {}
        _ => return Err(Error::UnsupportedVersion),
    }
    let [n, e, d, p, q, dp, dq, qinv] = parts;
    let primes = [p, q].into_iter().chain(others.iter().map(|[r, _, _]| *r));
    let values = [d, dp, dq, qinv]
        .into_iter()
        .chain(others.iter().flat_map(|[_, d_i, t_i]| [*d_i, *t_i]));
    if !lengths_fit(n, primes, values) {
        return Err(Error::InvalidPrivateKey);
    }
    RsaPrivateKey::read_components(n, e, d, [p, q, dp, dq, qinv], &others).map_err(Error::Rsa)
}

/// Whether the private parts are no longer than a key with modulus `n`
/// allows: `values`, `d` and the CRT values, each no longer than `n`, and
/// the primes, whose product is `n`, no longer together than `n` and one
/// octet for each prime after the first. Every key whose parts fit
/// together passes. The lengths compared are those of the parts without
/// leading zeros, which their DER encoding already shows.
fn lengths_fit<'a>(
    n: &[u8],
    primes: impl Iterator<Item = &'a [u8]>,
    mut values: impl Iterator<Item = &'a [u8]>,
) -> bool {
    let len = |value: &[u8]| {
        value
            .iter()
            .position(|&octet| octet != 0)
            .map_or(0, |zeros| value.len() - zeros)
    };
    let n = len(n);
    let (count, total) = primes.fold((0, 0), |(count, total), prime| {
        (count + 1, total + len(prime))
    });
    total < n + count && values.all(|value| len(value) <= n)
}

/// Writes the RSAPrivateKey, each value in its fewest octets, as OpenSSL
/// writes them: version 0 and the eight values for two primes, and for
/// more, version 1 with an OtherPrimeInfo for each prime after the second.
pub(crate) fn encode_private_key(writer: &mut Writer, key: &RsaPrivateKey) {
    let others = key.other_primes();
    writer.sequence(|w| {
        w.write(&u64::from(!others.is_empty()));
        encode_public_fields(w, key.public_key());
        w.unsigned_integer(&key.d());
        w.unsigned_integer(&key.p());
        w.unsigned_integer(&key.q());
        w.unsigned_integer(&key.dp());
        w.unsigned_integer(&key.dq());
        w.unsigned_integer(&key.qinv());
        if !others.is_empty() {
            w.sequence(|w| {
                for triplet in &others {
                    w.sequence(|w| {
                        for value in triplet {
                            w.unsigned_integer(value);
                        }
                    });
                }
            });
        }
    });
}

fn encode_public_fields(writer: &mut Writer, key: &RsaPublicKey) {
    writer.unsigned_integer(&key.n());
    writer.unsigned_integer(&key.e());
}

#[cfg(test)]
mod tests {
    use oxi_ssl_asn1::{Reader, Writer};
    use oxi_ssl_hash::Algorithm;

    use super::{DIGESTS, RsaPssParameters};
    use crate::Error;

    fn round_trip(parameters: &RsaPssParameters) -> RsaPssParameters {
        let mut writer = Writer::new();
        parameters.encode(&mut writer);
        let der = writer.into_vec();
        RsaPssParameters::decode(&der, &Reader::new(&[])).expect("reads back")
    }

    #[test]
    fn the_defaults_are_an_empty_sequence() {
        let mut writer = Writer::new();
        RsaPssParameters::default().encode(&mut writer);
        assert_eq!(writer.into_vec(), [0x30, 0x00]);
    }

    /// `octets` octets of 0xff, with the sign octet a DER INTEGER gives them.
    fn positive(octets: usize) -> Vec<u8> {
        [&[0][..], &vec![0xff; octets]].concat()
    }

    #[test]
    fn parts_may_be_as_long_as_the_modulus_allows() {
        // A 2,048-bit n, 256 octets after its sign octet, as every part here.
        let n = positive(256);
        let fits = |d: &[u8], p: &[u8], q: &[u8], crt: &[u8]| {
            super::lengths_fit(&n, [p, q].into_iter(), [d, crt, crt, crt].into_iter())
        };
        assert!(fits(&n, &positive(129), &positive(128), &n));
        assert!(!fits(&n, &positive(129), &positive(129), &n));
        assert!(!fits(&positive(257), &positive(128), &positive(128), &n));
        assert!(!fits(&n, &positive(128), &positive(128), &positive(257)));
    }

    /// An RSAPrivateKey of the textbook key 61 * 53 * 59 with e = 17, as
    /// version `version` with `triplets` OtherPrimeInfo entries of its third
    /// prime, or none at all when `triplets` is `None`.
    fn textbook(version: u64, triplets: Option<usize>) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.sequence(|w| {
            w.write(&version);
            for value in [
                &[0x02, 0xe9, 0x1b][..],
                &[17],
                &[0x01, 0x23, 0x11],
                &[61],
                &[53],
                &[53],
                &[49],
                &[38],
            ] {
                w.unsigned_integer(value);
            }
            if let Some(count) = triplets {
                w.sequence(|w| {
                    for _ in 0..count {
                        w.sequence(|w| {
                            for value in [59u8, 41, 54] {
                                w.unsigned_integer(&[value]);
                            }
                        });
                    }
                });
            }
        });
        writer.into_vec()
    }

    #[test]
    fn version_1_holds_the_other_primes_and_version_0_none() {
        let read = |der: &[u8]| {
            super::decode_private_key(&mut Reader::new(der)).map(|key| key.prime_count())
        };
        assert_eq!(read(&textbook(1, Some(1))), Ok(3));
        assert_eq!(read(&textbook(1, Some(0))), Err(Error::UnsupportedVersion));
        assert_eq!(read(&textbook(1, None)), Err(Error::UnsupportedVersion));
        assert_eq!(read(&textbook(0, Some(1))), Err(Error::UnsupportedVersion));
        assert_eq!(read(&textbook(2, Some(1))), Err(Error::UnsupportedVersion));
        let der = textbook(1, Some(1));
        let key = super::decode_private_key(&mut Reader::new(&der)).expect("reads");
        let mut writer = Writer::new();
        super::encode_private_key(&mut writer, &key);
        assert_eq!(writer.into_vec(), der);
    }

    #[test]
    fn primes_may_together_be_one_octet_per_further_prime_longer_than_n() {
        let n = positive(256);
        let fits = |primes: &[Vec<u8>]| {
            super::lengths_fit(
                &n,
                primes.iter().map(Vec::as_slice),
                [n.as_slice()].into_iter(),
            )
        };
        assert!(fits(&[positive(86), positive(86), positive(86)]));
        assert!(!fits(&[positive(86), positive(86), positive(87)]));
        assert!(fits(&[
            positive(65),
            positive(65),
            positive(65),
            positive(64)
        ]));
        assert!(!fits(&[
            positive(65),
            positive(65),
            positive(65),
            positive(65)
        ]));
    }

    #[test]
    fn salt_lengths_stop_at_2_to_the_31_minus_1() {
        let longest = RsaPssParameters::new(Algorithm::Sha256, Algorithm::Sha256, (1 << 31) - 1)
            .expect("the longest salt");
        assert_eq!(round_trip(&longest), longest);
        assert_eq!(
            RsaPssParameters::new(Algorithm::Sha256, Algorithm::Sha256, 1 << 31),
            Err(Error::InvalidParameters)
        );
    }

    #[test]
    fn every_digest_reads_back() {
        for (digest, _) in DIGESTS {
            let parameters = RsaPssParameters::new(digest, Algorithm::Sha256, 7).expect("known");
            assert_eq!(round_trip(&parameters), parameters);
        }
    }
}
