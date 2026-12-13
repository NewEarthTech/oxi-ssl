//! The password-based encryption schemes of a PKCS #12 file, for its
//! encryptedData contents and its pkcs8ShroudedKeyBag keys: PBES2 with AES,
//! Triple DES, Camellia, or ARIA in CBC mode, keyed from the password's
//! bytes, which PKCS #8 runs ([`Pbes2Parameters`]), and the PKCS #12 schemes
//! over Triple DES (RFC 7292, appendix C), keyed through appendix B from the
//! BMPString password. Both run CBC and check the padding in oxi-ssl-symm.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use oxi_ssl_asn1::{ObjectIdentifier, OctetString, Reader, Writer};
use oxi_ssl_hash::Algorithm;
use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{DesEde3, cbc_decrypt_in_place, cbc_encrypt_in_place};
use zeroize::{Zeroize, Zeroizing};

use super::kdf::{self, ID_IV, ID_KEY};
use super::{Error, password};
use crate::encrypted::{Padding, SCRYPT};
use crate::{AlgorithmIdentifier, EncryptOptions, Pbes2Parameters, ScryptParameters};

/// `id-PBES2` (RFC 8018, appendix A.4).
const PBES2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13");

/// The DES block length.
const DES_BLOCK: usize = 8;

/// The longest Triple DES key, three DES keys of 8 bytes.
const MAX_KEY: usize = 24;

/// The salt length OpenSSL draws for a PKCS #12 scheme.
const PBE_SALT_LEN: usize = 8;

/// The highest iteration count written or read, as for PBES2 keys: both
/// oracles refuse 2^31 and above.
pub(crate) const MAX_ITERATIONS: u32 = (1 << 31) - 1;

/// The schemes OpenSSL 4.1 leaves to its legacy provider, which its default
/// provider refuses, and the name of the algorithm each one fails to fetch:
/// the PKCS #12 schemes over RC2 and RC4, the PBES1 schemes, and PBES2 over
/// DES or RC2 (`inner_evp_generic_fetch:unsupported ... Algorithm (NAME :
/// N)` from 4.1.1).
const LEGACY: [(&str, &str); 13] = [
    ("1.2.840.113549.1.12.1.1", "RC4"),
    ("1.2.840.113549.1.12.1.2", "RC4-40"),
    ("1.2.840.113549.1.12.1.5", "RC2-CBC"),
    ("1.2.840.113549.1.12.1.6", "RC2-40-CBC"),
    ("1.2.840.113549.1.5.1", "DES-CBC"),
    ("1.2.840.113549.1.5.3", "DES-CBC"),
    ("1.2.840.113549.1.5.4", "RC2-64-CBC"),
    ("1.2.840.113549.1.5.6", "RC2-64-CBC"),
    ("1.2.840.113549.1.5.10", "DES-CBC"),
    ("1.2.840.113549.1.5.11", "RC2-64-CBC"),
    // PBES2's ciphers: desCBC (OIW) and rc2CBC.
    ("1.3.14.3.2.7", "des-cbc"),
    ("1.2.840.113549.3.2", "RC2-CBC"),
    ("1.2.840.113549.3.4", "RC4"),
];

fn legacy_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    LEGACY
        .iter()
        .find(|(dotted, _)| ObjectIdentifier::from_dotted(dotted) == *oid)
        .map(|&(_, name)| name)
}

/// A PKCS #12 encryption scheme that OpenSSL 4.1's default provider has:
/// Triple DES in CBC mode, keyed with SHA-1 through appendix B of RFC 7292.
///
/// ```
/// use oxi_ssl_pkcs::pkcs12::Pkcs12PbeCipher;
///
/// assert_eq!(Pkcs12PbeCipher::from_name("PBE-SHA1-3DES"), Some(Pkcs12PbeCipher::DesEde3Cbc));
/// assert_eq!(Pkcs12PbeCipher::DesEdeCbc.name(), "pbeWithSHA1And2-KeyTripleDES-CBC");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Pkcs12PbeCipher {
    /// `pbeWithSHAAnd3-KeyTripleDES-CBC`, a 24-byte key: `-descert`,
    /// `-legacy`, and `PBE-SHA1-3DES`.
    DesEde3Cbc,
    /// `pbeWithSHAAnd2-KeyTripleDES-CBC`, a 16-byte key K1 K2 used as K1 K2
    /// K1: `PBE-SHA1-2DES`.
    DesEdeCbc,
}

impl Pkcs12PbeCipher {
    /// Both schemes.
    pub const ALL: [Self; 2] = [Self::DesEde3Cbc, Self::DesEdeCbc];

    /// The name OpenSSL prints, such as `pbeWithSHA1And3-KeyTripleDES-CBC`.
    pub fn name(self) -> &'static str {
        match self {
            Self::DesEde3Cbc => "pbeWithSHA1And3-KeyTripleDES-CBC",
            Self::DesEdeCbc => "pbeWithSHA1And2-KeyTripleDES-CBC",
        }
    }

    /// The short name `-keypbe` and `-certpbe` take, such as `PBE-SHA1-3DES`.
    pub fn short_name(self) -> &'static str {
        match self {
            Self::DesEde3Cbc => "PBE-SHA1-3DES",
            Self::DesEdeCbc => "PBE-SHA1-2DES",
        }
    }

    /// The object identifier (RFC 7292, appendix C).
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::DesEde3Cbc => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.1.3"),
            Self::DesEdeCbc => ObjectIdentifier::from_dotted("1.2.840.113549.1.12.1.4"),
        }
    }

    /// The key length in bytes.
    pub fn key_len(self) -> usize {
        match self {
            Self::DesEde3Cbc => 24,
            Self::DesEdeCbc => 16,
        }
    }

    /// The scheme a name refers to, in any letter case: its short name, its
    /// long name, or its object identifier in dotted form.
    pub fn from_name(name: &str) -> Option<Self> {
        let oid = name.parse::<ObjectIdentifier>().ok();
        Self::ALL.into_iter().find(|cipher| {
            oid.as_ref() == Some(&cipher.oid())
                || cipher.name().eq_ignore_ascii_case(name)
                || cipher.short_name().eq_ignore_ascii_case(name)
        })
    }

    fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|cipher| cipher.oid() == *oid)
    }
}

impl fmt::Display for Pkcs12PbeCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The parameters of a PKCS #12 scheme:
///
/// ```text
/// pkcs-12PbeParams ::= SEQUENCE {
///   salt        OCTET STRING,
///   iterations  INTEGER }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pkcs12PbeParameters {
    /// The scheme.
    pub cipher: Pkcs12PbeCipher,
    /// The salt.
    pub salt: Vec<u8>,
    /// The iteration count.
    pub iterations: NonZeroU32,
}

/// How an encryptedData content or a shrouded key is encrypted, its
/// parameters parsed whole.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptionScheme {
    /// PBES2 with PBKDF2 and a cipher [`Pbes2Cipher`](crate::Pbes2Cipher)
    /// has (RFC 8018), keyed from the password's bytes, as OpenSSL keys it
    /// in a PKCS #12 file.
    Pbes2(Pbes2Parameters),
    /// A PKCS #12 scheme over Triple DES.
    Pkcs12Pbe(Pkcs12PbeParameters),
    /// PBES2 with scrypt in place of PBKDF2 (RFC 7914, section 7), as
    /// `openssl pkcs8 -scrypt` writes it.
    Scrypt(ScryptParameters),
}

impl EncryptionScheme {
    /// The scheme of an AlgorithmIdentifier.
    ///
    /// # Errors
    ///
    /// [`Error::LegacyAlgorithm`] for a scheme over RC2, RC4, or DES, which
    /// OpenSSL 4.1 reads only with its legacy provider;
    /// [`Error::UnsupportedEncryption`] for any other scheme oxi-ssl does
    /// not implement, PBES2 over a cipher
    /// [`Pbes2Cipher`](crate::Pbes2Cipher) does not have among them;
    /// [`Error::InvalidParameters`] for parameters the scheme does not take,
    /// an iteration count of 0 or above 2^31 − 1 among them; and
    /// [`Error::Der`] for parameters that are not DER.
    pub fn from_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
        Self::decode_at(algorithm, &Reader::new(&[]))
    }

    /// [`EncryptionScheme::from_algorithm`] with PBES2's parameters read
    /// one level below `depth`, the nesting of the file around them.
    pub(crate) fn decode_at(
        algorithm: &AlgorithmIdentifier<'_>,
        depth: &Reader<'_>,
    ) -> Result<Self, Error> {
        let oid = algorithm.oid();
        if let Some(name) = legacy_name(oid) {
            return Err(Error::LegacyAlgorithm(name));
        }
        if *oid == PBES2 {
            if let Some(name) = pbes2_cipher(algorithm).and_then(|cipher| legacy_name(&cipher)) {
                return Err(Error::LegacyAlgorithm(name));
            }
            if pbes2_kdf(algorithm).as_ref() == Some(&SCRYPT) {
                return ScryptParameters::decode(algorithm, depth)
                    .map(Self::Scrypt)
                    .map_err(Error::from);
            }
            return Pbes2Parameters::decode(algorithm, depth)
                .map(Self::Pbes2)
                .map_err(Error::from);
        }
        let cipher = Pkcs12PbeCipher::from_oid(oid).ok_or(Error::UnsupportedEncryption)?;
        let parameters = algorithm.parameters().ok_or(Error::InvalidParameters)?;
        let mut outer = Reader::new(parameters);
        let mut fields = outer.read_sequence()?;
        outer.finish()?;
        let salt = fields.read::<OctetString>()?.as_bytes().to_vec();
        let iterations = fields.read::<u64>().map_err(|_| Error::InvalidParameters)?;
        fields.finish()?;
        let iterations = u32::try_from(iterations)
            .ok()
            .filter(|&count| count <= MAX_ITERATIONS)
            .and_then(NonZeroU32::new)
            .ok_or(Error::InvalidParameters)?;
        Ok(Self::Pkcs12Pbe(Pkcs12PbeParameters {
            cipher,
            salt,
            iterations,
        }))
    }

    /// The iteration count of the key derivation; 1 for scrypt, whose cost
    /// counts against the iteration limits as N r p.
    pub fn iterations(&self) -> NonZeroU32 {
        match self {
            Self::Pbes2(parameters) => parameters.iterations,
            Self::Pkcs12Pbe(parameters) => parameters.iterations,
            Self::Scrypt(_) => NonZeroU32::MIN,
        }
    }

    /// What the key derivation charges against the iteration limits: its
    /// iteration count, or scrypt's N r p, the work `scrypt::Limits` also
    /// bounds, held at `u64::MAX` past it.
    pub(crate) fn work(&self) -> u64 {
        match self {
            Self::Scrypt(parameters) => u64::try_from(parameters.params.work()).unwrap_or(u64::MAX),
            _ => u64::from(self.iterations().get()),
        }
    }

    /// Writes the AlgorithmIdentifier, as OpenSSL writes it.
    pub fn encode(&self, writer: &mut Writer) {
        match self {
            Self::Pbes2(parameters) => parameters.encode(writer),
            Self::Scrypt(parameters) => parameters.encode(writer),
            Self::Pkcs12Pbe(parameters) => writer.sequence(|w| {
                w.write(&parameters.cipher.oid());
                w.sequence(|w| {
                    w.write(&OctetString::new(&parameters.salt));
                    w.write(&u64::from(parameters.iterations.get()));
                });
            }),
        }
    }

    /// The DER of the AlgorithmIdentifier.
    pub fn to_der(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        self.encode(&mut writer);
        writer.into_vec()
    }

    /// Refuses what [`EncryptionScheme::decrypt`] cannot decrypt, before
    /// anything is derived or allocated: more than `max_iterations`
    /// iterations, or of scrypt's N r p, scrypt's cost over
    /// [`ScryptParameters::limits`], and a ciphertext that is not a whole,
    /// nonzero number of the cipher's blocks, which a wrong password cannot
    /// give.
    pub(crate) fn check(&self, ciphertext: &[u8], max_iterations: u32) -> Result<(), Error> {
        if self.work() > u64::from(max_iterations) {
            return Err(Error::TooManyIterations);
        }
        match self {
            Self::Pbes2(parameters) => Ok(parameters.check(ciphertext, max_iterations)?),
            Self::Scrypt(parameters) => {
                Ok(parameters.check(ciphertext, &ScryptParameters::limits())?)
            }
            Self::Pkcs12Pbe(_)
                if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(DES_BLOCK) =>
            {
                Err(Error::DecryptionFailed)
            }
            Self::Pkcs12Pbe(_) => Ok(()),
        }
    }

    /// Decrypts `ciphertext`, which [`EncryptionScheme::check`] passed, with
    /// `password`, which an absent password keys as OpenSSL's absent
    /// password does, and returns the plaintext whole with what its padding
    /// says, so the caller can read the plaintext as far as its own encoding
    /// goes and only then ask whether the padding checks and ends it there
    /// ([`Padding::ends_at`]). Nothing here fails, so nothing a secret
    /// decides comes back as an error.
    pub(crate) fn decrypt(
        &self,
        ciphertext: &[u8],
        password: Option<&[u8]>,
    ) -> (Zeroizing<Vec<u8>>, Padding) {
        match self {
            Self::Pbes2(parameters) => parameters.decrypt(ciphertext, password.unwrap_or_default()),
            Self::Scrypt(parameters) => parameters.decrypt(
                ciphertext,
                password.unwrap_or_default(),
                &ScryptParameters::limits(),
            ),
            Self::Pkcs12Pbe(parameters) => {
                let decrypted = parameters.decrypt(ciphertext, password);
                wipe_stack();
                decrypted
            }
        }
    }

    /// Encrypts `plaintext` with `password` under these parameters, with no
    /// randomness of its own, and returns the ciphertext.
    pub(crate) fn encrypt(
        &self,
        plaintext: &[u8],
        password: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        match self {
            Self::Pbes2(parameters) => {
                Ok(parameters.encrypt(plaintext, password.unwrap_or_default())?)
            }
            Self::Scrypt(parameters) => {
                Ok(parameters.encrypt(plaintext, password.unwrap_or_default())?)
            }
            Self::Pkcs12Pbe(parameters) => {
                let encrypted = parameters.encrypt(plaintext, password);
                wipe_stack();
                encrypted
            }
        }
    }
}

/// The cipher OID inside PBES2-params, if they parse that far.
fn pbes2_cipher(algorithm: &AlgorithmIdentifier<'_>) -> Option<ObjectIdentifier> {
    let mut outer = Reader::new(algorithm.parameters()?);
    let mut fields = outer.read_sequence().ok()?;
    AlgorithmIdentifier::decode(&mut fields).ok()?;
    Some(AlgorithmIdentifier::decode(&mut fields).ok()?.oid().clone())
}

/// The key derivation's OID inside PBES2-params, if they parse that far.
fn pbes2_kdf(algorithm: &AlgorithmIdentifier<'_>) -> Option<ObjectIdentifier> {
    let mut outer = Reader::new(algorithm.parameters()?);
    let mut fields = outer.read_sequence().ok()?;
    Some(AlgorithmIdentifier::decode(&mut fields).ok()?.oid().clone())
}

/// The stack the Triple DES schemes may leave copies of their key on, in 64-bit
/// words: the derivation's hash states and the DES key schedule's frames. The
/// depth test measures a scheme writing at most 4,496 bytes below this wipe
/// (`docs/research/residue.md`, "Stack depth"), so it has room to spare.
const STACK_WORDS: usize = 4096;

/// Zeroes [`STACK_WORDS`] words of the stack below the caller, where the
/// frames of a Triple DES scheme it called lie dead:
/// [`Pkcs12PbeParameters::decrypt`] and [`Pkcs12PbeParameters::encrypt`]
/// run out of line, so their frames and their callees' lie below the
/// caller's, where this one's array lands.
#[inline(never)]
fn wipe_stack() {
    let mut stack = [0u64; STACK_WORDS];
    stack.zeroize();
}

impl Pkcs12PbeParameters {
    /// Decrypts `ciphertext`, a whole number of blocks, as
    /// [`EncryptionScheme::decrypt`] does: oxi-ssl-symm's CBC over the
    /// cipher's blocks, in a wiped buffer the ciphertext's length, from the
    /// derived IV, and its PKCS#7 check. Kept out of line so that a
    /// constant-time scan can start at it.
    #[inline(never)]
    fn decrypt(&self, ciphertext: &[u8], password: Option<&[u8]>) -> (Zeroizing<Vec<u8>>, Padding) {
        let mut key = Zeroizing::new([0u8; MAX_KEY]);
        let mut iv = Zeroizing::new([0u8; DES_BLOCK]);
        self.derive(password, &mut key, &mut iv);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        let blocks = plaintext.as_chunks_mut::<DES_BLOCK>().0;
        cbc_decrypt_in_place(&DesEde3::new(&key), &mut iv, blocks);
        let padding = Padding::of(&plaintext, DES_BLOCK);
        (plaintext, padding)
    }

    /// Encrypts `plaintext` with the padding of RFC 8018, appendix B.2.5:
    /// CBC over the cipher's blocks, in place in the buffer it returns.
    /// Kept out of line so that a constant-time scan can start at it.
    #[inline(never)]
    fn encrypt(&self, plaintext: &[u8], password: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        let mut key = Zeroizing::new([0u8; MAX_KEY]);
        let mut iv = Zeroizing::new([0u8; DES_BLOCK]);
        self.derive(password, &mut key, &mut iv);
        let pad = DES_BLOCK - plaintext.len() % DES_BLOCK;
        let mut ciphertext = Vec::with_capacity(plaintext.len() + pad);
        ciphertext.extend_from_slice(plaintext);
        ciphertext.resize(plaintext.len() + pad, pad as u8);
        let blocks = ciphertext.as_chunks_mut::<DES_BLOCK>().0;
        cbc_encrypt_in_place(&DesEde3::new(&key), &mut iv, blocks);
        Ok(ciphertext)
    }

    /// Fills `key` and `iv` by appendix B, with SHA-1, from the BMPString
    /// form of `password`: the three keys of Triple DES, the third a copy of
    /// the first for the two-key scheme, which is three-key Triple DES with
    /// that keying (SP 800-67). Kept out of line so that a constant-time scan
    /// can start at it.
    #[inline(never)]
    fn derive(&self, password: Option<&[u8]>, key: &mut [u8; MAX_KEY], iv: &mut [u8; DES_BLOCK]) {
        let password = password::Bmp::new(password);
        let iterations = self.iterations.get();
        // SHA-1 has a fixed output, so neither derivation can fail.
        let _ = kdf::derive(
            Algorithm::Sha1,
            ID_KEY,
            password.as_bytes(),
            &self.salt,
            iterations,
            &mut key[..self.cipher.key_len()],
        );
        if self.cipher == Pkcs12PbeCipher::DesEdeCbc {
            key.copy_within(..DES_BLOCK, 2 * DES_BLOCK);
        }
        let _ = kdf::derive(
            Algorithm::Sha1,
            ID_IV,
            password.as_bytes(),
            &self.salt,
            iterations,
            iv,
        );
    }
}

/// How to encrypt when writing a file: the scheme and iteration count, with
/// the salt and IV drawn when the file is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Encryption {
    /// PBES2 as [`EncryptOptions`] sets it: by default AES-256-CBC,
    /// HMAC-SHA-256, and 2,048 iterations, OpenSSL 4.1's default for keys
    /// and certificates alike.
    Pbes2(EncryptOptions),
    /// A PKCS #12 scheme over Triple DES with this many iterations.
    Pkcs12Pbe {
        /// The scheme.
        cipher: Pkcs12PbeCipher,
        /// The iteration count.
        iterations: NonZeroU32,
    },
}

impl Default for Encryption {
    fn default() -> Self {
        Self::Pbes2(EncryptOptions::default())
    }
}

impl Encryption {
    /// The iteration count.
    pub fn iterations(&self) -> NonZeroU32 {
        match self {
            Self::Pbes2(options) => options.iterations,
            Self::Pkcs12Pbe { iterations, .. } => *iterations,
        }
    }

    /// Parameters for this choice: for PBES2 a 16-byte salt and an IV, salt
    /// first, and for a PKCS #12 scheme an 8-byte salt, as OpenSSL draws
    /// them.
    ///
    /// # Errors
    ///
    /// [`Error::Rng`] when `rng` fails.
    pub fn generate(&self, rng: &mut impl Rng) -> Result<EncryptionScheme, Error> {
        match self {
            Self::Pbes2(options) => Ok(EncryptionScheme::Pbes2(Pbes2Parameters::generate(
                options, rng,
            )?)),
            Self::Pkcs12Pbe { cipher, iterations } => {
                let mut salt = vec![0u8; PBE_SALT_LEN];
                rng.fill_bytes(&mut salt).map_err(Error::Rng)?;
                Ok(EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
                    cipher: *cipher,
                    salt,
                    iterations: *iterations,
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    /// [`EncryptionScheme::check`], then [`EncryptionScheme::decrypt`] under
    /// "pw": the plaintext without its padding when the padding checks, and
    /// whole when it does not, with whether it checks.
    fn checked(
        scheme: &EncryptionScheme,
        ciphertext: &[u8],
        max_iterations: u32,
    ) -> Result<(alloc::vec::Vec<u8>, bool), super::Error> {
        scheme.check(ciphertext, max_iterations)?;
        let (plaintext, padding) = scheme.decrypt(ciphertext, Some(b"pw"));
        let end = (0..=plaintext.len()).find(|&end| bool::from(padding.ends_at(end)));
        Ok(match end {
            Some(end) => (plaintext[..end].to_vec(), true),
            None => (plaintext.to_vec(), false),
        })
    }

    use super::{DES_BLOCK, EncryptionScheme, Pkcs12PbeCipher, Pkcs12PbeParameters};

    /// The Triple DES schemes give the plaintext without its padding and a
    /// true verdict exactly for the PKCS#7 endings of 8-byte blocks, and the
    /// whole plaintext and a false verdict for every other, each last byte
    /// from 0 to 255 and each padding byte but the last changed in turn,
    /// encrypted raw under the derived key and IV so the padding is
    /// whatever the test puts there.
    #[test]
    fn the_padding_alone_decides_the_verdict() {
        let parameters = Pkcs12PbeParameters {
            cipher: Pkcs12PbeCipher::DesEdeCbc,
            salt: alloc::vec![7; 8],
            iterations: NonZeroU32::new(3).expect("nonzero"),
        };
        let scheme = EncryptionScheme::Pkcs12Pbe(parameters.clone());
        let mut key = [0u8; super::MAX_KEY];
        let mut iv = [0u8; DES_BLOCK];
        parameters.derive(Some(b"pw"), &mut key, &mut iv);
        let cipher = oxi_ssl_symm::DesEde3::new(&key);
        let opened = |plaintext: &[u8]| {
            let mut ciphertext = plaintext.to_vec();
            let mut chain = iv;
            oxi_ssl_symm::cbc_encrypt_in_place(
                &cipher,
                &mut chain,
                ciphertext.as_chunks_mut::<DES_BLOCK>().0,
            );
            checked(&scheme, &ciphertext, 3).expect("whole blocks")
        };
        for pad in 0..=255u8 {
            let count = usize::from(pad).clamp(1, DES_BLOCK);
            let mut plaintext = alloc::vec![0xa5u8; 16];
            plaintext[16 - count..].fill(pad);
            if (1..=DES_BLOCK).contains(&usize::from(pad)) {
                let unpadded = plaintext[..16 - usize::from(pad)].to_vec();
                assert_eq!(opened(&plaintext), (unpadded, true), "pad {pad}");
                for at in 16 - count..15 {
                    let mut changed = plaintext.clone();
                    changed[at] ^= 1;
                    assert_eq!(opened(&changed), (changed, false), "pad {pad}, byte {at}");
                }
            } else {
                assert_eq!(opened(&plaintext), (plaintext, false), "pad {pad}");
            }
        }
    }

    /// A PBES2 scheme is checked as PKCS #8 checks it, before anything is
    /// derived: more iterations than the limit, and a ciphertext that is
    /// empty or not whole blocks of its cipher, are refused.
    #[test]
    fn a_pbes2_scheme_is_checked_before_it_derives() {
        for (cipher, block) in [
            (crate::Pbes2Cipher::Aes128Cbc, 16),
            (crate::Pbes2Cipher::DesEde3Cbc, 8),
        ] {
            let scheme = EncryptionScheme::Pbes2(crate::Pbes2Parameters {
                salt: alloc::vec![7; 16],
                iterations: NonZeroU32::new(3).expect("nonzero"),
                prf: crate::Pbkdf2Prf::HMAC_SHA256,
                cipher,
                iv: alloc::vec![9; block],
            });
            let ciphertext = scheme
                .encrypt(b"sixteen bytes!!!", Some(b"pw"))
                .expect("encrypts");
            assert_eq!(ciphertext.len(), 16 + block);
            let (plaintext, valid) = checked(&scheme, &ciphertext, 3).expect("whole blocks");
            assert!(valid);
            assert_eq!(plaintext.as_slice(), b"sixteen bytes!!!");
            assert_eq!(
                checked(&scheme, &ciphertext, 2).err(),
                Some(super::Error::TooManyIterations)
            );
            assert_eq!(
                checked(&scheme, &ciphertext[..block / 2], 3).err(),
                Some(super::Error::DecryptionFailed)
            );
            assert_eq!(
                checked(&scheme, &[], 3).err(),
                Some(super::Error::DecryptionFailed)
            );
        }
    }

    /// A scrypt scheme's N r p counts against `max_iterations` before
    /// anything is derived or allocated: N 16, r 2, and p 3 decrypt under a
    /// limit of 96 and are refused under 95, and scrypt's ceiling, N 2^20,
    /// r 8, and p 2, is refused under the default limit.
    #[test]
    fn scrypt_work_counts_against_the_iteration_limit() {
        let scheme = |n, r, p| {
            EncryptionScheme::Scrypt(crate::ScryptParameters {
                salt: alloc::vec![7; 16],
                params: oxi_ssl_hash::scrypt::Params { n, r, p },
                cipher: crate::Pbes2Cipher::Aes128Cbc,
                iv: alloc::vec![9; 16],
            })
        };
        let small = scheme(16, 2, 3);
        let ciphertext = small
            .encrypt(b"sixteen bytes!!!", Some(b"pw"))
            .expect("encrypts");
        let (plaintext, valid) = checked(&small, &ciphertext, 96).expect("at the limit");
        assert!(valid);
        assert_eq!(plaintext.as_slice(), b"sixteen bytes!!!");
        assert_eq!(
            checked(&small, &ciphertext, 95).err(),
            Some(super::Error::TooManyIterations)
        );
        assert_eq!(
            scheme(1 << 20, 8, 2).check(&ciphertext, crate::encrypted::DEFAULT_MAX_ITERATIONS),
            Err(super::Error::TooManyIterations)
        );
    }

    /// A Triple DES ciphertext that is not a whole number of blocks is
    /// refused before anything is derived.
    #[test]
    fn a_ciphertext_of_part_of_a_block_is_refused() {
        for cipher in Pkcs12PbeCipher::ALL {
            let scheme = EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
                cipher,
                salt: alloc::vec![7; 8],
                iterations: NonZeroU32::new(3).expect("nonzero"),
            });
            let mut ciphertext = scheme
                .encrypt(b"sixteen bytes!!!", Some(b"pw"))
                .expect("encrypts");
            assert!(checked(&scheme, &ciphertext, 10).is_ok());
            ciphertext.push(0);
            assert_eq!(
                checked(&scheme, &ciphertext, 10).err(),
                Some(super::Error::DecryptionFailed)
            );
            assert_eq!(
                checked(&scheme, &[], 10).err(),
                Some(super::Error::DecryptionFailed)
            );
        }
    }

    #[test]
    fn both_schemes_decrypt_what_they_encrypt() {
        for cipher in Pkcs12PbeCipher::ALL {
            for len in 0..20 {
                let scheme = EncryptionScheme::Pkcs12Pbe(Pkcs12PbeParameters {
                    cipher,
                    salt: alloc::vec![7; 8],
                    iterations: NonZeroU32::new(3).expect("nonzero"),
                });
                let plaintext: alloc::vec::Vec<u8> = (0..len).collect();
                let ciphertext = scheme.encrypt(&plaintext, Some(b"pw")).expect("encrypts");
                assert_eq!(ciphertext.len(), (len as usize / 8 + 1) * 8);
                let (decrypted, valid) = checked(&scheme, &ciphertext, 10).expect("decrypts");
                assert!(valid);
                assert_eq!(decrypted.as_slice(), plaintext);
                assert_eq!(
                    checked(&scheme, &ciphertext, 2).err(),
                    Some(super::Error::TooManyIterations)
                );
            }
        }
    }
}
