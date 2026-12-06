//! The password-based encryption schemes of a PKCS #12 file, for its
//! encryptedData contents and its pkcs8ShroudedKeyBag keys: PBES2 with
//! AES-CBC, keyed from the password's bytes, and the PKCS #12 schemes over
//! Triple DES (RFC 7292, appendix C), keyed through appendix B from the
//! BMPString password.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;

use oxi_ssl_asn1::{ObjectIdentifier, OctetString, Reader, Writer};
use oxi_ssl_hash::Algorithm;
use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{CbcDecryptor, CbcEncryptor, DesEde, DesEde3, Padding};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::{Zeroize, Zeroizing};

use super::kdf::{self, ID_IV, ID_KEY};
use super::{Error, password};
use crate::{AlgorithmIdentifier, EncryptOptions, EncryptedPrivateKeyInfo, Pbes2Parameters};

/// `id-PBES2` (RFC 8018, appendix A.4).
const PBES2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13");

/// The DES block length.
const DES_BLOCK: usize = 8;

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
    /// PBES2 with PBKDF2 and AES-CBC (RFC 8018), keyed from the password's
    /// bytes, as OpenSSL keys it in a PKCS #12 file.
    Pbes2(Pbes2Parameters),
    /// A PKCS #12 scheme over Triple DES.
    Pkcs12Pbe(Pkcs12PbeParameters),
}

impl EncryptionScheme {
    /// The scheme of an AlgorithmIdentifier.
    ///
    /// # Errors
    ///
    /// [`Error::LegacyAlgorithm`] for a scheme over RC2, RC4, or DES, which
    /// OpenSSL 4.1 reads only with its legacy provider;
    /// [`Error::UnsupportedEncryption`] for any other scheme oxi-ssl does
    /// not implement, PBES2 over a cipher other than AES-CBC among them;
    /// [`Error::InvalidParameters`] for parameters the scheme does not take,
    /// an iteration count of 0 or above 2^31 − 1 among them; and
    /// [`Error::Der`] for parameters that are not DER.
    pub fn from_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, Error> {
        let oid = algorithm.oid();
        if let Some(name) = legacy_name(oid) {
            return Err(Error::LegacyAlgorithm(name));
        }
        if *oid == PBES2 {
            if let Some(name) = pbes2_cipher(algorithm).and_then(|cipher| legacy_name(&cipher)) {
                return Err(Error::LegacyAlgorithm(name));
            }
            return Pbes2Parameters::from_algorithm(algorithm)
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

    /// The iteration count of the key derivation.
    pub fn iterations(&self) -> NonZeroU32 {
        match self {
            Self::Pbes2(parameters) => parameters.iterations,
            Self::Pkcs12Pbe(parameters) => parameters.iterations,
        }
    }

    /// Writes the AlgorithmIdentifier, as OpenSSL writes it.
    pub fn encode(&self, writer: &mut Writer) {
        match self {
            Self::Pbes2(parameters) => parameters.encode(writer),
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

    /// Decrypts `ciphertext` with `password`, which an absent password
    /// keys as OpenSSL's absent password does, and returns the plaintext
    /// without its padding when the padding checks and whole when it does
    /// not, with whether it checked, so the caller can read the plaintext
    /// either way and tell the two apart only after. `max_iterations` is
    /// checked before anything is derived.
    pub(crate) fn decrypt(
        &self,
        ciphertext: &[u8],
        password: Option<&[u8]>,
        max_iterations: u32,
    ) -> Result<(Zeroizing<Vec<u8>>, Choice), Error> {
        if self.iterations().get() > max_iterations {
            return Err(Error::TooManyIterations);
        }
        match self {
            Self::Pbes2(_) => {
                let algorithm = self.to_der();
                let mut reader = Reader::new(&algorithm);
                let algorithm = AlgorithmIdentifier::decode(&mut reader)?;
                let info = EncryptedPrivateKeyInfo {
                    algorithm,
                    encrypted_data: ciphertext,
                };
                info.decrypt_at(password.unwrap_or_default(), &reader, max_iterations)
                    .map_err(Error::from)
            }
            Self::Pkcs12Pbe(parameters) => {
                if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(DES_BLOCK) {
                    return Err(Error::DecryptionFailed);
                }
                wiping_stack(|| parameters.decrypt(ciphertext, password))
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
                let der = EncryptedPrivateKeyInfo::encrypt(
                    plaintext,
                    password.unwrap_or_default(),
                    parameters,
                )?;
                Ok(EncryptedPrivateKeyInfo::from_der(&der)?
                    .encrypted_data
                    .to_vec())
            }
            Self::Pkcs12Pbe(parameters) => wiping_stack(|| parameters.encrypt(plaintext, password)),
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

/// `key` as the fixed-length array the cipher takes.
fn key_array<const N: usize>(key: &[u8]) -> Result<&[u8; N], Error> {
    key.try_into().map_err(|_| Error::UnsupportedEncryption)
}

/// The stack the Triple DES schemes may leave copies of their key on, in
/// 64-bit words: the derivation's hash states and the DES key schedule's
/// frames, which in a debug build reach past the wipes those crates run.
const STACK_WORDS: usize = 4096;

/// Runs `f`, which keys and runs Triple DES, in a frame below the caller's,
/// then zeroes [`STACK_WORDS`] words of the stack below the caller, where the
/// frames it used lie dead.
fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    let out = run_below(f);
    wipe_stack();
    out
}

#[inline(never)]
fn run_below<T>(f: impl FnOnce() -> T) -> T {
    f()
}

#[inline(never)]
fn wipe_stack() {
    let mut stack = [0u64; STACK_WORDS];
    stack.zeroize();
}

impl Pkcs12PbeParameters {
    /// Decrypts `ciphertext`, a whole number of blocks, as
    /// [`EncryptionScheme::decrypt`] does. Kept out of line so that a
    /// constant-time scan can start at it.
    #[inline(never)]
    fn decrypt(
        &self,
        ciphertext: &[u8],
        password: Option<&[u8]>,
    ) -> Result<(Zeroizing<Vec<u8>>, Choice), Error> {
        let (key, iv) = self.derive(password);
        let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        match self.cipher {
            Pkcs12PbeCipher::DesEde3Cbc => {
                let cipher = DesEde3::new(key_array(&key)?);
                CbcDecryptor::new(cipher, &iv, Padding::None).update(ciphertext, &mut plaintext);
            }
            Pkcs12PbeCipher::DesEdeCbc => {
                let cipher = DesEde::new(key_array(&key)?);
                CbcDecryptor::new(cipher, &iv, Padding::None).update(ciphertext, &mut plaintext);
            }
        }
        let (unpadded, valid) = unpadded_len(&plaintext);
        plaintext.truncate(unpadded);
        Ok((plaintext, valid))
    }

    /// Encrypts `plaintext` with the padding of RFC 8018, appendix B.2.5,
    /// built in a wiped block. Kept out of line so that a constant-time scan
    /// can start at it.
    #[inline(never)]
    fn encrypt(&self, plaintext: &[u8], password: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        let (key, iv) = self.derive(password);
        let (whole, tail) = plaintext.as_chunks::<DES_BLOCK>();
        let mut last = Zeroizing::new([0u8; DES_BLOCK]);
        let pad = DES_BLOCK - tail.len();
        for (index, byte) in last.iter_mut().enumerate() {
            *byte = tail.get(index).copied().unwrap_or(pad as u8);
        }
        let mut ciphertext = Vec::with_capacity((whole.len() + 1) * DES_BLOCK);
        match self.cipher {
            Pkcs12PbeCipher::DesEde3Cbc => {
                let cipher = DesEde3::new(key_array(&key)?);
                let mut encryptor = CbcEncryptor::new(cipher, &iv, Padding::None);
                encryptor.update(whole.as_flattened(), &mut ciphertext);
                encryptor.update(&*last, &mut ciphertext);
            }
            Pkcs12PbeCipher::DesEdeCbc => {
                let cipher = DesEde::new(key_array(&key)?);
                let mut encryptor = CbcEncryptor::new(cipher, &iv, Padding::None);
                encryptor.update(whole.as_flattened(), &mut ciphertext);
                encryptor.update(&*last, &mut ciphertext);
            }
        }
        Ok(ciphertext)
    }

    /// The key and IV of appendix B, with SHA-1, from the BMPString form of
    /// `password`. Both live in wiped buffers. Kept out of line so that a
    /// constant-time scan can start at it.
    #[inline(never)]
    fn derive(&self, password: Option<&[u8]>) -> (Zeroizing<Vec<u8>>, [u8; DES_BLOCK]) {
        let password = password::bmp(password);
        let mut key = Zeroizing::new(vec![0u8; self.cipher.key_len()]);
        let mut iv = [0u8; DES_BLOCK];
        let iterations = self.iterations.get();
        // SHA-1 has a fixed output, so neither derivation can fail.
        let _ = kdf::derive(
            Algorithm::Sha1,
            ID_KEY,
            &password,
            &self.salt,
            iterations,
            &mut key,
        );
        let _ = kdf::derive(
            Algorithm::Sha1,
            ID_IV,
            &password,
            &self.salt,
            iterations,
            &mut iv,
        );
        (key, iv)
    }
}

/// The length of a decrypted DES plaintext without its padding (1 to 8
/// bytes, each holding the count), and whether the last block ends in valid
/// padding; when it does not, the length is the whole plaintext's. Every
/// byte of the last block is examined, and no branch, index, or division
/// depends on its bytes. Kept out of line so that a constant-time scan can
/// start at it.
#[inline(never)]
fn unpadded_len(plaintext: &[u8]) -> (usize, Choice) {
    let Some(last) = plaintext.last_chunk::<DES_BLOCK>() else {
        return (plaintext.len(), Choice::from(0));
    };
    let pad = last[DES_BLOCK - 1];
    let mut valid = !pad.ct_eq(&0) & !pad.ct_gt(&(DES_BLOCK as u8));
    for (from_end, byte) in (1..=DES_BLOCK as u8).rev().zip(last) {
        let in_padding = !from_end.ct_gt(&pad);
        valid &= !in_padding | byte.ct_eq(&pad);
    }
    let removed = u8::conditional_select(&0, &pad, valid);
    (plaintext.len() - usize::from(removed), valid)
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

    use super::{EncryptionScheme, Pkcs12PbeCipher, Pkcs12PbeParameters, unpadded_len};

    #[test]
    fn padding_is_valid_for_exactly_the_pkcs7_endings() {
        for pad in 0..=255u8 {
            let count = usize::from(pad).clamp(1, 8);
            let mut block = [0xa5u8; 12];
            block[12 - count..].fill(pad);
            let (len, valid) = unpadded_len(&block);
            let expected = (1..=8).contains(&pad).then(|| 12 - usize::from(pad));
            assert_eq!(bool::from(valid).then_some(len), expected, "pad {pad}");
            for at in 12 - count..11 {
                let mut changed = block;
                changed[at] ^= 1;
                let (len, valid) = unpadded_len(&changed);
                assert!(!bool::from(valid), "pad {pad}, byte {at} changed");
                assert_eq!(len, 12);
            }
        }
        assert!(!bool::from(unpadded_len(&[1; 7]).1));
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
            assert!(scheme.decrypt(&ciphertext, Some(b"pw"), 10).is_ok());
            ciphertext.push(0);
            assert_eq!(
                scheme.decrypt(&ciphertext, Some(b"pw"), 10).err(),
                Some(super::Error::DecryptionFailed)
            );
            assert_eq!(
                scheme.decrypt(&[], Some(b"pw"), 10).err(),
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
                let (decrypted, valid) = scheme
                    .decrypt(&ciphertext, Some(b"pw"), 10)
                    .expect("decrypts");
                assert!(bool::from(valid));
                assert_eq!(decrypted.as_slice(), plaintext);
                assert_eq!(
                    scheme.decrypt(&ciphertext, Some(b"pw"), 2).err(),
                    Some(super::Error::TooManyIterations)
                );
            }
        }
    }
}
