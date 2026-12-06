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
use oxi_ssl_hash::pbkdf2;
use oxi_ssl_rand::Rng;
use oxi_ssl_symm::{Aes128, Aes192, Aes256, DesEde3};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::{Zeroize, Zeroizing};

use super::kdf::{self, ID_IV, ID_KEY};
use super::mac::with_mac_digest;
use super::{Error, password, release_len};
use crate::{
    AlgorithmIdentifier, EncryptOptions, EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters,
};

/// `id-PBES2` (RFC 8018, appendix A.4).
const PBES2: ObjectIdentifier = ObjectIdentifier::from_dotted("1.2.840.113549.1.5.13");

/// The DES block length.
const DES_BLOCK: usize = 8;

/// The AES block length.
const AES_BLOCK: usize = 16;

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

    /// Refuses what [`EncryptionScheme::decrypt`] cannot decrypt, before
    /// anything is derived: more than `max_iterations` iterations, and a
    /// ciphertext that is not a whole, nonzero number of the cipher's
    /// blocks, which a wrong password cannot give.
    pub(crate) fn check(&self, ciphertext: &[u8], max_iterations: u32) -> Result<(), Error> {
        if self.iterations().get() > max_iterations {
            return Err(Error::TooManyIterations);
        }
        let block = match self {
            Self::Pbes2(_) => AES_BLOCK,
            Self::Pkcs12Pbe(_) => DES_BLOCK,
        };
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(block) {
            return Err(Error::DecryptionFailed);
        }
        Ok(())
    }

    /// Decrypts `ciphertext`, which [`EncryptionScheme::check`] passed, with
    /// `password`, which an absent password keys as OpenSSL's absent
    /// password does, and returns the plaintext without its padding when the
    /// padding checks and whole when it does not, with whether it checked,
    /// so the caller can read the plaintext either way and tell the two
    /// apart only after. Nothing here fails, so nothing a secret decides
    /// comes back as an error.
    pub(crate) fn decrypt(
        &self,
        ciphertext: &[u8],
        password: Option<&[u8]>,
    ) -> (Zeroizing<Vec<u8>>, Choice) {
        match self {
            Self::Pbes2(parameters) => {
                pbes2_decrypt(parameters, ciphertext, password.unwrap_or_default())
            }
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
                let der = EncryptedPrivateKeyInfo::encrypt(
                    plaintext,
                    password.unwrap_or_default(),
                    parameters,
                )?;
                Ok(EncryptedPrivateKeyInfo::from_der(&der)?
                    .encrypted_data
                    .to_vec())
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

/// The stack the Triple DES schemes may leave copies of their key on, in
/// 64-bit words: the derivation's hash states and the DES key schedule's
/// frames, which in a debug build reach past the wipes those crates run.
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
    /// [`EncryptionScheme::decrypt`] does: CBC over the cipher's blocks, in
    /// a wiped buffer the ciphertext's length. Kept out of line so that a
    /// constant-time scan can start at it.
    #[inline(never)]
    fn decrypt(&self, ciphertext: &[u8], password: Option<&[u8]>) -> (Zeroizing<Vec<u8>>, Choice) {
        let mut key = Zeroizing::new([0u8; MAX_KEY]);
        let mut iv = Zeroizing::new([0u8; DES_BLOCK]);
        self.derive(password, &mut key, &mut iv);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        let blocks = plaintext.as_chunks_mut::<DES_BLOCK>().0;
        DesEde3::new(&key).decrypt_blocks(blocks);
        unchain(blocks, &iv, ciphertext);
        let (unpadded, valid) = unpadded_len(&plaintext, DES_BLOCK);
        plaintext.truncate(release_len(&unpadded));
        (plaintext, valid)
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
        let cipher = DesEde3::new(&key);
        let mut chain = Zeroizing::new(*iv);
        for block in ciphertext.as_chunks_mut::<DES_BLOCK>().0 {
            for (byte, mask) in block.iter_mut().zip(chain.iter()) {
                *byte ^= mask;
            }
            cipher.encrypt_blocks(core::slice::from_mut(block));
            *chain = *block;
        }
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

/// CBC decryption's chaining, after the blocks of `ciphertext` were each
/// decrypted into `blocks`: each is XORed with the ciphertext block before
/// it, the first with `iv`.
fn unchain<const N: usize>(blocks: &mut [[u8; N]], iv: &[u8; N], ciphertext: &[u8]) {
    let previous = core::iter::once(iv).chain(ciphertext.as_chunks::<N>().0);
    for (block, previous) in blocks.iter_mut().zip(previous) {
        for (byte, mask) in block.iter_mut().zip(previous) {
            *byte ^= mask;
        }
    }
}

/// PBES2's decryption (RFC 8018, section 6.2.2) of `ciphertext`, a whole
/// number of blocks, with `password`'s bytes, returned as
/// [`EncryptionScheme::decrypt`] returns it: the key from PBKDF2, CBC over
/// AES's blocks in a wiped buffer the ciphertext's length, and the padding
/// checked. PKCS #8 runs the same steps; they are here so that the
/// constant-time scan follows them from the roots that decrypt a key or a
/// safe. Kept out of line so that it can start at them too.
#[inline(never)]
fn pbes2_decrypt(
    parameters: &Pbes2Parameters,
    ciphertext: &[u8],
    password: &[u8],
) -> (Zeroizing<Vec<u8>>, Choice) {
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    let blocks = plaintext.as_chunks_mut::<AES_BLOCK>().0;
    match parameters.cipher {
        Pbes2Cipher::Aes128Cbc => {
            Aes128::new(&pbes2_key::<16>(parameters, password)).decrypt_blocks(blocks);
        }
        Pbes2Cipher::Aes192Cbc => {
            Aes192::new(&pbes2_key::<24>(parameters, password)).decrypt_blocks(blocks);
        }
        Pbes2Cipher::Aes256Cbc => {
            Aes256::new(&pbes2_key::<32>(parameters, password)).decrypt_blocks(blocks);
        }
    }
    unchain(blocks, &parameters.iv, ciphertext);
    let (unpadded, valid) = unpadded_len(&plaintext, AES_BLOCK);
    plaintext.truncate(release_len(&unpadded));
    (plaintext, valid)
}

/// PBES2's `N`-byte key from `password`'s bytes, by PBKDF2 under the
/// parameters, in a wiped buffer.
fn pbes2_key<const N: usize>(parameters: &Pbes2Parameters, password: &[u8]) -> Zeroizing<[u8; N]> {
    let mut key = Zeroizing::new([0u8; N]);
    // PBKDF2 refuses only no iterations and keys past 2^32 - 1 blocks of its
    // PRF, which parsed parameters never hold, and every PRF of PBES2 is a
    // hash with a fixed output, so the derivation cannot fail.
    let _ = with_mac_digest!(parameters.prf.digest(), D => pbkdf2::derive::<D>(
        password,
        &parameters.salt,
        parameters.iterations.get(),
        &mut *key,
    )
    .map_err(|_| Error::UnsupportedEncryption));
    key
}

/// The length of a decrypted DES plaintext without its padding (1 to 8
/// bytes, each holding the count), and whether the last block ends in valid
/// padding; when it does not, the length is the whole plaintext's. Every
/// byte of the last block is examined, and no branch, index, or division
/// depends on its bytes. Kept out of line so that a constant-time scan can
/// start at it.
#[inline(never)]
fn unpadded_len(plaintext: &[u8], block: usize) -> (usize, Choice) {
    let Some(start) = plaintext.len().checked_sub(block) else {
        return (plaintext.len(), Choice::from(0));
    };
    let last = &plaintext[start..];
    let pad = last[block - 1];
    let mut valid = !pad.ct_eq(&0) & !pad.ct_gt(&(block as u8));
    for (from_end, byte) in (1..=block as u8).rev().zip(last) {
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

    /// [`EncryptionScheme::check`], then [`EncryptionScheme::decrypt`] under "pw".
    fn checked(
        scheme: &EncryptionScheme,
        ciphertext: &[u8],
        max_iterations: u32,
    ) -> Result<(zeroize::Zeroizing<alloc::vec::Vec<u8>>, subtle::Choice), super::Error> {
        scheme.check(ciphertext, max_iterations)?;
        Ok(scheme.decrypt(ciphertext, Some(b"pw")))
    }

    use super::{DES_BLOCK, EncryptionScheme, Pkcs12PbeCipher, Pkcs12PbeParameters, unpadded_len};

    #[test]
    fn padding_is_valid_for_exactly_the_pkcs7_endings() {
        for pad in 0..=255u8 {
            let count = usize::from(pad).clamp(1, 8);
            let mut block = [0xa5u8; 12];
            block[12 - count..].fill(pad);
            let (len, valid) = unpadded_len(&block, DES_BLOCK);
            let expected = (1..=8).contains(&pad).then(|| 12 - usize::from(pad));
            assert_eq!(bool::from(valid).then_some(len), expected, "pad {pad}");
            for at in 12 - count..11 {
                let mut changed = block;
                changed[at] ^= 1;
                let (len, valid) = unpadded_len(&changed, DES_BLOCK);
                assert!(!bool::from(valid), "pad {pad}, byte {at} changed");
                assert_eq!(len, 12);
            }
        }
        assert!(!bool::from(unpadded_len(&[1; 7], DES_BLOCK).1));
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
                assert!(bool::from(valid));
                assert_eq!(decrypted.as_slice(), plaintext);
                assert_eq!(
                    checked(&scheme, &ciphertext, 2).err(),
                    Some(super::Error::TooManyIterations)
                );
            }
        }
    }
}
