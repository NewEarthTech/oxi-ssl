//! RSA keys in Microsoft's formats, as `openssl rsa -inform MSBLOB` and
//! `-outform MSBLOB` and `PVK` read and write them: the CryptoAPI
//! PUBLICKEYBLOB and PRIVATEKEYBLOB, and the PVK file around a private
//! blob, unencrypted.
//!
//! A blob opens with an 8-byte BLOBHEADER (type 6 for a public key and 7
//! for a private one, version 2, two reserved bytes, and the algorithm,
//! `CALG_RSA_KEYX` or `CALG_RSA_SIGN`), then an RSAPUBKEY (the magic `RSA1`
//! or `RSA2`, the modulus length in bits, and the public exponent in 32
//! bits), then the key's numbers, little-endian at fixed lengths: the
//! modulus, and for a private key the two primes, their CRT exponents, the
//! coefficient at half the modulus length, and the private exponent. A PVK
//! file puts a 24-byte header before a private blob: its magic, the key's
//! use, whether it is encrypted, and the salt's and blob's lengths. An
//! encrypted PVK file derives an RC4 key with SHA-1, which OpenSSL 4.1
//! leaves to its legacy provider, so such a file is refused.

use alloc::vec::Vec;

use oxi_ssl_pkey::rsa::{RsaPrivateKey, RsaPublicKey};
use zeroize::Zeroizing;

use crate::{Error, PrivateKey, PublicKey};

/// `PUBLICKEYBLOB` and `PRIVATEKEYBLOB`.
const PUBLIC_BLOB: u8 = 6;
const PRIVATE_BLOB: u8 = 7;
/// The only version.
const BLOB_VERSION: u8 = 2;
/// `CALG_RSA_KEYX`, which OpenSSL writes, and `CALG_RSA_SIGN`.
const RSA_KEYX: u32 = 0x0000_a400;
const RSA_SIGN: u32 = 0x0000_2400;
/// `RSA1` and `RSA2`, little-endian.
const PUBLIC_MAGIC: u32 = 0x3141_5352;
const PRIVATE_MAGIC: u32 = 0x3241_5352;
/// The BLOBHEADER and RSAPUBKEY.
const HEADER_LEN: usize = 20;

/// A PVK file's magic, its header's length, and the key use OpenSSL
/// writes, `AT_KEYEXCHANGE`.
const PVK_MAGIC: u32 = 0xb0b5_f11e;
const PVK_HEADER_LEN: usize = 24;
const PVK_KEY_EXCHANGE: u32 = 1;

/// The fields of a blob's two headers.
struct Header {
    kind: u8,
    bits: usize,
    exponent: u32,
}

impl Header {
    fn read(blob: &[u8]) -> Result<Self, Error> {
        let header = blob.get(..HEADER_LEN).ok_or(Error::InvalidPrivateKey)?;
        let kind = header[0];
        let algorithm = le32(&header[4..8]);
        let magic = le32(&header[8..12]);
        let bits = usize::try_from(le32(&header[12..16])).map_err(|_| Error::InvalidPublicKey)?;
        let expected_magic = match kind {
            PUBLIC_BLOB => PUBLIC_MAGIC,
            PRIVATE_BLOB => PRIVATE_MAGIC,
            _ => return Err(Error::UnknownAlgorithm),
        };
        if header[1] != BLOB_VERSION
            || !matches!(algorithm, RSA_KEYX | RSA_SIGN)
            || magic != expected_magic
            || bits == 0
        {
            return Err(Error::UnknownAlgorithm);
        }
        Ok(Self {
            kind,
            bits,
            exponent: le32(&header[16..20]),
        })
    }

    fn write(out: &mut Vec<u8>, kind: u8, bits: usize, exponent: u32) -> Result<(), Error> {
        let bits = u32::try_from(bits).map_err(|_| Error::InvalidPublicKey)?;
        out.extend_from_slice(&[kind, BLOB_VERSION, 0, 0]);
        out.extend_from_slice(&RSA_KEYX.to_le_bytes());
        let magic = if kind == PRIVATE_BLOB {
            PRIVATE_MAGIC
        } else {
            PUBLIC_MAGIC
        };
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&bits.to_le_bytes());
        out.extend_from_slice(&exponent.to_le_bytes());
        Ok(())
    }

    /// The modulus's length in bytes, and half of it, rounded up, as the
    /// primes and CRT values take.
    fn lengths(&self) -> (usize, usize) {
        (self.bits.div_ceil(8), self.bits.div_ceil(16))
    }
}

fn le32(bytes: &[u8]) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[..4]);
    u32::from_le_bytes(word)
}

/// The next `len` little-endian bytes of `rest` as a big-endian number in
/// a buffer wiped on drop.
fn take_be(rest: &mut &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (field, after) = rest.split_at_checked(len).ok_or(Error::InvalidPrivateKey)?;
    *rest = after;
    let mut value = Zeroizing::new(field.to_vec());
    value.reverse();
    Ok(value)
}

/// `value`, big-endian, little-endian at `len` bytes in `out`: the leading
/// zeros it may carry beyond `len` dropped, short values padded.
fn put_le(out: &mut Vec<u8>, value: &[u8], len: usize) -> Result<(), Error> {
    let start = value.len().saturating_sub(len);
    let (zeros, digits) = value.split_at(start);
    if zeros.iter().any(|&byte| byte != 0) {
        return Err(Error::NoOutputFormat);
    }
    out.extend(digits.iter().rev());
    out.resize(out.len() + len - digits.len(), 0);
    Ok(())
}

impl PublicKey {
    /// Reads an RSA key from a PUBLICKEYBLOB, or the public half of a
    /// PRIVATEKEYBLOB, as `openssl rsa -pubin -inform MSBLOB` does.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for a blob that is not RSA's,
    /// [`Error::InvalidPrivateKey`] for one that ends early, and the RSA
    /// module's refusal of the modulus or exponent.
    pub fn from_msblob(blob: &[u8]) -> Result<Self, Error> {
        let header = Header::read(blob)?;
        let mut rest = &blob[HEADER_LEN..];
        let (len, _) = header.lengths();
        let n = take_be(&mut rest, len)?;
        Ok(Self::Rsa(
            RsaPublicKey::new(&n, &header.exponent.to_be_bytes()).map_err(Error::Rsa)?,
        ))
    }

    /// An `rsaEncryption` public key as a PUBLICKEYBLOB, as `openssl rsa
    /// -pubout -outform MSBLOB` writes it.
    ///
    /// # Errors
    ///
    /// [`Error::NoOutputFormat`] for a key that is not `rsaEncryption` or
    /// whose public exponent does not fit in 32 bits.
    pub fn to_msblob(&self) -> Result<Vec<u8>, Error> {
        let Self::Rsa(key) = self else {
            return Err(Error::NoOutputFormat);
        };
        let exponent = exponent_u32(&key.e())?;
        let bits = key.bits();
        let mut out = Vec::with_capacity(HEADER_LEN + bits.div_ceil(8));
        Header::write(&mut out, PUBLIC_BLOB, bits, exponent)?;
        put_le(&mut out, &key.n(), bits.div_ceil(8))?;
        Ok(out)
    }
}

fn exponent_u32(e: &[u8]) -> Result<u32, Error> {
    let start = e.len().saturating_sub(4);
    if e[..start].iter().any(|&byte| byte != 0) {
        return Err(Error::NoOutputFormat);
    }
    Ok(e[start..]
        .iter()
        .fold(0u32, |acc, &byte| acc << 8 | u32::from(byte)))
}

impl PrivateKey {
    /// Reads an RSA key from a PRIVATEKEYBLOB, as `openssl rsa -inform
    /// MSBLOB` does. The numbers are read into wiped buffers, and the key is
    /// read as OpenSSL reads a key file
    /// ([`RsaPrivateKey::read_components`]): one whose values do not fit
    /// together is kept, with its first problem.
    ///
    /// ```
    /// use oxi_ssl_pkcs::PrivateKey;
    /// use oxi_ssl_pkey::rsa::RsaPrivateKey;
    /// use oxi_ssl_rand::SystemRng;
    ///
    /// let key = PrivateKey::from(RsaPrivateKey::generate(512, &[1, 0, 1], &mut SystemRng).expect("key"));
    /// let blob = key.to_msblob()?;
    /// assert_eq!(&blob[..4], [7, 2, 0, 0]);
    /// assert_eq!(PrivateKey::from_msblob(&blob)?.public_key(), key.public_key());
    /// # Ok::<(), oxi_ssl_pkcs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for a blob that is not an RSA
    /// PRIVATEKEYBLOB, [`Error::InvalidPrivateKey`] for one that ends early,
    /// and [`Error::Rsa`] for a key the RSA module cannot hold. Bytes after
    /// the key are ignored, as OpenSSL ignores them.
    pub fn from_msblob(blob: &[u8]) -> Result<Self, Error> {
        let header = Header::read(blob)?;
        if header.kind != PRIVATE_BLOB {
            return Err(Error::UnknownAlgorithm);
        }
        let (len, half) = header.lengths();
        let mut rest = &blob[HEADER_LEN..];
        let n = take_be(&mut rest, len)?;
        let p = take_be(&mut rest, half)?;
        let q = take_be(&mut rest, half)?;
        let dp = take_be(&mut rest, half)?;
        let dq = take_be(&mut rest, half)?;
        let qinv = take_be(&mut rest, half)?;
        let d = take_be(&mut rest, len)?;
        let key = RsaPrivateKey::read_components(
            &n,
            &header.exponent.to_be_bytes(),
            &d,
            [&p, &q, &dp, &dq, &qinv],
            &[],
        )
        .map_err(Error::Rsa)?;
        Ok(Self::Rsa(key))
    }

    /// An `rsaEncryption` key as a PRIVATEKEYBLOB, as `openssl rsa -outform
    /// MSBLOB` writes it, in a buffer wiped on drop.
    ///
    /// The blob has no place for a third prime, so a key of more primes is
    /// written with its first two and their CRT values, as OpenSSL 4.1
    /// writes it: a blob whose `n` is not `p q`, which reads back with that
    /// problem and signs by `d` modulo `n`.
    ///
    /// # Errors
    ///
    /// [`Error::NoOutputFormat`] for a key that is not `rsaEncryption`,
    /// whose public exponent does not fit in 32 bits, or whose primes are
    /// longer than half the modulus.
    pub fn to_msblob(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let Self::Rsa(key) = self else {
            return Err(Error::NoOutputFormat);
        };
        let public = key.public_key();
        let exponent = exponent_u32(&public.e())?;
        let bits = public.bits();
        let (len, half) = (bits.div_ceil(8), bits.div_ceil(16));
        let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN + 2 * len + 5 * half));
        Header::write(&mut out, PRIVATE_BLOB, bits, exponent)?;
        put_le(&mut out, &public.n(), len)?;
        for value in [key.p(), key.q(), key.dp(), key.dq(), key.qinv()] {
            put_le(&mut out, &value, half)?;
        }
        put_le(&mut out, &key.d(), len)?;
        Ok(out)
    }

    /// Reads an RSA key from an unencrypted PVK file, as `openssl rsa
    /// -inform PVK` does: its header, then a PRIVATEKEYBLOB.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownAlgorithm`] for a file that is not PVK,
    /// [`Error::UnsupportedEncryption`] for an encrypted one, whose RC4 key
    /// OpenSSL 4.1 derives only with its legacy provider,
    /// [`Error::InvalidPrivateKey`] for one with a salt or shorter than its
    /// blob length says, and the errors of [`PrivateKey::from_msblob`].
    /// Bytes after the blob are ignored, as OpenSSL ignores them.
    pub fn from_pvk(pvk: &[u8]) -> Result<Self, Error> {
        let header = pvk.get(..PVK_HEADER_LEN).ok_or(Error::UnknownAlgorithm)?;
        if le32(&header[..4]) != PVK_MAGIC || le32(&header[4..8]) != 0 {
            return Err(Error::UnknownAlgorithm);
        }
        if le32(&header[12..16]) != 0 {
            return Err(Error::UnsupportedEncryption);
        }
        let salt = usize::try_from(le32(&header[16..20])).map_err(|_| Error::InvalidPrivateKey)?;
        let blob = usize::try_from(le32(&header[20..24])).map_err(|_| Error::InvalidPrivateKey)?;
        if salt != 0 {
            return Err(Error::InvalidPrivateKey);
        }
        let blob = pvk
            .get(PVK_HEADER_LEN..)
            .and_then(|rest| rest.get(..blob))
            .ok_or(Error::InvalidPrivateKey)?;
        Self::from_msblob(blob)
    }

    /// An `rsaEncryption` key in an unencrypted PVK file, as `openssl rsa
    /// -outform PVK -pvk-none` writes it, in a buffer wiped on drop.
    ///
    /// # Errors
    ///
    /// The errors of [`PrivateKey::to_msblob`].
    pub fn to_pvk(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let blob = self.to_msblob()?;
        let blob_len = u32::try_from(blob.len()).map_err(|_| Error::NoOutputFormat)?;
        let mut out = Zeroizing::new(Vec::with_capacity(PVK_HEADER_LEN + blob.len()));
        for word in [PVK_MAGIC, 0, PVK_KEY_EXCHANGE, 0, 0, blob_len] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&blob);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_pkey::rsa::RsaPrivateKey;
    use oxi_ssl_rand::SystemRng;

    use crate::{Error, PrivateKey, PublicKey};

    fn key() -> PrivateKey {
        PrivateKey::from(RsaPrivateKey::generate(512, &[1, 0, 1], &mut SystemRng).expect("key"))
    }

    #[test]
    fn blobs_and_pvk_files_round_trip() {
        let key = key();
        let blob = key.to_msblob().expect("writes");
        let public = key.public_key().to_msblob().expect("writes");
        assert_eq!(
            &public[..12],
            [6, 2, 0, 0, 0, 0xa4, 0, 0, b'R', b'S', b'A', b'1']
        );
        assert_eq!(public[20..], blob[20..20 + public.len() - 20]);
        assert_eq!(PublicKey::from_msblob(&blob), Ok(key.public_key()));
        assert_eq!(PublicKey::from_msblob(&public), Ok(key.public_key()));
        assert_eq!(
            PrivateKey::from_msblob(&public).err(),
            Some(Error::UnknownAlgorithm)
        );
        let pvk = key.to_pvk().expect("writes");
        assert_eq!(pvk[24..], blob[..]);
        assert_eq!(
            PrivateKey::from_pvk(&pvk).map(|read| read.public_key()),
            Ok(key.public_key())
        );
        let mut encrypted = pvk.to_vec();
        encrypted[12] = 1;
        assert_eq!(
            PrivateKey::from_pvk(&encrypted).err(),
            Some(Error::UnsupportedEncryption)
        );
        assert_eq!(
            PrivateKey::from_msblob(&blob[..blob.len() - 1]).err(),
            Some(Error::InvalidPrivateKey)
        );
    }

    /// Bytes after a blob, or after a PVK file's blob, are ignored, as
    /// OpenSSL ignores them; a PVK file with a salt, or shorter than its
    /// blob length says, is refused.
    #[test]
    fn trailing_bytes_are_ignored_and_a_salt_refused() {
        let key = key();
        let mut blob = key.to_msblob().expect("writes").to_vec();
        blob.extend_from_slice(&[0, 1, 2]);
        assert_eq!(
            PrivateKey::from_msblob(&blob).map(|read| read.public_key()),
            Ok(key.public_key())
        );
        let pvk = key.to_pvk().expect("writes").to_vec();
        let mut longer = pvk.clone();
        longer.extend_from_slice(&[0, 1, 2]);
        assert_eq!(
            PrivateKey::from_pvk(&longer).map(|read| read.public_key()),
            Ok(key.public_key())
        );
        let mut salted = longer.clone();
        salted[16] = 16;
        assert_eq!(
            PrivateKey::from_pvk(&salted).err(),
            Some(Error::InvalidPrivateKey)
        );
        assert_eq!(
            PrivateKey::from_pvk(&pvk[..pvk.len() - 1]).err(),
            Some(Error::InvalidPrivateKey)
        );
    }
}
