//! The pre-master secrets TLS 1.2 agrees on outside ECDHE and DHE: RSA's,
//! which the client encrypts to the server's key (RFC 5246 §7.4.7.1), and
//! the pre-shared-key forms (RFC 4279 §2, §3, and §4, RFC 5489 §2).
//!
//! The server reads an RSA-encrypted pre-master secret without an oracle:
//! the decryption rejects a bad padding implicitly
//! ([`RsaPrivateKey::decrypt_pkcs1v15_block`]), and [`select_premaster`]
//! then takes the decrypted secret only when it is 48 bytes long and starts
//! with the version the ClientHello offered, and 48 random bytes otherwise,
//! in constant time, so the handshake goes on either way and fails only at
//! the Finished messages.

use alloc::boxed::Box;
use alloc::vec::Vec;

use oxi_ssl_pkey::rsa::{RsaPrivateKey, RsaPublicKey};
use oxi_ssl_rand::Rng;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::group::SharedSecret;

/// The length of an RSA pre-master secret: the client's version and 46
/// random bytes (RFC 5246 §7.4.7.1).
pub(crate) const RSA_PREMASTER_LEN: usize = 48;

/// An RSA pre-master secret in a heap allocation of its own, wiped on drop.
pub(crate) struct RsaPremaster(Box<[u8; RSA_PREMASTER_LEN]>);

impl RsaPremaster {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

impl Drop for RsaPremaster {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A pre-master secret in whichever home its key exchange made it, each
/// wiped on drop.
pub(crate) enum Premaster {
    Shared(SharedSecret),
    /// A DHE agreement's `Z`, its leading zero bytes stripped (RFC 5246
    /// §8.1.2).
    Dh(oxi_ssl_pkey::dh::SharedSecret),
    Rsa(RsaPremaster),
    Psk(Zeroizing<Vec<u8>>),
}

impl Premaster {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Shared(secret) => secret.as_bytes(),
            Self::Dh(secret) => secret.as_bytes(),
            Self::Rsa(secret) => secret.as_bytes(),
            Self::Psk(secret) => secret,
        }
    }
}

/// The client's RSA pre-master secret, `client_version` and 46 bytes from
/// `rng`, and its encryption to `key` with RSAES-PKCS1-v1_5 (RFC 5246
/// §7.4.7.1).
///
/// # Errors
///
/// [`Error::Random`] when `rng` fails, and [`Error::UnsupportedCertificate`]
/// for a key too short to hold the pre-master secret.
pub(crate) fn encrypt_premaster(
    key: &RsaPublicKey,
    client_version: u16,
    rng: &mut dyn Rng,
) -> Result<(Vec<u8>, RsaPremaster), Error> {
    let mut premaster = RsaPremaster(Box::new([0; RSA_PREMASTER_LEN]));
    rng.fill_bytes(&mut premaster.0[2..])
        .map_err(|_| Error::Random)?;
    premaster.0[..2].copy_from_slice(&client_version.to_be_bytes());
    let mut rng = rng;
    let encrypted = key
        .encrypt_pkcs1v15(premaster.as_bytes(), &mut rng)
        .map_err(|error| match error {
            oxi_ssl_pkey::rsa::Error::Rng(_) | oxi_ssl_pkey::rsa::Error::RandomnessRejected => {
                Error::Random
            }
            _ => Error::UnsupportedCertificate,
        })?;
    Ok((encrypted, premaster))
}

/// The server's reading of the client's `encrypted` pre-master secret
/// (RFC 5246 §7.4.7.1): the decrypted secret when it is 48 bytes and
/// starts with `client_version`, the version the ClientHello offered, and
/// otherwise 48 bytes drawn from `rng`, which are drawn whatever the
/// ciphertext holds. No alert and no other difference follows from a bad
/// padding, a wrong length, or a wrong version: the handshake goes on, and
/// the Finished messages fail.
///
/// # Errors
///
/// [`Error::DecodeError`] for a ciphertext not as long as the modulus,
/// which anyone can see (RFC 8017 §7.2.2, step 1); [`Error::Random`] when
/// `rng` fails; and [`Error::KeyExchange`] when the private operation
/// fails its own check.
pub(crate) fn decrypt_premaster(
    key: &RsaPrivateKey,
    encrypted: &[u8],
    client_version: u16,
    rng: &mut dyn Rng,
) -> Result<RsaPremaster, Error> {
    if encrypted.len() != key.public_key().size() {
        return Err(Error::DecodeError);
    }
    let mut random = Zeroizing::new([0u8; RSA_PREMASTER_LEN]);
    rng.fill_bytes(&mut *random).map_err(|_| Error::Random)?;
    let mut rng = rng;
    let decrypted = key.decrypt_pkcs1v15_block(encrypted, &mut rng);
    // What the decryption's outcome shows anyone: whether it ran, which the
    // ciphertext and the public key decide, and its errors, which come from
    // the generator or a fault. A ciphertext not below the modulus gives no
    // block, and the random bytes stand in.
    let (block, length): (&[u8], &u32) = match &decrypted {
        Ok((block, length)) => (block, length),
        Err(oxi_ssl_pkey::rsa::Error::CiphertextOutOfRange) => (&[], &0),
        Err(oxi_ssl_pkey::rsa::Error::Rng(_) | oxi_ssl_pkey::rsa::Error::RandomnessRejected) => {
            return Err(Error::Random);
        }
        Err(_) => return Err(Error::KeyExchange),
    };
    let mut premaster = RsaPremaster(Box::new([0; RSA_PREMASTER_LEN]));
    take_premaster(block, length, &random, client_version, &mut premaster.0);
    Ok(premaster)
}

/// The pre-master secret from what the decryption gave: `block`, the
/// decrypted block with its message's `length` beside it, or nothing, and
/// the 48 `random` bytes drawn before it. Every one of the three is
/// secret, so this is not inlined, and `scripts/ct-check.sh` scans it as a
/// root with all three named (`scripts/ct-scans/tls-tls12.scan`); its one
/// branch is on the block's length, the modulus's, which is public. A key
/// shorter than the pre-master secret's padding decrypts nothing usable.
#[inline(never)]
pub(crate) fn take_premaster(
    block: &[u8],
    length: &u32,
    random: &[u8; RSA_PREMASTER_LEN],
    client_version: u16,
    out: &mut [u8; RSA_PREMASTER_LEN],
) {
    if block.len() >= RSA_PREMASTER_LEN {
        select_premaster(block, length, client_version, random, out);
    } else {
        out.copy_from_slice(random);
    }
}

/// RFC 5246 §7.4.7.1's choice, in constant time: `out` is the first 48
/// bytes of `block` when the message `block` holds at its front is
/// `*length` bytes long, 48, and starts with `client_version`, and `random`
/// otherwise. The length and the bytes are secret, so this compares and
/// selects with `subtle` only; it is not inlined, and
/// `scripts/ct-check.sh` scans it as a root with `block` and `random`
/// named (`scripts/ct-scans/tls-tls12.scan`). The length is read through
/// [`core::hint::black_box`], which keeps it a load from memory the
/// compiler cannot see into: passed by value, as the compiler would pass
/// it, the scan could not count it secret.
#[inline(never)]
pub(crate) fn select_premaster(
    block: &[u8],
    length: &u32,
    client_version: u16,
    random: &[u8; RSA_PREMASTER_LEN],
    out: &mut [u8; RSA_PREMASTER_LEN],
) {
    let [high, low] = client_version.to_be_bytes();
    let length = *core::hint::black_box(length);
    let mut good: Choice = length.ct_eq(&(RSA_PREMASTER_LEN as u32));
    good &= block[0].ct_eq(&high) & block[1].ct_eq(&low);
    for ((slot, decrypted), fallback) in out.iter_mut().zip(block).zip(random) {
        *slot = u8::conditional_select(fallback, decrypted, good);
    }
}

/// The pre-master secret of a pre-shared-key suite: `other_secret`, then
/// the key, each with a two-byte length (RFC 4279 §2): `other_secret` is
/// as many zeros as the key has bytes for PSK (§2), the ECDHE shared
/// secret for ECDHE_PSK (RFC 5489 §2), and the 48-byte RSA pre-master
/// secret for RSA_PSK (RFC 4279 §4). It lives in a buffer of exactly its
/// length, wiped on drop. Both inputs are secret and their lengths public;
/// it is not inlined, and `scripts/ct-check.sh` scans it as a root with
/// both named (`scripts/ct-scans/tls-tls12.scan`).
///
/// # Errors
///
/// [`Error::InvalidConfig`] for a part over 65,535 bytes, which no key
/// exchange gives and no configured key has.
#[inline(never)]
pub(crate) fn psk_premaster(other_secret: &[u8], psk: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let other_len = u16::try_from(other_secret.len()).map_err(|_| Error::InvalidConfig)?;
    let psk_len = u16::try_from(psk.len()).map_err(|_| Error::InvalidConfig)?;
    let mut premaster = Zeroizing::new(Vec::with_capacity(4 + other_secret.len() + psk.len()));
    premaster.extend_from_slice(&other_len.to_be_bytes());
    premaster.extend_from_slice(other_secret);
    premaster.extend_from_slice(&psk_len.to_be_bytes());
    premaster.extend_from_slice(psk);
    Ok(premaster)
}

#[cfg(test)]
mod tests {
    use super::{RSA_PREMASTER_LEN, psk_premaster, select_premaster, take_premaster};

    #[test]
    fn psk_premasters_are_rfc_4279s() {
        let premaster = psk_premaster(&[0; 3], &[7, 8, 9]).expect("fits");
        assert_eq!(premaster[..], [0, 3, 0, 0, 0, 0, 3, 7, 8, 9]);
        let premaster = psk_premaster(&[1, 2], &[5]).expect("fits");
        assert_eq!(premaster[..], [0, 2, 1, 2, 0, 1, 5]);
        assert!(psk_premaster(&[0; 0x10000], &[1]).is_err());
    }

    #[test]
    fn the_decrypted_premaster_is_taken_only_whole_and_with_the_version() {
        let random = [0xaa; RSA_PREMASTER_LEN];
        let mut block = [0u8; 64];
        block[0] = 3;
        block[1] = 3;
        block[2..48].fill(0x55);
        let mut out = [0u8; RSA_PREMASTER_LEN];
        select_premaster(&block, &48, 0x0303, &random, &mut out);
        assert_eq!(out[..], block[..48]);
        for (length, version) in [(47, 0x0303), (49, 0x0303), (0, 0x0303), (48, 0x0302)] {
            select_premaster(&block, &length, version, &random, &mut out);
            assert_eq!(out, random, "{length} {version:#06x}");
        }
        // Either byte of the version wrong: 03 01, then 02 03 and 00 03.
        for version in [[3, 1], [2, 3], [0, 3]] {
            block[..2].copy_from_slice(&version);
            select_premaster(&block, &48, 0x0303, &random, &mut out);
            assert_eq!(out, random, "{version:?}");
        }
        // No block, or one too short to hold the secret: the random bytes.
        block[..2].copy_from_slice(&[3, 3]);
        take_premaster(&block, &48, &random, 0x0303, &mut out);
        assert_eq!(out[..], block[..48]);
        for short in [&[][..], &block[..47]] {
            take_premaster(short, &48, &random, 0x0303, &mut out);
            assert_eq!(out, random);
        }
    }
}
