//! The key derivations of IKEv2 (RFC 7296 §2.13, §2.14, §2.17, §2.18),
//! with HMAC as the PRF, as OpenSSL's IKEV2KDF computes them:
//!
//! - [`skeyseed`]: `SKEYSEED = prf(Ni | Nr, g^ir)`;
//! - [`prf_plus`]: `prf+(K, S) = T1 | T2 | ...`, with `T1 = prf(K, S |
//!   0x01)` and `Tn = prf(K, Tn-1 | S | n)`, which gives the keys of the
//!   IKE SA from `SKEYSEED` and `Ni | Nr | SPIi | SPIr`, and the keying
//!   material of a child SA from `SK_d` and `[g^ir (new) |] Ni | Nr`;
//! - [`rekey_skeyseed`]: `SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr)`
//!   when the IKE SA is rekeyed.
//!
//! Every derivation runs under a stack wipe, and each block of output lives
//! in zeroizing storage.

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error, Hmac};

/// `SKEYSEED = prf(Ni | Nr, g^ir)` into `out`.
pub fn skeyseed<D: Digest>(shared_secret: &[u8], ni: &[u8], nr: &[u8], out: &mut D::Output) {
    let nonces = [ni, nr].concat();
    wiping_stack::<KDF_STACK_WORDS, _>(|| prf::<D>(&nonces, &[shared_secret], out));
}

/// `SKEYSEED = prf(SK_d, g^ir (new) | Ni | Nr)` into `out`, for rekeying.
pub fn rekey_skeyseed<D: Digest>(
    sk_d: &[u8],
    shared_secret: &[u8],
    ni: &[u8],
    nr: &[u8],
    out: &mut D::Output,
) {
    wiping_stack::<KDF_STACK_WORDS, _>(|| prf::<D>(sk_d, &[shared_secret, ni, nr], out));
}

/// HMAC under `key` over the parts of `message`. Out of line, so the
/// constant-time scan (scripts/ct-scans/kdfs.scan) roots it for each hash.
#[inline(never)]
fn prf<D: Digest>(key: &[u8], message: &[&[u8]], out: &mut D::Output) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(key);
    for part in message {
        mac.absorb(part);
    }
    mac.finish_into(out);
}

/// `prf+(key, S)` into `out`, with `S` the parts of `seed` joined.
///
/// # Errors
///
/// [`Error::OutputTooLong`] if `out` needs more than 255 blocks, the
/// counter's limit. `out` is then unchanged.
pub fn prf_plus<D: Digest>(key: &[u8], seed: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
    if out.len() > 255 * D::OUTPUT_LEN {
        return Err(Error::OutputTooLong);
    }
    wiping_stack::<KDF_STACK_WORDS, _>(|| prf_plus_blocks::<D>(key, seed, out));
    Ok(())
}

/// The blocks of [`prf_plus`]. Out of line, so the constant-time scan
/// roots it for each hash.
#[inline(never)]
fn prf_plus_blocks<D: Digest>(key: &[u8], seed: &[&[u8]], out: &mut [u8]) {
    let mut mac = Hmac::<D>::default();
    mac.rekey(key);
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    for (counter, chunk) in (1..=u8::MAX).zip(out.chunks_mut(D::OUTPUT_LEN)) {
        if counter > 1 {
            mac.absorb((*block).as_ref());
        }
        for part in seed {
            mac.absorb(part);
        }
        mac.absorb(&[counter]);
        mac.finish_into(&mut block);
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
    }
}

/// [`skeyseed`] with the hash chosen at run time, into `out`, which must be
/// [`Algorithm::output_len`] bytes long.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and
/// [`Error::WrongOutputLength`] if `out` is not the hash's length.
pub fn skeyseed_dyn(
    algorithm: Algorithm,
    shared_secret: &[u8],
    ni: &[u8],
    nr: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => {
        skeyseed::<D>(shared_secret, ni, nr, crate::algorithm::output_mut::<D>(out)?);
        Ok(())
    })
}

/// [`rekey_skeyseed`] with the hash chosen at run time, into `out`, which
/// must be [`Algorithm::output_len`] bytes long.
///
/// # Errors
///
/// As for [`skeyseed_dyn`].
pub fn rekey_skeyseed_dyn(
    algorithm: Algorithm,
    sk_d: &[u8],
    shared_secret: &[u8],
    ni: &[u8],
    nr: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => {
        rekey_skeyseed::<D>(sk_d, shared_secret, ni, nr, crate::algorithm::output_mut::<D>(out)?);
        Ok(())
    })
}

/// [`prf_plus`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`prf_plus`].
pub fn prf_plus_dyn(
    algorithm: Algorithm,
    key: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => prf_plus::<D>(key, seed, out))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{prf_plus_dyn, rekey_skeyseed_dyn, skeyseed_dyn};
    use crate::{Algorithm, Error, Hmac, Sha256};

    fn hmac(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::default();
        mac.set_key(key);
        mac.update(message);
        let mut out = [0u8; 32];
        mac.finalize_into(&mut out);
        out.to_vec()
    }

    #[test]
    fn the_derivations_follow_rfc_7296() {
        let mut out = [0u8; 32];
        skeyseed_dyn(Algorithm::Sha256, b"g^ir", b"Ni", b"Nr", &mut out).expect("valid");
        assert_eq!(out[..], hmac(b"NiNr", b"g^ir")[..]);
        rekey_skeyseed_dyn(Algorithm::Sha256, b"SK_d", b"g^ir", b"Ni", b"Nr", &mut out)
            .expect("valid");
        assert_eq!(out[..], hmac(b"SK_d", b"g^irNiNr")[..]);

        let mut keys = [0u8; 70];
        prf_plus_dyn(Algorithm::Sha256, b"K", &[b"S1", b"S2"], &mut keys).expect("valid");
        let t1 = hmac(b"K", b"S1S2\x01");
        let t2 = hmac(b"K", &[&t1[..], b"S1S2\x02"].concat());
        let t3 = hmac(b"K", &[&t2[..], b"S1S2\x03"].concat());
        assert_eq!(keys[..], [t1, t2, t3].concat()[..70]);
    }

    #[test]
    fn prf_plus_stops_at_255_blocks() {
        let mut out = alloc::vec![9u8; 255 * 32 + 1];
        assert_eq!(
            prf_plus_dyn(Algorithm::Sha256, b"K", &[b"S"], &mut out),
            Err(Error::OutputTooLong)
        );
        assert!(out.iter().all(|&b| b == 9));
        assert_eq!(
            prf_plus_dyn(Algorithm::Sha256, b"K", &[b"S"], &mut out[1..]),
            Ok(())
        );
        let mut short = [0u8; 31];
        assert_eq!(
            skeyseed_dyn(Algorithm::Sha256, b"g", b"n", b"n", &mut short),
            Err(Error::WrongOutputLength)
        );
    }
}
