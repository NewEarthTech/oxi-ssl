//! HMAC_DRBG (NIST SP 800-90A Rev. 1 §10.1.2) as a deterministic
//! generator, and OpenSSL's HMAC-DRBG-KDF built on it.
//!
//! [`HmacDrbg`] holds the working state `(K, V)` and runs the standard's
//! instantiate, reseed, and generate algorithms on inputs the caller gives;
//! it draws no entropy of its own and keeps no reseed counter. [`derive()`]
//! is the KDF: instantiate with the entropy input and the nonce, then
//! generate the output in one request, of any length.
//!
//! `K` and `V` live in one zeroizing heap allocation, and every step runs
//! under a stack wipe.

use alloc::boxed::Box;

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Algorithm, Digest, Error, Hmac};

/// The working state of HMAC_DRBG over the hash `D`.
pub struct HmacDrbg<D: Digest> {
    state: Box<State<D>>,
}

struct State<D: Digest> {
    key: Zeroizing<D::Output>,
    v: Zeroizing<D::Output>,
    mac: Hmac<D>,
}

impl<D: Digest> HmacDrbg<D> {
    /// HMAC_DRBG_Instantiate_algorithm (§10.1.2.3): `K = 0x00...`, `V =
    /// 0x01...`, then the update with `entropy | nonce | personalization`.
    pub fn new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut state = Box::new(State {
            key: Zeroizing::new(D::ZEROED_OUTPUT),
            v: Zeroizing::new(D::ZEROED_OUTPUT),
            mac: Hmac::default(),
        });
        wiping_stack::<KDF_STACK_WORDS, _>(|| {
            instantiate::<D>(&mut state, &[entropy, nonce, personalization]);
        });
        Self { state }
    }

    /// HMAC_DRBG_Reseed_algorithm (§10.1.2.4): the update with `entropy |
    /// additional`.
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) {
        let state = &mut self.state;
        wiping_stack::<KDF_STACK_WORDS, _>(|| update::<D>(state, &[entropy, additional]));
    }

    /// HMAC_DRBG_Generate_algorithm (§10.1.2.5): fills `out`, with the
    /// additional input `additional`, which may be empty. The standard
    /// limits a request to 2^19 bits; this one does not, as OpenSSL's KDF
    /// does not.
    pub fn generate(&mut self, additional: &[u8], out: &mut [u8]) {
        let state = &mut self.state;
        wiping_stack::<KDF_STACK_WORDS, _>(|| generate::<D>(state, additional, out));
    }
}

impl<D: Digest> core::fmt::Debug for HmacDrbg<D> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HmacDrbg").finish_non_exhaustive()
    }
}

/// The instantiation's first state and its update. Out of line, so the
/// constant-time scan (scripts/ct-scans/kdfs.scan) roots it for each hash.
#[inline(never)]
fn instantiate<D: Digest>(state: &mut State<D>, seed: &[&[u8]]) {
    (*state.key).as_mut().fill(0);
    (*state.v).as_mut().fill(1);
    update::<D>(state, seed);
}

/// HMAC_DRBG_Update (§10.1.2.2) with `provided` the parts of the provided
/// data joined: `K = HMAC(K, V | 0x00 | provided)`, `V = HMAC(K, V)`, and,
/// when the provided data is not empty, the same again with 0x01. Out of
/// line, so the constant-time scan roots it, as it does a reseed.
#[inline(never)]
fn update<D: Digest>(state: &mut State<D>, provided: &[&[u8]]) {
    let empty = provided.iter().all(|part| part.is_empty());
    for round in [0u8, 1] {
        if round == 1 && empty {
            break;
        }
        state.mac.rekey((*state.key).as_ref());
        state.mac.absorb((*state.v).as_ref());
        state.mac.absorb(&[round]);
        for part in provided {
            state.mac.absorb(part);
        }
        state.mac.finish_into(&mut state.key);
        state.mac.rekey((*state.key).as_ref());
        state.mac.absorb((*state.v).as_ref());
        state.mac.finish_into(&mut state.v);
    }
}

/// The generate algorithm. Out of line, so the constant-time scan roots it
/// for each hash.
#[inline(never)]
fn generate<D: Digest>(state: &mut State<D>, additional: &[u8], out: &mut [u8]) {
    if !additional.is_empty() {
        update::<D>(state, &[additional]);
    }
    state.mac.rekey((*state.key).as_ref());
    for chunk in out.chunks_mut(D::OUTPUT_LEN) {
        state.mac.absorb((*state.v).as_ref());
        state.mac.finish_into(&mut state.v);
        chunk.copy_from_slice(&(*state.v).as_ref()[..chunk.len()]);
    }
    update::<D>(state, &[additional]);
}

/// OpenSSL's HMAC-DRBG-KDF: HMAC_DRBG over `D` instantiated with `entropy`
/// and `nonce` and no personalization string, then one request of
/// `out.len()` bytes with no additional input.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `entropy` or `nonce` is empty, which
/// OpenSSL refuses. `out` is then unchanged.
pub fn derive<D: Digest>(entropy: &[u8], nonce: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if entropy.is_empty() || nonce.is_empty() {
        return Err(Error::InvalidParameter);
    }
    HmacDrbg::<D>::new(entropy, nonce, &[]).generate(&[], out);
    Ok(())
}

/// [`derive()`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive()`].
pub fn derive_dyn(
    algorithm: Algorithm,
    entropy: &[u8],
    nonce: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive::<D>(entropy, nonce, out))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{HmacDrbg, derive_dyn};
    use crate::{Algorithm, Error, Hmac, Sha256};

    fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::default();
        mac.set_key(key);
        for part in parts {
            mac.update(part);
        }
        let mut out = [0u8; 32];
        mac.finalize_into(&mut out);
        out.to_vec()
    }

    /// SP 800-90A §10.1.2, written out for SHA-256 and 40 bytes.
    #[test]
    fn the_kdf_follows_sp_800_90a() {
        let seed = b"entropynonce";
        let (mut k, mut v) = ([0u8; 32].to_vec(), [1u8; 32].to_vec());
        for round in [0u8, 1] {
            k = hmac(&k, &[&v, &[round], seed]);
            v = hmac(&k, &[&v]);
        }
        let mut expected = Vec::new();
        while expected.len() < 40 {
            v = hmac(&k, &[&v]);
            expected.extend_from_slice(&v);
        }
        let mut out = [0u8; 40];
        derive_dyn(Algorithm::Sha256, b"entropy", b"nonce", &mut out).expect("valid");
        assert_eq!(out[..], expected[..40]);
    }

    #[test]
    fn requests_continue_from_the_state_after_the_last() {
        let mut drbg = HmacDrbg::<Sha256>::new(b"e", b"n", b"p");
        let (mut first, mut second) = ([0u8; 10], [0u8; 10]);
        drbg.generate(b"", &mut first);
        drbg.generate(b"", &mut second);
        assert_ne!(first, second);
        let mut out = [4u8; 8];
        assert_eq!(
            derive_dyn(Algorithm::Sha256, b"", b"n", &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            derive_dyn(Algorithm::Sha256, b"e", b"", &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(out, [4; 8]);
    }
}
