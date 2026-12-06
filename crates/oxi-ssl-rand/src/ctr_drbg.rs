//! CTR_DRBG with AES-256 and the derivation function (NIST SP 800-90A Rev. 1,
//! §10.2.1 and §10.3.2), the DRBG OpenSSL uses by default.

use alloc::boxed::Box;
use core::fmt;

use oxi_ssl_symm::{Aes256, BLOCK_SIZE};
use zeroize::Zeroize;

use crate::{EntropySource, Error, Rng};

/// keylen: AES-256.
const KEY_LEN: usize = 32;

/// seedlen = outlen + keylen (SP 800-90A Table 3).
const SEED_LEN: usize = BLOCK_SIZE + KEY_LEN;

/// Bytes of entropy input drawn from the source for each (re)seed: the
/// 256-bit security strength (OpenSSL's `min_entropylen`).
const ENTROPY_LEN: usize = 32;

/// Bytes of nonce drawn at instantiation: half the security strength
/// (SP 800-90A §8.6.7; OpenSSL's `min_noncelen`). EVP_RAND(7) calls the
/// 48 bytes of entropy and nonce "one and a half times the security
/// strength of the DRBG. The extra half is used for the nonce during
/// instantiation."
const NONCE_LEN: usize = 16;

/// Most bytes one generate request returns (OpenSSL's `max_request`; within
/// SP 800-90A's limit of 2^19 bits per request for CTR_DRBG).
const MAX_REQUEST: usize = 1 << 16;

/// Generate requests allowed between reseeds (OpenSSL's `reseed_requests`
/// for the public and private DRBGs that RAND_bytes(3) and
/// RAND_priv_bytes(3) use).
const RESEED_INTERVAL: u64 = 1 << 16;

/// Longest entropy input, nonce, personalization string, or additional input
/// accepted, in bytes (OpenSSL's `max_entropylen`, `max_noncelen`,
/// `max_perslen`, and `max_adinlen`).
const MAX_INPUT_LEN: usize = 0x7fff_ffff;

/// The fixed key of Block_Cipher_df: `leftmost(0x00010203...1F, keylen)`
/// (SP 800-90A §10.3.2 step 8).
const DF_KEY: [u8; KEY_LEN] = {
    let mut key = [0u8; KEY_LEN];
    let mut i = 0;
    while i < KEY_LEN {
        key[i] = i as u8;
        i += 1;
    }
    key
};

/// CTR_DRBG from NIST SP 800-90A Rev. 1 with AES-256 and the derivation
/// function, fed by an [`EntropySource`].
///
/// # Defaults
///
/// The configuration matches OpenSSL's default DRBG ("CTR-DRBG" with
/// "AES-256-CTR", RAND_set_DRBG_type(3); derivation function on,
/// EVP_RAND-CTR-DRBG(7)). The man pages name the parameters but not their
/// values; the values below are what `openssl list -random-instances
/// -verbose` reports for the public and private DRBGs on OpenSSL 4.1.1 and
/// 3.5.10.
///
/// | Parameter | Value |
/// |---|---|
/// | security strength | 256 bits |
/// | entropy input per (re)seed (`min_entropylen`) | 32 bytes |
/// | nonce at instantiation (`min_noncelen`) | 16 bytes |
/// | bytes per generate request (`max_request`) | 65,536 |
/// | generate requests between reseeds (`reseed_requests`) | 65,536 |
/// | longest input (`max_perslen`, `max_adinlen`, ...) | 2^31 - 1 bytes |
///
/// The counter field is the whole 128-bit V (ctr_len = blocklen). OpenSSL
/// also reseeds after a time interval (`reseed_time_interval`, 420 seconds);
/// this DRBG has no clock, so it reseeds by request count and on demand only.
///
/// # Reseeding and prediction resistance
///
/// A generate request that finds the reseed interval used up reseeds from the
/// source first. With prediction resistance on, every generate request
/// reseeds first. Either way the reseed takes the request's additional input
/// and the request then generates without it (SP 800-90A §9.3.1 step 7).
///
/// The working state (the expanded key and V) is zeroized on drop. The
/// expanded key lives on the heap, so moving a `CtrDrbg` copies a pointer to
/// it, not the key.
pub struct CtrDrbg<E> {
    source: E,
    key: Aes256,
    v: u128,
    reseed_counter: u64,
    prediction_resistance: bool,
}

impl<E: EntropySource> CtrDrbg<E> {
    /// Instantiate from the source: 32 bytes of entropy input and a 16-byte
    /// nonce, drawn in one 48-byte request, then `personalization`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EntropyUnavailable`] when the source fails, and
    /// [`Error::InvalidInputLength`] when `personalization` is longer than
    /// 2^31 - 1 bytes.
    pub fn new(mut source: E, personalization: &[u8]) -> Result<Self, Error> {
        let mut seed = [0u8; ENTROPY_LEN + NONCE_LEN];
        let drbg = source.fill_entropy(&mut seed).and_then(|()| {
            let (entropy_input, nonce) = seed.split_at(ENTROPY_LEN);
            Self::instantiate(source, entropy_input, nonce, personalization)
        });
        seed.zeroize();
        drbg
    }

    /// CTR_DRBG_Instantiate_algorithm (SP 800-90A §10.2.1.3.2) on the given
    /// inputs: the deterministic constructor that known-answer tests drive.
    /// Later reseeds draw from `source`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInputLength`] when `entropy_input` is shorter
    /// than 32 bytes, `nonce` is shorter than 16 bytes, any input is longer
    /// than 2^31 - 1 bytes, or the three inputs together are longer than
    /// 2^32 - 1 bytes, the most Block_Cipher_df's 32-bit length field holds.
    pub fn instantiate(
        source: E,
        entropy_input: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<Self, Error> {
        check_len(entropy_input, ENTROPY_LEN)?;
        check_len(nonce, NONCE_LEN)?;
        check_len(personalization, 0)?;
        let mut drbg = Self {
            source,
            key: Aes256::new(&[0; KEY_LEN]),
            v: 0,
            reseed_counter: 1,
            prediction_resistance: false,
        };
        seed(
            &mut drbg.key,
            &mut drbg.v,
            &[entropy_input, nonce, personalization],
        )?;
        Ok(drbg)
    }

    /// Turn prediction resistance on or off: with it on, every generate
    /// request first reseeds from the source.
    pub fn set_prediction_resistance(&mut self, enabled: bool) {
        self.prediction_resistance = enabled;
    }

    /// Reseed with 32 bytes of entropy input from the source and
    /// `additional` input.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EntropyUnavailable`] when the source fails, and
    /// [`Error::InvalidInputLength`] when `additional` is longer than
    /// 2^31 - 1 bytes. The state is unchanged on error.
    pub fn reseed(&mut self, additional: &[u8]) -> Result<(), Error> {
        let mut entropy_input = [0u8; ENTROPY_LEN];
        let result = self
            .source
            .fill_entropy(&mut entropy_input)
            .and_then(|()| self.reseed_with_entropy(&entropy_input, additional));
        entropy_input.zeroize();
        result
    }

    /// CTR_DRBG_Reseed_algorithm (SP 800-90A §10.2.1.4.2) on the given
    /// entropy input: the deterministic reseed that known-answer tests drive.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInputLength`] when `entropy_input` is shorter
    /// than 32 bytes or either input is longer than 2^31 - 1 bytes.
    pub fn reseed_with_entropy(
        &mut self,
        entropy_input: &[u8],
        additional: &[u8],
    ) -> Result<(), Error> {
        check_len(entropy_input, ENTROPY_LEN)?;
        check_len(additional, 0)?;
        seed(&mut self.key, &mut self.v, &[entropy_input, additional])?;
        self.reseed_counter = 1;
        Ok(())
    }

    /// Fill `out` with random bytes, mixing in `additional` input (empty for
    /// none).
    ///
    /// A request longer than 65,536 bytes is split into requests of 65,536
    /// bytes and a shorter last one. Each is a separate SP 800-90A generate
    /// request with the same additional input, and each counts toward the
    /// reseed interval. An empty `out` makes no request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EntropyUnavailable`] when a reseed is due and the
    /// source fails, and [`Error::InvalidInputLength`] when `additional` is
    /// longer than 2^31 - 1 bytes. Requests before the failing one have
    /// already filled their part of `out`.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), Error> {
        check_len(additional, 0)?;
        for request in out.chunks_mut(MAX_REQUEST) {
            self.generate_request(request, additional)?;
        }
        Ok(())
    }

    /// One generate request of at most [`MAX_REQUEST`] bytes, reseeding
    /// first when the interval is used up or prediction resistance is on
    /// (SP 800-90A §9.3.1).
    fn generate_request(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), Error> {
        if self.prediction_resistance || self.reseed_counter > RESEED_INTERVAL {
            self.reseed(additional)?;
            self.generate_algorithm(out, &[])
        } else {
            self.generate_algorithm(out, additional)
        }
    }
}

impl<E> CtrDrbg<E> {
    /// CTR_DRBG_Generate_algorithm (SP 800-90A §10.2.1.5.2) without the
    /// reseed check, for a request of at most [`MAX_REQUEST`] bytes.
    fn generate_algorithm(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), Error> {
        generate(&mut self.key, &mut self.v, out, additional)?;
        self.reseed_counter += 1;
        Ok(())
    }
}

impl<E: EntropySource> Rng for CtrDrbg<E> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.generate(dest, &[])
    }
}

impl<E> fmt::Debug for CtrDrbg<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtrDrbg")
            .field("reseed_counter", &self.reseed_counter)
            .field("prediction_resistance", &self.prediction_resistance)
            .finish_non_exhaustive()
    }
}

impl<E> Drop for CtrDrbg<E> {
    fn drop(&mut self) {
        self.v.zeroize();
    }
}

// The working state, the key and V, is handled only by the functions below,
// which take it as parameters and are neither generic nor inlined: the
// constant-time scan (scripts/ct-scans/rand.scan) roots them in the
// library's IR, where no instance of the generic `CtrDrbg<E>` exists.

/// Block_Cipher_df on `parts`, then CTR_DRBG_Update with the seed material
/// it gives: the work on the inputs of CTR_DRBG_Instantiate_algorithm
/// (SP 800-90A §10.2.1.3.2) and CTR_DRBG_Reseed_algorithm (§10.2.1.4.2).
/// On error the key and V are unchanged.
#[inline(never)]
fn seed(key: &mut Aes256, v: &mut u128, parts: &[&[u8]]) -> Result<(), Error> {
    let mut seed_material = [0u8; SEED_LEN];
    block_cipher_df(parts, &mut seed_material)?;
    update(key, v, &seed_material);
    seed_material.zeroize();
    Ok(())
}

/// CTR_DRBG_Generate_algorithm (SP 800-90A §10.2.1.5.2) on the key and V,
/// without the reseed check and the reseed counter, for a request of at
/// most [`MAX_REQUEST`] bytes.
#[inline(never)]
fn generate(
    key: &mut Aes256,
    v: &mut u128,
    out: &mut [u8],
    additional: &[u8],
) -> Result<(), Error> {
    let mut additional_input = [0u8; SEED_LEN];
    if !additional.is_empty() {
        block_cipher_df(&[additional], &mut additional_input)?;
        update(key, v, &additional_input);
    }
    let mut blocks = [[0u8; BLOCK_SIZE]; 4];
    for chunk in out.chunks_mut(blocks.len() * BLOCK_SIZE) {
        let used = &mut blocks[..chunk.len().div_ceil(BLOCK_SIZE)];
        for block in used.iter_mut() {
            *block = next_counter_block(v);
        }
        key.encrypt_blocks(used);
        chunk.copy_from_slice(&used.as_flattened()[..chunk.len()]);
    }
    blocks.zeroize();
    update(key, v, &additional_input);
    additional_input.zeroize();
    Ok(())
}

/// Increment V modulo 2^128 and return it as a block.
fn next_counter_block(v: &mut u128) -> [u8; BLOCK_SIZE] {
    *v = v.wrapping_add(1);
    v.to_be_bytes()
}

/// CTR_DRBG_Update (SP 800-90A §10.2.1.2) on the key and V.
#[inline(never)]
fn update(key: &mut Aes256, v: &mut u128, provided_data: &[u8; SEED_LEN]) {
    let mut temp = [[0u8; BLOCK_SIZE]; SEED_LEN / BLOCK_SIZE];
    for block in &mut temp {
        *block = next_counter_block(v);
    }
    key.encrypt_blocks(&mut temp);
    for (byte, provided) in temp.as_flattened_mut().iter_mut().zip(provided_data) {
        *byte ^= provided;
    }
    let [key_left, key_right, new_v] = &temp;
    let mut new_key = join_key(key_left, key_right);
    *key = Aes256::new(&new_key);
    *v = u128::from_be_bytes(*new_v);
    new_key.zeroize();
    temp.zeroize();
}

/// The keylen bits `leftmost(temp, keylen)` that span two blocks of `temp`.
fn join_key(left: &[u8; BLOCK_SIZE], right: &[u8; BLOCK_SIZE]) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    for (byte, input) in key.iter_mut().zip(left.iter().chain(right)) {
        *byte = *input;
    }
    key
}

fn check_len(input: &[u8], min: usize) -> Result<(), Error> {
    if (min..=MAX_INPUT_LEN).contains(&input.len()) {
        Ok(())
    } else {
        Err(Error::InvalidInputLength)
    }
}

/// Block_Cipher_df (SP 800-90A §10.3.2) on the concatenation of `parts`,
/// writing seedlen bits into `requested_bits`, which is unchanged on error.
#[inline(never)]
fn block_cipher_df(parts: &[&[u8]], requested_bits: &mut [u8; SEED_LEN]) -> Result<(), Error> {
    let input_len = parts
        .iter()
        .try_fold(0usize, |total, part| total.checked_add(part.len()))
        .and_then(|total| u32::try_from(total).ok())
        .ok_or(Error::InvalidInputLength)?;
    let mut bcc = Bcc::new();
    bcc.absorb(&input_len.to_be_bytes());
    bcc.absorb(&(SEED_LEN as u32).to_be_bytes());
    for part in parts {
        bcc.absorb(part);
    }
    bcc.absorb(&[0x80]);
    let mut temp = bcc.finish();

    let [key_left, key_right, x] = &temp;
    let mut x = *x;
    let mut key = join_key(key_left, key_right);
    let cipher = Aes256::new(&key);
    key.zeroize();
    for chunk in requested_bits.as_chunks_mut::<BLOCK_SIZE>().0 {
        cipher.encrypt_blocks(core::slice::from_mut(&mut x));
        *chunk = x;
    }
    x.zeroize();
    temp.zeroize();
    Ok(())
}

/// The three BCC chains of Block_Cipher_df steps 9 to 11 (SP 800-90A
/// §10.3.3), run side by side over `S = L || N || input_string || 0x80`, each
/// chain starting with its own IV block `i || 0^96`. S streams through a
/// one-block buffer, so the input is never copied whole. The cipher, the
/// chains and the buffer live in one heap allocation, apart from the count
/// of buffered bytes, which is public: the constant-time scan
/// (scripts/ct-scans/rand.scan) counts heap memory as secret, and a count
/// beside them would read as secret too.
struct Bcc {
    state: Box<BccState>,
    filled: usize,
}

/// The secret part of a [`Bcc`].
struct BccState {
    cipher: Aes256,
    chains: [[u8; BLOCK_SIZE]; SEED_LEN / BLOCK_SIZE],
    block: [u8; BLOCK_SIZE],
}

impl Bcc {
    fn new() -> Self {
        let mut state = Box::new(BccState {
            cipher: Aes256::new(&DF_KEY),
            chains: [[0u8; BLOCK_SIZE]; SEED_LEN / BLOCK_SIZE],
            block: [0; BLOCK_SIZE],
        });
        for (i, chain) in (0u32..).zip(state.chains.iter_mut()) {
            chain[..4].copy_from_slice(&i.to_be_bytes());
        }
        let BccState { cipher, chains, .. } = &mut *state;
        cipher.encrypt_blocks(chains);
        Self { state, filled: 0 }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let (head, rest) = data.split_at(data.len().min(BLOCK_SIZE - self.filled));
            self.state.block[self.filled..self.filled + head.len()].copy_from_slice(head);
            self.filled += head.len();
            data = rest;
            if self.filled == BLOCK_SIZE {
                self.chain_block();
            }
        }
    }

    fn chain_block(&mut self) {
        let state = &mut *self.state;
        for chain in &mut state.chains {
            for (byte, input) in chain.iter_mut().zip(&state.block) {
                *byte ^= input;
            }
        }
        state.cipher.encrypt_blocks(&mut state.chains);
        self.filled = 0;
    }

    /// Pad S with zeros to a whole block (step 5) and return the chains:
    /// `temp`, keylen + outlen bits.
    fn finish(mut self) -> [[u8; BLOCK_SIZE]; SEED_LEN / BLOCK_SIZE] {
        if self.filled > 0 {
            self.state.block[self.filled..].fill(0);
            self.chain_block();
        }
        let chains = self.state.chains;
        self.state.chains.zeroize();
        self.state.block.zeroize();
        chains
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{CtrDrbg, ENTROPY_LEN, NONCE_LEN};
    use crate::{EntropySource, Error, Rng};

    /// A source that counts its calls and returns a counter pattern, or fails
    /// while `failing` is set.
    #[derive(Default)]
    struct CountingSource {
        calls: usize,
        failing: bool,
    }

    impl EntropySource for CountingSource {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), Error> {
            self.calls += 1;
            if self.failing {
                return Err(Error::EntropyUnavailable);
            }
            let tag = u8::try_from(self.calls % 256).unwrap_or(0);
            dest.fill(tag);
            Ok(())
        }
    }

    /// A source that always fails.
    struct FailingSource;

    impl EntropySource for FailingSource {
        fn fill_entropy(&mut self, _dest: &mut [u8]) -> Result<(), Error> {
            Err(Error::EntropyUnavailable)
        }
    }

    const ENTROPY: [u8; 48] = [0x11; 48];
    const NONCE: [u8; 16] = [0x22; 16];

    fn seeded() -> CtrDrbg<CountingSource> {
        CtrDrbg::instantiate(CountingSource::default(), &ENTROPY, &NONCE, b"pers").unwrap()
    }

    #[test]
    fn generate_splits_a_long_request_into_max_request_sized_requests() {
        let lengths = [65_536, 65_536, 100];
        let mut expected = Vec::new();
        let mut reference = seeded();
        for length in lengths {
            let mut part = vec![0u8; length];
            reference.generate_algorithm(&mut part, b"adin").unwrap();
            expected.extend_from_slice(&part);
        }

        let mut drbg = seeded();
        let mut out = vec![0u8; lengths.iter().sum()];
        drbg.generate(&mut out, b"adin").unwrap();
        assert!(
            out == expected,
            "split output differs from the spec's requests"
        );
    }

    /// Make `count` one-byte generate requests; return the source's calls.
    fn requests(drbg: &mut CtrDrbg<CountingSource>, count: usize) -> usize {
        let mut byte = [0u8; 1];
        for _ in 0..count {
            drbg.generate(&mut byte, &[]).unwrap();
        }
        drbg.source.calls
    }

    #[test]
    fn reseed_counter_forces_a_reseed_after_the_interval() {
        let mut drbg = CtrDrbg::new(CountingSource::default(), &[]).unwrap();
        assert_eq!(requests(&mut drbg, 65_536), 1, "reseeded too early");
        assert_eq!(requests(&mut drbg, 1), 2, "no reseed after the interval");
        assert_eq!(
            requests(&mut drbg, 65_535),
            2,
            "the forced reseed did not restart the interval"
        );
        assert_eq!(requests(&mut drbg, 1), 3, "no second forced reseed");

        drbg.reseed(&[]).unwrap();
        assert_eq!(drbg.source.calls, 4);
        assert_eq!(
            requests(&mut drbg, 65_536),
            4,
            "an explicit reseed did not restart the interval"
        );
        assert_eq!(requests(&mut drbg, 1), 5, "no reseed after the interval");
    }

    #[test]
    fn new_draws_entropy_and_nonce_in_one_request() {
        let drbg = CtrDrbg::new(CountingSource::default(), &[]).unwrap();
        assert_eq!(drbg.source.calls, 1);
    }

    #[test]
    fn new_matches_instantiate_with_the_sources_bytes() {
        let mut from_source = CtrDrbg::new(CountingSource::default(), b"p").unwrap();
        let mut explicit = CtrDrbg::instantiate(
            CountingSource::default(),
            &[1; ENTROPY_LEN],
            &[1; NONCE_LEN],
            b"p",
        )
        .unwrap();
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        from_source.fill_bytes(&mut a).unwrap();
        explicit.fill_bytes(&mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn prediction_resistance_reseeds_with_the_additional_input_on_every_request() {
        let mut drbg = seeded();
        drbg.set_prediction_resistance(true);
        let mut out = [0u8; 64];
        drbg.generate(&mut out, b"adin").unwrap();
        drbg.generate(&mut out, b"adin").unwrap();
        assert_eq!(drbg.source.calls, 2);

        let mut reference = seeded();
        reference
            .reseed_with_entropy(&[1; ENTROPY_LEN], b"adin")
            .unwrap();
        let mut expected = [0u8; 64];
        reference.generate(&mut expected, &[]).unwrap();
        reference
            .reseed_with_entropy(&[2; ENTROPY_LEN], b"adin")
            .unwrap();
        reference.generate(&mut expected, &[]).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn prediction_resistance_fails_the_request_when_the_source_fails() {
        let mut drbg = CtrDrbg::new(CountingSource::default(), &[]).unwrap();
        drbg.set_prediction_resistance(true);
        drbg.source.failing = true;
        let mut out = [0u8; 16];
        assert_eq!(drbg.generate(&mut out, &[]), Err(Error::EntropyUnavailable));
        assert_eq!(out, [0; 16], "returned output without fresh entropy");
    }

    #[test]
    fn a_due_reseed_that_fails_fails_the_request_and_is_retried() {
        let mut drbg = CtrDrbg::new(CountingSource::default(), &[]).unwrap();
        assert_eq!(requests(&mut drbg, 65_536), 1);
        drbg.source.failing = true;
        let mut byte = [0u8; 1];
        assert_eq!(
            drbg.generate(&mut byte, &[]),
            Err(Error::EntropyUnavailable)
        );
        assert_eq!(
            drbg.generate(&mut byte, &[]),
            Err(Error::EntropyUnavailable)
        );
        assert_eq!(drbg.source.calls, 3, "the second request did not retry");
        drbg.source.failing = false;
        assert_eq!(requests(&mut drbg, 1), 4, "the reseed was not retried");
    }

    #[test]
    fn new_fails_when_the_source_fails() {
        assert_eq!(
            CtrDrbg::new(FailingSource, &[]).err(),
            Some(Error::EntropyUnavailable)
        );
    }

    #[test]
    fn instantiate_rejects_short_entropy_input() {
        let result = CtrDrbg::instantiate(FailingSource, &[0; ENTROPY_LEN - 1], &NONCE, &[]);
        assert_eq!(result.err(), Some(Error::InvalidInputLength));
    }

    #[test]
    fn instantiate_rejects_a_short_nonce() {
        let result = CtrDrbg::instantiate(FailingSource, &ENTROPY, &[0; NONCE_LEN - 1], &[]);
        assert_eq!(result.err(), Some(Error::InvalidInputLength));
    }
}
