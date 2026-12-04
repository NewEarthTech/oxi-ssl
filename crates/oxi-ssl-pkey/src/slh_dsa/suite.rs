//! The hash functions H_msg, PRF, PRF_msg, F, H and T_l (FIPS 205 section
//! 4.1), instantiated with SHAKE256 (section 11.1) or SHA-2 (section 11.2).
//!
//! A message reaches PRF_msg and H_msg as a list of pieces hashed back to
//! back, so that the external functions can sign `0 ‖ len(ctx) ‖ ctx ‖ M`
//! without copying M.

use oxi_ssl_hash::{Digest, Hmac, Sha256, Shake256, Xof, XofReader, keccak_f1600};
use zeroize::Zeroizing;

use super::address::Address;

/// One instantiation of the six functions for n = `N` bytes, keyed by
/// PK.seed.
pub(super) trait Suite<const N: usize> {
    /// The functions for the key whose public seed is `pk_seed`.
    fn new(pk_seed: &[u8; N]) -> Self;

    /// PRF(PK.seed, SK.seed, ADRS), written into `out`. The output is
    /// secret, so it goes straight to where the caller keeps it.
    fn prf(&self, adrs: Address, sk_seed: &[u8; N], out: &mut [u8; N]);

    /// F(PK.seed, ADRS, x), written over `x`. WOTS+ chains run in place,
    /// so a secret chain value is never copied out of its slot.
    fn f(&self, adrs: Address, x: &mut [u8; N]);

    /// H(PK.seed, ADRS, left ‖ right).
    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N];

    /// T_l(PK.seed, ADRS, nodes), where l is `nodes.len()`.
    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N];

    /// PRF_msg(SK.prf, opt_rand, M), with M the concatenation of `message`.
    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N];

    /// H_msg(R, PK.seed, PK.root, M) into `out`, which is m bytes long.
    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]);
}

/// The SHA-2 instantiation. `L` is SHA-256 for security category 1 (section
/// 11.2.1) and SHA-512 for categories 3 and 5 (section 11.2.2); F and PRF
/// use SHA-256 in every category.
///
/// Every F, H, T_l and PRF input starts with the block `PK.seed ‖ toByte(0,
/// block − n)`, so each state below has compressed that block once, and
/// each call clones it instead of hashing PK.seed again.
pub(super) struct Sha2<L> {
    sha256: Sha256,
    large: L,
}

impl<L> Sha2<L> {
    /// SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRSc ‖ `input`) into
    /// `digest`, which PRF and F truncate to n bytes.
    fn sha256(&self, adrs: Address, input: &[u8], digest: &mut [u8; 32]) {
        let mut state = self.sha256.clone();
        state.update(&adrs.to_compressed());
        state.update(input);
        state.finalize_into(digest);
    }
}

impl<L: Digest, const N: usize> Suite<N> for Sha2<L> {
    fn new(pk_seed: &[u8; N]) -> Self {
        Self {
            sha256: seeded(pk_seed),
            large: seeded(pk_seed),
        }
    }

    fn prf(&self, adrs: Address, sk_seed: &[u8; N], out: &mut [u8; N]) {
        let mut digest = Zeroizing::new([0u8; 32]);
        self.sha256(adrs, sk_seed, &mut digest);
        truncate_into(&*digest, out);
    }

    fn f(&self, adrs: Address, x: &mut [u8; N]) {
        let mut digest = Zeroizing::new([0u8; 32]);
        self.sha256(adrs, x, &mut digest);
        truncate_into(&*digest, x);
    }

    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut state = self.large.clone();
        state.update(&adrs.to_compressed());
        state.update(left);
        state.update(right);
        let mut digest = L::ZEROED_OUTPUT;
        state.finalize_into(&mut digest);
        let mut out = [0u8; N];
        truncate_into(digest.as_ref(), &mut out);
        out
    }

    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N] {
        let mut state = self.large.clone();
        state.update(&adrs.to_compressed());
        state.update(nodes.as_flattened());
        let mut digest = L::ZEROED_OUTPUT;
        state.finalize_into(&mut digest);
        let mut out = [0u8; N];
        truncate_into(digest.as_ref(), &mut out);
        out
    }

    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N] {
        let mut mac = Hmac::<L>::default();
        mac.set_key(sk_prf);
        mac.update(opt_rand);
        for piece in message {
            mac.update(piece);
        }
        let mut tag = Zeroizing::new(L::ZEROED_OUTPUT);
        mac.finalize_into(&mut tag);
        let mut r = [0u8; N];
        truncate_into((*tag).as_ref(), &mut r);
        r
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]) {
        let mut state = L::default();
        state.update(r);
        state.update(pk_seed);
        state.update(pk_root);
        for piece in message {
            state.update(piece);
        }
        let mut inner = L::ZEROED_OUTPUT;
        state.finalize_into(&mut inner);
        // MGF1 (RFC 8017 appendix B.2.1) with seed R ‖ PK.seed ‖ inner.
        let mut block = L::ZEROED_OUTPUT;
        for (counter, chunk) in (0u32..).zip(out.chunks_mut(L::OUTPUT_LEN)) {
            state.update(r);
            state.update(pk_seed);
            state.update(inner.as_ref());
            state.update(&counter.to_be_bytes());
            state.finalize_into(&mut block);
            for (byte, value) in chunk.iter_mut().zip(block.as_ref()) {
                *byte = *value;
            }
        }
    }
}

/// A `D` state that has absorbed `PK.seed ‖ toByte(0, block − n)`, one full
/// block.
fn seeded<D: Digest, const N: usize>(pk_seed: &[u8; N]) -> D {
    const ZEROS: [u8; 128] = [0; 128];
    let mut state = D::default();
    state.update(pk_seed);
    state.update(&ZEROS[..D::BLOCK_LEN - N]);
    state
}

/// Trunc_n: the first `N` bytes of `digest`, into `out`.
fn truncate_into<const N: usize>(digest: &[u8], out: &mut [u8; N]) {
    for (byte, value) in out.iter_mut().zip(digest) {
        *byte = *value;
    }
}

/// The SHAKE256 instantiation (section 11.1).
pub(super) struct Shake<const N: usize> {
    pk_seed: [u8; N],
}

impl<const N: usize> Shake<N> {
    /// SHAKE256(PK.seed ‖ ADRS ‖ pieces, 8n).
    fn sponge(&self, adrs: Address, pieces: &[&[u8]]) -> [u8; N] {
        let mut state = Shake256::default();
        state.update(&self.pk_seed);
        state.update(&adrs.to_bytes());
        for piece in pieces {
            state.update(piece);
        }
        squeeze(&mut state)
    }

    /// SHAKE256(PK.seed ‖ ADRS ‖ nodes) for an input that fits in one
    /// block of the 136-byte rate, as the inputs of F, H and PRF do (at most
    /// 3n + 32 = 128 bytes), permuted in `state`, whose first n bytes are
    /// then the output ([`squeeze_lanes`]). The input, a whole number of
    /// 8-byte lanes since n is, goes straight into the zeroed state,
    /// followed by the SHAKE suffix and pad10*1 (FIPS 202 sections 5.1 and
    /// 6.2), and one permutation gives the output. This skips the general
    /// sponge's bookkeeping of a partial block; the byte-at-a-time sponge it
    /// was written against made F take about 1.4 times as long as the
    /// permutation alone.
    fn one_block<const PARTS: usize>(
        &self,
        adrs: Address,
        nodes: [&[u8; N]; PARTS],
        state: &mut [u64; 25],
    ) {
        const RATE: usize = 136;
        let used = const {
            let used = N * (1 + PARTS) + 32;
            assert!(
                N.is_multiple_of(8) && used < RATE,
                "the input must be whole lanes and leave room for the padding"
            );
            used / 8
        };
        let adrs = adrs.to_bytes();
        let input = self
            .pk_seed
            .as_chunks::<8>()
            .0
            .iter()
            .chain(adrs.as_chunks::<8>().0)
            .chain(nodes.iter().flat_map(|node| node.as_chunks::<8>().0));
        for (lane, word) in state.iter_mut().zip(input) {
            *lane = u64::from_le_bytes(*word);
        }
        state[used] ^= 0x1f;
        state[RATE / 8 - 1] ^= 0x80 << 56;
        keccak_f1600(state);
    }
}

/// The first `N` bytes of a Keccak state, the output of one squeeze, into
/// `out`.
fn squeeze_lanes<const N: usize>(state: &[u64; 25], out: &mut [u8; N]) {
    for (chunk, lane) in out.chunks_mut(8).zip(state) {
        for (byte, value) in chunk.iter_mut().zip(lane.to_le_bytes()) {
            *byte = value;
        }
    }
}

impl<const N: usize> Suite<N> for Shake<N> {
    fn new(pk_seed: &[u8; N]) -> Self {
        Self { pk_seed: *pk_seed }
    }

    fn prf(&self, adrs: Address, sk_seed: &[u8; N], out: &mut [u8; N]) {
        let mut state = Zeroizing::new([0u64; 25]);
        self.one_block(adrs, [sk_seed], &mut state);
        squeeze_lanes(&state, out);
    }

    fn f(&self, adrs: Address, x: &mut [u8; N]) {
        let mut state = Zeroizing::new([0u64; 25]);
        self.one_block(adrs, [&*x], &mut state);
        squeeze_lanes(&state, x);
    }

    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut state = Zeroizing::new([0u64; 25]);
        self.one_block(adrs, [left, right], &mut state);
        let mut out = [0u8; N];
        squeeze_lanes(&state, &mut out);
        out
    }

    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N] {
        self.sponge(adrs, &[nodes.as_flattened()])
    }

    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N] {
        let mut state = Shake256::default();
        state.update(sk_prf);
        state.update(opt_rand);
        for piece in message {
            state.update(piece);
        }
        squeeze(&mut state)
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]) {
        let mut state = Shake256::default();
        state.update(r);
        state.update(pk_seed);
        state.update(pk_root);
        for piece in message {
            state.update(piece);
        }
        state.reader().read(out);
    }
}

/// The first `N` bytes of output of the message `state` has absorbed.
fn squeeze<const N: usize>(state: &mut Shake256) -> [u8; N] {
    let mut out = [0u8; N];
    state.reader().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::{Shake, Suite};
    use crate::slh_dsa::address::{Address, Kind};

    fn agree<const N: usize>() {
        let pk_seed: [u8; N] = core::array::from_fn(|i| i as u8);
        let left: [u8; N] = core::array::from_fn(|i| 0x80 | i as u8);
        let right: [u8; N] = core::array::from_fn(|i| 0x40 ^ i as u8);
        let shake = <Shake<N> as Suite<N>>::new(&pk_seed);
        let mut adrs = Address::new(3, 0x0102_0304_0506_0708).with_kind(Kind::Tree);
        adrs.set_tree_index(77);
        let mut x = left;
        shake.f(adrs, &mut x);
        assert_eq!(x, shake.sponge(adrs, &[&left]), "F, n = {N}");
        let mut x = left;
        shake.prf(adrs, &right, &mut x);
        assert_eq!(x, shake.sponge(adrs, &[&right]), "PRF, n = {N}");
        assert_eq!(
            shake.h(adrs, &left, &right),
            shake.sponge(adrs, &[&left, &right]),
            "H, n = {N}"
        );
    }

    #[test]
    fn one_block_shake_matches_the_sponge_for_every_n() {
        agree::<16>();
        agree::<24>();
        agree::<32>();
    }
}
