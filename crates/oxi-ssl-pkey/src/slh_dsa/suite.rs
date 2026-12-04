//! The hash functions H_msg, PRF, PRF_msg, F, H and T_l (FIPS 205 section
//! 4.1), instantiated with SHAKE256 (section 11.1) or SHA-2 (section 11.2).
//!
//! A message reaches PRF_msg and H_msg as a list of pieces hashed back to
//! back, so that the external functions can sign `0 ‖ len(ctx) ‖ ctx ‖ M`
//! without copying M.

use oxi_ssl_hash::{Digest, Hmac, Sha256, Shake256, Xof, XofReader};
use zeroize::Zeroize;

use super::address::Address;

/// One instantiation of the six functions for n = `N` bytes, keyed by
/// PK.seed.
pub(super) trait Suite<const N: usize> {
    /// The functions for the key whose public seed is `pk_seed`.
    fn new(pk_seed: &[u8; N]) -> Self;

    /// PRF(PK.seed, SK.seed, ADRS). The output is secret.
    fn prf(&self, adrs: Address, sk_seed: &[u8; N]) -> [u8; N];

    /// F(PK.seed, ADRS, M1).
    fn f(&self, adrs: Address, m: &[u8; N]) -> [u8; N];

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

impl<L: Digest, const N: usize> Suite<N> for Sha2<L> {
    fn new(pk_seed: &[u8; N]) -> Self {
        Self {
            sha256: seeded(pk_seed),
            large: seeded(pk_seed),
        }
    }

    fn prf(&self, adrs: Address, sk_seed: &[u8; N]) -> [u8; N] {
        let mut state = self.sha256.clone();
        state.update(&adrs.to_compressed());
        state.update(sk_seed);
        let mut digest = state.finalize();
        let out = truncate(&digest);
        digest.zeroize();
        out
    }

    fn f(&self, adrs: Address, m: &[u8; N]) -> [u8; N] {
        let mut state = self.sha256.clone();
        state.update(&adrs.to_compressed());
        state.update(m);
        truncate(&state.finalize())
    }

    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut state = self.large.clone();
        state.update(&adrs.to_compressed());
        state.update(left);
        state.update(right);
        truncate(state.finalize().as_ref())
    }

    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N] {
        let mut state = self.large.clone();
        state.update(&adrs.to_compressed());
        state.update(nodes.as_flattened());
        truncate(state.finalize().as_ref())
    }

    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N] {
        let mut mac = Hmac::<L>::new(sk_prf);
        mac.update(opt_rand);
        for piece in message {
            mac.update(piece);
        }
        let mut tag = mac.finalize();
        let out = truncate(tag.as_ref());
        tag.as_mut().zeroize();
        out
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]) {
        let mut inner = L::default();
        inner.update(r);
        inner.update(pk_seed);
        inner.update(pk_root);
        for piece in message {
            inner.update(piece);
        }
        let inner = inner.finalize();
        // MGF1 (RFC 8017 appendix B.2.1) with seed R ‖ PK.seed ‖ inner.
        for (counter, chunk) in (0u32..).zip(out.chunks_mut(L::OUTPUT_LEN)) {
            let mut block = L::default();
            block.update(r);
            block.update(pk_seed);
            block.update(inner.as_ref());
            block.update(&counter.to_be_bytes());
            let block = block.finalize();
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

/// The first `N` bytes of `digest`, Trunc_n.
fn truncate<const N: usize>(digest: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    for (byte, value) in out.iter_mut().zip(digest) {
        *byte = *value;
    }
    out
}

/// The SHAKE256 instantiation (section 11.1).
pub(super) struct Shake<const N: usize> {
    pk_seed: [u8; N],
}

impl<const N: usize> Shake<N> {
    /// SHAKE256(PK.seed ‖ ADRS ‖ pieces, 8n).
    fn tweak(&self, adrs: Address, pieces: &[&[u8]]) -> [u8; N] {
        let mut state = Shake256::default();
        state.update(&self.pk_seed);
        state.update(&adrs.to_bytes());
        for piece in pieces {
            state.update(piece);
        }
        squeeze(state)
    }
}

impl<const N: usize> Suite<N> for Shake<N> {
    fn new(pk_seed: &[u8; N]) -> Self {
        Self { pk_seed: *pk_seed }
    }

    fn prf(&self, adrs: Address, sk_seed: &[u8; N]) -> [u8; N] {
        self.tweak(adrs, &[sk_seed])
    }

    fn f(&self, adrs: Address, m: &[u8; N]) -> [u8; N] {
        self.tweak(adrs, &[m])
    }

    fn h(&self, adrs: Address, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        self.tweak(adrs, &[left, right])
    }

    fn t(&self, adrs: Address, nodes: &[[u8; N]]) -> [u8; N] {
        self.tweak(adrs, &[nodes.as_flattened()])
    }

    fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], message: &[&[u8]]) -> [u8; N] {
        let mut state = Shake256::default();
        state.update(sk_prf);
        state.update(opt_rand);
        for piece in message {
            state.update(piece);
        }
        squeeze(state)
    }

    fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], message: &[&[u8]], out: &mut [u8]) {
        let mut state = Shake256::default();
        state.update(r);
        state.update(pk_seed);
        state.update(pk_root);
        for piece in message {
            state.update(piece);
        }
        state.finalize_xof().read(out);
    }
}

fn squeeze<const N: usize>(state: Shake256) -> [u8; N] {
    let mut out = [0u8; N];
    state.finalize_xof().read(&mut out);
    out
}
