//! ML-DSA's internal functions (FIPS 204 section 6, Algorithms 6 to 8),
//! written once over the matrix shape K × L.
//!
//! A [`Public`] key keeps the matrix Â, tr, and NTT(t1·2^d), which every
//! verification needs (section 3.6.3 allows storing Â). A [`Private`] key
//! keeps s1, s2, and t0 in NTT form, its public half, and its encoding.
//! Every element of T_q a key keeps is in the [`Scaled`] form that products
//! take, so it is scaled once, when the key is built.
//!
//! Every value of more than a few hundred bytes lives on the heap, in a
//! type with no `Drop` of its own, which `Box::new` writes straight into a
//! zeroed allocation (see [`Wiped`]). So no operation builds a key, a
//! candidate signature, or its working memory on the stack, and the stack
//! an operation uses, which the stack wipe in `mod.rs` must cover, stays
//! small.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

use oxi_ssl_hash::{Shake256, Xof, XofReader};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

use super::encoding::{Width, hint_bit_pack, hint_bit_unpack, pack, unpack};
use super::params::{D, Shape, T0_BITS, T1_BITS};
use super::poly::{
    Ntt, Poly, Product, Q, Scaled, inverse_ntt, mod_pm_q, mod_q, multiply, multiply_subtract, ntt,
    row_product, scale,
};
use super::rounding::power2round;
use super::sampling::{expand_a, expand_mask, expand_s, sample_in_ball};
use crate::reveal::reveal;

/// The most candidates Sign_internal tries before it fails: the least
/// bound FIPS 204 Appendix C (Table 3) allows, which a correct
/// implementation reaches with probability at most 2^−256.
const MAX_ATTEMPTS: usize = 814;

/// q as an unsigned representative.
const QU: u32 = Q as u32;

/// H (section 3.7): SHAKE256 of the concatenated `pieces`, `out.len()`
/// bytes long.
fn shake256(pieces: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::default();
    for piece in pieces {
        xof.update(piece);
    }
    xof.reader().read(out);
}

/// Absorbs w1Encode (Algorithm 28) of one polynomial of w1 into `hasher`.
fn absorb_w1(hasher: &mut Shake256, w1: &Poly, bits: Width) {
    let mut buffer = [0u8; Width::Bits6.packed_len()];
    let packed = &mut buffer[..bits.packed_len()];
    pack(w1, None, bits, packed);
    hasher.update(packed);
    buffer.zeroize();
}

/// Negative exactly when |x| ≥ `bound`, for x and bound within ±2^29:
/// bound − 1 − x and bound − 1 + x are both non-negative exactly when
/// |x| < bound.
///
/// A norm check ORs this over every value of its vector, so the OR is
/// negative exactly when some |x| reaches the bound. Every value is scanned
/// and none becomes a mask or a select: only the sign of the OR, the
/// answer, decides anything, through [`within`].
fn outside(x: i32, bound: i32) -> i32 {
    (bound - 1 - x) | (bound - 1 + x)
}

/// Whether `or`, the OR of [`outside`] over a vector, is non-negative: no
/// value reached the bound.
///
/// The sign bit passes through `subtle` before anything tests it. Tested
/// directly, the compiler rewrites a vectorized OR followed by a sign test
/// into the unsigned maximum of the vector's lanes, which a target with no
/// vector maximum computes with a compare and select per lane.
fn within(or: i32) -> Choice {
    !Choice::from((or as u32 >> 31) as u8)
}

/// Whether some |x| of the coefficients of `polys` is at least `bound`, the
/// OR of [`outside`] over all of them, one polynomial at a time so that
/// the compiler vectorizes it.
fn any_at_least(polys: &[Poly], bound: i32) -> Choice {
    let or = polys.iter().fold(0, |acc, p| {
        p.0.iter().fold(acc, |acc, &x| acc | outside(x, bound))
    });
    !within(or)
}

/// A value on the heap, wiped when it is dropped.
///
/// `T` has no `Drop` of its own, so `Wiped(Box::new(T::EMPTY))` writes the
/// constant straight into the allocation, and an all-zero `T` becomes a
/// zeroed allocation. For a type with `Drop`, the compiler first builds the
/// value on the stack, to drop it should the allocation fail: an ML-DSA-87
/// key put 89 KB there, and the stack wipe that covers it twice that.
struct Wiped<T: Zeroize>(Box<T>);

impl<T: Zeroize> Deref for Wiped<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Wiped<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Wiped<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Puts `bytes` in `slot`, the empty encoding of a key built from `EMPTY`.
///
/// Dropping the old value tests its capacity, which is public. The
/// constant-time scan (`scripts/ct-check.sh`) counts every load from the
/// heap as secret, so it names this function as public.
fn store_encoding(slot: &mut Vec<u8>, bytes: Vec<u8>) {
    *slot = bytes;
}

/// What verification derives from a public key: Â and NTT(t1·2^d).
struct Expanded<const K: usize, const L: usize> {
    a_hat: [[Scaled; L]; K],
    /// NTT(t1·2^d).
    t1_hat: [Scaled; K],
    /// tr = H(pk, 64). It is public, but it is made from the key, so it is
    /// kept here, apart from the key's lengths and pointers, which the
    /// constant-time scan then reads as public.
    tr: [u8; 64],
}

impl<const K: usize, const L: usize> Expanded<K, L> {
    const EMPTY: Self = Self {
        a_hat: [const { [const { Scaled::ZERO }; L] }; K],
        t1_hat: [const { Scaled::ZERO }; K],
        tr: [0; 64],
    };
}

/// A public key: pkEncode's bytes, and on the heap tr and what verification
/// derives from them.
pub(super) struct Public<const K: usize, const L: usize> {
    encoded: Vec<u8>,
    expanded: Box<Expanded<K, L>>,
}

impl<const K: usize, const L: usize> Public<K, L> {
    fn empty() -> Self {
        Self {
            encoded: Vec::new(),
            expanded: Box::new(Expanded::EMPTY),
        }
    }

    /// pkDecode (Algorithm 23) of `pk`, or `None` if its length is wrong.
    /// Every 10-bit t1 coefficient is in range, so no other check applies.
    pub(super) fn decode(pk: &[u8]) -> Option<Self> {
        if pk.len() != Shape::<K, L>::SPEC.public_key_len() {
            return None;
        }
        let (rho, packed) = pk.split_first_chunk::<32>()?;
        let mut t1 = [const { Poly::ZERO }; K];
        for (poly, bytes) in t1
            .iter_mut()
            .zip(packed.as_chunks::<{ T1_BITS.packed_len() }>().0)
        {
            unpack(bytes, None, T1_BITS, poly);
        }
        let mut public = Self::empty();
        public.set_matrix(rho);
        public.set_t1(rho, &mut t1);
        Some(public)
    }

    /// Â ← ExpandA(ρ).
    fn set_matrix(&mut self, rho: &[u8; 32]) {
        expand_a(rho, &mut self.expanded.a_hat);
    }

    /// pk ← pkEncode(ρ, t1) and tr ← H(pk, 64) (Algorithm 6, lines 8 and
    /// 9), and NTT(t1·2^d) for verification. Leaves t1·2^d in `t1`.
    fn set_t1(&mut self, rho: &[u8; 32], t1: &mut [Poly; K]) {
        let mut pk = vec![0u8; Shape::<K, L>::SPEC.public_key_len()];
        let (head, packed) = pk.split_at_mut(32);
        head.copy_from_slice(rho);
        for (poly, out) in t1
            .iter()
            .zip(packed.as_chunks_mut::<{ T1_BITS.packed_len() }>().0)
        {
            pack(poly, None, T1_BITS, out);
        }
        shake256(&[&pk], &mut self.expanded.tr);
        let mut hat = Ntt::ZERO;
        for (scaled, t1) in self.expanded.t1_hat.iter_mut().zip(t1) {
            // t1·2^d is below q: t1 < 2^10 and (2^10 − 1)·2^13 = q − 1.
            for c in &mut t1.0 {
                *c <<= D;
            }
            ntt(t1, &mut hat);
            scale(&hat, scaled);
        }
        store_encoding(&mut self.encoded, pk);
    }

    pub(super) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// μ ← H(tr ‖ M′, 64) (Algorithm 7 line 6, Algorithm 8 line 7), where
    /// M′ is the concatenation of `pieces`.
    pub(super) fn mu(&self, pieces: &[&[u8]]) -> [u8; 64] {
        let mut mu = [0u8; 64];
        let mut xof = Shake256::default();
        xof.update(&self.expanded.tr);
        for piece in pieces {
            xof.update(piece);
        }
        xof.reader().read(&mut mu);
        mu
    }

    /// Verify_internal (Algorithm 8) given μ: whether `signature` is valid.
    /// A signature of the wrong length is invalid (section 3.6.2).
    pub(super) fn verify_mu(&self, mu: &[u8; 64], signature: &[u8]) -> bool {
        let spec = Shape::<K, L>::SPEC;
        if signature.len() != spec.signature_len() {
            return false;
        }
        let (ctilde, rest) = signature.split_at(spec.ctilde_len);
        let z_len = spec.z_bits.packed_len();
        let (packed_z, packed_h) = rest.split_at(L * z_len);
        let mut scratch = Box::new(VerifyScratch::<K, L>::EMPTY);
        let VerifyScratch {
            z,
            z_hat,
            h,
            c,
            c_hat,
            w,
            w1,
        } = &mut *scratch;

        // Line 2: (c̃, z, h) ← sigDecode(σ). Every z coefficient is in
        // [−γ1 + 1, γ1] because 2γ1 is a power of two.
        for (poly, bytes) in z.iter_mut().zip(packed_z.chunks_exact(z_len)) {
            unpack(bytes, Some(spec.gamma1), spec.z_bits, poly);
        }
        // Line 3: a malformed hint fails.
        if !hint_bit_unpack(packed_h, spec.omega, h) {
            return false;
        }
        // Line 13, first condition, checked early: ‖z‖∞ < γ1 − β.
        if bool::from(any_at_least(z, spec.gamma1 - spec.beta)) {
            return false;
        }
        // Line 8: c ← SampleInBall(c̃).
        sample_in_ball(ctilde, spec.tau, c);
        ntt(c, c_hat);
        for (z, hat) in z.iter().zip(z_hat.iter_mut()) {
            ntt(z, hat);
        }
        let mut hasher = Shake256::default();
        hasher.update(mu);
        let gamma2 = spec.gamma2;
        let Expanded { a_hat, t1_hat, .. } = &*self.expanded;
        for ((row, t1_hat), h) in a_hat.iter().zip(t1_hat).zip(h.iter()) {
            // Line 9: w′approx ← NTT^−1(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1·2^d)),
            // one row at a time, below 2ℓq + 2q ≤ 16q before the inverse
            // NTT and below 32q after it.
            row_product(row, z_hat, w);
            multiply_subtract(w, c_hat, t1_hat);
            let w = inverse_ntt(w);
            // Line 10: w′1 ← UseHint(h, w′approx).
            for ((high, &x), &hint) in w1.0.iter_mut().zip(w).zip(&h.0) {
                *high = gamma2.use_hint(hint != 0, mod_q(x));
            }
            // Line 12: c̃′ ← H(μ ‖ w1Encode(w′1), λ/4).
            absorb_w1(&mut hasher, w1, spec.w1_bits);
        }
        let mut buffer = [0u8; 64];
        let computed = &mut buffer[..spec.ctilde_len];
        hasher.reader().read(computed);
        // Line 13, second condition: c̃ = c̃′.
        computed == ctilde
    }
}

impl<const K: usize, const L: usize> Clone for Public<K, L> {
    /// A copy whose matrix is copied into a zeroed allocation, so that no
    /// copy of it passes through the stack.
    fn clone(&self) -> Self {
        let mut copy = Self::empty();
        copy.encoded.clone_from(&self.encoded);
        let Expanded { a_hat, t1_hat, tr } = &mut *copy.expanded;
        *tr = self.expanded.tr;
        for (row, source) in a_hat.iter_mut().zip(&self.expanded.a_hat) {
            row.clone_from_slice(source);
        }
        t1_hat.clone_from_slice(&self.expanded.t1_hat);
        copy
    }
}

/// Verification's working polynomials, on the heap to keep the stack small.
struct VerifyScratch<const K: usize, const L: usize> {
    z: [Poly; L],
    z_hat: [Ntt; L],
    h: [Poly; K],
    c: Poly,
    c_hat: Ntt,
    /// One row of w′approx.
    w: Product,
    /// One polynomial of w′1.
    w1: Poly,
}

impl<const K: usize, const L: usize> VerifyScratch<K, L> {
    const EMPTY: Self = Self {
        z: [const { Poly::ZERO }; L],
        z_hat: [const { Ntt::ZERO }; L],
        h: [const { Poly::ZERO }; K],
        c: Poly::ZERO,
        c_hat: Ntt::ZERO,
        w: Product::ZERO,
        w1: Poly::ZERO,
    };
}

/// Key generation's working values: s1 and s2 from ExpandS or skDecode,
/// NTT(s1), t0 and t1, one transform, and one product.
struct KeyScratch<const K: usize, const L: usize> {
    s1: [Poly; L],
    s2: [Poly; K],
    s1_hat: [Ntt; L],
    t0: [Poly; K],
    t1: [Poly; K],
    hat: Ntt,
    product: Product,
}

impl<const K: usize, const L: usize> KeyScratch<K, L> {
    const EMPTY: Self = Self {
        s1: [const { Poly::ZERO }; L],
        s2: [const { Poly::ZERO }; K],
        s1_hat: [const { Ntt::ZERO }; L],
        t0: [const { Poly::ZERO }; K],
        t1: [const { Poly::ZERO }; K],
        hat: Ntt::ZERO,
        product: Product::ZERO,
    };
}

impl<const K: usize, const L: usize> Zeroize for KeyScratch<K, L> {
    fn zeroize(&mut self) {
        self.s1.zeroize();
        self.s2.zeroize();
        self.s1_hat.zeroize();
        self.t0.zeroize();
        self.t1.zeroize();
        self.hat.zeroize();
        self.product.zeroize();
    }
}

/// The secrets of a private key: the seed ξ (zero for a key with none), K,
/// and s1, s2, and t0 in NTT form.
struct Secret<const K: usize, const L: usize> {
    seed: [u8; 32],
    /// K, the private seed for signing.
    key: [u8; 32],
    s1_hat: [Scaled; L],
    s2_hat: [Scaled; K],
    t0_hat: [Scaled; K],
}

impl<const K: usize, const L: usize> Secret<K, L> {
    const EMPTY: Self = Self {
        seed: [0; 32],
        key: [0; 32],
        s1_hat: [const { Scaled::ZERO }; L],
        s2_hat: [const { Scaled::ZERO }; K],
        t0_hat: [const { Scaled::ZERO }; K],
    };
}

impl<const K: usize, const L: usize> Zeroize for Secret<K, L> {
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.key.zeroize();
        self.s1_hat.zeroize();
        self.s2_hat.zeroize();
        self.t0_hat.zeroize();
    }
}

/// A private key: its secrets, whether it has a seed, skEncode's bytes, and
/// its public half. The secrets and the encoding live on the heap and are
/// wiped on drop, so a move of the key copies no secret.
pub(super) struct Private<const K: usize, const L: usize> {
    secret: Wiped<Secret<K, L>>,
    has_seed: bool,
    encoded: Zeroizing<Vec<u8>>,
    pub(super) public: Public<K, L>,
}

impl<const K: usize, const L: usize> Private<K, L> {
    /// KeyGen_internal (Algorithm 6) of the seed ξ.
    pub(super) fn from_seed(xi: &[u8; 32]) -> Self {
        // Line 1: (ρ, ρ′, K) ← H(ξ ‖ IntegerToBytes(k, 1) ‖
        // IntegerToBytes(ℓ, 1), 128), read as three consecutive squeezes.
        let mut xof = Shake256::default();
        xof.update(xi);
        xof.update(&[K as u8, L as u8]);
        let mut reader = xof.reader();
        let mut rho = [0u8; 32];
        let mut rho_prime = Zeroizing::new([0u8; 64]);
        let mut key = Zeroizing::new([0u8; 32]);
        reader.read(&mut rho);
        reader.read(&mut *rho_prime);
        reader.read(&mut *key);
        // Line 4: (s1, s2) ← ExpandS(ρ′).
        let mut scratch = Wiped(Box::new(KeyScratch::<K, L>::EMPTY));
        let KeyScratch { s1, s2, .. } = &mut *scratch;
        expand_s(&rho_prime, Shape::<K, L>::SPEC.eta, s1, s2);
        let mut private = Self::assemble(&rho, &key, &mut scratch);
        private.secret.seed = *xi;
        private.has_seed = true;
        private
    }

    /// skDecode (Algorithm 25) of `sk`, or `None` if its length is wrong, a
    /// coefficient of s1 or s2 lies outside [−η, η], or its tr or t0 differs
    /// from what ρ, s1, and s2 give. Section 7.2 runs skDecode only on
    /// trusted input; checking makes any input safe, and `openssl` 3.5 and
    /// 4.1 reject the same keys.
    ///
    /// The range check stands even when tr and t0 match an out-of-range s:
    /// line 23 of Algorithm 7 bounds ‖cs1‖∞ and ‖cs2‖∞ by β = τη, which
    /// holds only while every coefficient of s1 and s2 is within η.
    ///
    /// A valid key is handed to `wrap`. Whether the key is valid is the
    /// only branch here on a secret, and the caller learns it anyway
    /// ([`reveal`]).
    pub(super) fn from_expanded<T>(sk: &[u8], wrap: impl FnOnce(Self) -> T) -> Option<T> {
        let spec = Shape::<K, L>::SPEC;
        if sk.len() != spec.private_key_len() {
            return None;
        }
        let (rho, rest) = sk.split_first_chunk::<32>()?;
        let (key, rest) = rest.split_first_chunk::<32>()?;
        let (_tr, packed) = rest.split_first_chunk::<64>()?;
        let mut scratch = Wiped(Box::new(KeyScratch::<K, L>::EMPTY));
        let KeyScratch { s1, s2, .. } = &mut *scratch;
        let eta_len = spec.eta_bits.packed_len();
        for (poly, bytes) in s1
            .iter_mut()
            .chain(s2.iter_mut())
            .zip(packed.chunks_exact(eta_len))
        {
            unpack(bytes, Some(spec.eta), spec.eta_bits, poly);
        }
        let in_range =
            !(any_at_least(&scratch.s1, spec.eta + 1) | any_at_least(&scratch.s2, spec.eta + 1));
        if !reveal(in_range) {
            return None;
        }
        // Re-encoding copies ρ, K, s1, and s2 and derives tr and t0, so it
        // reproduces `sk` exactly when the given tr and t0 are consistent.
        let private = Self::assemble(rho, key, &mut scratch);
        reveal(private.encoded.as_slice().ct_eq(sk)).then(|| wrap(private))
    }

    /// Algorithm 6 from line 3 on, given ρ, K, and s1 and s2 in `scratch`:
    /// Â, t = As1 + s2, Power2Round, pkEncode, tr, and skEncode. Keeps s1,
    /// s2, and t0 in NTT form for signing.
    fn assemble(rho: &[u8; 32], key: &[u8; 32], scratch: &mut KeyScratch<K, L>) -> Self {
        let mut private = Self {
            secret: Wiped(Box::new(Secret::EMPTY)),
            has_seed: false,
            encoded: Zeroizing::new(Vec::new()),
            public: Public::empty(),
        };
        let secret = &mut *private.secret;
        secret.key = *key;
        // Line 3: Â ← ExpandA(ρ).
        private.public.set_matrix(rho);
        let KeyScratch {
            s1,
            s2,
            s1_hat,
            t0,
            t1,
            hat,
            product,
        } = scratch;
        for ((s, hat), scaled) in s1.iter().zip(s1_hat.iter_mut()).zip(&mut secret.s1_hat) {
            ntt(s, hat);
            scale(hat, scaled);
        }
        for (s, scaled) in s2.iter().zip(&mut secret.s2_hat) {
            ntt(s, hat);
            scale(hat, scaled);
        }
        // Line 5: t ← NTT^−1(Â ∘ NTT(s1)) + s2, one row at a time.
        let rows = private.public.expanded.a_hat.iter().zip(s2.iter());
        for ((row, s2), (t1, t0)) in rows.zip(t1.iter_mut().zip(t0.iter_mut())) {
            row_product(row, s1_hat, product);
            let t = inverse_ntt(product);
            let coefficients = t1.0.iter_mut().zip(t0.0.iter_mut());
            for ((high, low), (&x, &s)) in coefficients.zip(t.iter().zip(&s2.0)) {
                // Line 6: (t1, t0) ← Power2Round(t). The inverse NTT left x
                // below 32q and |s| ≤ η, so x + q + s is positive and below
                // 34q.
                (*high, *low) = power2round(mod_q((x + QU).wrapping_add_signed(s)));
            }
        }
        // Lines 8 and 9.
        private.public.set_t1(rho, t1);
        // Line 10: sk ← skEncode(ρ, K, tr, s1, s2, t0) (Algorithm 24).
        let spec = Shape::<K, L>::SPEC;
        let mut sk = vec![0u8; spec.private_key_len()];
        let (head, packed) = sk.split_at_mut(128);
        let (head_rho, head_rest) = head.split_at_mut(32);
        let (head_key, head_tr) = head_rest.split_at_mut(32);
        head_rho.copy_from_slice(rho);
        head_key.copy_from_slice(key);
        head_tr.copy_from_slice(&private.public.expanded.tr);
        let eta_len = spec.eta_bits.packed_len();
        let (packed_s, packed_t0) = packed.split_at_mut((L + K) * eta_len);
        for (poly, out) in s1
            .iter()
            .chain(s2.iter())
            .zip(packed_s.chunks_exact_mut(eta_len))
        {
            pack(poly, Some(spec.eta), spec.eta_bits, out);
        }
        for (poly, out) in t0
            .iter()
            .zip(packed_t0.as_chunks_mut::<{ T0_BITS.packed_len() }>().0)
        {
            pack(poly, Some(1 << (D - 1)), T0_BITS, out);
        }
        store_encoding(&mut private.encoded, sk);
        for (t0, scaled) in t0.iter().zip(&mut private.secret.t0_hat) {
            ntt(t0, hat);
            scale(hat, scaled);
        }
        private
    }

    pub(super) fn seed(&self) -> Option<&[u8; 32]> {
        self.has_seed.then_some(&self.secret.seed)
    }

    pub(super) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// Sign_internal (Algorithm 7) given μ, from line 7 on, or `None` when
    /// [`MAX_ATTEMPTS`] candidates in a row are rejected.
    ///
    /// The loop branches on whether each candidate passes the second
    /// condition of line 23 (r0), then its first (z), then line 28, so the
    /// work for a candidate stops at the first condition it fails: z, which
    /// needs L more inverse NTTs, is computed only for a candidate whose r0
    /// passes, as about one in three does. Those are the only branches on a
    /// candidate, so the time shows the number of attempts and the condition
    /// that rejected each one, and SampleInBall's time shows each
    /// candidate's challenge. The module documentation ("Side channels")
    /// sets out why that is allowed (FIPS 204 sections 3.6.3 and 6.2, and
    /// section 5.5 of the Dilithium specification), and why computing z
    /// only after r0 passes leaves fewer rejected z values for the attack of
    /// Zhou, Wang, Sun, and Yu (IACR ePrint 2025/214), which needs a
    /// rejected candidate's c and z. Checking the two conditions of line 23
    /// in the other order accepts the same candidate.
    pub(super) fn sign_mu(&self, mu: &[u8; 64], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        // Line 7: ρ″ ← H(K ‖ rnd ‖ μ, 64).
        let mut rho_double_prime = Zeroizing::new([0u8; 64]);
        shake256(&[&self.secret.key, rnd, mu], &mut *rho_double_prime);
        let mut attempt = Wiped(Box::new(Attempt::<K, L>::EMPTY));
        // Lines 8 to 32. κ wraps like IntegerToBytes(κ + r, 2) reads it.
        let mut kappa: u16 = 0;
        for _ in 0..MAX_ATTEMPTS {
            self.commit(&mut attempt, mu, &rho_double_prime, kappa);
            if self.low_bits_pass(&mut attempt)
                && self.respond(&mut attempt)
                && self.add_hint(&mut attempt)
            {
                return Some(attempt.encode());
            }
            attempt.zeroize();
            kappa = kappa.wrapping_add(L as u16);
        }
        None
    }

    /// Lines 11 to 17 of Algorithm 7: the mask y, the commitment w, the
    /// commitment hash c̃, and the challenge c into `attempt`.
    fn commit(
        &self,
        attempt: &mut Attempt<K, L>,
        mu: &[u8; 64],
        rho_double_prime: &[u8; 64],
        kappa: u16,
    ) {
        let spec = Shape::<K, L>::SPEC;
        let gamma2 = spec.gamma2;
        let Attempt {
            z,
            y_hat,
            r,
            w1,
            c,
            c_hat,
            product,
            ctilde,
            ..
        } = attempt;
        // Line 11: y ← ExpandMask(ρ″, κ), held in z until line 20.
        expand_mask(rho_double_prime, kappa, spec.gamma1, spec.z_bits, z);
        for (y, hat) in z.iter().zip(y_hat.iter_mut()) {
            ntt(y, hat);
        }
        // Lines 12 to 15: w ← NTT^−1(Â ∘ NTT(y)) one row at a time, reduced
        // to [0, q) from below 32q and kept in r, and c̃ ← H(μ ‖
        // w1Encode(HighBits(w)), λ/4).
        let mut hasher = Shake256::default();
        hasher.update(mu);
        for (row, w) in self.public.expanded.a_hat.iter().zip(r.iter_mut()) {
            row_product(row, y_hat, product);
            let product = inverse_ntt(product);
            for ((c, high), &x) in w.0.iter_mut().zip(w1.0.iter_mut()).zip(product) {
                *c = mod_q(x);
                *high = gamma2.high_bits(*c);
            }
            absorb_w1(&mut hasher, w1, spec.w1_bits);
        }
        let ctilde = &mut ctilde[..spec.ctilde_len];
        hasher.reader().read(ctilde);
        // Lines 16 and 17: c ← SampleInBall(c̃), then NTT(c).
        sample_in_ball(ctilde, spec.tau, c);
        ntt(c, c_hat);
    }

    /// Lines 19, 21, and 23 (second condition) of Algorithm 7: r = w −
    /// ⟨⟨cs2⟩⟩ mod q into `attempt` in place of w, and whether its low bits
    /// r0 pass, ‖r0‖∞ < γ2 − β.
    fn low_bits_pass(&self, attempt: &mut Attempt<K, L>) -> bool {
        let spec = Shape::<K, L>::SPEC;
        let gamma2 = spec.gamma2;
        let Attempt {
            r, c_hat, product, ..
        } = attempt;
        // w is in [0, q) and cs2 below 32q, so w + 32q − cs2 is positive
        // and below 33q.
        let bound = gamma2.value() - spec.beta;
        let mut too_long = 0;
        for (r, s2_hat) in r.iter_mut().zip(&self.secret.s2_hat) {
            multiply(product, c_hat, s2_hat);
            let cs2 = inverse_ntt(product);
            for (r, &x) in r.0.iter_mut().zip(cs2) {
                *r = mod_q(*r as u32 + 32 * QU - x);
                too_long |= outside(gamma2.low_bits(*r), bound);
            }
        }
        !reveal(!within(too_long))
    }

    /// Lines 18, 20, and 23 (first condition) of Algorithm 7: the response
    /// z = y + ⟨⟨cs1⟩⟩ into `attempt` in place of y, and whether it passes,
    /// ‖z‖∞ < γ1 − β.
    fn respond(&self, attempt: &mut Attempt<K, L>) -> bool {
        let spec = Shape::<K, L>::SPEC;
        let Attempt {
            z, c_hat, product, ..
        } = attempt;
        // The inverse NTT leaves cs1 below 32q, and its true value is
        // within β, so mod± q gives it.
        let bound = spec.gamma1 - spec.beta;
        let mut too_long = 0;
        for (z, s1_hat) in z.iter_mut().zip(&self.secret.s1_hat) {
            multiply(product, c_hat, s1_hat);
            let cs1 = inverse_ntt(product);
            for (z, &x) in z.0.iter_mut().zip(cs1) {
                *z += mod_pm_q(x);
                too_long |= outside(*z, bound);
            }
        }
        !reveal(!within(too_long))
    }

    /// Lines 25 to 28 of Algorithm 7, for a candidate that passed line 23:
    /// the hint h into `attempt`, and whether ct0 and h pass line 28.
    fn add_hint(&self, attempt: &mut Attempt<K, L>) -> bool {
        let spec = Shape::<K, L>::SPEC;
        let gamma2 = spec.gamma2;
        let Attempt {
            r,
            h,
            c_hat,
            product,
            ..
        } = attempt;
        let mut ones = 0;
        let mut ct0_too_long = 0;
        for ((h, r), t0_hat) in h.iter_mut().zip(r.iter()).zip(&self.secret.t0_hat) {
            multiply(product, c_hat, t0_hat);
            let ct0 = inverse_ntt(product);
            for ((h, &r), &x) in h.0.iter_mut().zip(&r.0).zip(ct0) {
                // Line 25: ⟨⟨ct0⟩⟩, centered from below 32q. Its true value
                // is within τ·2^12 < q/2, so mod± q gives it.
                let ct0 = mod_pm_q(x);
                // Line 26: h ← MakeHint(−⟨⟨ct0⟩⟩, w − ⟨⟨cs2⟩⟩ +
                // ⟨⟨ct0⟩⟩): whether the high bits of r + ct0 and of r
                // differ. r is in [0, q) and ct0 within (q − 1)/2, so
                // r + ct0 + q is positive and below 3q.
                *h = gamma2.make_hint(mod_q((r + ct0 + Q) as u32), r);
                ones += *h;
                ct0_too_long |= outside(ct0, gamma2.value());
            }
        }
        // Line 28: reject if ‖⟨⟨ct0⟩⟩‖∞ ≥ γ2 or h has more than ω ones.
        !reveal(Choice::from(
            ((ct0_too_long < 0) | (ones as usize > spec.omega)) as u8,
        ))
    }
}

/// The candidate of one pass of the rejection loop. Wiped after a rejection
/// and, held in [`Wiped`], on drop, so a rejected y, z, w, or h never
/// outlives its pass.
struct Attempt<const K: usize, const L: usize> {
    /// y, then z = y + cs1.
    z: [Poly; L],
    y_hat: [Ntt; L],
    /// w mod q, then r = w − cs2 mod q.
    r: [Poly; K],
    h: [Poly; K],
    /// HighBits of one polynomial of w.
    w1: Poly,
    c: Poly,
    c_hat: Ntt,
    /// One product and its inverse NTT.
    product: Product,
    ctilde: [u8; 64],
}

impl<const K: usize, const L: usize> Attempt<K, L> {
    const EMPTY: Self = Self {
        z: [const { Poly::ZERO }; L],
        y_hat: [const { Ntt::ZERO }; L],
        r: [const { Poly::ZERO }; K],
        h: [const { Poly::ZERO }; K],
        w1: Poly::ZERO,
        c: Poly::ZERO,
        c_hat: Ntt::ZERO,
        product: Product::ZERO,
        ctilde: [0; 64],
    };

    /// sigEncode (Algorithm 26) of an accepted candidate: c̃ ‖ BitPack(z,
    /// γ1 − 1, γ1) ‖ HintBitPack(h). z is already the centered
    /// representative that line 33 asks for.
    fn encode(&self) -> Vec<u8> {
        let spec = Shape::<K, L>::SPEC;
        let mut signature = vec![0u8; spec.signature_len()];
        let (head, rest) = signature.split_at_mut(spec.ctilde_len);
        head.copy_from_slice(&self.ctilde[..spec.ctilde_len]);
        let z_len = spec.z_bits.packed_len();
        let (packed_z, packed_h) = rest.split_at_mut(L * z_len);
        for (z, out) in self.z.iter().zip(packed_z.chunks_exact_mut(z_len)) {
            pack(z, Some(spec.gamma1), spec.z_bits, out);
        }
        hint_bit_pack(&self.h, spec.omega, packed_h);
        signature
    }
}

impl<const K: usize, const L: usize> Zeroize for Attempt<K, L> {
    fn zeroize(&mut self) {
        self.z.zeroize();
        self.y_hat.zeroize();
        self.r.zeroize();
        self.h.zeroize();
        self.w1.zeroize();
        self.c.zeroize();
        self.c_hat.zeroize();
        self.product.zeroize();
        self.ctilde.zeroize();
    }
}
