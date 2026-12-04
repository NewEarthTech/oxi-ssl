//! ML-DSA's internal functions (FIPS 204 section 6, Algorithms 6 to 8),
//! written once over the matrix shape K × L.
//!
//! A [`Public`] key keeps the matrix Â, tr, and NTT(t1·2^d), which every
//! verification needs (section 3.6.3 allows storing Â). A [`Private`] key
//! keeps s1, s2, and t0 in NTT form, its public half, and its encoding.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use oxi_ssl_hash::{Shake256, Xof, XofReader};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::encoding::{hint_bit_pack, hint_bit_unpack, pack, unpack};
use super::params::{D, Shape, T1_BITS};
use super::poly::{N, Poly, inverse_ntt, matrix_vector, mod_pm_q, mod_q, multiply_accumulate, ntt};
use super::rounding::power2round;
use super::sampling::{expand_a, expand_mask, expand_s, sample_in_ball};

/// The most candidates Sign_internal tries before it fails: the least
/// bound FIPS 204 Appendix C (Table 3) allows, which a correct
/// implementation reaches with probability at most 2^−256.
const MAX_ATTEMPTS: usize = 814;

/// H (section 3.7): SHAKE256 of the concatenated `pieces`, `out.len()`
/// bytes long.
fn shake256(pieces: &[&[u8]], out: &mut [u8]) {
    let mut xof = Shake256::default();
    for piece in pieces {
        xof.update(piece);
    }
    xof.reader().read(out);
}

/// out = NTT^−1(â ∘ b̂), for â and b̂ that are NTT outputs (|·| < 9q).
fn product(out: &mut Poly, a_hat: &Poly, b_hat: &Poly) {
    out.0 = [0; N];
    multiply_accumulate(out, a_hat, b_hat);
    inverse_ntt(out);
}

/// Absorbs w1Encode (Algorithm 28) of one polynomial of w1 into `hasher`.
fn absorb_w1(hasher: &mut Shake256, w1: &Poly, bits: u32) {
    let mut buffer = [0u8; 32 * 6];
    let packed = &mut buffer[..32 * bits as usize];
    pack(w1, None, bits, packed);
    hasher.update(packed);
    buffer.zeroize();
}

/// Whether some |x| of `values` is at least `bound`, for values and bound
/// within ±2^29.
///
/// bound − 1 − x and bound − 1 + x are both non-negative exactly when
/// |x| < bound, so their OR over every value is negative exactly when some
/// |x| reaches the bound. Every value is scanned and none becomes a mask or
/// a select: only the sign of the OR, the answer, decides anything.
fn any_at_least(values: impl Iterator<Item = i32>, bound: i32) -> bool {
    values.fold(0, |acc, x| acc | (bound - 1 - x) | (bound - 1 + x)) < 0
}

/// Every coefficient of `polys`, in order.
fn coefficients(polys: &[Poly]) -> impl Iterator<Item = i32> {
    polys.iter().flat_map(|p| p.0.iter().copied())
}

/// Puts `bytes` in `slot`, the empty encoding of a key built from `EMPTY`.
///
/// Dropping the old value tests its capacity, which is public. The
/// constant-time scan (`scripts/ct-check.sh`) counts every load from the
/// heap as secret, so it names this function as public.
fn store_encoding(slot: &mut Vec<u8>, bytes: Vec<u8>) {
    *slot = bytes;
}

/// A public key: pkEncode's bytes and what verification derives from them.
pub(super) struct Public<const K: usize, const L: usize> {
    encoded: Vec<u8>,
    tr: [u8; 64],
    a_hat: [[Poly; L]; K],
    /// NTT(t1·2^d).
    t1_hat: [Poly; K],
}

impl<const K: usize, const L: usize> Public<K, L> {
    const EMPTY: Self = Self {
        encoded: Vec::new(),
        tr: [0; 64],
        a_hat: [const { [const { Poly::ZERO }; L] }; K],
        t1_hat: [const { Poly::ZERO }; K],
    };

    /// pkDecode (Algorithm 23) of `pk`, or `None` if its length is wrong.
    /// Every 10-bit t1 coefficient is in range, so no other check applies.
    pub(super) fn decode(pk: &[u8]) -> Option<Box<Self>> {
        if pk.len() != Shape::<K, L>::SPEC.public_key_len() {
            return None;
        }
        let (rho, packed) = pk.split_first_chunk::<32>()?;
        let mut t1 = [const { Poly::ZERO }; K];
        for (poly, bytes) in t1
            .iter_mut()
            .zip(packed.as_chunks::<{ 32 * T1_BITS as usize }>().0)
        {
            unpack(bytes, None, T1_BITS, poly);
        }
        let mut public = Box::new(Self::EMPTY);
        public.set_matrix(rho);
        public.set_t1(rho, &t1);
        Some(public)
    }

    /// Â ← ExpandA(ρ).
    fn set_matrix(&mut self, rho: &[u8; 32]) {
        expand_a(rho, &mut self.a_hat);
    }

    /// pk ← pkEncode(ρ, t1) and tr ← H(pk, 64) (Algorithm 6, lines 8 and
    /// 9), and NTT(t1·2^d) for verification.
    fn set_t1(&mut self, rho: &[u8; 32], t1: &[Poly; K]) {
        let mut pk = vec![0u8; Shape::<K, L>::SPEC.public_key_len()];
        let (head, packed) = pk.split_at_mut(32);
        head.copy_from_slice(rho);
        for (poly, out) in t1
            .iter()
            .zip(packed.as_chunks_mut::<{ 32 * T1_BITS as usize }>().0)
        {
            pack(poly, None, T1_BITS, out);
        }
        shake256(&[&pk], &mut self.tr);
        for (hat, t1) in self.t1_hat.iter_mut().zip(t1) {
            hat.0 = t1.0.map(|c| c << D);
            ntt(hat);
        }
        store_encoding(&mut self.encoded, pk);
    }

    /// A copy on the heap, built in place so that no copy of the matrix
    /// passes through the stack.
    pub(super) fn boxed_clone(&self) -> Box<Self> {
        let mut copy = Box::new(Self::EMPTY);
        copy.encoded.clone_from(&self.encoded);
        copy.tr = self.tr;
        for (row, source) in copy.a_hat.iter_mut().zip(&self.a_hat) {
            row.clone_from_slice(source);
        }
        copy.t1_hat.clone_from_slice(&self.t1_hat);
        copy
    }

    pub(super) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// μ ← H(tr ‖ M′, 64) (Algorithm 7 line 6, Algorithm 8 line 7), where
    /// M′ is the concatenation of `pieces`.
    pub(super) fn mu(&self, pieces: &[&[u8]]) -> [u8; 64] {
        let mut mu = [0u8; 64];
        let mut xof = Shake256::default();
        xof.update(&self.tr);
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
        let z_len = 32 * spec.z_bits as usize;
        let (packed_z, packed_h) = rest.split_at(L * z_len);
        let mut scratch = Box::new(VerifyScratch::<K, L>::EMPTY);
        let VerifyScratch {
            z,
            h,
            w,
            c_hat,
            ct1,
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
        if any_at_least(coefficients(z), spec.gamma1 - spec.beta) {
            return false;
        }
        // Line 8: c ← SampleInBall(c̃).
        sample_in_ball(ctilde, spec.tau, c_hat);
        ntt(c_hat);
        // Line 9: w′approx ← NTT^−1(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1·2^d)).
        for poly in z.iter_mut() {
            ntt(poly);
        }
        matrix_vector(&self.a_hat, z, w);
        let mut hasher = Shake256::default();
        hasher.update(mu);
        let gamma2 = spec.gamma2;
        for ((w, t1_hat), h) in w.iter_mut().zip(&self.t1_hat).zip(h.iter()) {
            ct1.0 = [0; N];
            multiply_accumulate(ct1, c_hat, t1_hat);
            for (a, &b) in w.0.iter_mut().zip(&ct1.0) {
                *a -= b;
            }
            inverse_ntt(w);
            // Line 10: w′1 ← UseHint(h, w′approx), with w′approx in (−q, q)
            // from the inverse NTT.
            for (a, &hint) in w.0.iter_mut().zip(&h.0) {
                *a = gamma2.use_hint(hint != 0, mod_q(*a));
            }
            // Line 12: c̃′ ← H(μ ‖ w1Encode(w′1), λ/4).
            absorb_w1(&mut hasher, w, gamma2.w1_bits());
        }
        let mut buffer = [0u8; 64];
        let computed = &mut buffer[..spec.ctilde_len];
        hasher.reader().read(computed);
        // Line 13, second condition: c̃ = c̃′.
        computed == ctilde
    }
}

/// Verification's working polynomials, on the heap to keep the stack small.
struct VerifyScratch<const K: usize, const L: usize> {
    z: [Poly; L],
    h: [Poly; K],
    w: [Poly; K],
    c_hat: Poly,
    ct1: Poly,
}

impl<const K: usize, const L: usize> VerifyScratch<K, L> {
    const EMPTY: Self = Self {
        z: [const { Poly::ZERO }; L],
        h: [const { Poly::ZERO }; K],
        w: [const { Poly::ZERO }; K],
        c_hat: Poly::ZERO,
        ct1: Poly::ZERO,
    };
}

/// s1 and s2 in coefficient form, between ExpandS or skDecode and the NTT.
/// Wiped on drop.
struct ShortVectors<const K: usize, const L: usize> {
    s1: [Poly; L],
    s2: [Poly; K],
}

impl<const K: usize, const L: usize> ShortVectors<K, L> {
    const EMPTY: Self = Self {
        s1: [const { Poly::ZERO }; L],
        s2: [const { Poly::ZERO }; K],
    };
}

impl<const K: usize, const L: usize> Drop for ShortVectors<K, L> {
    fn drop(&mut self) {
        self.s1.zeroize();
        self.s2.zeroize();
    }
}

/// A private key: skEncode's bytes, the seed ξ if known, and what signing
/// derives from them. Every secret field is wiped on drop.
pub(super) struct Private<const K: usize, const L: usize> {
    seed: Option<[u8; 32]>,
    encoded: Vec<u8>,
    /// K, the private seed for signing.
    key: [u8; 32],
    s1_hat: [Poly; L],
    s2_hat: [Poly; K],
    t0_hat: [Poly; K],
    pub(super) public: Public<K, L>,
}

impl<const K: usize, const L: usize> Drop for Private<K, L> {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.encoded.zeroize();
        self.key.zeroize();
        self.s1_hat.zeroize();
        self.s2_hat.zeroize();
        self.t0_hat.zeroize();
    }
}

impl<const K: usize, const L: usize> Private<K, L> {
    const EMPTY: Self = Self {
        seed: None,
        encoded: Vec::new(),
        key: [0; 32],
        s1_hat: [const { Poly::ZERO }; L],
        s2_hat: [const { Poly::ZERO }; K],
        t0_hat: [const { Poly::ZERO }; K],
        public: Public::EMPTY,
    };

    /// KeyGen_internal (Algorithm 6) of the seed ξ.
    pub(super) fn from_seed(xi: &[u8; 32]) -> Box<Self> {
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
        let mut short = Box::new(ShortVectors::<K, L>::EMPTY);
        expand_s(
            &rho_prime,
            Shape::<K, L>::SPEC.eta,
            &mut short.s1,
            &mut short.s2,
        );
        let mut private = Self::assemble(&rho, &key, &short);
        private.seed = Some(*xi);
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
    pub(super) fn from_expanded(sk: &[u8]) -> Option<Box<Self>> {
        let spec = Shape::<K, L>::SPEC;
        if sk.len() != spec.private_key_len() {
            return None;
        }
        let (rho, rest) = sk.split_first_chunk::<32>()?;
        let (key, rest) = rest.split_first_chunk::<32>()?;
        let (_tr, packed) = rest.split_first_chunk::<64>()?;
        let mut short = Box::new(ShortVectors::<K, L>::EMPTY);
        let ShortVectors { s1, s2 } = &mut *short;
        let eta_len = 32 * spec.eta_bits as usize;
        for (poly, bytes) in s1
            .iter_mut()
            .chain(s2.iter_mut())
            .zip(packed.chunks_exact(eta_len))
        {
            unpack(bytes, Some(spec.eta), spec.eta_bits, poly);
        }
        if any_at_least(
            coefficients(&short.s1).chain(coefficients(&short.s2)),
            spec.eta + 1,
        ) {
            return None;
        }
        // Re-encoding copies ρ, K, s1, and s2 and derives tr and t0, so it
        // reproduces `sk` exactly when the given tr and t0 are consistent.
        let private = Self::assemble(rho, key, &short);
        bool::from(private.encoded.as_slice().ct_eq(sk)).then_some(private)
    }

    /// Algorithm 6 from line 3 on, given ρ, K, s1, and s2: Â, t = As1 + s2,
    /// Power2Round, pkEncode, tr, and skEncode. Keeps s1, s2, and t0 in NTT
    /// form for signing.
    fn assemble(rho: &[u8; 32], key: &[u8; 32], short: &ShortVectors<K, L>) -> Box<Self> {
        let mut boxed = Box::new(Self::EMPTY);
        let private = &mut *boxed;
        private.key = *key;
        // Line 3: Â ← ExpandA(ρ).
        private.public.set_matrix(rho);
        for (hat, s) in private.s1_hat.iter_mut().zip(&short.s1) {
            hat.0 = s.0;
            ntt(hat);
        }
        for (hat, s) in private.s2_hat.iter_mut().zip(&short.s2) {
            hat.0 = s.0;
            ntt(hat);
        }
        // Line 5: t ← NTT^−1(Â ∘ NTT(s1)) + s2, held in t0_hat until
        // Power2Round leaves t0 there.
        let t = &mut private.t0_hat;
        matrix_vector(&private.public.a_hat, &private.s1_hat, t);
        let mut t1 = [const { Poly::ZERO }; K];
        for ((t, s2), t1) in t.iter_mut().zip(&short.s2).zip(t1.iter_mut()) {
            inverse_ntt(t);
            for ((c, &s), high) in t.0.iter_mut().zip(&s2.0).zip(t1.0.iter_mut()) {
                // Line 6: (t1, t0) ← Power2Round(t). The inverse NTT left
                // *c in (−q, q) and |s| ≤ η, so the sum is within 2q.
                (*high, *c) = power2round(mod_q(*c + s));
            }
        }
        // Lines 8 and 9.
        private.public.set_t1(rho, &t1);
        // Line 10: sk ← skEncode(ρ, K, tr, s1, s2, t0) (Algorithm 24).
        let spec = Shape::<K, L>::SPEC;
        let mut sk = vec![0u8; spec.private_key_len()];
        let (head, packed) = sk.split_at_mut(128);
        let (head_rho, head_rest) = head.split_at_mut(32);
        let (head_key, head_tr) = head_rest.split_at_mut(32);
        head_rho.copy_from_slice(rho);
        head_key.copy_from_slice(key);
        head_tr.copy_from_slice(&private.public.tr);
        let eta_len = 32 * spec.eta_bits as usize;
        let (packed_s, packed_t0) = packed.split_at_mut((L + K) * eta_len);
        for (poly, out) in short
            .s1
            .iter()
            .chain(&short.s2)
            .zip(packed_s.chunks_exact_mut(eta_len))
        {
            pack(poly, Some(spec.eta), spec.eta_bits, out);
        }
        for (poly, out) in private
            .t0_hat
            .iter()
            .zip(packed_t0.as_chunks_mut::<{ 32 * D as usize }>().0)
        {
            pack(poly, Some(1 << (D - 1)), D, out);
        }
        store_encoding(&mut private.encoded, sk);
        for t0 in &mut private.t0_hat {
            ntt(t0);
        }
        boxed
    }

    pub(super) fn seed(&self) -> Option<&[u8; 32]> {
        self.seed.as_ref()
    }

    pub(super) fn encoded(&self) -> &[u8] {
        &self.encoded
    }

    /// Sign_internal (Algorithm 7) given μ, from line 7 on, or `None` when
    /// [`MAX_ATTEMPTS`] candidates in a row are rejected.
    ///
    /// The loop branches on whether each candidate passes line 23 and then
    /// line 28. Those are the only branches on a candidate, and section 5.5
    /// of the Dilithium specification shows the number of attempts and the
    /// line that rejected to be safe to reveal.
    pub(super) fn sign_mu(&self, mu: &[u8; 64], rnd: &[u8; 32]) -> Option<Vec<u8>> {
        // Line 7: ρ″ ← H(K ‖ rnd ‖ μ, 64).
        let mut rho_double_prime = Zeroizing::new([0u8; 64]);
        shake256(&[&self.key, rnd, mu], &mut *rho_double_prime);
        let mut attempt = Box::new(Attempt::<K, L>::EMPTY);
        // Lines 8 to 32. κ wraps like IntegerToBytes(κ + r, 2) reads it.
        let mut kappa: u16 = 0;
        for _ in 0..MAX_ATTEMPTS {
            if self.respond(&mut attempt, mu, &rho_double_prime, kappa)
                && self.add_hint(&mut attempt)
            {
                return Some(attempt.encode());
            }
            attempt.zeroize();
            kappa = kappa.wrapping_add(L as u16);
        }
        None
    }

    /// Lines 11 to 23 of Algorithm 7: the commitment, the challenge, and the
    /// response z into `attempt`, and whether z and r0 pass line 23.
    fn respond(
        &self,
        attempt: &mut Attempt<K, L>,
        mu: &[u8; 64],
        rho_double_prime: &[u8; 64],
        kappa: u16,
    ) -> bool {
        let spec = Shape::<K, L>::SPEC;
        let gamma2 = spec.gamma2;
        let Attempt {
            z,
            y_hat,
            w,
            r,
            c_hat,
            scratch,
            ctilde,
            ..
        } = attempt;
        // Line 11: y ← ExpandMask(ρ″, κ), held in z until line 20.
        expand_mask(rho_double_prime, kappa, spec.gamma1, spec.z_bits, z);
        // Line 12: w ← NTT^−1(Â ∘ NTT(y)), reduced to [0, q) from the
        // inverse NTT's (−q, q).
        for (hat, y) in y_hat.iter_mut().zip(z.iter()) {
            hat.0 = y.0;
            ntt(hat);
        }
        matrix_vector(&self.public.a_hat, y_hat, w);
        // Lines 13 to 15: c̃ ← H(μ ‖ w1Encode(HighBits(w)), λ/4).
        let mut hasher = Shake256::default();
        hasher.update(mu);
        for w in w.iter_mut() {
            inverse_ntt(w);
            for (c, high) in w.0.iter_mut().zip(scratch.0.iter_mut()) {
                *c = mod_q(*c);
                *high = gamma2.high_bits(*c);
            }
            absorb_w1(&mut hasher, scratch, gamma2.w1_bits());
        }
        let ctilde = &mut ctilde[..spec.ctilde_len];
        hasher.reader().read(ctilde);
        // Lines 16 and 17: c ← SampleInBall(c̃), then NTT(c).
        sample_in_ball(ctilde, spec.tau, c_hat);
        ntt(c_hat);
        // Lines 18 and 20: z ← y + ⟨⟨cs1⟩⟩. The inverse NTT leaves cs1 in
        // (−q, q), and its true value is within β, so mod± q gives it.
        for (z, s1_hat) in z.iter_mut().zip(&self.s1_hat) {
            product(scratch, c_hat, s1_hat);
            for (z, &cs1) in z.0.iter_mut().zip(&scratch.0) {
                *z += mod_pm_q(cs1);
            }
        }
        // Lines 19 and 21: r ← w − ⟨⟨cs2⟩⟩ mod q, whose low bits are r0;
        // w is in [0, q) and cs2 in (−q, q).
        for ((r, w), s2_hat) in r.iter_mut().zip(w.iter()).zip(&self.s2_hat) {
            product(scratch, c_hat, s2_hat);
            for ((r, &w), &cs2) in r.0.iter_mut().zip(&w.0).zip(&scratch.0) {
                *r = mod_q(w - cs2);
            }
        }
        // Line 23: reject if ‖z‖∞ ≥ γ1 − β or ‖r0‖∞ ≥ γ2 − β.
        let z_too_long = any_at_least(coefficients(z), spec.gamma1 - spec.beta);
        let r0 = coefficients(r).map(|c| gamma2.low_bits(c));
        let r0_too_long = any_at_least(r0, gamma2.value() - spec.beta);
        !(z_too_long | r0_too_long)
    }

    /// Lines 25 to 28 of Algorithm 7, for a candidate that passed line 23:
    /// ct0 and the hint h into `attempt`, and whether they pass line 28.
    fn add_hint(&self, attempt: &mut Attempt<K, L>) -> bool {
        let spec = Shape::<K, L>::SPEC;
        let gamma2 = spec.gamma2;
        let Attempt {
            r, ct0, h, c_hat, ..
        } = attempt;
        // Line 25: ⟨⟨ct0⟩⟩, centered from the inverse NTT's (−q, q). Its
        // true value is within τ·2^12 < q/2, so mod± q gives it.
        for (ct0, t0_hat) in ct0.iter_mut().zip(&self.t0_hat) {
            product(ct0, c_hat, t0_hat);
            for c in &mut ct0.0 {
                *c = mod_pm_q(*c);
            }
        }
        // Line 26: h ← MakeHint(−⟨⟨ct0⟩⟩, w − ⟨⟨cs2⟩⟩ + ⟨⟨ct0⟩⟩): whether
        // the high bits of r + ct0 and of r differ. r is in [0, q) and ct0
        // within (q − 1)/2, so r + ct0 is within 2q.
        let mut ones = 0;
        for ((h, r), ct0) in h.iter_mut().zip(r.iter()).zip(ct0.iter()) {
            for ((h, &r), &ct0) in h.0.iter_mut().zip(&r.0).zip(&ct0.0) {
                *h = gamma2.make_hint(mod_q(r + ct0), r);
                ones += *h;
            }
        }
        // Line 28: reject if ‖⟨⟨ct0⟩⟩‖∞ ≥ γ2 or h has more than ω ones.
        let ct0_too_long = any_at_least(coefficients(ct0), gamma2.value());
        !(ct0_too_long | (ones as usize > spec.omega))
    }
}

/// The candidate of one pass of the rejection loop. Wiped after a rejection
/// and on drop, so a rejected y, z, w, or h never outlives its pass.
struct Attempt<const K: usize, const L: usize> {
    /// y, then z = y + cs1.
    z: [Poly; L],
    y_hat: [Poly; L],
    /// w mod q.
    w: [Poly; K],
    /// w − cs2 mod q.
    r: [Poly; K],
    ct0: [Poly; K],
    h: [Poly; K],
    c_hat: Poly,
    scratch: Poly,
    ctilde: [u8; 64],
}

impl<const K: usize, const L: usize> Attempt<K, L> {
    const EMPTY: Self = Self {
        z: [const { Poly::ZERO }; L],
        y_hat: [const { Poly::ZERO }; L],
        w: [const { Poly::ZERO }; K],
        r: [const { Poly::ZERO }; K],
        ct0: [const { Poly::ZERO }; K],
        h: [const { Poly::ZERO }; K],
        c_hat: Poly::ZERO,
        scratch: Poly::ZERO,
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
        let z_len = 32 * spec.z_bits as usize;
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
        self.w.zeroize();
        self.r.zeroize();
        self.ct0.zeroize();
        self.h.zeroize();
        self.c_hat.zeroize();
        self.scratch.zeroize();
        self.ctilde.zeroize();
    }
}

impl<const K: usize, const L: usize> Drop for Attempt<K, L> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
