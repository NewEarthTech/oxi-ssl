//! Pseudorandom sampling (FIPS 204 section 7.3, Algorithms 29 to 34).
//!
//! RejNTTPoly and SampleInBall branch on their XOF output. ExpandA's output
//! is public. The challenge c of an accepted signature is public, and that
//! of a rejected one shows in SampleInBall's time; the module docs of
//! `ml_dsa` ("Side channels") explain why that is accepted and what an
//! attacker who also learns the rejected z can do with it.
//!
//! RejBoundedPoly, which ExpandS calls, branches on whether each half-byte
//! of secret XOF output is accepted. The accepted half-bytes become s1 and
//! s2. Which positions were rejected is independent of the accepted values,
//! so the timing reveals nothing about the key, by the same reasoning
//! section 5.5 applies to the rejection conditions of signing. The value of
//! an accepted half-byte is computed without a branch or a division.

use oxi_ssl_hash::{Shake128, Shake256, Xof, XofReader};
use zeroize::Zeroize;

use super::encoding::{Width, unpack};
use super::poly::{N, Poly, Q, Scaled};

/// SHAKE128's rate: the bytes one squeeze block yields.
const SHAKE128_RATE: usize = 168;
/// SHAKE256's rate.
const SHAKE256_RATE: usize = 136;

/// Writes accepted coefficients into `slots` in order and ignores any after
/// the 256th, so a sampler can consume whole XOF blocks without indexing
/// out of bounds.
struct Filler<'a, T> {
    slots: &'a mut [T; N],
    filled: usize,
}

impl<T> Filler<'_, T> {
    fn push(&mut self, value: T) {
        if let Some(slot) = self.slots.get_mut(self.filled) {
            *slot = value;
            self.filled += 1;
        }
    }

    fn is_full(&self) -> bool {
        self.filled >= N
    }
}

/// RejNTTPoly (Algorithm 30) of ρ ‖ s ‖ r: a uniform element of T_q, with
/// coefficients in [0, q), into `a_hat`.
///
/// The first squeeze takes four blocks in one call. Their 224 candidates are
/// fewer than the 256 coefficients, so every polynomial goes on to read a
/// block at a time.
fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8, a_hat: &mut [u32; N]) {
    let mut xof = Shake128::default();
    xof.update(rho);
    xof.update(&[s, r]);
    let mut reader = xof.reader();
    let mut blocks = [0u8; 4 * SHAKE128_RATE];
    let mut len = blocks.len();
    let mut filler = Filler {
        slots: a_hat,
        filled: 0,
    };
    while !filler.is_full() {
        let fresh = &mut blocks[..len];
        reader.read(fresh);
        len = SHAKE128_RATE;
        for &[b0, b1, b2] in fresh.as_chunks::<3>().0 {
            // CoeffFromThreeBytes (Algorithm 14).
            let z = u32::from(b0) | u32::from(b1) << 8 | u32::from(b2 & 0x7f) << 16;
            if z < Q as u32 {
                filler.push(z);
            }
        }
    }
}

/// ExpandA (Algorithm 32): Â[r][s] = RejNTTPoly(ρ ‖ s ‖ r), in the
/// [`Scaled`] form every product with Â takes.
pub(super) fn expand_a<const K: usize, const L: usize>(
    rho: &[u8; 32],
    a_hat: &mut [[Scaled; L]; K],
) {
    for (r, row) in (0u8..).zip(a_hat.iter_mut()) {
        for (s, entry) in (0u8..).zip(row.iter_mut()) {
            entry.sample(|sample| rej_ntt_poly(rho, s, r, sample));
        }
    }
}

/// b mod 5 for b in [0, 16), without a division: ⌊b·205 / 1024⌋ = ⌊b / 5⌋
/// on that range.
fn mod5(b: i32) -> i32 {
    b - 5 * ((b * 205) >> 10)
}

/// RejBoundedPoly (Algorithm 31) of ρ′ ‖ IntegerToBytes(index, 2): a
/// polynomial with coefficients in [−η, η].
fn rej_bounded_poly(rho_prime: &[u8; 64], index: u16, eta: i32, a: &mut Poly) {
    let mut xof = Shake256::default();
    xof.update(rho_prime);
    xof.update(&index.to_le_bytes());
    let mut reader = xof.reader();
    let mut block = [0u8; SHAKE256_RATE];
    let mut filler = Filler {
        slots: &mut a.0,
        filled: 0,
    };
    while !filler.is_full() {
        reader.read(&mut block);
        for &byte in &block {
            for half in [i32::from(byte & 0x0f), i32::from(byte >> 4)] {
                // CoeffFromHalfByte (Algorithm 15).
                if eta == 2 && half < 15 {
                    filler.push(2 - mod5(half));
                } else if eta == 4 && half < 9 {
                    filler.push(4 - half);
                }
            }
        }
    }
    block.zeroize();
}

/// ExpandS (Algorithm 33): s1 and s2 with coefficients in [−η, η].
pub(super) fn expand_s<const K: usize, const L: usize>(
    rho_prime: &[u8; 64],
    eta: i32,
    s1: &mut [Poly; L],
    s2: &mut [Poly; K],
) {
    for (index, poly) in (0u16..).zip(s1.iter_mut().chain(s2.iter_mut())) {
        rej_bounded_poly(rho_prime, index, eta, poly);
    }
}

/// ExpandMask (Algorithm 34): y[r] = BitUnpack(H(ρ″ ‖ IntegerToBytes(κ + r,
/// 2), 32c), γ1 − 1, γ1), with c = `z_bits`.
///
/// IntegerToBytes(x, 2) keeps x mod 2^16, so κ + r wraps like a `u16`.
pub(super) fn expand_mask<const L: usize>(
    rho_double_prime: &[u8; 64],
    kappa: u16,
    gamma1: i32,
    z_bits: Width,
    y: &mut [Poly; L],
) {
    let mut buffer = [0u8; Width::Bits20.packed_len()];
    let v = &mut buffer[..z_bits.packed_len()];
    for (r, poly) in (0u16..).zip(y.iter_mut()) {
        let mut xof = Shake256::default();
        xof.update(rho_double_prime);
        xof.update(&kappa.wrapping_add(r).to_le_bytes());
        xof.reader().read(v);
        unpack(v, Some(gamma1), z_bits, poly);
    }
    buffer.zeroize();
}

/// SampleInBall (Algorithm 29): the challenge c, with τ coefficients ±1 and
/// the rest 0, from the commitment hash c̃.
///
/// It squeezes a block at a time, as the other samplers do, rather than
/// calling the XOF once a byte.
pub(super) fn sample_in_ball(ctilde: &[u8], tau: usize, c: &mut Poly) {
    let mut xof = Shake256::default();
    xof.update(ctilde);
    let mut reader = xof.reader();
    let mut block = [0u8; SHAKE256_RATE];
    reader.read(&mut block);
    let mut signs = u64::from_le_bytes(block.as_chunks::<8>().0[0]);
    let mut next = 8;
    c.0 = [0; N];
    for i in N - tau..N {
        let j = loop {
            let byte = match block.get(next) {
                Some(&byte) => byte,
                None => {
                    reader.read(&mut block);
                    next = 0;
                    block[0]
                }
            };
            next += 1;
            let j = usize::from(byte);
            if j <= i {
                break j;
            }
        };
        c.0[i] = c.0[j];
        c.0[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_hash::{Shake256, Xof, XofReader};

    use super::{N, mod5, sample_in_ball};
    use crate::ml_dsa::poly::Poly;

    #[test]
    fn mod5_matches_the_remainder_on_every_half_byte() {
        let first_mismatch = (0..16).find(|&b| mod5(b) != b % 5);
        assert_eq!(first_mismatch, None);
    }

    /// SampleInBall as Algorithm 29 writes it, one byte read at a time.
    fn sample_in_ball_bytewise(ctilde: &[u8], tau: usize) -> Poly {
        let mut xof = Shake256::default();
        xof.update(ctilde);
        let mut reader = xof.reader();
        let mut sign_bytes = [0u8; 8];
        reader.read(&mut sign_bytes);
        let mut signs = u64::from_le_bytes(sign_bytes);
        let mut c = Poly::ZERO;
        for i in N - tau..N {
            let mut byte = [0u8];
            reader.read(&mut byte);
            while usize::from(byte[0]) > i {
                reader.read(&mut byte);
            }
            let j = usize::from(byte[0]);
            c.0[i] = c.0[j];
            c.0[j] = 1 - 2 * (signs & 1) as i32;
            signs >>= 1;
        }
        c
    }

    /// Every τ of FIPS 204 and larger ones, whose draws run past the first
    /// block and many more.
    #[test]
    fn sample_in_ball_matches_algorithm_29_read_a_byte_at_a_time() {
        for tau in [39, 49, 60, 128, 200, 256] {
            for seed in 0u8..8 {
                let ctilde = [seed; 48];
                let mut c = Poly::ZERO;
                sample_in_ball(&ctilde, tau, &mut c);
                assert_eq!(
                    c.0,
                    sample_in_ball_bytewise(&ctilde, tau).0,
                    "tau {tau}, seed {seed}"
                );
            }
        }
    }

    #[test]
    fn sample_in_ball_sets_exactly_tau_coefficients_to_plus_or_minus_one() {
        let mut c = Poly::ZERO;
        sample_in_ball(&[7u8; 48], 49, &mut c);
        let ones = c.0.iter().filter(|&&x| x == 1 || x == -1).count();
        let zeros = c.0.iter().filter(|&&x| x == 0).count();
        assert_eq!((ones, zeros), (49, 256 - 49));
    }
}
