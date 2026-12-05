//! Byte-string steps of the decryption paddings that must not depend on a
//! secret: moving a message whose position is secret to the front of its
//! buffer, and writing a secret number as bytes.

use oxi_ssl_bignum::Uint;
use subtle::{Choice, ConditionallySelectable};

/// Moves `buf[shift..]` to the front of `buf` and fills the rest with zeros,
/// for any `shift` up to `buf.len()`.
///
/// It is a barrel shifter: stage `j` moves every byte down by `2^j` places,
/// or leaves it, as bit `j` of `shift` says. Every stage reads and writes
/// every byte at addresses that depend on `buf.len()` only, so neither the
/// time nor the memory touched depends on `shift`.
pub(super) fn shift_left(buf: &mut [u8], shift: u32) {
    let len = buf.len();
    let mut distance = 1usize;
    let mut stage = 0u32;
    while distance <= len {
        let take = Choice::from(((shift >> stage) & 1) as u8);
        for i in 0..len {
            let moved = buf.get(i + distance).copied().unwrap_or(0);
            if let Some(byte) = buf.get_mut(i) {
                byte.conditional_assign(&moved, take);
            }
        }
        distance <<= 1;
        stage += 1;
    }
}

/// I2OSP (RFC 8017 §4.1) of `x` into `out`, for an `x` below
/// `256^out.len()`: the low `out.len()` bytes of `x`, big-endian.
///
/// Unlike [`Uint::write_be_bytes`] it has no outcome that depends on the
/// value: every caller's value fits, and the bytes are read from the limbs
/// at positions that depend on the lengths only.
pub(super) fn write_be(x: &Uint, out: &mut [u8]) {
    let limbs = x.as_limbs();
    for (index, slot) in out.iter_mut().rev().enumerate() {
        let limb = limbs.get(index / 8).copied().unwrap_or(0);
        *slot = (limb >> (8 * (index % 8))) as u8;
    }
}

/// Timing of the decoders by padding class, for their ignored tests: each
/// class's inputs run interleaved in a fresh random order every round, and
/// the classes are compared by Welch's t-test as dudect does (Reparaz,
/// Balasch, and Verbauwhede 2017); a |t| above 4.5 is the usual sign of a
/// leak.
#[cfg(test)]
pub(super) mod timing {
    use alloc::vec::Vec;
    use std::time::Instant;

    /// Welch's t statistic of two samples, after dropping the slowest 5% of
    /// each, which the scheduler and interrupts put there.
    fn welch(a: &[f64], b: &[f64]) -> f64 {
        fn cropped(x: &[f64]) -> Vec<f64> {
            let mut sorted = x.to_vec();
            sorted.sort_by(f64::total_cmp);
            sorted.truncate(sorted.len() * 95 / 100);
            sorted
        }
        let stats = |x: &[f64]| {
            let n = x.len() as f64;
            let mean = x.iter().sum::<f64>() / n;
            let var = x.iter().map(|v| (v - mean) * (v - mean)).sum::<f64>() / (n - 1.0);
            (n, mean, var)
        };
        let (na, ma, va) = stats(&cropped(a));
        let (nb, mb, vb) = stats(&cropped(b));
        (ma - mb) / (va / na + vb / nb).sqrt()
    }

    /// Runs `run` on every class's inputs for `rounds` rounds, one input
    /// per class per round in a fresh random order, after a tenth as many
    /// rounds to warm up; prints each class's median time and its t against
    /// class `baseline`, and returns the t values.
    pub(in crate::rsa) fn measure<T>(
        name: &str,
        classes: &[(&str, Vec<T>)],
        baseline: usize,
        rounds: usize,
        mut run: impl FnMut(&T),
    ) -> Vec<f64> {
        let mut samples: Vec<Vec<f64>> =
            classes.iter().map(|_| Vec::with_capacity(rounds)).collect();
        let mut order: Vec<usize> = (0..classes.len()).collect();
        let mut state = 0x7173_u64;
        let warm_up = rounds / 10;
        for round in 0..rounds + warm_up {
            for i in (1..order.len()).rev() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                order.swap(i, (state % (i as u64 + 1)) as usize);
            }
            for &class in &order {
                let inputs = &classes[class].1;
                let input = &inputs[round % inputs.len()];
                let start = Instant::now();
                run(core::hint::black_box(input));
                let elapsed = start.elapsed().as_nanos() as f64;
                if round >= warm_up {
                    samples[class].push(elapsed);
                }
            }
        }
        println!(
            "{name}, {rounds} rounds, t against \"{}\":",
            classes[baseline].0
        );
        let mut ts = Vec::new();
        for ((class, _), times) in classes.iter().zip(&samples) {
            let mut sorted = times.clone();
            sorted.sort_by(f64::total_cmp);
            let t = welch(times, &samples[baseline]);
            println!(
                "  {class:<40} median {:>8.0} ns   t {t:+6.2}",
                sorted[sorted.len() / 2]
            );
            ts.push(t);
        }
        ts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn shift_left_matches_a_plain_shift_at_every_distance() {
        for len in [0usize, 1, 2, 3, 7, 8, 9, 31, 64, 129, 256, 257] {
            let original: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37) | 1).collect();
            for shift in 0..=len {
                let mut buf = original.clone();
                shift_left(&mut buf, shift as u32);
                let mut expected = original[shift..].to_vec();
                expected.resize(len, 0);
                assert_eq!(buf, expected, "len {len}, shift {shift}");
            }
        }
    }

    #[test]
    fn write_be_pads_and_truncates_to_the_buffer() {
        let x = Uint::from_be_bytes(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
        let mut out = [0xffu8; 12];
        write_be(&x, &mut out);
        assert_eq!(out, [0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let mut low = [0u8; 9];
        write_be(&x, &mut low);
        assert_eq!(low, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }
}
