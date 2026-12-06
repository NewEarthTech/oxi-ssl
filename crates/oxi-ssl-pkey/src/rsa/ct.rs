//! Byte-string steps of the decryption paddings that must not depend on a
//! secret: moving a message whose position is secret to the front of its
//! buffer, and writing a secret number as bytes.

use alloc::vec::Vec;

use oxi_ssl_bignum::Uint;
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroizing;

use super::Error;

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

/// The answer of a decryption whose decoder left the message at the front
/// of `em`: the message, cut to `len` bytes, when `good` says the encoding
/// checked, and `error` when it did not.
///
/// A decryption may depend on its padding check, and on the message's
/// length, here only: both are what the caller is told. The branch on `good`
/// comes after every byte has been decoded, so it shows whether the encoding
/// checked and nothing about how it failed, which is the answer an
/// explicit-rejection decryption gives anyway. Not generic and kept out of
/// line, so that the constant-time scan (`scripts/ct-scans/rsa.scan`) roots
/// it: the branch is [`either`]'s and the cut is [`cut`]'s, the two
/// functions the scan declares public, and nothing here may read `em`.
#[inline(never)]
pub(super) fn release(
    mut em: Zeroizing<Vec<u8>>,
    good: Choice,
    len: u32,
    error: Error,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    either(
        good,
        move || {
            cut(&mut em, len);
            Ok(em)
        },
        || Err(error),
    )
}

/// `then()` when `good` is set and `otherwise()` when it is not: the one
/// branch of a decryption on its padding check. It sees the check and
/// nothing of the message, which the scan declares by naming it public.
#[inline(never)]
fn either<T>(good: Choice, then: impl FnOnce() -> T, otherwise: impl FnOnce() -> T) -> T {
    if bool::from(good) {
        then()
    } else {
        otherwise()
    }
}

/// Cuts `em` to the message's `len` bytes. `Vec::truncate` compares `len`
/// with the length it has, a branch on the length the caller is told, so
/// the scan declares this public; it reads no byte of `em`.
#[inline(never)]
fn cut(em: &mut Vec<u8>, len: u32) {
    em.truncate(len as usize);
}

/// Timing of the decoders by padding class, for their ignored tests.
///
/// Every class has the same number of inputs, each as long as the others,
/// and input `i` of every class runs with the same side data (the same
/// ciphertext, for implicit rejection). Each round runs input `round mod n`
/// of every class, in a fresh random order, from one fixed buffer that the
/// input is copied into before the timer starts, so no class differs from
/// another in where its data lives. Each class is then compared round by
/// round with two references, the baseline and a control class drawn from
/// the same distribution as the baseline: the sign test on the paired
/// differences, and a bootstrap confidence interval of their median. A
/// class differs only when it differs from both, the same way, since on a
/// loaded machine the baseline's own inputs can sit a few nanoseconds from
/// the control's (9 ns at z = -5 in one run of implicit rejection). Timing
/// each class from
/// its own allocations, with its own ciphertexts, and comparing the
/// classes by Welch's t-test showed a 30 ns shift that came from memory
/// layout while |t| stayed under 2.4, so that design could neither find nor
/// rule out a difference of that size.
///
/// Every measurement also runs a planted class: the baseline's inputs with
/// a busy loop of about 30 ns after the call. The test must find it, which
/// shows the measurement can see a difference that size on this machine.
#[cfg(test)]
pub(super) mod timing {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::hint::black_box;
    use std::time::Instant;

    /// The sign-test |z| above which a class differs from the baseline;
    /// with no difference it is exceeded with probability about `10^-6`.
    const Z_LIMIT: f64 = 5.0;

    /// The planted difference, in nanoseconds.
    const PLANT_NS: f64 = 30.0;

    /// Bootstrap resamples for the median's confidence interval.
    const RESAMPLES: usize = 200;

    /// xorshift64, for the class order and the resamples.
    struct Shuffle(u64);

    impl Shuffle {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    /// About `n` dependent multiply-adds, which no optimization can remove.
    fn spin(n: u32) {
        let mut x = 1u64;
        for _ in 0..n {
            x = black_box(x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1));
        }
        black_box(x);
    }

    /// The spin count that takes about [`PLANT_NS`].
    fn plant_spins() -> u32 {
        let calls = 20_000;
        let mut best = f64::MAX;
        for _ in 0..5 {
            let start = Instant::now();
            for _ in 0..calls {
                spin(black_box(1000));
            }
            best = best.min(start.elapsed().as_nanos() as f64 / f64::from(calls) / 1000.0);
        }
        ((PLANT_NS / best).round() as u32).max(1)
    }

    /// The median of `x`, which it reorders.
    fn median(x: &mut [f64]) -> f64 {
        let mid = x.len() / 2;
        *x.select_nth_unstable_by(mid, f64::total_cmp).1
    }

    /// One class against one reference.
    pub(in crate::rsa) struct Comparison {
        /// The class's median time.
        pub median: f64,
        /// The median of the paired differences, class minus reference.
        pub shift: f64,
        /// Its 95% bootstrap interval.
        pub interval: (f64, f64),
        /// The sign test's z on the paired differences.
        pub z: f64,
    }

    impl Comparison {
        /// Whether the class differs from the reference: the sign test says
        /// so and the interval excludes zero.
        fn differs(&self) -> bool {
            self.z.abs() > Z_LIMIT && (self.interval.0 > 0.0 || self.interval.1 < 0.0)
        }
    }

    /// Whether a class differs from both references, the same way.
    pub(in crate::rsa) fn differs((base, control): &(Comparison, Comparison)) -> bool {
        base.differs() && control.differs() && (base.shift > 0.0) == (control.shift > 0.0)
    }

    fn compare(class: &[f64], baseline: &[f64], shuffle: &mut Shuffle) -> Comparison {
        let mut diffs: Vec<f64> = class.iter().zip(baseline).map(|(a, b)| a - b).collect();
        let above = diffs.iter().filter(|&&d| d > 0.0).count() as f64;
        let below = diffs.iter().filter(|&&d| d < 0.0).count() as f64;
        let z = if above + below > 0.0 {
            (above - below) / (above + below).sqrt()
        } else {
            0.0
        };
        let mut sample = vec![0.0; diffs.len()];
        let mut medians: Vec<f64> = (0..RESAMPLES)
            .map(|_| {
                for slot in sample.iter_mut() {
                    *slot = diffs[shuffle.below(diffs.len())];
                }
                median(&mut sample)
            })
            .collect();
        medians.sort_by(f64::total_cmp);
        let interval = (
            medians[RESAMPLES * 25 / 1000],
            medians[RESAMPLES * 975 / 1000 - 1],
        );
        let mut times = class.to_vec();
        Comparison {
            median: median(&mut times),
            shift: median(&mut diffs),
            interval,
            z,
        }
    }

    /// Runs `run` on every class's inputs for `rounds` rounds after a tenth
    /// as many to warm up, as the module describes, with the planted class
    /// added last; prints each class against classes `baseline` and
    /// `control` and returns the comparisons with each, the planted
    /// class's last. `run` gets the fixed buffer, holding the input, and the
    /// input's index.
    pub(in crate::rsa) fn measure(
        name: &str,
        classes: &[(&str, Vec<Vec<u8>>)],
        (baseline, control): (usize, usize),
        rounds: usize,
        mut run: impl FnMut(&mut [u8], usize),
    ) -> Vec<(Comparison, Comparison)> {
        let inputs = classes[baseline].1.len();
        let len = classes[baseline].1[0].len();
        assert!(
            classes
                .iter()
                .all(|(_, x)| x.len() == inputs && x.iter().all(|input| input.len() == len))
        );
        let spins = plant_spins();
        let planted = classes.len();
        let mut buf = vec![0u8; len];
        let mut samples = vec![Vec::with_capacity(rounds); planted + 1];
        let mut order: Vec<usize> = (0..=planted).collect();
        let mut shuffle = Shuffle(0x7173);
        let warm_up = rounds / 10;
        for round in 0..rounds + warm_up {
            for i in (1..order.len()).rev() {
                order.swap(i, shuffle.below(i + 1));
            }
            let index = round % inputs;
            for &class in &order {
                let source =
                    classes[if class == planted { baseline } else { class }].1[index].as_slice();
                buf.copy_from_slice(source);
                let start = Instant::now();
                run(black_box(&mut buf), index);
                if class == planted {
                    spin(spins);
                }
                let elapsed = start.elapsed().as_nanos() as f64;
                if round >= warm_up {
                    samples[class].push(elapsed);
                }
            }
        }
        let mut distinct = samples[baseline].clone();
        distinct.sort_by(f64::total_cmp);
        distinct.dedup();
        let step = distinct
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .fold(f64::MAX, f64::min);
        println!(
            "{name}, {rounds} paired rounds against \"{}\" and \"{}\", planted class {spins} spins, timer step {step} ns:",
            classes[baseline].0, classes[control].0
        );
        let names = classes
            .iter()
            .map(|(name, _)| *name)
            .chain(["PLANTED: baseline + ~30 ns"]);
        let mut out = Vec::new();
        for (class, times) in names.zip(&samples) {
            let pair = (
                compare(times, &samples[baseline], &mut shuffle),
                compare(times, &samples[control], &mut shuffle),
            );
            let (base, other) = &pair;
            println!(
                "  {class:<34} median {:>8.0} ns  shift {:+6.1} ns [{:+6.1}, {:+6.1}] z {:+7.2}  vs control {:+6.1} ns [{:+6.1}, {:+6.1}] z {:+7.2}{}",
                base.median,
                base.shift,
                base.interval.0,
                base.interval.1,
                base.z,
                other.shift,
                other.interval.0,
                other.interval.1,
                other.z,
                if differs(&pair) { "  DIFFERS" } else { "" }
            );
            out.push(pair);
        }
        out
    }

    /// Asserts that the planted class differs and no real class does, and
    /// prints the widest bound of the real classes' intervals. Below the
    /// timer's step the intervals cannot narrow further, and a smaller shift
    /// would show in the sign test's z alone.
    pub(in crate::rsa) fn assert_flat(
        results: &[(Comparison, Comparison)],
        real: core::ops::Range<usize>,
    ) {
        let (plant, rest) = results.split_last().unwrap_or_else(|| panic!("no classes"));
        assert!(
            differs(plant) && plant.0.shift > 0.0,
            "the planted ~30 ns went unseen: shift {} ns, z {}",
            plant.0.shift,
            plant.0.z
        );
        let floor = rest[real.clone()]
            .iter()
            .flat_map(|(base, control)| [base, control])
            .map(|c| c.interval.0.abs().max(c.interval.1.abs()))
            .fold(0.0, f64::max);
        println!(
            "  real classes' intervals within {floor:.1} ns of zero; planted shift {:.1} ns found",
            plant.0.shift
        );
        for (i, pair) in rest.iter().enumerate().filter(|(i, _)| real.contains(i)) {
            assert!(
                !differs(pair),
                "class {i}: shift {} ns, z {}",
                pair.0.shift,
                pair.0.z
            );
        }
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
