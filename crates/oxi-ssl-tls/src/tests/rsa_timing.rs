//! Bleichenbacher's and Marvin's attacks on the RSA pre-master secret
//! (RFC 5246 §7.4.7.1): the time a server takes to read a ClientKeyExchange
//! must not depend on whether the decrypted padding checked, on the
//! decrypted length, or on the version in it. Ignored by default; run it on
//! one core:
//!
//! ```text
//! RSA_TIMING_ROUNDS=30000 taskset -c 3 cargo test -p oxi-ssl-tls --lib rsa_timing -- --ignored --nocapture
//! ```
//!
//! The private operation runs in time that depends on the key alone, and
//! is blinded; its 1.3 ms would bury a difference of Marvin's size, tens of
//! nanoseconds. So this times the stage after it, where the version is
//! checked and the secret chosen: [`take_premaster`], which takes the
//! decrypted block or the random bytes. `oxi-ssl-pkey` times the stage
//! before it, implicit rejection, the same way
//! (`rsaes_pkcs1v15::tests::decoding_time_does_not_depend_on_the_padding`).
//! Each class's block comes from the real decryption, once, before the
//! timing, and is copied into one buffer before each sample, so that the
//! classes differ in their data alone; each sample is 32 calls on it.
//!
//! The classes are a well-formed pre-master secret with the right version,
//! another drawn, an older version, either version byte wrong (02 03 and
//! 00 03), messages of 47 and 49 bytes and an empty one, a wrong first or
//! second byte, no separator, a padding string of seven bytes, and a random
//! number; and two controls, the well-formed one plus one SHA-256
//! compression and plus four. Each round runs one sample of every class in
//! a shuffled order. Each class is compared round by round with the
//! well-formed one: the median of the paired differences with a bootstrap
//! confidence interval, and the sign test's z. The controls must show; no
//! other class may, at |z| = 5, which a class with no difference exceeds
//! with probability about 10^-6.

use alloc::boxed::Box;
use alloc::vec::Vec;
use std::time::Instant;

use oxi_ssl_hash::{Digest, Sha256};
use oxi_ssl_pkcs::PrivateKey;
use zeroize::Zeroizing;

use super::rsa_key;
use crate::test_support::TestRng;
use crate::tls12::key_exchange::{RSA_PREMASTER_LEN, take_premaster};

/// The sign test's |z| at which a class differs.
const Z_LIMIT: f64 = 5.0;

/// Calls of the stage in one sample.
const CALLS: usize = 32;

/// Bootstrap resamples for the median's interval.
const RESAMPLES: usize = 200;

/// `00 02 PS 00 M` for a `k`-byte key, PS nonzero.
fn encoded(k: usize, message: &[u8]) -> Vec<u8> {
    let mut em = alloc::vec![0x00, 0x02];
    em.resize(k - message.len() - 1, 0x5a);
    em.push(0x00);
    em.extend_from_slice(message);
    em
}

/// The classes: a name, the encoded message, and the SHA-256 compressions
/// a control adds to each sample.
fn classes(k: usize) -> Vec<(&'static str, Vec<u8>, usize)> {
    let mut premaster = alloc::vec![3u8, 3];
    premaster.resize(RSA_PREMASTER_LEN, 0x11);
    let mut drawn = premaster.clone();
    drawn[2..].fill(0x77);
    let version = |high: u8, low: u8| {
        let mut message = premaster.clone();
        message[..2].copy_from_slice(&[high, low]);
        encoded(k, &message)
    };
    let mut first_byte = encoded(k, &premaster);
    first_byte[0] = 1;
    let mut second_byte = encoded(k, &premaster);
    second_byte[1] = 1;
    let mut no_separator = encoded(k, &premaster);
    no_separator[k - RSA_PREMASTER_LEN - 1] = 0x5a;
    let mut short_padding = alloc::vec![0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 0x00];
    short_padding.resize(k, 0x33);
    let random: Vec<u8> = (0..k)
        .map(|index| {
            if index == 0 {
                0
            } else {
                (index * 37 % 251) as u8
            }
        })
        .collect();
    alloc::vec![
        ("well-formed", encoded(k, &premaster), 0),
        ("well-formed, drawn again", encoded(k, &drawn), 0),
        ("version 03 02", version(3, 2), 0),
        ("version 02 03", version(2, 3), 0),
        ("version 00 03", version(0, 3), 0),
        ("47 bytes", encoded(k, &premaster[..47]), 0),
        (
            "49 bytes",
            encoded(k, &[&premaster[..], &[0x22]].concat()),
            0
        ),
        ("empty message", encoded(k, &[]), 0),
        ("first byte 01", first_byte, 0),
        ("second byte 01", second_byte, 0),
        ("no separator", no_separator, 0),
        ("padding of 7 bytes", short_padding, 0),
        ("random number", random, 0),
        ("control, +1 compression", encoded(k, &premaster), 1),
        ("control, +4 compressions", encoded(k, &premaster), 4),
    ]
}

/// xorshift64, for the order and the resamples.
struct Shuffle(u64);

impl Shuffle {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

/// A class against the baseline, round by round: the median difference,
/// its 95% bootstrap interval, and the sign test's z.
fn compare(class: &[f64], baseline: &[f64], shuffle: &mut Shuffle) -> (f64, (f64, f64), f64) {
    let differences: Vec<f64> = class.iter().zip(baseline).map(|(a, b)| a - b).collect();
    let shift = median(&mut differences.clone());
    let above = differences.iter().filter(|d| **d > 0.0).count() as f64;
    let ties = differences.iter().filter(|d| **d == 0.0).count() as f64;
    let n = differences.len() as f64 - ties;
    let z = (above - n / 2.0) / (n / 4.0).sqrt();
    let mut medians: Vec<f64> = (0..RESAMPLES)
        .map(|_| {
            let mut resample: Vec<f64> = (0..differences.len())
                .map(|_| differences[shuffle.below(differences.len())])
                .collect();
            median(&mut resample)
        })
        .collect();
    medians.sort_by(f64::total_cmp);
    let low = medians[RESAMPLES * 25 / 1000];
    let high = medians[RESAMPLES * 975 / 1000];
    (shift, (low, high), z)
}

#[test]
#[ignore = "a timing measurement: run it alone, pinned to one core"]
fn rsa_premaster_choice_time_does_not_depend_on_the_padding_the_length_or_the_version() {
    let rounds: usize = std::env::var("RSA_TIMING_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2000);
    let PrivateKey::Rsa(key) = rsa_key(2048) else {
        unreachable!("an rsaEncryption key")
    };
    let k = key.public_key().size();
    let classes = classes(k);
    // Each class's decrypted block and length, from the real decryption
    // with implicit rejection, read once.
    let mut blinding = TestRng::new(92);
    let decrypted: Vec<(Zeroizing<Vec<u8>>, u32)> = classes
        .iter()
        .map(|(_, em, _)| {
            let ciphertext = key.public_key().verify_raw(em).expect("below the modulus");
            key.decrypt_pkcs1v15_block(&ciphertext, &mut blinding)
                .expect("decrypts")
        })
        .collect();
    let random = [0x99u8; RSA_PREMASTER_LEN];
    // One buffer each for the block and its length, which every sample's
    // input is copied into before the timer starts, so that no class
    // differs from another in where its data lives.
    let mut buffer = Zeroizing::new(alloc::vec![0u8; k]);
    let mut buffer_length = Box::new(0u32);
    let mut samples: Vec<Vec<f64>> = alloc::vec![Vec::with_capacity(rounds); classes.len()];
    let mut order: Vec<usize> = (0..classes.len()).collect();
    let mut shuffle = Shuffle(0x5eed);
    let mut extra = Sha256::default();
    let mut out = [0u8; RSA_PREMASTER_LEN];
    for _ in 0..rounds {
        for i in (1..order.len()).rev() {
            order.swap(i, shuffle.below(i + 1));
        }
        for &index in &order {
            let (block, length) = &decrypted[index];
            buffer.copy_from_slice(block);
            *buffer_length = *length;
            let compressions = classes[index].2;
            let start = Instant::now();
            for _ in 0..CALLS {
                take_premaster(
                    core::hint::black_box(&buffer),
                    core::hint::black_box(&buffer_length),
                    &random,
                    0x0303,
                    &mut out,
                );
                core::hint::black_box(&out);
            }
            for _ in 0..compressions {
                extra.update(&[0u8; 64]);
            }
            core::hint::black_box(&extra);
            samples[index].push(start.elapsed().as_nanos() as f64);
        }
    }
    let baseline = samples[0].clone();
    std::eprintln!(
        "take_premaster, RSA-2048, {rounds} rounds of {CALLS} calls: well-formed median {:.0} ns",
        median(&mut baseline.clone())
    );
    let mut stats = Shuffle(0x0b5);
    let mut worst = 0.0f64;
    for (index, (name, _, compressions)) in classes.iter().enumerate().skip(1) {
        let (shift, (low, high), z) = compare(&samples[index], &baseline, &mut stats);
        std::eprintln!(
            "  {name:26} median difference {shift:+6.0} ns, 95% [{low:+.0}, {high:+.0}], sign test z {z:+.2}"
        );
        if *compressions == 0 {
            worst = worst.max(z.abs());
            assert!(z.abs() < Z_LIMIT, "{name}: z {z}");
        } else {
            assert!(z > Z_LIMIT, "{name}, the control, went unseen: z {z}");
        }
    }
    std::eprintln!("  largest |z| of a real class: {worst:.2}");
}
