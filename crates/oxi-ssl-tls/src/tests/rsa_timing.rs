//! Bleichenbacher's attack on the RSA pre-master secret (RFC 5246
//! §7.4.7.1): the time a server takes to read a ClientKeyExchange must not
//! depend on whether the decrypted padding checked, on the decrypted
//! length, or on the version in it. Ignored by default; run it on one
//! core:
//!
//! ```text
//! taskset -c 3 cargo test -p oxi-ssl-tls --lib rsa_timing -- --ignored --nocapture
//! ```
//!
//! Every ciphertext is as long as the modulus and below it. The classes are
//! a well-formed pre-master secret with the right version, the same with
//! an older version, messages of 47 and 49 bytes, encodings whose first or
//! second byte is wrong, one without the zero separator, one whose padding
//! string is seven bytes, and a random number; each round reads one of every
//! class in a shuffled order. The report gives Welch's t of each class
//! against the well-formed one and of the well-formed against the rest
//! pooled, with the difference of the means, as dudect does for each crop
//! of the samples: the fastest 10%, 50%, and 90% of each class, since a
//! loaded machine stretches some readings far past the rest. The positive
//! control is the well-formed class plus 64 SHA-256 compressions, about 20
//! microseconds here, which must show.

use alloc::vec::Vec;
use std::time::Instant;

use oxi_ssl_hash::{Digest, Sha256};
use oxi_ssl_pkcs::PrivateKey;
use oxi_ssl_pkey::rsa::RsaPrivateKey;

use super::rsa_key;
use crate::test_support::TestRng;
use crate::tls12::key_exchange::decrypt_premaster;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    WellFormed,
    OlderVersion,
    Short,
    Long,
    FirstByte,
    SecondByte,
    NoSeparator,
    ShortPadding,
    Random,
    /// The well-formed ciphertext, and 64 SHA-256 compressions more.
    Control,
}

const CLASSES: [Class; 10] = [
    Class::WellFormed,
    Class::OlderVersion,
    Class::Short,
    Class::Long,
    Class::FirstByte,
    Class::SecondByte,
    Class::NoSeparator,
    Class::ShortPadding,
    Class::Random,
    Class::Control,
];

/// `00 02 PS 00 M` for a `k`-byte key, PS nonzero.
fn encoded(k: usize, message: &[u8]) -> Vec<u8> {
    let mut em = alloc::vec![0x00, 0x02];
    em.resize(k - message.len() - 1, 0x5a);
    em.push(0x00);
    em.extend_from_slice(message);
    em
}

fn ciphertext(key: &RsaPrivateKey, class: Class) -> Vec<u8> {
    let k = key.public_key().size();
    let mut premaster = alloc::vec![3u8, 3];
    premaster.resize(48, 0x11);
    let em = match class {
        Class::WellFormed | Class::Control => encoded(k, &premaster),
        Class::OlderVersion => {
            let mut older = premaster.clone();
            older[1] = 2;
            encoded(k, &older)
        }
        Class::Short => encoded(k, &premaster[..47]),
        Class::Long => encoded(k, &[&premaster[..], &[0x22]].concat()),
        Class::FirstByte => {
            let mut em = encoded(k, &premaster);
            em[0] = 1;
            em
        }
        Class::SecondByte => {
            let mut em = encoded(k, &premaster);
            em[1] = 3;
            em
        }
        Class::NoSeparator => {
            let mut em = encoded(k, &premaster);
            em[k - 49] = 0x5a;
            em
        }
        Class::ShortPadding => {
            // Seven bytes of padding, then the separator and a long message.
            let mut em = alloc::vec![0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 0x00];
            em.resize(k, 0x33);
            em
        }
        Class::Random => {
            let mut em = alloc::vec![0x00u8; k];
            for (index, byte) in em.iter_mut().enumerate().skip(1) {
                *byte = (index * 37 % 251) as u8;
            }
            em
        }
    };
    key.public_key().verify_raw(&em).expect("below the modulus")
}

#[derive(Clone, Copy, Default)]
struct Stats {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Stats {
    fn add(&mut self, x: f64) {
        self.n += 1.0;
        let delta = x - self.mean;
        self.mean += delta / self.n;
        self.m2 += delta * (x - self.mean);
    }

    fn merge(&self, other: &Self) -> Self {
        let n = self.n + other.n;
        let delta = other.mean - self.mean;
        Self {
            n,
            mean: self.mean + delta * other.n / n,
            m2: self.m2 + other.m2 + delta * delta * self.n * other.n / n,
        }
    }

    fn variance(&self) -> f64 {
        self.m2 / (self.n - 1.0)
    }

    fn t(&self, other: &Self) -> f64 {
        (self.mean - other.mean) / self.error(other)
    }

    fn error(&self, other: &Self) -> f64 {
        (self.variance() / self.n + other.variance() / other.n).sqrt()
    }
}

#[test]
#[ignore = "a timing measurement: run it alone, pinned to one core"]
fn rsa_timing_does_not_depend_on_the_padding_the_length_or_the_version() {
    let rounds: usize = std::env::var("RSA_TIMING_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(400);
    let PrivateKey::Rsa(key) = rsa_key(2048) else {
        unreachable!("an rsaEncryption key")
    };
    let ciphertexts: Vec<Vec<u8>> = CLASSES.iter().map(|&c| ciphertext(&key, c)).collect();
    let mut samples: Vec<Vec<f64>> = alloc::vec![Vec::with_capacity(rounds); CLASSES.len()];
    let mut order: Vec<usize> = (0..CLASSES.len()).collect();
    let mut shuffle = TestRng::new(91);
    let mut blinding = TestRng::new(92);
    let mut extra = Sha256::default();
    for _ in 0..rounds {
        for i in (1..order.len()).rev() {
            let mut byte = [0u8; 4];
            oxi_ssl_rand::Rng::fill_bytes(&mut shuffle, &mut byte).expect("random");
            let j = (u32::from_le_bytes(byte) as usize) % (i + 1);
            order.swap(i, j);
        }
        for &index in &order {
            let start = Instant::now();
            let premaster = decrypt_premaster(&key, &ciphertexts[index], 0x0303, &mut blinding)
                .expect("read without an error");
            if CLASSES[index] == Class::Control {
                extra.update(&[0u8; 4096]);
            }
            let took = start.elapsed().as_nanos() as f64;
            let kept = premaster.as_bytes()[..2] == [3, 3]
                && premaster.as_bytes()[2..].iter().all(|&byte| byte == 0x11);
            assert_eq!(
                kept,
                matches!(CLASSES[index], Class::WellFormed | Class::Control),
                "{:?}",
                CLASSES[index]
            );
            samples[index].push(took);
        }
    }
    for percent in [10usize, 50, 90] {
        let stats: Vec<Stats> = samples
            .iter()
            .map(|class| {
                let mut class = class.clone();
                class.sort_by(f64::total_cmp);
                class.truncate(class.len() * percent / 100);
                let mut stats = Stats::default();
                class.iter().for_each(|&x| stats.add(x));
                stats
            })
            .collect();
        let well_formed = stats[0];
        let rejected = stats[2..CLASSES.len() - 1]
            .iter()
            .fold(stats[1], |acc, s| acc.merge(s));
        std::eprintln!(
            "RSA-2048 pre-master secret, {rounds} rounds, fastest {percent}%: mean {:.0} ns, sd {:.0} ns",
            well_formed.mean,
            well_formed.variance().sqrt()
        );
        std::eprintln!(
            "  well-formed against every rejected class pooled: t = {:.2} ({:+.0} +- {:.0} ns)",
            well_formed.t(&rejected),
            well_formed.mean - rejected.mean,
            well_formed.error(&rejected)
        );
        let mut worst = 0.0f64;
        for (class, s) in CLASSES.iter().zip(&stats).skip(1) {
            let t = s.t(&well_formed);
            std::eprintln!(
                "  {class:?} against well-formed: t = {t:.2} ({:+.0} +- {:.0} ns)",
                s.mean - well_formed.mean,
                s.error(&well_formed)
            );
            if *class != Class::Control {
                worst = worst.max(t.abs());
            }
        }
        std::eprintln!("  largest |t| of a rejected class: {worst:.2}");
    }
}
