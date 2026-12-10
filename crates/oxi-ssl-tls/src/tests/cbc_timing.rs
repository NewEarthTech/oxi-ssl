//! Lucky Thirteen (AlFardan and Paterson, 2013): the time to open a TLS
//! 1.2 MAC-then-encrypt CBC record must not depend on its padding length
//! or on whether its MAC is right. Ignored by default; run it on one core:
//!
//! ```text
//! taskset -c 3 cargo test -p oxi-ssl-tls --lib cbc_timing -- --ignored --nocapture
//! ```
//!
//! Every record has the same length. The classes are every padding length
//! from 0 to 255 with a right MAC, the same with a wrong MAC, and a wrong
//! padding byte; each round opens one record of every class in a shuffled
//! order, so drift in the machine falls on all classes alike. The report
//! gives Welch's t between padding 0 and 255, between right and wrong MACs
//! (with the difference of the means and its standard error), and the
//! largest |t| of any class against all the others, for AES-128 with
//! HMAC-SHA-1 and HMAC-SHA-256, AES-256 with HMAC-SHA-384, and AES-256 with
//! HMAC-SHA-256, the pairing RSA key exchange added. Records one block
//! longer are the control: one more AES block and a quarter of a
//! compression, about the size of the difference Lucky Thirteen times,
//! must show.

use alloc::vec::Vec;
use std::time::Instant;

use oxi_ssl_symm::Aes;

use crate::ContentType;
use crate::test_support::TestRng;
use crate::tls12::cbc::{self, MacKey};
use crate::tls12::prf::MasterSecret;
use crate::tls12::record::Opener12;
use crate::tls12::suite::{RecordCipher, Tls12CipherSuite};

/// The plaintext length of every record: room for a SHA-384 MAC and 256
/// bytes of padding, and 16 bytes of content.
const PLAIN_LEN: usize = 320;

/// How a record of one class is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Right(u8),
    WrongMac(u8),
    WrongPadding(u8),
    /// One block longer, with this padding length: the positive control.
    Longer(u8),
}

struct Setup {
    suite: Tls12CipherSuite,
    master: MasterSecret,
}

impl Setup {
    fn record(&self, sequence: u64, class: Class) -> Vec<u8> {
        let RecordCipher::AesCbc { mac, .. } = self.suite.record_cipher() else {
            unreachable!("a CBC suite")
        };
        let block = self
            .master
            .key_block(self.suite, &[1; 32], &[2; 32])
            .expect("key block");
        let keys = block.direction(true);
        let mac_len = mac.len();
        let (padding, plain_len) = match class {
            Class::Right(p) | Class::WrongMac(p) | Class::WrongPadding(p) => (p, PLAIN_LEN),
            Class::Longer(p) => (p, PLAIN_LEN + 16),
        };
        let content_len = plain_len - mac_len - 1 - usize::from(padding);
        let content: Vec<u8> = (0..content_len).map(|i| i as u8).collect();
        let mut header = [0u8; 13];
        header[..8].copy_from_slice(&sequence.to_be_bytes());
        header[8..11].copy_from_slice(&[23, 3, 3]);
        header[11..].copy_from_slice(&(content_len as u16).to_be_bytes());
        let mut tag = alloc::vec![0u8; mac_len];
        MacKey::new(mac, keys.mac_key).mac(&[&header, &content], &mut tag);
        let mut plain = content;
        plain.extend_from_slice(&tag);
        plain.extend(core::iter::repeat_n(padding, usize::from(padding) + 1));
        match class {
            Class::WrongMac(_) => plain[content_len] ^= 1,
            Class::WrongPadding(_) => plain[plain_len - 2] ^= 1,
            _ => {}
        }
        let iv = [0x5a; 16];
        cbc::encrypt(&Aes::new(keys.key).expect("key"), &iv, &mut plain);
        let mut fragment = iv.to_vec();
        fragment.extend(plain);
        fragment
    }

    fn opener(&self) -> Opener12 {
        let block = self
            .master
            .key_block(self.suite, &[1; 32], &[2; 32])
            .expect("key block");
        Opener12::new(self.suite, block.direction(true), false).expect("opener")
    }
}

/// Mean, variance, and count of a class's samples.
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

    /// Welch's t between two classes.
    fn t(&self, other: &Self) -> f64 {
        (self.mean - other.mean) / (self.variance() / self.n + other.variance() / other.n).sqrt()
    }
}

/// Opens one record of each class per round, in a shuffled order, and
/// returns each class's statistics of the nanoseconds it took, dropping
/// the slowest tenth of each class's samples first (interrupts).
fn measure(setup: &Setup, classes: &[Class], rounds: usize) -> Vec<Stats> {
    let records: Vec<Vec<u8>> = classes
        .iter()
        .map(|&class| setup.record(0, class))
        .collect();
    let mut samples: Vec<Vec<f64>> = alloc::vec![Vec::with_capacity(rounds); classes.len()];
    let mut order: Vec<usize> = (0..classes.len()).collect();
    let mut rng = TestRng::new(77);
    for _ in 0..rounds {
        for i in (1..order.len()).rev() {
            let mut byte = [0u8; 4];
            oxi_ssl_rand::Rng::fill_bytes(&mut rng, &mut byte).expect("random");
            let j = (u32::from_le_bytes(byte) as usize) % (i + 1);
            order.swap(i, j);
        }
        for &index in &order {
            let mut opener = setup.opener();
            let mut fragment = records[index].clone();
            let start = Instant::now();
            let opened = opener.open(ContentType::ApplicationData.code(), &mut fragment);
            let took = start.elapsed().as_nanos() as f64;
            let right = matches!(classes[index], Class::Right(_) | Class::Longer(_));
            assert_eq!(opened.is_ok(), right, "{:?}", classes[index]);
            samples[index].push(took);
        }
    }
    samples
        .into_iter()
        .map(|mut class| {
            class.sort_by(f64::total_cmp);
            class.truncate(class.len() * 9 / 10);
            let mut stats = Stats::default();
            class.iter().for_each(|&x| stats.add(x));
            stats
        })
        .collect()
}

#[test]
#[ignore = "a timing measurement: run it alone, pinned to one core"]
fn cbc_timing_does_not_depend_on_the_padding_or_the_mac() {
    let rounds: usize = std::env::var("CBC_TIMING_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(300);
    for suite in [
        Tls12CipherSuite::EcdheRsaAes128CbcSha,
        Tls12CipherSuite::EcdheRsaAes128CbcSha256,
        Tls12CipherSuite::EcdheRsaAes256CbcSha384,
        Tls12CipherSuite::RsaAes256CbcSha256,
    ] {
        let setup = Setup {
            suite,
            master: MasterSecret::from_bytes(suite, &[0x33; 48]),
        };
        let mut classes: Vec<Class> = (0..=255u8).map(Class::Right).collect();
        classes.extend((0..=255u8).map(Class::WrongMac));
        classes.extend([1u8, 16, 128, 255].map(Class::WrongPadding));
        classes.extend((0..=255u8).step_by(8).map(Class::Longer));
        let stats = measure(&setup, &classes, rounds);
        let of = |class: Class| stats[classes.iter().position(|&c| c == class).expect("a class")];
        let pool = |pick: &dyn Fn(Class) -> bool| {
            classes
                .iter()
                .zip(&stats)
                .filter(|(class, _)| pick(**class))
                .fold(Stats::default(), |acc, (_, s)| {
                    if acc.n == 0.0 { *s } else { acc.merge(s) }
                })
        };
        let right = pool(&|c| matches!(c, Class::Right(_)));
        // Lucky Thirteen's signal grows with the padding length: the
        // records with short padding against those with long, right MAC
        // or wrong.
        let short = pool(&|c| matches!(c, Class::Right(p) | Class::WrongMac(p) if p < 128));
        let long = pool(&|c| matches!(c, Class::Right(p) | Class::WrongMac(p) if p >= 128));
        let wrong = pool(&|c| matches!(c, Class::WrongMac(_) | Class::WrongPadding(_)));
        let same_length = pool(&|c| !matches!(c, Class::Longer(_)));
        let longer = pool(&|c| matches!(c, Class::Longer(_)));
        let mut worst = (0.0f64, Class::Right(0));
        for (class, s) in classes.iter().zip(&stats) {
            if matches!(class, Class::Longer(_)) {
                continue;
            }
            let t = s.t(&same_length).abs();
            if t > worst.0 {
                worst = (t, *class);
            }
        }
        let difference = |a: &Stats, b: &Stats| {
            let error = (a.variance() / a.n + b.variance() / b.n).sqrt();
            (a.mean - b.mean, error)
        };
        let (pads, pads_error) = difference(&of(Class::Right(0)), &of(Class::Right(255)));
        let (macs, macs_error) = difference(&right, &wrong);
        let (halves, halves_error) = difference(&short, &long);
        let (control, control_error) = difference(&longer, &same_length);
        std::eprintln!(
            "{}: {rounds} rounds, mean {:.0} ns; t(pad 0, pad 255) = {:.2} ({pads:+.0} +- {pads_error:.0} ns); t(pad 0-127, pad 128-255) = {:.2} ({halves:+.0} +- {halves_error:.0} ns); t(right MAC, wrong MAC or padding) = {:.2} ({macs:+.0} +- {macs_error:.0} ns); max |t| of a class against all = {:.2} ({:?}); control, one block longer: t = {:.1} ({control:+.0} +- {control_error:.0} ns)",
            suite.openssl_name(),
            same_length.mean,
            of(Class::Right(0)).t(&of(Class::Right(255))),
            short.t(&long),
            right.t(&wrong),
            worst.0,
            worst.1,
            longer.t(&same_length),
        );
    }
}

/// Single-core TLS 1.2 record throughput at 16 KiB records, sealing and
/// opening, for every suite and record cipher, to set beside `openssl speed
/// -elapsed -evp aes-128-gcm`, `-evp chacha20-poly1305`, `-evp aes-128-cbc`,
/// `-evp aes-128-ccm` and `-hmac sha256` (their 16384-byte column). Ignored
/// by default:
///
/// ```text
/// taskset -c 3 cargo test -p oxi-ssl-tls --lib tls12_record_throughput -- --ignored --nocapture
/// ```
#[test]
#[ignore = "a throughput measurement: run it alone, pinned to one core"]
fn tls12_record_throughput() {
    use crate::tls12::record::Sealer12;
    let content = alloc::vec![0x61u8; 1 << 14];
    for (suite, etm) in [
        (Tls12CipherSuite::EcdheRsaAes128GcmSha256, false),
        (Tls12CipherSuite::EcdheRsaAes256GcmSha384, false),
        (Tls12CipherSuite::EcdheRsaChaCha20Poly1305, false),
        (Tls12CipherSuite::EcdheRsaAes128CbcSha, false),
        (Tls12CipherSuite::EcdheRsaAes128CbcSha, true),
        (Tls12CipherSuite::EcdheRsaAes128CbcSha256, false),
        (Tls12CipherSuite::EcdheRsaAes256CbcSha384, false),
        (Tls12CipherSuite::RsaAes128Ccm, false),
        (Tls12CipherSuite::RsaAes256Ccm, false),
        (Tls12CipherSuite::RsaAes128Ccm8, false),
    ] {
        let master = MasterSecret::from_bytes(suite, &[0x44; 48]);
        let block = master
            .key_block(suite, &[1; 32], &[2; 32])
            .expect("key block");
        let mut sealer = Sealer12::new(suite, block.direction(true), etm, &[5; 16]).expect("s");
        let mut records = Vec::new();
        for _ in 0..64 {
            let mut wire = Vec::new();
            sealer
                .seal(ContentType::ApplicationData, &content, &mut wire)
                .expect("seals");
            records.push(wire);
        }
        let mut best_seal = 0f64;
        let mut best_open = 0f64;
        for _ in 0..5 {
            let mut sealer = Sealer12::new(suite, block.direction(true), etm, &[5; 16]).expect("s");
            let start = Instant::now();
            let mut out = Vec::with_capacity(17_000);
            for _ in 0..64 {
                out.clear();
                sealer
                    .seal(ContentType::ApplicationData, &content, &mut out)
                    .expect("seals");
            }
            best_seal = best_seal.max(64.0 * 16384.0 / start.elapsed().as_secs_f64() / 1e6);
            let mut opener = Opener12::new(suite, block.direction(true), etm).expect("o");
            let mut copies = records.clone();
            let start = Instant::now();
            for record in &mut copies {
                opener
                    .open(ContentType::ApplicationData.code(), &mut record[5..])
                    .expect("opens");
            }
            best_open = best_open.max(64.0 * 16384.0 / start.elapsed().as_secs_f64() / 1e6);
        }
        std::eprintln!(
            "{}{}: seal {best_seal:.1} MB/s, open {best_open:.1} MB/s",
            suite.openssl_name(),
            if etm { " (ETM)" } else { "" }
        );
    }
}
