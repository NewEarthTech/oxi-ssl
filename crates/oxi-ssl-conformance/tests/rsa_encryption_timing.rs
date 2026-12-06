//! Timing of RSA decryption by padding failure class: valid ciphertexts
//! next to each way the padding can be wrong, on one core. Every class has
//! 16 ciphertexts; each round decrypts ciphertext `round mod 16` of every
//! class, in a fresh random order, from one fixed buffer that it is copied
//! into before the timer starts. Each class is compared round by round
//! with two references, a baseline and a control class drawn from the same
//! distribution: the sign test on the paired differences, and a bootstrap
//! confidence interval of their median. A class differs from a reference
//! when the sign test's |z| exceeds 5 and the interval excludes zero, and
//! counts as different only when it differs from both the same way. A
//! planted class, the baseline's ciphertexts with a busy loop of
//! [`PLANT_NS`] after each call, must be found, which shows the size of
//! difference each run can see; the widest bound of the real classes'
//! intervals is printed too.
//!
//! `encryption_speed` times each operation on the committed 4.1.1 keys, the
//! median of five one-second runs, for comparison with `openssl speed
//! -elapsed -seconds 3 rsa2048 rsa3072 rsa4096`.
//!
//! Each test is ignored in the normal run; run them with
//! `taskset -c 3 cargo test --release -p oxi-ssl-conformance --test
//! rsa_encryption_timing -- --ignored --nocapture --test-threads 1`.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use oxi_ssl::hash::Algorithm;
use oxi_ssl::pkcs::PrivateKey;
use oxi_ssl::pkey::rsa::{F4, OaepParams, RsaPrivateKey};
use oxi_ssl::rand::{self, Rng, SystemRng};
use oxi_ssl_conformance::kat;

/// SplitMix64, for reproducible messages and orders. Not a secure
/// generator.
struct TestRng(u64);

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        for chunk in dest.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_be_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

impl TestRng {
    fn below(&mut self, bound: usize) -> usize {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes).expect("rng");
        (u64::from_be_bytes(bytes) % bound as u64) as usize
    }
}

/// A 1024-bit key: its decryption takes about a quarter as long as a
/// 2048-bit key's, so the same time buys four times the rounds, and the
/// padding steps are the same at any size.
fn key() -> RsaPrivateKey {
    RsaPrivateKey::generate(1024, &F4, &mut TestRng(0x7173_1024)).expect("generates")
}

/// The planted difference, in nanoseconds. A whole RSA-1024 decryption
/// takes about 0.5 ms, and on a shared machine its run-to-run noise hides
/// differences much smaller than this in 20000 rounds.
const PLANT_NS: f64 = 1000.0;

/// The rounds of each measurement.
const ROUNDS: usize = 20_000;

/// The sign-test |z| above which a class differs from the baseline.
const Z_LIMIT: f64 = 5.0;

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
    let mut best = f64::MAX;
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..2000 {
            spin(black_box(1000));
        }
        best = best.min(start.elapsed().as_nanos() as f64 / 2000.0 / 1000.0);
    }
    ((PLANT_NS / best).round() as u32).max(1)
}

fn median(x: &mut [f64]) -> f64 {
    let mid = x.len() / 2;
    *x.select_nth_unstable_by(mid, f64::total_cmp).1
}

/// One class against the baseline: the paired differences' median, its
/// 95% bootstrap interval, and the sign test's z.
struct Comparison {
    shift: f64,
    interval: (f64, f64),
    z: f64,
}

impl Comparison {
    fn differs(&self) -> bool {
        self.z.abs() > Z_LIMIT && (self.interval.0 > 0.0 || self.interval.1 < 0.0)
    }
}

/// Whether a class differs from both references, the same way.
fn differs((base, control): &(Comparison, Comparison)) -> bool {
    base.differs() && control.differs() && (base.shift > 0.0) == (control.shift > 0.0)
}

fn compare(class: &[f64], baseline: &[f64], rng: &mut TestRng) -> Comparison {
    let mut diffs: Vec<f64> = class.iter().zip(baseline).map(|(a, b)| a - b).collect();
    let above = diffs.iter().filter(|&&d| d > 0.0).count() as f64;
    let below = diffs.iter().filter(|&&d| d < 0.0).count() as f64;
    let z = if above + below > 0.0 {
        (above - below) / (above + below).sqrt()
    } else {
        0.0
    };
    let mut sample = vec![0.0; diffs.len()];
    let mut medians: Vec<f64> = (0..200)
        .map(|_| {
            for slot in sample.iter_mut() {
                *slot = diffs[rng.below(diffs.len())];
            }
            median(&mut sample)
        })
        .collect();
    medians.sort_by(f64::total_cmp);
    Comparison {
        shift: median(&mut diffs),
        interval: (medians[5], medians[194]),
        z,
    }
}

/// Times `decrypt` on every class's ciphertexts as the module describes,
/// with the planted class added; prints each class against class
/// `baseline`, asserts that the planted class differs and that none of the
/// classes in `real` does, and prints the detection floor.
fn measure(
    name: &str,
    classes: &[(&str, Vec<Vec<u8>>)],
    (baseline, control): (usize, usize),
    real: std::ops::Range<usize>,
    rounds: usize,
    mut decrypt: impl FnMut(&[u8]) -> usize,
) {
    let k = classes[baseline].1[0].len();
    assert!(
        classes
            .iter()
            .all(|(_, cs)| cs.len() == 16 && cs.iter().all(|c| c.len() == k))
    );
    let spins = plant_spins();
    let planted = classes.len();
    let mut buf = vec![0u8; k];
    let mut samples: Vec<Vec<f64>> = vec![Vec::with_capacity(rounds); planted + 1];
    let mut order: Vec<usize> = (0..=planted).collect();
    let mut rng = TestRng(0x7173);
    for round in 0..rounds + rounds / 10 {
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        for &class in &order {
            let source = if class == planted { baseline } else { class };
            buf.copy_from_slice(&classes[source].1[round % 16]);
            let start = Instant::now();
            black_box(decrypt(black_box(&buf)));
            if class == planted {
                spin(spins);
            }
            let elapsed = start.elapsed().as_nanos() as f64;
            // The first tenth of the rounds warms the caches and is dropped.
            if round >= rounds / 10 {
                samples[class].push(elapsed);
            }
        }
    }
    println!(
        "{name}, {rounds} paired rounds against \"{}\" and \"{}\", planted {PLANT_NS} ns:",
        classes[baseline].0, classes[control].0
    );
    let names = classes.iter().map(|(name, _)| *name).chain(["PLANTED"]);
    let results: Vec<(Comparison, Comparison)> = names
        .zip(&samples)
        .map(|(class, times)| {
            let pair = (
                compare(times, &samples[baseline], &mut rng),
                compare(times, &samples[control], &mut rng),
            );
            let (base, other) = &pair;
            let mut sorted = times.clone();
            println!(
                "  {class:<36} median {:>9.0} ns  shift {:+6.0} ns [{:+6.0}, {:+6.0}] z {:+6.2}  vs control {:+6.0} ns [{:+6.0}, {:+6.0}] z {:+6.2}",
                median(&mut sorted),
                base.shift,
                base.interval.0,
                base.interval.1,
                base.z,
                other.shift,
                other.interval.0,
                other.interval.1,
                other.z
            );
            pair
        })
        .collect();
    let plant = &results[planted];
    let floor = results[real.clone()]
        .iter()
        .flat_map(|(base, control)| [base, control])
        .map(|c| c.interval.0.abs().max(c.interval.1.abs()))
        .fold(0.0, f64::max);
    println!(
        "  real classes' intervals within {floor:.0} ns of zero; planted shift {:.0} ns",
        plant.0.shift
    );
    assert!(
        differs(plant) && plant.0.shift > 0.0,
        "the plant went unseen"
    );
    for i in real {
        assert!(
            !differs(&results[i]),
            "{}: shift {} ns, z {}",
            classes[i].0,
            results[i].0.shift,
            results[i].0.z
        );
    }
}

/// `00 02 PS 00 M` for a `k`-byte key with `ps_len` bytes of padding.
fn encoded(k: usize, ps_len: usize, rng: &mut TestRng) -> Vec<u8> {
    let mut em = vec![0x00, 0x02];
    let mut ps = vec![0u8; ps_len];
    rng.fill_bytes(&mut ps).expect("rng");
    em.extend(ps.iter().map(|&b| b | 0x01));
    em.push(0x00);
    let mut message = vec![0u8; k - em.len()];
    rng.fill_bytes(&mut message).expect("rng");
    em.extend(message);
    em
}

/// Ciphertexts of each PKCS#1 v1.5 class for `key`: 16 each, every one the
/// public operation applied to an encoded message with that defect.
fn pkcs1_classes(key: &RsaPrivateKey) -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let public = key.public_key();
    let k = public.size();
    let mut rng = TestRng(1);
    type Make = fn(usize, &mut TestRng) -> Vec<u8>;
    let makers: [(&str, Make); 12] = [
        ("valid, 32-byte message", |k, rng| encoded(k, k - 35, rng)),
        ("valid, drawn again", |k, rng| encoded(k, k - 35, rng)),
        ("valid, empty message", |k, rng| encoded(k, k - 3, rng)),
        ("valid, longest message", |k, rng| encoded(k, 8, rng)),
        ("first byte 01", |k, rng| {
            let mut em = encoded(k, k - 35, rng);
            em[0] = 0x01;
            em
        }),
        ("second byte 03", |k, rng| {
            let mut em = encoded(k, k - 35, rng);
            em[1] = 0x03;
            em
        }),
        ("no separator", |k, rng| {
            let mut em = encoded(k, k - 35, rng);
            for byte in em.iter_mut().skip(2) {
                *byte |= 0x01;
            }
            em
        }),
        ("padding of 7 bytes", |k, rng| encoded(k, 7, rng)),
        ("random encoded message", |k, rng| {
            let mut em = vec![0u8; k];
            rng.fill_bytes(&mut em).expect("rng");
            em[0] = 0x00;
            em
        }),
        ("random encoded message, drawn again", |k, rng| {
            let mut em = vec![0u8; k];
            rng.fill_bytes(&mut em).expect("rng");
            em[0] = 0x00;
            em
        }),
        ("small m: 64 leading zero bytes", |k, rng| {
            let mut em = vec![0u8; k];
            rng.fill_bytes(&mut em[64..]).expect("rng");
            em
        }),
        ("small m: k - 8 leading zero bytes", |k, rng| {
            let mut em = vec![0u8; k];
            rng.fill_bytes(&mut em[k - 8..]).expect("rng");
            em
        }),
    ];
    makers
        .iter()
        .map(|(name, make)| {
            let ciphertexts = (0..16)
                .map(|_| public.verify_raw(&make(k, &mut rng)).expect("below n"))
                .collect();
            (*name, ciphertexts)
        })
        .collect()
}

#[test]
#[ignore = "timing measurement; run alone on a pinned core"]
fn pkcs1v15_decryption_time_by_padding_class() {
    let key = key();
    let classes = pkcs1_classes(&key);
    let mut rng = TestRng(2);
    measure(
        "RSAES-PKCS1-v1_5 decryption with implicit rejection, RSA-1024",
        &classes,
        (0, 1),
        0..classes.len(),
        ROUNDS,
        |c| key.decrypt_pkcs1v15(c, &mut rng).map_or(0, |m| m.len()),
    );
    // Without implicit rejection the error already tells a valid padding
    // from a bad one; what must not show is which way it is bad, so the
    // failure classes are compared with one another.
    measure(
        "RSAES-PKCS1-v1_5 decryption with explicit rejection, RSA-1024",
        &classes,
        (8, 9),
        4..classes.len(),
        ROUNDS,
        |c| {
            key.decrypt_pkcs1v15_explicit_rejection(c, &mut rng)
                .map_or(0, |m| m.len())
        },
    );
}

#[test]
#[ignore = "timing measurement; run alone on a pinned core"]
fn oaep_decryption_time_by_padding_class() {
    let key = key();
    let public = key.public_key();
    let params = OaepParams::new(Algorithm::Sha256);
    let mut rng = TestRng(3);
    let valid: Vec<Vec<u8>> = (0..16)
        .map(|i| {
            let message = vec![i as u8; 32];
            public
                .encrypt_oaep(&params, &message, &mut rng)
                .expect("encrypts")
        })
        .collect();
    let wrong_label = OaepParams::new(Algorithm::Sha256).with_label(b"other");
    let other_label: Vec<Vec<u8>> = (0..16)
        .map(|i| {
            public
                .encrypt_oaep(&wrong_label, &[i as u8; 32], &mut rng)
                .expect("encrypts")
        })
        .collect();
    let random: Vec<Vec<u8>> = (0..16)
        .map(|_| {
            let mut em = vec![0u8; public.size()];
            rng.fill_bytes(&mut em).expect("rng");
            em[0] = 0;
            public.verify_raw(&em).expect("below n")
        })
        .collect();
    let y_nonzero: Vec<Vec<u8>> = (0..16)
        .map(|_| {
            let mut em = vec![0u8; public.size()];
            rng.fill_bytes(&mut em).expect("rng");
            em[0] = 0x01;
            public.verify_raw(&em).expect("below n")
        })
        .collect();
    let small: Vec<Vec<u8>> = (0..16)
        .map(|_| {
            let mut em = vec![0u8; public.size()];
            let k = em.len();
            rng.fill_bytes(&mut em[k - 8..]).expect("rng");
            public.verify_raw(&em).expect("below n")
        })
        .collect();
    let random_again: Vec<Vec<u8>> = (0..16)
        .map(|_| {
            let mut em = vec![0u8; public.size()];
            rng.fill_bytes(&mut em).expect("rng");
            em[0] = 0;
            public.verify_raw(&em).expect("below n")
        })
        .collect();
    let classes = [
        ("valid, 32-byte message", valid),
        ("label hash differs", other_label),
        ("random encoded message", random),
        ("random encoded message, drawn again", random_again),
        ("first byte 01", y_nonzero),
        ("small m: k - 8 leading zero bytes", small),
    ];
    // The error tells a valid ciphertext from a bad one; the failure
    // classes are compared with one another.
    measure(
        "RSAES-OAEP decryption, SHA-256, RSA-1024",
        &classes,
        (2, 3),
        1..classes.len(),
        ROUNDS,
        |c| {
            key.decrypt_oaep(&params, c, &mut rng)
                .map_or(0, |m| m.len())
        },
    );
}

/// Calls `operation` for one second; returns operations per second.
fn rate(mut operation: impl FnMut()) -> f64 {
    let start = Instant::now();
    let mut calls = 0u64;
    while start.elapsed() < Duration::from_secs(1) {
        operation();
        calls += 1;
    }
    calls as f64 / start.elapsed().as_secs_f64()
}

#[test]
#[ignore = "timing loop; run in release with --ignored"]
fn encryption_speed() {
    let mut rng = SystemRng;
    let params = OaepParams::new(Algorithm::Sha256);
    let message = [0x5a; 32];
    for bits in [2048, 3072, 4096] {
        let path = kat::vectors_dir()
            .join("oracle/4.1.1/keys")
            .join(format!("RSA-{bits}/priv.pem"));
        let pem = std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        let Ok(PrivateKey::Rsa(key)) = PrivateKey::from_pem(&pem) else {
            panic!("{}: not RSA", path.display());
        };
        let public = key.public_key().clone();
        let oaep = public
            .encrypt_oaep(&params, &message, &mut rng)
            .expect("encrypts");
        let pkcs1 = public
            .encrypt_pkcs1v15(&message, &mut rng)
            .expect("encrypts");
        let (sve, _) = public.encapsulate(&mut rng).expect("encapsulates");
        let mut rates: Vec<(&str, Vec<f64>)> = [
            "OAEP encrypt",
            "OAEP decrypt",
            "PKCS#1 v1.5 encrypt",
            "PKCS#1 v1.5 decrypt (implicit rejection)",
            "RSASVE encapsulate",
            "RSASVE decapsulate",
        ]
        .into_iter()
        .map(|name| (name, Vec::new()))
        .collect();
        for _ in 0..5 {
            rates[0].1.push(rate(|| {
                black_box(
                    public
                        .encrypt_oaep(&params, black_box(&message), &mut rng)
                        .expect("encrypts"),
                );
            }));
            rates[1].1.push(rate(|| {
                black_box(
                    key.decrypt_oaep(&params, black_box(&oaep), &mut rng)
                        .expect("decrypts"),
                );
            }));
            rates[2].1.push(rate(|| {
                black_box(
                    public
                        .encrypt_pkcs1v15(black_box(&message), &mut rng)
                        .expect("encrypts"),
                );
            }));
            rates[3].1.push(rate(|| {
                black_box(
                    key.decrypt_pkcs1v15(black_box(&pkcs1), &mut rng)
                        .expect("decrypts"),
                );
            }));
            rates[4].1.push(rate(|| {
                black_box(public.encapsulate(&mut rng).expect("encapsulates"));
            }));
            rates[5].1.push(rate(|| {
                black_box(
                    key.decapsulate(black_box(&sve), &mut rng)
                        .expect("decapsulates"),
                );
            }));
        }
        for (name, mut runs) in rates {
            runs.sort_by(f64::total_cmp);
            let median = runs[runs.len() / 2];
            println!(
                "RSA-{bits} {name}: median {:.1} us ({median:.0}/s), range {:.0} to {:.0}/s",
                1e6 / median,
                runs[0],
                runs[runs.len() - 1]
            );
        }
    }
}
