//! Timing of RSA decryption by padding failure class: valid ciphertexts
//! next to each way the padding can be wrong, interleaved in a random order
//! on one core, compared by Welch's t-test as dudect does (Reparaz, Balasch,
//! and Verbauwhede 2017). A |t| above 4.5 is the usual sign of a leak.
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
use oxi_ssl::pkey::rsa::{OaepParams, RsaPrivateKey};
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

/// The draft's 2048-bit key (draft-irtf-cfrg-rsa-guidance-10, B.1).
fn key() -> RsaPrivateKey {
    let records = kat::load("rsa/implicit-rejection.kat").expect("vectors");
    let der = records[0].bytes("key").expect("key");
    match PrivateKey::from_der(&der) {
        Ok(PrivateKey::Rsa(key)) => key,
        other => panic!("{other:?}"),
    }
}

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

/// Times `decrypt` on every class's ciphertexts, `rounds` times each, one
/// ciphertext per class per round in a fresh random order, and prints each
/// class's median and its t against class `baseline`.
fn measure(
    name: &str,
    classes: &[(&str, Vec<Vec<u8>>)],
    baseline: usize,
    rounds: usize,
    mut decrypt: impl FnMut(&[u8]) -> usize,
) -> Vec<f64> {
    let mut samples: Vec<Vec<f64>> = vec![Vec::with_capacity(rounds); classes.len()];
    let mut order: Vec<usize> = (0..classes.len()).collect();
    let mut rng = TestRng(0x7173);
    for round in 0..rounds + rounds / 10 {
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        for &class in &order {
            let ciphertexts = &classes[class].1;
            let ciphertext = &ciphertexts[round % ciphertexts.len()];
            let start = Instant::now();
            black_box(decrypt(black_box(ciphertext)));
            let elapsed = start.elapsed().as_nanos() as f64;
            // The first tenth of the rounds warms the caches and is dropped.
            if round >= rounds / 10 {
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
            "  {class:<44} median {:>9.0} ns   t {t:+6.2}",
            sorted[sorted.len() / 2]
        );
        ts.push(t);
    }
    ts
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
    let makers: [(&str, Make); 8] = [
        ("valid, 32-byte message", |k, rng| encoded(k, k - 35, rng)),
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
    let implicit = measure(
        "RSAES-PKCS1-v1_5 decryption with implicit rejection, RSA-2048",
        &classes,
        0,
        4000,
        |c| key.decrypt_pkcs1v15(c, &mut rng).map_or(0, |m| m.len()),
    );
    // Without implicit rejection the error already tells a valid padding
    // from a bad one; what must not show is which way it is bad, so the
    // failure classes are compared with one another.
    let explicit = measure(
        "RSAES-PKCS1-v1_5 decryption with explicit rejection, RSA-2048",
        &classes,
        7,
        4000,
        |c| {
            key.decrypt_pkcs1v15_explicit_rejection(c, &mut rng)
                .map_or(0, |m| m.len())
        },
    );
    for t in implicit.iter().chain(&explicit[3..]) {
        assert!(t.abs() < 4.5, "|t| = {t}");
    }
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
    let classes = [
        ("valid, 32-byte message", valid),
        ("label hash differs", other_label),
        ("random encoded message", random),
        ("first byte 01", y_nonzero),
    ];
    // The error tells a valid ciphertext from a bad one; the failure
    // classes are compared with one another.
    let ts = measure(
        "RSAES-OAEP decryption, SHA-256, RSA-2048",
        &classes,
        2,
        4000,
        |c| {
            key.decrypt_oaep(&params, c, &mut rng)
                .map_or(0, |m| m.len())
        },
    );
    for t in &ts[1..] {
        assert!(t.abs() < 4.5, "|t| = {t}");
    }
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
