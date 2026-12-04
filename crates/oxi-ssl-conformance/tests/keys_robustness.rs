//! The key-file readers never panic: on every truncation of every key file
//! the oracles wrote, and on random changes to each.
//!
//! The inputs are every `priv*` and `pub*` file under `keys/`, and every
//! DER and PEM file under `formats/` and `errors/`, of both oracle
//! versions. Each input is read as a private key (with `prefer_seed` on and
//! off) and as a public key, and a key that reads is written again. The
//! random changes come from a fixed seed, so a failure repeats.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use oxi_ssl::pkcs::{DecodeOptions, PrivateKey, PublicKey};
use oxi_ssl::rand::SystemRng;
use oxi_ssl_conformance::kat::vectors_dir;

const VERSIONS: [&str; 2] = ["4.1.1", "3.5.10"];
/// Random changes made to each file.
const MUTATIONS_PER_FILE: usize = 10;
const SEED: u64 = 0x6b65_7966_696c_6573;

/// Every key file of one oracle version, in a fixed order.
fn inputs(version: &str) -> Vec<PathBuf> {
    let root = vectors_dir().join("oracle").join(version);
    let mut files = Vec::new();
    let mut folders = vec![root.join("formats"), root.join("errors")];
    let mut keys: Vec<PathBuf> = fs::read_dir(root.join("keys"))
        .expect("keys/")
        .map(|entry| entry.expect("entry").path())
        .collect();
    folders.append(&mut keys);
    for folder in folders {
        let mut found: Vec<PathBuf> = fs::read_dir(&folder)
            .unwrap_or_else(|err| panic!("{}: {err}", folder.display()))
            .map(|entry| entry.expect("entry").path())
            .filter(|path| {
                let key_file = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("priv") || name.starts_with("pub"));
                let in_keys = folder
                    .parent()
                    .is_some_and(|parent| parent.ends_with("keys"));
                let extension = path.extension().and_then(|ext| ext.to_str());
                matches!(extension, Some("der" | "pem")) && (key_file || !in_keys)
            })
            .collect();
        files.append(&mut found);
    }
    files.sort();
    files
}

/// Reads `bytes` every way a key file is read, and writes back what reads.
fn read_every_way(bytes: &[u8], pem: bool) {
    let mut prefer_expanded = DecodeOptions::default();
    prefer_expanded.prefer_seed = false;
    for options in [DecodeOptions::default(), prefer_expanded] {
        let private = if pem {
            PrivateKey::from_pem_with(bytes, &options, &mut SystemRng)
        } else {
            PrivateKey::from_der_with(bytes, &options, &mut SystemRng)
        };
        if let Ok(key) = private {
            let _ = key.to_der();
            let _ = key.public_key().to_der();
        }
    }
    let public = if pem {
        PublicKey::from_pem(bytes)
    } else {
        PublicKey::from_der(bytes)
    };
    if let Ok(key) = public {
        let _ = key.to_pem();
    }
}

fn is_pem(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "pem")
}

#[test]
fn every_truncation_reads_without_panic() {
    for version in VERSIONS {
        let (mut files, mut inputs_read) = (0, 0);
        for path in inputs(version) {
            let bytes = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            for len in 0..bytes.len() {
                read_every_way(&bytes[..len], is_pem(&path));
            }
            files += 1;
            inputs_read += bytes.len();
        }
        // 4.1.1 has one file more, the `-encopt` key 3.5.10 cannot write.
        let expected = if version == "4.1.1" { 200 } else { 199 };
        assert_eq!(files, expected, "{version}");
        eprintln!("{version}: {inputs_read} truncations of {files} key files read without panic");
    }
}

/// SplitMix64, enough to pick positions and bytes.
struct Mix(u64);

impl Mix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % bound.max(1) as u64).expect("fits")
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// One random change: a flipped bit, a replaced, inserted, or deleted
/// byte, or a run of the file copied over another place.
fn mutate(bytes: &[u8], mix: &mut Mix) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let at = mix.below(out.len());
    match mix.below(5) {
        0 => out[at] ^= 1 << mix.below(8),
        1 => out[at] = mix.byte(),
        2 => out.insert(at, mix.byte()),
        3 => {
            out.remove(at);
        }
        _ => {
            let from = mix.below(out.len());
            let len = mix.below(16).min(out.len() - from.max(at));
            out.copy_within(from..from + len, at);
        }
    }
    out
}

#[test]
fn random_changes_read_without_panic() {
    let mut mix = Mix(SEED);
    let mut total = 0;
    for version in VERSIONS {
        let mut changes = 0;
        for path in inputs(version) {
            let bytes = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            if bytes.is_empty() {
                continue;
            }
            for _ in 0..MUTATIONS_PER_FILE {
                read_every_way(&mutate(&bytes, &mut mix), is_pem(&path));
                changes += 1;
            }
        }
        eprintln!("{version}: {changes} random changes read without panic (seed {SEED:#x})");
        total += changes;
    }
    assert_eq!(total, (200 + 199) * MUTATIONS_PER_FILE);
}
