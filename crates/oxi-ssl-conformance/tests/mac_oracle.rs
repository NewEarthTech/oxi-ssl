//! Differential tests of KMAC, the BLAKE2 MACs, and SipHash against every
//! oracle's `openssl mac -binary`, over a grid of keys, messages, output
//! sizes, and customization strings, and at the edges OpenSSL refuses:
//! both sides must refuse them too. Inputs come from a fixed-seed
//! generator, and each test skips, saying so on stderr, when there is no
//! oracle.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use oxi_ssl::hash::{Blake2bMac, Blake2sMac, Error, Kmac128, Kmac256, SipHash};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// splitmix64, for deterministic inputs.
fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        bytes.extend((z ^ (z >> 31)).to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// The message of `len` bytes, written to a file the oracle reads, in a
/// folder of the test's own, since the tests run at once.
fn message(test: &str, len: usize) -> (Vec<u8>, PathBuf) {
    let body = pseudo_random_bytes(len as u64 + 7, len);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("mac_oracle")
        .join(test);
    fs::create_dir_all(&dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    let path = dir.join(len.to_string());
    fs::write(&path, &body).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    (body, path)
}

/// What `openssl mac -binary` wrote for the MAC `name` with the `-macopt`
/// options `options` over the file `input`, or `None` when it failed.
fn oracle_mac(oracle: &Oracle, name: &str, options: &[String], input: &PathBuf) -> Option<Vec<u8>> {
    let mut command = oracle.command();
    command.arg("mac").arg("-binary").arg("-in").arg(input);
    for option in options {
        command.args(["-macopt", option]);
    }
    let output = command
        .arg(name)
        .stdin(std::process::Stdio::null())
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    output.status.success().then_some(output.stdout)
}

fn for_each_oracle(test: &str, check: impl Fn(&Oracle) -> usize) {
    let oracles = oracles();
    if oracles.is_empty() {
        eprintln!("SKIP: {test}: no `openssl` oracle; set OXI_SSL_ORACLES or put openssl on PATH");
        return;
    }
    for oracle in &oracles {
        let compared = check(oracle);
        println!("{test}: {}: {compared} comparisons", oracle.version);
        assert!(compared > 0, "{test}: {} compared nothing", oracle.version);
    }
}

fn kmac(
    bits: usize,
    key: &[u8],
    custom: &[u8],
    msg: &[u8],
    len: usize,
    xof: bool,
) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; len];
    if bits == 128 {
        let mut mac = Kmac128::new(key, custom)?;
        mac.update(msg);
        if xof {
            mac.finalize_xof_into(&mut out)
        } else {
            mac.finalize_into(&mut out)
        }
    } else {
        let mut mac = Kmac256::new(key, custom)?;
        mac.update(msg);
        if xof {
            mac.finalize_xof_into(&mut out)
        } else {
            mac.finalize_into(&mut out)
        }
    }
    Ok(out)
}

/// KMAC128 and KMAC256 over keys at both of OpenSSL's limits and around
/// the rate, messages around the rates, sizes from 1 byte to 8192 (the
/// largest `openssl mac` prints) and the default, with and without a
/// customization string, in both forms; and the keys and customization
/// strings both refuse.
#[test]
fn kmac_matches_the_oracles() {
    let message = |len| message("kmac", len);
    for_each_oracle("kmac", |oracle| {
        let mut compared = 0;
        for (bits, name, rate) in [(128, "KMAC-128", 168), (256, "KMAC-256", 136)] {
            for (key_len, msg_len) in [
                (4, 0),
                (32, 1),
                (rate, rate - 1),
                (rate + 1, rate),
                (512, 3 * rate + 1),
            ] {
                let key = pseudo_random_bytes(key_len as u64, key_len);
                let (msg, path) = message(msg_len);
                for custom in [&b""[..], b"My Tagged Application", &[0x41; 512]] {
                    for (size, xof) in [
                        (None, false),
                        (Some(1), false),
                        (Some(rate + 7), false),
                        (Some(8192), false),
                        (Some(33), true),
                        (Some(300), true),
                    ] {
                        let mut options = vec![format!("hexkey:{}", to_hex(&key))];
                        if !custom.is_empty() {
                            options.push(format!("hexcustom:{}", to_hex(custom)));
                        }
                        if let Some(size) = size {
                            options.push(format!("size:{size}"));
                        }
                        if xof {
                            options.push("xof:1".to_string());
                        }
                        let expected = oracle_mac(oracle, name, &options, &path);
                        let len = size.unwrap_or(bits / 4);
                        let ours = kmac(bits, &key, custom, &msg, len, xof).ok();
                        assert_eq!(
                            ours.as_deref().map(to_hex),
                            expected.as_deref().map(to_hex),
                            "{}: {name} {options:?}, {msg_len}-byte message",
                            oracle.version
                        );
                        compared += 1;
                    }
                }
            }
            let (msg, path) = message(5);
            for (key_len, custom_len) in [(3, 0), (513, 0), (4, 513)] {
                let key = vec![7u8; key_len];
                let custom = vec![0x41u8; custom_len];
                let mut options = vec![format!("hexkey:{}", to_hex(&key))];
                if custom_len > 0 {
                    options.push(format!("hexcustom:{}", to_hex(&custom)));
                }
                assert_eq!(
                    oracle_mac(oracle, name, &options, &path),
                    None,
                    "{}: {name} {key_len} {custom_len}",
                    oracle.version
                );
                assert!(
                    kmac(bits, &key, &custom, &msg, 32, false).is_err(),
                    "{name} {key_len} {custom_len}"
                );
                compared += 1;
            }
        }
        compared
    });
}

fn blake2_mac(
    b: bool,
    key: &[u8],
    size: usize,
    salt: &[u8],
    custom: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; size];
    if b {
        let mut mac = Blake2bMac::new(key, size, salt, custom)?;
        mac.update(msg);
        mac.finalize_into(&mut out)?;
    } else {
        let mut mac = Blake2sMac::new(key, size, salt, custom)?;
        mac.update(msg);
        mac.finalize_into(&mut out)?;
    }
    Ok(out)
}

/// BLAKE2BMAC and BLAKE2SMAC over keys, sizes, salts, and customization
/// strings from the shortest to the longest each takes, messages around
/// the block, and one past each limit, which both refuse.
#[test]
fn blake2_macs_match_the_oracles() {
    let message = |len| message("blake2", len);
    for_each_oracle("blake2 mac", |oracle| {
        let mut compared = 0;
        for (b, name, max, salt_max, block) in [
            (true, "BLAKE2BMAC", 64, 16, 128),
            (false, "BLAKE2SMAC", 32, 8, 64),
        ] {
            for (key_len, size, param_len, msg_len) in [
                (1, max, 0, 0),
                (max, max, salt_max, block),
                (16, 1, 1, block - 1),
                (max - 1, 7, salt_max - 1, block + 1),
                (7, max / 2, salt_max, 3 * block),
                (max, max, 0, 1000),
            ] {
                let key = pseudo_random_bytes(key_len as u64 + 100, key_len);
                let salt = pseudo_random_bytes(param_len as u64 + 200, param_len);
                let custom = pseudo_random_bytes(param_len as u64 + 300, param_len);
                let (msg, path) = message(msg_len);
                for (salt, custom) in [
                    (&salt[..], &custom[..]),
                    (&salt[..], &[][..]),
                    (&[][..], &custom[..]),
                ] {
                    let mut options =
                        vec![format!("hexkey:{}", to_hex(&key)), format!("size:{size}")];
                    if !salt.is_empty() {
                        options.push(format!("hexsalt:{}", to_hex(salt)));
                    }
                    if !custom.is_empty() {
                        options.push(format!("hexcustom:{}", to_hex(custom)));
                    }
                    let expected = oracle_mac(oracle, name, &options, &path);
                    let ours = blake2_mac(b, &key, size, salt, custom, &msg).ok();
                    assert_eq!(
                        ours.as_deref().map(to_hex),
                        expected.as_deref().map(to_hex),
                        "{}: {name} {options:?}",
                        oracle.version
                    );
                    compared += 1;
                }
            }
            let (msg, path) = message(3);
            for (key_len, size, salt_len, custom_len) in [
                (max + 1, max, 0, 0),
                (1, 0, 0, 0),
                (1, max + 1, 0, 0),
                (1, max, salt_max + 1, 0),
                (1, max, 0, salt_max + 1),
            ] {
                let (key, salt, custom) = (
                    vec![1u8; key_len],
                    vec![2u8; salt_len],
                    vec![3u8; custom_len],
                );
                let mut options = vec![format!("hexkey:{}", to_hex(&key)), format!("size:{size}")];
                if salt_len > 0 {
                    options.push(format!("hexsalt:{}", to_hex(&salt)));
                }
                if custom_len > 0 {
                    options.push(format!("hexcustom:{}", to_hex(&custom)));
                }
                assert_eq!(
                    oracle_mac(oracle, name, &options, &path),
                    None,
                    "{}: {name} {options:?}",
                    oracle.version
                );
                assert!(
                    blake2_mac(b, &key, size, &salt, &custom, &msg).is_err(),
                    "{name} {options:?}"
                );
                compared += 1;
            }
        }
        compared
    });
}

/// SipHash with OpenSSL's default size and rounds (0), both sizes, round
/// counts from 1 to 8, and messages around the 8-byte word; and the key
/// lengths and sizes OpenSSL refuses.
#[test]
fn siphash_matches_the_oracles() {
    let message = |len| message("siphash", len);
    for_each_oracle("siphash", |oracle| {
        let mut compared = 0;
        let key = pseudo_random_bytes(16, 16);
        for msg_len in [0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 255, 256, 1000] {
            let (msg, path) = message(msg_len);
            for (size, c, d) in [
                (0, 0, 0),
                (8, 2, 4),
                (16, 2, 4),
                (8, 1, 3),
                (16, 4, 8),
                (16, 1, 1),
                (8, 8, 2),
            ] {
                let options = [
                    format!("hexkey:{}", to_hex(&key)),
                    format!("size:{size}"),
                    format!("c-rounds:{c}"),
                    format!("d-rounds:{d}"),
                ];
                let expected = oracle_mac(oracle, "SIPHASH", &options, &path);
                let mut mac = SipHash::new(&key, size, c, d).expect("valid");
                mac.update(&msg);
                let mut ours = vec![0u8; mac.output_len()];
                mac.finalize_into(&mut ours).expect("the output length");
                assert_eq!(
                    Some(to_hex(&ours)),
                    expected.as_deref().map(to_hex),
                    "{}: {options:?}, {msg_len} bytes",
                    oracle.version
                );
                compared += 1;
            }
        }
        let (_, path) = message(3);
        for (key_len, size) in [(15, 16), (17, 16), (16, 4), (16, 12), (16, 32)] {
            let key = vec![5u8; key_len];
            let options = [format!("hexkey:{}", to_hex(&key)), format!("size:{size}")];
            assert_eq!(
                oracle_mac(oracle, "SIPHASH", &options, &path),
                None,
                "{}: {options:?}",
                oracle.version
            );
            assert!(SipHash::new(&key, size, 0, 0).is_err(), "{options:?}");
            compared += 1;
        }
        compared
    });
}
