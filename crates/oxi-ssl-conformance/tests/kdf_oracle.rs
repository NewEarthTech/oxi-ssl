//! Differential tests of scrypt, Argon2, SSKDF, the X9.63 and X9.42 KDFs,
//! TLS1-PRF, KBKDF, and SSHKDF against every oracle's `openssl kdf
//! -binary`, over a grid of parameters, and at the edges OpenSSL refuses:
//! both sides must refuse them too. The differences from the oracles are
//! asserted as differences, each with its rule (docs/research/
//! hash-kdf-oracle.md). Inputs come from a fixed-seed generator, and each
//! test skips, saying so on stderr, when there is no oracle.

#![forbid(unsafe_code)]

use oxi_ssl::hash::{
    Algorithm, Error, argon2, kbkdf, scrypt, sshkdf, sskdf, tls1_prf, x942kdf, x963kdf,
};
use oxi_ssl_conformance::CommandDeadline;
use oxi_ssl_conformance::{Oracle, oracles, to_hex};

/// splitmix64, for deterministic inputs.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        out.extend((z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// What `openssl kdf -binary -keylen LEN ... NAME` wrote, or `None` when it
/// failed. Each option is `name:value`.
fn oracle_kdf(oracle: &Oracle, name: &str, len: usize, options: &[String]) -> Option<Vec<u8>> {
    let mut command = oracle.command();
    command.args(["kdf", "-binary", "-keylen", &len.to_string()]);
    for option in options {
        command.args(["-kdfopt", option]);
    }
    let output = command
        .arg(name)
        .stdin(std::process::Stdio::null())
        .output_in_time()
        .unwrap_or_else(|err| panic!("{}: {err}", oracle.path.display()));
    output.status.success().then_some(output.stdout)
}

fn hex_option(name: &str, value: &[u8]) -> String {
    format!("hex{name}:{}", to_hex(value))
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

/// Runs `ours` into a buffer of `len` bytes and compares it with the
/// oracle's output, both an error and a refusal counting as `None`.
fn compare(
    at: &str,
    expected: Option<Vec<u8>>,
    len: usize,
    ours: impl FnOnce(&mut [u8]) -> Result<(), Error>,
) {
    let mut out = vec![0u8; len];
    let ours = ours(&mut out).ok().map(|()| out);
    assert_eq!(
        ours.as_deref().map(to_hex),
        expected.as_deref().map(to_hex),
        "{at}"
    );
}

/// A spread of fixed-length digests: every family, block sizes 64 to 168,
/// and outputs 16 to 64 bytes.
const DIGESTS: [Algorithm; 9] = [
    Algorithm::Sha1,
    Algorithm::Sha256,
    Algorithm::Sha512,
    Algorithm::Sha3_224,
    Algorithm::Md5,
    Algorithm::Ripemd160,
    Algorithm::Blake2b512,
    Algorithm::Keccak384,
    Algorithm::Sha512_224,
];

#[test]
fn tls1_prf_matches_the_oracles() {
    for_each_oracle("TLS1-PRF", |oracle| {
        let mut compared = 0;
        for algorithm in DIGESTS.into_iter().chain([Algorithm::Md5Sha1]) {
            for (secret_len, seed_len, len) in [
                (0, 1, 16),
                (1, 13, 48),
                (48, 77, 104),
                (101, 1024, 300),
                (64, 2048, 1),
            ] {
                let secret = bytes(secret_len as u64, secret_len);
                let seed = bytes(seed_len as u64 + 50, seed_len);
                let options = [
                    format!("digest:{}", algorithm.name()),
                    hex_option("secret", &secret),
                    hex_option("seed", &seed),
                ];
                let at = format!(
                    "{}: TLS1-PRF {} {secret_len} {seed_len} {len}",
                    oracle.version,
                    algorithm.name()
                );
                compare(
                    &at,
                    oracle_kdf(oracle, "TLS1-PRF", len, &options),
                    len,
                    |out| tls1_prf::derive_dyn(algorithm, &secret, &seed, out),
                );
                compared += 1;
            }
        }
        // An empty seed and an extendable-output digest are refused.
        for (digest, seed) in [("SHA256", &b""[..]), ("SHAKE256", b"x")] {
            let options = [
                format!("digest:{digest}"),
                hex_option("secret", b"s"),
                hex_option("seed", seed),
            ];
            assert_eq!(
                oracle_kdf(oracle, "TLS1-PRF", 16, &options),
                None,
                "{}: {options:?}",
                oracle.version
            );
            let algorithm = Algorithm::from_name(digest).expect("a digest");
            assert!(tls1_prf::derive_dyn(algorithm, b"s", seed, &mut [0; 16]).is_err());
            compared += 1;
        }
        compared
    });
}

#[test]
fn x963kdf_matches_the_oracles() {
    for_each_oracle("X963KDF", |oracle| {
        let mut compared = 0;
        for algorithm in DIGESTS.into_iter().chain([Algorithm::Md5Sha1]) {
            for (secret_len, info_len, len) in [(1, 0, 1), (32, 16, 64), (66, 200, 1000)] {
                let secret = bytes(secret_len as u64 + 1, secret_len);
                let info = bytes(info_len as u64 + 2, info_len);
                for name in ["X963KDF", "X942KDF-CONCAT"] {
                    let options = [
                        format!("digest:{}", algorithm.name()),
                        hex_option("secret", &secret),
                        hex_option("info", &info),
                    ];
                    let at = format!(
                        "{}: {name} {} {secret_len} {info_len}",
                        oracle.version,
                        algorithm.name()
                    );
                    compare(&at, oracle_kdf(oracle, name, len, &options), len, |out| {
                        x963kdf::derive_dyn(algorithm, &secret, &info, out)
                    });
                    compared += 1;
                }
            }
        }
        let options = [
            String::from("digest:SHA256"),
            String::from("hexsecret:"),
            hex_option("info", b"i"),
        ];
        assert_eq!(
            oracle_kdf(oracle, "X963KDF", 16, &options),
            None,
            "{}: empty secret",
            oracle.version
        );
        assert_eq!(
            x963kdf::derive_dyn(Algorithm::Sha256, b"", b"i", &mut [0; 16]),
            Err(Error::InvalidKeyLength)
        );
        compared + 1
    });
}

#[test]
fn sskdf_matches_the_oracles() {
    for_each_oracle("SSKDF", |oracle| {
        let mut compared = 0;
        let secret = bytes(9, 41);
        let info = bytes(10, 77);
        let salt = bytes(11, 30);
        for algorithm in DIGESTS {
            for len in [1, 20, 100, 1000] {
                let base = [
                    format!("digest:{}", algorithm.name()),
                    hex_option("secret", &secret),
                    hex_option("info", &info),
                ];
                let at = format!("{}: SSKDF hash {} {len}", oracle.version, algorithm.name());
                compare(&at, oracle_kdf(oracle, "SSKDF", len, &base), len, |out| {
                    sskdf::derive_hash_dyn(algorithm, &secret, &info, out)
                });
                for salt in [&[][..], &salt] {
                    let mut options = base.to_vec();
                    options.push("mac:HMAC".to_string());
                    if !salt.is_empty() {
                        options.push(hex_option("salt", salt));
                    }
                    let at = format!(
                        "{}: SSKDF HMAC {} {len} {}",
                        oracle.version,
                        algorithm.name(),
                        salt.len()
                    );
                    compare(
                        &at,
                        oracle_kdf(oracle, "SSKDF", len, &options),
                        len,
                        |out| sskdf::derive_hmac_dyn(algorithm, &secret, &info, salt, out),
                    );
                }
                compared += 3;
            }
        }
        for (bits, mac) in [(128, "KMAC128"), (256, "KMAC256")] {
            for len in [1, 16, 20, 64, 100, 1000] {
                for salt in [None, Some(&salt[..4]), Some(&salt[..])] {
                    for mac_len in [
                        None,
                        Some(17),
                        Some(20),
                        Some(28),
                        Some(32),
                        Some(48),
                        Some(64),
                        Some(len),
                        Some(65),
                    ] {
                        let mut options = vec![
                            format!("mac:{mac}"),
                            hex_option("secret", &secret),
                            hex_option("info", &info),
                        ];
                        if let Some(salt) = salt {
                            options.push(hex_option("salt", salt));
                        }
                        if let Some(mac_len) = mac_len {
                            options.push(format!("maclen:{mac_len}"));
                        }
                        let at = format!("{}: SSKDF {options:?} {len}", oracle.version);
                        compare(
                            &at,
                            oracle_kdf(oracle, "SSKDF", len, &options),
                            len,
                            |out| {
                                if bits == 128 {
                                    sskdf::derive_kmac128(&secret, &info, salt, mac_len, out)
                                } else {
                                    sskdf::derive_kmac256(&secret, &info, salt, mac_len, out)
                                }
                            },
                        );
                        compared += 1;
                    }
                }
            }
        }
        // An empty secret, and a KMAC key shorter than 4 bytes.
        for options in [
            vec!["digest:SHA256".to_string(), "hexsecret:".to_string()],
            vec![
                "mac:KMAC128".to_string(),
                hex_option("secret", b"s"),
                hex_option("salt", b"abc"),
            ],
        ] {
            assert_eq!(
                oracle_kdf(oracle, "SSKDF", 16, &options),
                None,
                "{}: {options:?}",
                oracle.version
            );
        }
        assert!(sskdf::derive_hash_dyn(Algorithm::Sha256, b"", b"", &mut [0; 16]).is_err());
        assert!(sskdf::derive_kmac128(b"s", b"", Some(b"abc"), None, &mut [0; 16]).is_err());
        compared + 2
    });
}

#[test]
fn kbkdf_matches_the_oracles() {
    for_each_oracle("KBKDF", |oracle| {
        let mut compared = 0;
        let key = bytes(20, 37);
        let label = bytes(21, 11);
        let context = bytes(22, 29);
        for algorithm in DIGESTS {
            let iv = bytes(23, algorithm.output_len());
            for (mode, iv) in [
                (kbkdf::Mode::Counter, &[][..]),
                (kbkdf::Mode::Feedback, &[][..]),
                (kbkdf::Mode::Feedback, &iv[..]),
            ] {
                for (r, use_l, use_separator) in [
                    (32, true, true),
                    (8, false, true),
                    (16, true, false),
                    (24, false, false),
                ] {
                    for len in [1, 64, 1000] {
                        let mut options = vec![
                            format!(
                                "mode:{}",
                                if mode == kbkdf::Mode::Counter {
                                    "counter"
                                } else {
                                    "feedback"
                                }
                            ),
                            "mac:HMAC".to_string(),
                            format!("digest:{}", algorithm.name()),
                            hex_option("key", &key),
                            hex_option("salt", &label),
                            hex_option("info", &context),
                            format!("r:{r}"),
                            format!("use-l:{}", u8::from(use_l)),
                            format!("use-separator:{}", u8::from(use_separator)),
                        ];
                        if !iv.is_empty() {
                            options.push(hex_option("seed", iv));
                        }
                        let params = kbkdf::Params {
                            mode,
                            label: &label,
                            context: &context,
                            iv,
                            use_l,
                            use_separator,
                            counter_bits: r,
                        };
                        let at = format!("{}: KBKDF {options:?} {len}", oracle.version);
                        compare(
                            &at,
                            oracle_kdf(oracle, "KBKDF", len, &options),
                            len,
                            |out| kbkdf::derive_hmac_dyn(algorithm, &key, &params, out),
                        );
                        compared += 1;
                    }
                }
            }
        }
        for (bits, mac) in [(128, "KMAC128"), (256, "KMAC256")] {
            for (key_len, label_len, len) in [
                (4, 0, 1),
                (37, 11, 64),
                (512, 512, 1000),
                (3, 0, 16),
                (16, 513, 16),
            ] {
                let key = bytes(key_len as u64, key_len);
                let label = bytes(label_len as u64 + 5, label_len);
                let options = [
                    format!("mac:{mac}"),
                    hex_option("key", &key),
                    hex_option("salt", &label),
                    hex_option("info", &context),
                ];
                let at = format!(
                    "{}: KBKDF {mac} {key_len} {label_len} {len}",
                    oracle.version
                );
                compare(
                    &at,
                    oracle_kdf(oracle, "KBKDF", len, &options),
                    len,
                    |out| {
                        if bits == 128 {
                            kbkdf::derive_kmac128(&key, &label, &context, out)
                        } else {
                            kbkdf::derive_kmac256(&key, &label, &context, out)
                        }
                    },
                );
                compared += 1;
            }
        }
        // Refused by both: an empty key, a counter of 12 bits, and a
        // feedback IV that is not the hash's length.
        for options in [
            vec![
                "mac:HMAC".to_string(),
                "digest:SHA256".to_string(),
                "hexkey:".to_string(),
            ],
            vec![
                "mac:HMAC".to_string(),
                "digest:SHA256".to_string(),
                hex_option("key", b"k"),
                "r:12".to_string(),
            ],
            vec![
                "mode:feedback".to_string(),
                "mac:HMAC".to_string(),
                "digest:SHA256".to_string(),
                hex_option("key", b"k"),
                hex_option("seed", &[1; 31]),
            ],
        ] {
            assert_eq!(
                oracle_kdf(oracle, "KBKDF", 16, &options),
                None,
                "{}: {options:?}",
                oracle.version
            );
            compared += 1;
        }
        let iv = [1u8; 31];
        for params in [
            kbkdf::Params {
                counter_bits: 12,
                ..kbkdf::Params::default()
            },
            kbkdf::Params {
                mode: kbkdf::Mode::Feedback,
                iv: &iv,
                ..kbkdf::Params::default()
            },
        ] {
            assert_eq!(
                kbkdf::derive_hmac_dyn(Algorithm::Sha256, b"k", &params, &mut [0; 16]),
                Err(Error::InvalidParameter)
            );
        }
        assert_eq!(
            kbkdf::derive_hmac_dyn(
                Algorithm::Sha256,
                b"",
                &kbkdf::Params::default(),
                &mut [0; 16]
            ),
            Err(Error::InvalidKeyLength)
        );
        compared + counter_overflow(oracle)
    });
}

/// SP 800-108 bounds the blocks to 2^r - 1. OpenSSL refuses an output of
/// 2^r whole blocks but derives one that ends in a partial 2^r-th block,
/// whose counter wraps to 0 in r bits; this crate refuses it. Both derive
/// the same 2^r - 1 blocks.
fn counter_overflow(oracle: &Oracle) -> usize {
    let options = [
        "mac:HMAC".to_string(),
        "digest:SHA256".to_string(),
        hex_option("key", b"k"),
        "r:8".to_string(),
    ];
    let params = kbkdf::Params {
        counter_bits: 8,
        ..kbkdf::Params::default()
    };
    let at = format!("{}: KBKDF r = 8", oracle.version);
    compare(
        &at,
        oracle_kdf(oracle, "KBKDF", 255 * 32, &options),
        255 * 32,
        |out| kbkdf::derive_hmac_dyn(Algorithm::Sha256, b"k", &params, out),
    );
    assert_eq!(
        oracle_kdf(oracle, "KBKDF", 256 * 32, &options),
        None,
        "{at}: 256 blocks"
    );
    let theirs = oracle_kdf(oracle, "KBKDF", 256 * 32 - 1, &options)
        .expect("OpenSSL derives 2^r blocks less a byte");
    let mut ours = vec![0u8; 256 * 32 - 1];
    assert_eq!(
        kbkdf::derive_hmac_dyn(Algorithm::Sha256, b"k", &params, &mut ours),
        Err(Error::OutputTooLong),
        "{at}: 2^r blocks less a byte"
    );
    // OpenSSL's 256th block is the first block with its counter wrapped to
    // 0, which SP 800-108 has no block for: the HMAC of [0]_8 || 0x00 ||
    // [L]_32.
    let mut wrapped = oxi_ssl::hash::Hmac::<oxi_ssl::hash::Sha256>::default();
    wrapped.set_key(b"k");
    wrapped.update(&[0, 0]);
    wrapped.update(&((256 * 32 - 1) as u32 * 8).to_be_bytes());
    let mut block = [0u8; 32];
    wrapped.finalize_into(&mut block);
    assert_eq!(
        to_hex(&theirs[255 * 32..]),
        to_hex(&block[..31]),
        "{at}: the wrapped block"
    );
    3
}

#[test]
fn sshkdf_matches_the_oracles() {
    for_each_oracle("SSHKDF", |oracle| {
        let mut compared = 0;
        for algorithm in DIGESTS {
            for (key_len, hash_len, session_len) in [(0, 0, 0), (257, 32, 32), (33, 20, 7)] {
                let key = bytes(key_len as u64 + 30, key_len);
                let exchange_hash = bytes(hash_len as u64 + 31, hash_len);
                let session_id = bytes(session_len as u64 + 32, session_len);
                for letter in ["A", "B", "C", "D", "E", "F"] {
                    let key_type = sshkdf::KeyType::from_letter(letter).expect("a letter");
                    for len in [1, 32, 100] {
                        let options = [
                            format!("digest:{}", algorithm.name()),
                            hex_option("key", &key),
                            hex_option("xcghash", &exchange_hash),
                            hex_option("session_id", &session_id),
                            format!("type:{letter}"),
                        ];
                        let at = format!("{}: SSHKDF {options:?} {len}", oracle.version);
                        compare(
                            &at,
                            oracle_kdf(oracle, "SSHKDF", len, &options),
                            len,
                            |out| {
                                sshkdf::derive_dyn(
                                    algorithm,
                                    &key,
                                    &exchange_hash,
                                    &session_id,
                                    key_type,
                                    out,
                                )
                            },
                        );
                        compared += 1;
                    }
                }
            }
        }
        for letter in ["G", "a", "AB"] {
            let options = [
                "digest:SHA256".to_string(),
                hex_option("key", b"K"),
                hex_option("xcghash", b"H"),
                hex_option("session_id", b"S"),
                format!("type:{letter}"),
            ];
            assert_eq!(
                oracle_kdf(oracle, "SSHKDF", 16, &options),
                None,
                "{}: {letter}",
                oracle.version
            );
            assert_eq!(sshkdf::KeyType::from_letter(letter), None);
            compared += 1;
        }
        compared
    });
}

#[test]
fn x942kdf_matches_the_oracles() {
    use x942kdf::{KeyWrap, OtherInfo};
    for_each_oracle("X942KDF-ASN1", |oracle| {
        let mut compared = 0;
        let secret = bytes(40, 33);
        let fields = [bytes(41, 12), bytes(42, 200), bytes(43, 4), bytes(44, 7)];
        for algorithm in DIGESTS {
            for wrap in KeyWrap::ALL {
                let cek = match wrap {
                    KeyWrap::Aes128Wrap => "AES-128-WRAP",
                    KeyWrap::Aes192Wrap => "AES-192-WRAP",
                    KeyWrap::Aes256Wrap => "AES-256-WRAP",
                    KeyWrap::Des3Wrap => "DES3-WRAP",
                };
                for (mask, len) in [
                    (0b0000, 16),
                    (0b1111, 100),
                    (0b0101, 24),
                    (0b1010, 1),
                    (0b0001, 64),
                ] {
                    let pick = |bit: usize| {
                        if mask & (1 << bit) != 0 {
                            &fields[bit][..]
                        } else {
                            &[][..]
                        }
                    };
                    let mut options = vec![
                        format!("digest:{}", algorithm.name()),
                        hex_option("secret", &secret),
                        format!("cekalg:{cek}"),
                    ];
                    for (bit, name) in [
                        "partyu-info",
                        "partyv-info",
                        "supp-pubinfo",
                        "supp-privinfo",
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if !pick(bit).is_empty() {
                            options.push(hex_option(name, pick(bit)));
                        }
                    }
                    let other = OtherInfo {
                        party_u_info: pick(0),
                        party_v_info: pick(1),
                        supp_pub_info: (mask & 0b100 != 0).then(|| pick(2)),
                        supp_priv_info: pick(3),
                        acvp_info: &[],
                    };
                    let at = format!("{}: X942KDF {options:?} {len}", oracle.version);
                    compare(
                        &at,
                        oracle_kdf(oracle, "X942KDF-ASN1", len, &options),
                        len,
                        |out| x942kdf::derive_dyn(algorithm, &secret, wrap, &other, out),
                    );
                    compared += 1;
                }
            }
        }
        // use-keybits 0, an empty supp-pubinfo, and acvp-info alone or with
        // supp-pubinfo, all under SHA-256 and AES-128 wrap.
        let base = || {
            vec![
                "digest:SHA256".to_string(),
                hex_option("secret", &secret),
                "cekalg:AES-128-WRAP".to_string(),
            ]
        };
        let cases: [(Vec<String>, OtherInfo<'_>); 4] = [
            (
                [base(), vec!["use-keybits:0".to_string()]].concat(),
                OtherInfo {
                    supp_pub_info: Some(&[]),
                    ..OtherInfo::default()
                },
            ),
            (
                [base(), vec!["hexsupp-pubinfo:".to_string()]].concat(),
                OtherInfo {
                    supp_pub_info: Some(&[]),
                    ..OtherInfo::default()
                },
            ),
            (
                [base(), vec![hex_option("acvp-info", &fields[1])]].concat(),
                OtherInfo {
                    acvp_info: &fields[1],
                    ..OtherInfo::default()
                },
            ),
            (
                [
                    base(),
                    vec![
                        hex_option("acvp-info", &fields[1]),
                        hex_option("supp-pubinfo", &fields[2]),
                    ],
                ]
                .concat(),
                OtherInfo {
                    acvp_info: &fields[1],
                    supp_pub_info: Some(&fields[2]),
                    ..OtherInfo::default()
                },
            ),
        ];
        for (options, other) in cases {
            let at = format!("{}: X942KDF {options:?}", oracle.version);
            compare(
                &at,
                oracle_kdf(oracle, "X942KDF-ASN1", 40, &options),
                40,
                |out| {
                    x942kdf::derive_dyn(
                        Algorithm::Sha256,
                        &secret,
                        KeyWrap::Aes128Wrap,
                        &other,
                        out,
                    )
                },
            );
            compared += 1;
        }
        // Refused by both: an empty secret, and acvp-info with a party's
        // information.
        let options = [
            base(),
            vec![hex_option("acvp-info", b"x"), hex_option("ukm", b"u")],
        ]
        .concat();
        assert_eq!(
            oracle_kdf(oracle, "X942KDF-ASN1", 16, &options),
            None,
            "{}: acvp-info and ukm",
            oracle.version
        );
        let other = OtherInfo {
            acvp_info: b"x",
            party_u_info: b"u",
            ..OtherInfo::default()
        };
        assert_eq!(
            x942kdf::derive_dyn(
                Algorithm::Sha256,
                &secret,
                KeyWrap::Aes128Wrap,
                &other,
                &mut [0; 16]
            ),
            Err(Error::InvalidParameter)
        );
        let options = [
            "digest:SHA256".to_string(),
            "hexsecret:".to_string(),
            "cekalg:AES-128-WRAP".to_string(),
        ];
        assert_eq!(
            oracle_kdf(oracle, "X942KDF-ASN1", 16, &options),
            None,
            "{}: empty secret",
            oracle.version
        );
        for name in [
            "aes-128-wrap",
            "id-aes256-wrap",
            "2.16.840.1.101.3.4.1.25",
            "id-smime-alg-CMS3DESwrap",
        ] {
            let wrap = KeyWrap::from_name(name).expect("a key-wrap name");
            let options = [
                "digest:SHA256".to_string(),
                hex_option("secret", &secret),
                format!("cekalg:{name}"),
            ];
            let at = format!("{}: X942KDF cekalg {name}", oracle.version);
            compare(
                &at,
                oracle_kdf(oracle, "X942KDF", 32, &options),
                32,
                |out| {
                    x942kdf::derive_dyn(
                        Algorithm::Sha256,
                        &secret,
                        wrap,
                        &OtherInfo::default(),
                        out,
                    )
                },
            );
            compared += 1;
        }
        compared + 2
    });
}

#[test]
fn scrypt_matches_the_oracles() {
    let unlimited = scrypt::Limits {
        max_memory: u64::MAX,
        max_work: u64::MAX,
    };
    for_each_oracle("SCRYPT", |oracle| {
        let mut compared = 0;
        for (n, r, p) in [
            (2, 1, 1),
            (16, 1, 1),
            (1024, 8, 1),
            (64, 2, 3),
            (32768, 1, 1),
            (16, 3, 7),
        ] {
            for (pass_len, salt_len, len) in [(0, 0, 64), (8, 16, 1), (31, 5, 200)] {
                let pass = bytes(pass_len as u64 + 60, pass_len);
                let salt = bytes(salt_len as u64 + 61, salt_len);
                let options = [
                    hex_option("pass", &pass),
                    hex_option("salt", &salt),
                    format!("n:{n}"),
                    format!("r:{r}"),
                    format!("p:{p}"),
                ];
                let at = format!(
                    "{}: SCRYPT {n} {r} {p} {pass_len} {salt_len} {len}",
                    oracle.version
                );
                compare(
                    &at,
                    oracle_kdf(oracle, "SCRYPT", len, &options),
                    len,
                    |out| {
                        scrypt::derive(&pass, &salt, &scrypt::Params { n, r, p }, &unlimited, out)
                    },
                );
                compared += 1;
            }
        }
        // Refused by both: N not a power of two above 1, r or p zero, and
        // N = 2^(16 r).
        for (n, r, p) in [
            (0, 1, 1),
            (1, 1, 1),
            (3, 1, 1),
            (16, 0, 1),
            (16, 1, 0),
            (65536, 1, 1),
        ] {
            let options = [
                hex_option("pass", b"p"),
                hex_option("salt", b"s"),
                format!("n:{n}"),
                format!("r:{r}"),
                format!("p:{p}"),
            ];
            assert_eq!(
                oracle_kdf(oracle, "SCRYPT", 16, &options),
                None,
                "{}: {options:?}",
                oracle.version
            );
            assert_eq!(
                scrypt::derive(
                    b"p",
                    b"s",
                    &scrypt::Params { n, r, p },
                    &unlimited,
                    &mut [0; 16]
                ),
                Err(Error::InvalidParameter),
                "{options:?}"
            );
            compared += 1;
        }
        // maxmem_bytes takes exactly 128 r (N + p + 2) bytes, and refuses
        // one byte less.
        let params = scrypt::Params {
            n: 1024,
            r: 2,
            p: 3,
        };
        let memory = 128 * 2 * (1024 + 3 + 2);
        for (max, accepted) in [(memory, true), (memory - 1, false)] {
            let options = [
                hex_option("pass", b"p"),
                hex_option("salt", b"s"),
                "n:1024".to_string(),
                "r:2".to_string(),
                "p:3".to_string(),
                format!("maxmem_bytes:{max}"),
            ];
            let theirs = oracle_kdf(oracle, "SCRYPT", 16, &options);
            let limits = scrypt::Limits {
                max_memory: max,
                max_work: u64::MAX,
            };
            let ours = scrypt::derive(b"p", b"s", &params, &limits, &mut [0; 16]);
            assert_eq!(
                (theirs.is_some(), ours.is_ok()),
                (accepted, accepted),
                "{}: maxmem {max}",
                oracle.version
            );
            compared += 1;
        }
        compared
    });
}

/// OpenSSL's defaults (N = 2^20, r = 8, p = 1, 1025 MiB), which RFC 7914's
/// last vector uses: 1 GiB of memory, which each side allocates once.
#[test]
fn scrypt_default_parameters_match_rfc_7914_and_the_oracles() {
    let expected = "2101cb9b6a511aaeaddbbe09cf70f881ec568d574a2ffd4dabe5ee9820adaa478e56fd8f4ba5d09ffa1c6d927c40f4c337304049e8a952fbcbf45c6fa77a41a4";
    let mut out = [0u8; 64];
    scrypt::derive(
        b"pleaseletmein",
        b"SodiumChloride",
        &scrypt::Params::default(),
        &scrypt::Limits::default(),
        &mut out,
    )
    .expect("OpenSSL's defaults fit the default limits");
    assert_eq!(to_hex(&out), expected);
    for_each_oracle("SCRYPT defaults", |oracle| {
        let options = [
            hex_option("pass", b"pleaseletmein"),
            hex_option("salt", b"SodiumChloride"),
        ];
        assert_eq!(
            oracle_kdf(oracle, "SCRYPT", 64, &options)
                .as_deref()
                .map(to_hex)
                .as_deref(),
            Some(expected),
            "{}",
            oracle.version
        );
        1
    });
}

#[test]
fn argon2_matches_the_oracles() {
    use argon2::{Params, Variant, Version};
    let unlimited = argon2::Limits {
        max_memory_kib: u64::MAX,
        max_work: u64::MAX,
    };
    for_each_oracle("ARGON2", |oracle| {
        let mut compared = 0;
        for (variant, name) in [
            (Variant::Argon2i, "ARGON2I"),
            (Variant::Argon2d, "ARGON2D"),
            (Variant::Argon2id, "ARGON2ID"),
        ] {
            for (passes, memory_kib, lanes, version) in [
                (1, 8, 1, 19),
                (3, 32, 4, 19),
                (2, 33, 2, 16),
                (1, 1024, 1, 19),
                (4, 100, 3, 16),
                (1, 600, 2, 19),
            ] {
                for (pass_len, salt_len, secret_len, ad_len, len) in [
                    (0, 8, 0, 0, 4),
                    (32, 16, 8, 12, 32),
                    (5, 9, 0, 3, 64),
                    (11, 64, 1, 0, 65),
                    (1, 8, 33, 70, 1000),
                ] {
                    let pass = bytes(pass_len as u64 + 70, pass_len);
                    let salt = bytes(salt_len as u64 + 71, salt_len);
                    let secret = bytes(secret_len as u64 + 72, secret_len);
                    let ad = bytes(ad_len as u64 + 73, ad_len);
                    let options = [
                        hex_option("pass", &pass),
                        hex_option("salt", &salt),
                        hex_option("secret", &secret),
                        hex_option("ad", &ad),
                        format!("iter:{passes}"),
                        format!("memcost:{memory_kib}"),
                        format!("lanes:{lanes}"),
                        format!("version:{version}"),
                    ];
                    let params = Params {
                        variant,
                        passes,
                        memory_kib,
                        lanes,
                        version: Version::from_number(version).expect("16 or 19"),
                    };
                    let at = format!("{}: {name} {options:?} {len}", oracle.version);
                    compare(&at, oracle_kdf(oracle, name, len, &options), len, |out| {
                        argon2::derive(&pass, &salt, &secret, &ad, &params, &unlimited, out)
                    });
                    compared += 1;
                }
            }
            // OpenSSL's defaults are Params::new's.
            let options = [
                hex_option("pass", b"password"),
                hex_option("salt", b"somesalt"),
            ];
            let at = format!("{}: {name} defaults", oracle.version);
            compare(&at, oracle_kdf(oracle, name, 32, &options), 32, |out| {
                argon2::derive(
                    b"password",
                    b"somesalt",
                    &[],
                    &[],
                    &Params::new(variant),
                    &argon2::Limits::default(),
                    out,
                )
            });
            compared += 1;
        }
        // Refused by both, with no pass, which both take as empty: a salt
        // under 8 bytes, a tag under 4, no passes, a
        // lane count of 0, under 8 KiB per lane, and version 0x11.
        let base = Params::new(Variant::Argon2id);
        for (options, params, salt, len) in [
            (
                vec![hex_option("salt", b"somesal")],
                base,
                &b"somesal"[..],
                32,
            ),
            (vec![hex_option("salt", b"somesalt")], base, b"somesalt", 3),
            (
                vec![hex_option("salt", b"somesalt"), "iter:0".to_string()],
                Params { passes: 0, ..base },
                b"somesalt",
                32,
            ),
            (
                vec![hex_option("salt", b"somesalt"), "lanes:0".to_string()],
                Params { lanes: 0, ..base },
                b"somesalt",
                32,
            ),
            (
                vec![
                    hex_option("salt", b"somesalt"),
                    "lanes:2".to_string(),
                    "memcost:15".to_string(),
                ],
                Params {
                    lanes: 2,
                    memory_kib: 15,
                    ..base
                },
                b"somesalt",
                32,
            ),
        ] {
            assert_eq!(
                oracle_kdf(oracle, "ARGON2ID", len, &options),
                None,
                "{}: {options:?} {len}",
                oracle.version
            );
            assert!(
                argon2::derive(b"", salt, &[], &[], &params, &unlimited, &mut vec![0; len])
                    .is_err(),
                "{options:?}"
            );
            compared += 1;
        }
        let options = [hex_option("salt", b"somesalt"), "version:17".to_string()];
        assert_eq!(
            oracle_kdf(oracle, "ARGON2ID", 32, &options),
            None,
            "{}: version 17",
            oracle.version
        );
        assert_eq!(Version::from_number(17), None);
        compared + 1
    });
}
