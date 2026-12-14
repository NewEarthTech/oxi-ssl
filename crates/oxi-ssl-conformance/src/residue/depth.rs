//! The operations whose stack depth the depth test (`tests/residue.rs`)
//! measures, one for every stack wipe the library runs after an operation
//! on a secret.
//!
//! The child, `residue-child --depth CASE`, builds the case's inputs, then
//! fills [`PAINT_WORDS`] words of its stack below the measuring frame with
//! [`paint_word`], runs the operation there, says it is ready, and blocks.
//! The parent reads the child's stack through `/proc/<pid>/mem` and finds
//! the deepest word the operation changed. A case's `words` is the size of
//! the stack wipe the operation runs under in this build, as the library
//! sets it; the test checks the deepest word written lies at the bottom of
//! that wipe's zeros, not below them.

use std::hint::black_box;

use oxi_ssl::hash::{
    self, Algorithm, Blake2b, Blake2b512, Blake2bMac, Blake2s, Blake2s256, Blake2sMac, Digest,
    Hmac, Keccak224, Keccak256, Keccak384, Keccak512, Kmac128, Kmac256, Md5, Md5Sha1, Ripemd160,
    Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha256_192, Sha384, Sha512,
    Sha512_224, Sha512_256, SipHash,
};
use oxi_ssl::pkey::{dh, ec, ed448, ed25519, ml_dsa, slh_dsa, x448, x25519};
use oxi_ssl::rand::Rng;
use oxi_ssl::symm::{
    Aead, Aes256, Aes256Ccm, Aes256Gcm, Aes256GcmSiv, Aes256Ocb, Aes256Siv, Aes256Xts, AesKw,
    AesKwp, Aria128, Aria192, Aria256, Aria256Ccm, Camellia128, Camellia192, Camellia256, Cfb1,
    Cfb8, Cfb64, Cfb128, ChaCha20, ChaCha20Poly1305, Cmac, Cmac64, CtsMode, DesEde3, DesEde3Wrap,
    Ghash, Ofb, Poly1305, cbc_cts_decrypt, cbc_cts_encrypt, chacha20_block, chacha20_xor,
};
use zeroize::Zeroize;

use super::drbg;
use crate::kat;

/// The words the child paints below the measuring frame: 512 KiB, more than
/// any operation's wipe.
pub const PAINT_WORDS: usize = 1 << 16;

const PAINT_TAG: u64 = 0x7a1d_5eed;

/// The paint's word at `index`, counted from its deepest word up: a tag in
/// the high half and the index in the low, so every word an operation
/// leaves untouched says where it lies.
pub const fn paint_word(index: usize) -> u64 {
    (PAINT_TAG << 32) | index as u64
}

/// The index a word of paint holds, or None for a word that is not paint.
pub const fn paint_index(word: u64) -> Option<usize> {
    let index = (word & 0xffff_ffff) as usize;
    if word >> 32 == PAINT_TAG && index < PAINT_WORDS {
        Some(index)
    } else {
        None
    }
}

/// An operation, its inputs built, ready to run. It runs once, and what it
/// holds and returns is never dropped: dropping runs code, freeing memory
/// above all, whose frames would land in the measured region after the
/// operation's wipe.
pub type Op = Box<dyn FnMut()>;

/// One operation under a stack wipe.
pub struct Depth {
    /// The family the test groups the case in.
    pub family: &'static str,
    /// The name the child is started with and the report uses.
    pub name: String,
    /// The 64-bit words of the stack wipe the operation runs under, as the
    /// library sizes it in this build; 0 for a planted operation that runs
    /// under none.
    pub words: usize,
    prepare: Box<dyn Fn() -> Op>,
}

/// Every case, the planted ones first.
pub fn cases() -> Vec<Depth> {
    let mut cases = Cases {
        family: "planted",
        list: Vec::new(),
    };
    planted::add(&mut cases);
    pkey::add(&mut cases);
    cases.family = "hashes";
    hashes::add(&mut cases);
    cases.family = "ciphers";
    ciphers::add(&mut cases);
    cases.family = "formats";
    formats::add(&mut cases);
    cases.list
}

/// The case named `name`.
pub fn find(name: &str) -> Option<Depth> {
    cases().into_iter().find(|case| case.name == name)
}

/// The cases, and the family the next one added joins.
struct Cases {
    family: &'static str,
    list: Vec<Depth>,
}

impl Cases {
    fn add(&mut self, name: impl Into<String>, words: usize, prepare: impl Fn() -> Op + 'static) {
        self.list.push(Depth {
            family: self.family,
            name: name.into(),
            words,
            prepare: Box::new(prepare),
        });
    }
}

/// `f` as an [`Op`].
fn op(f: impl FnMut() + 'static) -> Op {
    Box::new(f)
}

/// Keeps `value` from the optimizer and never drops it.
fn keep<T>(value: T) {
    std::mem::forget(black_box(value));
}

/// Fills [`PAINT_WORDS`] words of the stack below the caller with
/// [`paint_word`].
#[inline(never)]
fn paint() {
    let mut stack = [0u64; PAINT_WORDS];
    for (index, word) in stack.iter_mut().enumerate() {
        *word = paint_word(index);
    }
    black_box(&mut stack);
}

/// Builds `case`'s inputs, paints the stack below this frame, and runs the
/// operation in the painted region, all beneath a padding frame that keeps
/// what the child does afterward, printing and blocking, off it.
#[inline(never)]
pub fn measure_beneath(case: &Depth) {
    let mut pad = [0u8; 32 * 1024];
    black_box(&mut pad);
    run_painted((case.prepare)());
    black_box(&mut pad);
}

#[inline(never)]
fn run_painted(mut op: Op) {
    paint();
    op();
    std::mem::forget(op);
}

/// A deterministic generator seeded with `byte`.
fn rng(byte: u8) -> impl Rng {
    drbg(&[byte; 48])
}

/// Stack users of known depth, with and without a stack wipe built as the
/// library builds its own, which the test must measure as they are.
mod planted {
    use super::{Cases, Zeroize, black_box, op};

    pub fn add(cases: &mut Cases) {
        cases.add("planted 4 KiB", 0, || op(deep::<512>));
        cases.add("planted 64 KiB", 0, || op(deep::<8192>));
        cases.add("planted 64 KiB under a 72 KiB wipe", 9216, || {
            op(|| wiping::<9216>(deep::<8192>))
        });
        cases.add("planted 64 KiB under a 32 KiB wipe", 4096, || {
            op(|| wiping::<4096>(deep::<8192>))
        });
        cases.add(
            "planted 64 KiB under a 72 KiB wipe a later wipe splits",
            9216,
            || {
                op(|| {
                    wiping::<9216>(deep::<8192>);
                    reach::<5120>();
                })
            },
        );
    }

    /// Writes `WORDS` words of its own frame.
    #[inline(never)]
    fn deep<const WORDS: usize>() {
        let mut stack = [0u64; WORDS];
        for (index, word) in stack.iter_mut().enumerate() {
            *word = !(index as u64);
        }
        black_box(&mut stack);
    }

    /// Zeroes `WORDS` words of its own frame, then runs a small wipe below
    /// them, whose call leaves one return address `WORDS` words down: a
    /// later wipe over the dead zeros of an earlier one, as the library's
    /// operations leave when they run one after another.
    #[inline(never)]
    fn reach<const WORDS: usize>() {
        let mut stack = [0u64; WORDS];
        black_box(&mut stack);
        wipe::<64>();
        black_box(&mut stack);
    }

    /// Runs `f` below this frame, then zeroes `WORDS` words below it.
    fn wiping<const WORDS: usize>(f: impl FnOnce()) {
        run_below(f);
        wipe::<WORDS>();
    }

    #[inline(never)]
    fn run_below(f: impl FnOnce()) {
        f();
    }

    #[inline(never)]
    fn wipe<const WORDS: usize>() {
        let mut stack = [0u64; WORDS];
        stack.zeroize();
    }
}

/// Public-key operations on private keys: RSA, finite-field DH, the NIST
/// curves, X25519, X448, Ed25519, Ed448, ML-DSA, and SLH-DSA.
mod pkey {
    use oxi_ssl::pkey::rsa::{F4, OaepParams, PssParams, RsaPrivateKey};

    use super::{
        Algorithm, Cases, dh, ec, ed448, ed25519, kat, keep, ml_dsa, op, rng, slh_dsa, x448, x25519,
    };

    const DEBUG: bool = cfg!(debug_assertions);

    pub fn add(cases: &mut Cases) {
        add_rsa(cases);
        add_dh(cases);
        add_ec(cases);
        add_montgomery_edwards(cases);
        add_ml_dsa(cases);
        add_slh_dsa(cases);
    }

    /// An RSA key from a Wycheproof file's first record, with its CRT
    /// parts and any further primes.
    fn kat_key(file: &str) -> RsaPrivateKey {
        let records = kat::load(file).expect("the vectors");
        let record = &records[0];
        let get = |name: &str| record.bytes(name).expect("a key part");
        let others: Vec<[Vec<u8>; 3]> = (3..)
            .map_while(|i| {
                record.get(&format!("r{i}"))?;
                Some([format!("r{i}"), format!("d{i}"), format!("t{i}")].map(|name| get(&name)))
            })
            .collect();
        let others: Vec<[&[u8]; 3]> = others
            .iter()
            .map(|triplet| triplet.each_ref().map(Vec::as_slice))
            .collect();
        let parts = ["p", "q", "dp", "dq", "qinv"].map(get);
        RsaPrivateKey::read_components(
            &get("n"),
            &get("e"),
            &get("d"),
            parts.each_ref().map(Vec::as_slice),
            &others,
        )
        .expect("a key")
    }

    /// The parts of the same key, for loading it inside the operation.
    fn kat_parts(file: &str) -> Vec<(String, Vec<u8>)> {
        let records = kat::load(file).expect("the vectors");
        records[0]
            .fields()
            .iter()
            .filter(|(name, _)| {
                ["n", "e", "d", "p", "q", "dp", "dq", "qinv"].contains(&name.as_str())
                    || name.starts_with('r')
                    || name.starts_with('t')
                    || (name.starts_with('d') && name[1..].parse::<u32>().is_ok())
            })
            .filter_map(|(name, _)| Some((name.clone(), records[0].bytes(name)?)))
            .collect()
    }

    fn part<'a>(parts: &'a [(String, Vec<u8>)], name: &str) -> &'a [u8] {
        &parts.iter().find(|(n, _)| n == name).expect("a key part").1
    }

    /// A PKCS #1 v1.5 encryption padding for a 32-byte message under a
    /// `bits`-bit key.
    fn padding(bits: usize) -> Vec<u8> {
        vec![0x5a; bits / 8 - 3 - 32]
    }

    fn add_rsa(cases: &mut Cases) {
        cases.family = "RSA";
        let words = if DEBUG { 7168 } else { 1608 };
        const KEY2048: &str = "rsa/wycheproof-oaep-2048-sha256-mgf1sha1.kat";
        const KEY4096: &str = "rsa/wycheproof-pkcs1-4096.kat";
        const THREE_PRIMES: &str = "rsa/wycheproof-three-primes-oaep-4096-sha256-mgf1sha256.kat";
        cases.add("RSA-2048 key generation", words, || {
            let mut rng1 = rng(1);
            op(move || {
                keep(RsaPrivateKey::generate(2048, &F4, &mut rng1).expect("a key"));
            })
        });
        for (bits, file) in [(2048, KEY2048), (4096, KEY4096)] {
            cases.add(format!("RSA-{bits} key from its parts"), words, move || {
                let parts = kat_parts(file);
                op(move || {
                    let get = |name| part(&parts, name);
                    keep(
                        RsaPrivateKey::read_components(
                            get("n"),
                            get("e"),
                            get("d"),
                            ["p", "q", "dp", "dq", "qinv"].map(get),
                            &[],
                        )
                        .expect("a key"),
                    );
                })
            });
            cases.add(
                format!("RSA-{bits} key from n, e, d, p and q"),
                words,
                move || {
                    let parts = kat_parts(file);
                    op(move || {
                        let get = |name| part(&parts, name);
                        keep(
                            RsaPrivateKey::from_components(
                                get("n"),
                                get("e"),
                                get("d"),
                                &[get("p"), get("q")],
                                None,
                            )
                            .expect("a key"),
                        );
                    })
                },
            );
        }
        cases.add("RSA-4096 three-prime key from its parts", words, || {
            op(|| {
                keep(kat_key(THREE_PRIMES));
            })
        });
        cases.add("RSA-4096 three-prime OAEP decryption", words, || {
            let key = kat_key(THREE_PRIMES);
            let params = OaepParams::new(Algorithm::Sha256);
            let ciphertext = key
                .public_key()
                .encrypt_oaep_with_seed(&params, &[1; 32], &[2; 32])
                .expect("encrypts");
            let mut rng3 = rng(3);
            op(move || {
                let params = OaepParams::new(Algorithm::Sha256);
                keep(
                    key.decrypt_oaep(&params, &ciphertext, &mut rng3)
                        .expect("decrypts"),
                );
            })
        });
        for (bits, file) in [(2048, KEY2048), (4096, KEY4096)] {
            let name = |operation: &str| format!("RSA-{bits} {operation}");
            cases.add(name("key check"), words, move || {
                let key = kat_key(file);
                let mut rng3 = rng(3);
                op(move || key.check(&mut rng3).expect("checks"))
            });
            cases.add(name("private key parts"), words, move || {
                let key = kat_key(file);
                op(move || {
                    keep((key.d(), key.p(), key.q(), key.dp(), key.dq(), key.qinv()));
                })
            });
            cases.add(name("PKCS #1 v1.5 signature"), words, move || {
                let key = kat_key(file);
                let mut rng3 = rng(3);
                op(move || {
                    keep(
                        key.sign_pkcs1v15(Algorithm::Sha256, &[1; 32], &mut rng3)
                            .expect("signs"),
                    );
                })
            });
            cases.add(name("PSS signature"), words, move || {
                let key = kat_key(file);
                let mut rng3 = rng(3);
                op(move || {
                    let params = PssParams::new(Algorithm::Sha256);
                    keep(key.sign_pss(&params, &[1; 32], &mut rng3).expect("signs"));
                })
            });
            cases.add(name("OAEP encryption with a seed"), words, move || {
                let key = kat_key(file).public_key().clone();
                op(move || {
                    let params = OaepParams::new(Algorithm::Sha256);
                    keep(
                        key.encrypt_oaep_with_seed(&params, &[1; 32], &[2; 32])
                            .expect("encrypts"),
                    );
                })
            });
            cases.add(name("OAEP decryption"), words, move || {
                let key = kat_key(file);
                let params = OaepParams::new(Algorithm::Sha256);
                let ciphertext = key
                    .public_key()
                    .encrypt_oaep_with_seed(&params, &[1; 32], &[2; 32])
                    .expect("encrypts");
                let mut rng3 = rng(3);
                op(move || {
                    let params = OaepParams::new(Algorithm::Sha256);
                    keep(
                        key.decrypt_oaep(&params, &ciphertext, &mut rng3)
                            .expect("decrypts"),
                    );
                })
            });
            cases.add(
                name("PKCS #1 v1.5 encryption with a padding"),
                words,
                move || {
                    let key = kat_key(file).public_key().clone();
                    op(move || {
                        keep(
                            key.encrypt_pkcs1v15_with_padding(&[1; 32], &padding(bits))
                                .expect("encrypts"),
                        );
                    })
                },
            );
            for (operation, flip) in [
                ("PKCS #1 v1.5 decryption", false),
                ("PKCS #1 v1.5 implicit rejection", true),
            ] {
                cases.add(name(operation), words, move || {
                    let key = kat_key(file);
                    let mut ciphertext = key
                        .public_key()
                        .encrypt_pkcs1v15_with_padding(&[1; 32], &padding(bits))
                        .expect("encrypts");
                    if flip {
                        ciphertext[3] ^= 1;
                    }
                    let mut rng3 = rng(3);
                    op(move || {
                        keep(
                            key.decrypt_pkcs1v15(&ciphertext, &mut rng3)
                                .expect("decrypts"),
                        );
                    })
                });
            }
            cases.add(name("PKCS #1 v1.5 explicit rejection"), words, move || {
                let key = kat_key(file);
                let ciphertext = key
                    .public_key()
                    .encrypt_pkcs1v15_with_padding(&[1; 32], &padding(bits))
                    .expect("encrypts");
                let mut rng3 = rng(3);
                op(move || {
                    keep(
                        key.decrypt_pkcs1v15_explicit_rejection(&ciphertext, &mut rng3)
                            .expect("decrypts"),
                    );
                })
            });
            cases.add(name("RSASVE encapsulation"), words, move || {
                let key = kat_key(file).public_key().clone();
                let mut rng3 = rng(3);
                op(move || {
                    keep(key.encapsulate(&mut rng3).expect("encapsulates"));
                })
            });
            cases.add(name("RSASVE decapsulation"), words, move || {
                let key = kat_key(file);
                let (ciphertext, _) = key
                    .public_key()
                    .encapsulate(&mut rng(4))
                    .expect("encapsulates");
                let mut rng3 = rng(3);
                op(move || {
                    keep(
                        key.decapsulate(&ciphertext, &mut rng3)
                            .expect("decapsulates"),
                    );
                })
            });
        }
    }

    fn add_dh(cases: &mut Cases) {
        cases.family = "FFDH";
        use dh::{Group, PrivateKey};
        for (label, group) in [
            ("ffdhe2048", Group::Ffdhe2048),
            ("ffdhe4096", Group::Ffdhe4096),
            ("ffdhe6144", Group::Ffdhe6144),
            ("ffdhe8192", Group::Ffdhe8192),
        ] {
            let name = |operation: &str| format!("FFDH {label} {operation}");
            cases.add(name("key generation"), dh::STACK_WORDS, move || {
                let params = group.params();
                let mut rng1 = rng(1);
                op(move || {
                    keep(PrivateKey::generate(&params, &mut rng1).expect("a key"));
                })
            });
            cases.add(
                name("key from its private value"),
                dh::STACK_WORDS,
                move || {
                    let params = group.params();
                    let x = PrivateKey::generate(&params, &mut rng(1))
                        .expect("a key")
                        .to_bytes()
                        .as_bytes()
                        .to_vec();
                    op(move || {
                        keep(PrivateKey::from_bytes(&params, &x).expect("a key"));
                    })
                },
            );
            cases.add(name("private value"), dh::STACK_WORDS, move || {
                let params = group.params();
                let key = PrivateKey::generate(&params, &mut rng(1)).expect("a key");
                op(move || {
                    keep(key.to_bytes());
                })
            });
            cases.add(name("agreement"), dh::STACK_WORDS, move || {
                let params = group.params();
                let ours = PrivateKey::generate(&params, &mut rng(1)).expect("a key");
                let peer = PrivateKey::generate(&params, &mut rng(2)).expect("a key");
                let peer = peer.public_key().clone();
                op(move || {
                    keep(ours.diffie_hellman(&peer).expect("agrees"));
                })
            });
        }
    }

    fn add_ec(cases: &mut Cases) {
        cases.family = "NIST curves";
        use ec::{Curve, PrivateKey};
        for (label, curve, words, hash) in [
            ("P-256", Curve::P256, 1024, Algorithm::Sha256),
            ("P-384", Curve::P384, 1232, Algorithm::Sha384),
            ("P-521", Curve::P521, 1664, Algorithm::Sha512),
        ] {
            let name = |operation: &str| format!("{label} {operation}");
            let scalar = move |seed: u8| {
                PrivateKey::generate(curve, &mut rng(seed))
                    .expect("a key")
                    .to_bytes()
                    .as_bytes()
                    .to_vec()
            };
            cases.add(name("key from its private value"), words, move || {
                let d = scalar(1);
                op(move || {
                    keep(PrivateKey::from_bytes(curve, &d).expect("a key"));
                })
            });
            cases.add(name("key generation"), words, move || {
                let mut rng1 = rng(1);
                op(move || {
                    keep(PrivateKey::generate(curve, &mut rng1).expect("a key"));
                })
            });
            cases.add(name("private value"), words, move || {
                let key = PrivateKey::generate(curve, &mut rng(1)).expect("a key");
                op(move || {
                    keep(key.to_bytes());
                })
            });
            cases.add(name("ECDH"), words, move || {
                let ours = PrivateKey::generate(curve, &mut rng(1)).expect("a key");
                let peer = PrivateKey::generate(curve, &mut rng(2)).expect("a key");
                let peer = *peer.public_key();
                op(move || {
                    keep(ours.diffie_hellman(&peer).expect("agrees"));
                })
            });
            cases.add(name("ECDSA"), words, move || {
                let key = PrivateKey::generate(curve, &mut rng(1)).expect("a key");
                let mut rng2 = rng(2);
                op(move || {
                    keep(key.sign_digest(&[5; 32], &mut rng2).expect("signs"));
                })
            });
            cases.add(name("ECDSA with a given nonce"), words, move || {
                let key = PrivateKey::generate(curve, &mut rng(1)).expect("a key");
                let k = scalar(2);
                op(move || {
                    keep(key.sign_digest_with_nonce(&[5; 32], &k).expect("signs"));
                })
            });
            cases.add(name("ECDSA with the RFC 6979 nonce"), words, move || {
                let key = PrivateKey::generate(curve, &mut rng(1)).expect("a key");
                op(move || {
                    keep(
                        key.sign_digest_deterministic(&[5; 64][..hash.output_len()], hash)
                            .expect("signs"),
                    );
                })
            });
        }
    }

    fn add_montgomery_edwards(cases: &mut Cases) {
        cases.family = "X25519, X448, Ed25519, Ed448";
        cases.add("X25519 public key", 1152, || {
            op(|| {
                keep(x25519::PrivateKey::from_bytes(&[1; 32]).public_key());
            })
        });
        cases.add("X25519 agreement", 1152, || {
            let ours = x25519::PrivateKey::from_bytes(&[1; 32]);
            let peer = x25519::PrivateKey::from_bytes(&[2; 32]).public_key();
            op(move || {
                keep(ours.diffie_hellman(&peer).expect("agrees"));
                let mut out = [0u8; 32];
                x25519::x25519(&[3; 32], &[9; 32], &mut out);
                keep(&out);
            })
        });
        cases.add("Ed25519 key from its seed", 1152, || {
            op(|| {
                keep(ed25519::SigningKey::from_seed(&[1; 32]));
            })
        });
        cases.add("Ed25519 signing", 1152, || {
            let key = ed25519::SigningKey::from_seed(&[1; 32]);
            op(move || {
                keep(key.sign(&[2; 100]));
                keep(key.sign_ctx(&[2; 100], b"context").expect("signs"));
                keep(key.sign_prehash(&[2; 100], b"context").expect("signs"));
            })
        });
        cases.add("X448 public key", 1536, || {
            op(|| {
                keep(x448::PrivateKey::from_bytes(&[1; 56]).public_key());
            })
        });
        cases.add("X448 agreement", 1536, || {
            let ours = x448::PrivateKey::from_bytes(&[1; 56]);
            let peer = x448::PrivateKey::from_bytes(&[2; 56]).public_key();
            op(move || {
                keep(ours.diffie_hellman(&peer).expect("agrees"));
                let mut out = [0u8; 56];
                x448::x448(&[3; 56], &[5; 56], &mut out);
                keep(&out);
            })
        });
        cases.add("Ed448 key from its seed", 1536, || {
            op(|| {
                keep(ed448::SigningKey::from_seed(&[1; 57]));
            })
        });
        cases.add("Ed448 signing", 1536, || {
            let key = ed448::SigningKey::from_seed(&[1; 57]);
            op(move || {
                keep(key.sign(&[2; 100]));
                keep(key.sign_ctx(&[2; 100], b"context").expect("signs"));
                keep(key.sign_prehash(&[2; 100], b"context").expect("signs"));
            })
        });
    }

    fn add_ml_dsa(cases: &mut Cases) {
        cases.family = "ML-DSA";
        use ml_dsa::{ParameterSet, SigningKey};
        for (label, set, build, sign) in [
            ("ML-DSA-44", ParameterSet::MlDsa44, 12_032, 5_888),
            ("ML-DSA-65", ParameterSet::MlDsa65, 17_664, 7_040),
            ("ML-DSA-87", ParameterSet::MlDsa87, 26_112, 8_576),
        ] {
            let (build, sign) = if DEBUG { (build, sign) } else { (704, 704) };
            let name = |method: &str| format!("{label} {method}");
            let key = move || SigningKey::from_seed(set, &[1; 32]);
            cases.add(name("from_seed"), build, move || {
                op(move || {
                    keep(SigningKey::from_seed(set, &[1; 32]));
                })
            });
            cases.add(name("generate"), build, move || {
                let mut rng1 = rng(1);
                op(move || {
                    keep(SigningKey::generate(set, &mut rng1).expect("a key"));
                })
            });
            cases.add(name("from_expanded"), build, move || {
                let expanded = key().to_expanded();
                op(move || {
                    keep(SigningKey::from_expanded(set, &expanded).expect("a key"));
                })
            });
            cases.add(name("sign_internal"), sign, move || {
                let key = key();
                op(move || {
                    keep(key.sign_internal(&[2; 100], &[3; 32]).expect("signs"));
                })
            });
            cases.add(name("sign"), sign, move || {
                let key = key();
                let mut rng3 = rng(3);
                op(move || {
                    keep(key.sign(&[2; 100], b"context", &mut rng3).expect("signs"));
                })
            });
            cases.add(name("sign_deterministic"), sign, move || {
                let key = key();
                op(move || {
                    keep(
                        key.sign_deterministic(&[2; 100], b"context")
                            .expect("signs"),
                    );
                })
            });
            cases.add(name("sign_prehash"), sign, move || {
                let key = key();
                let mut rng3 = rng(3);
                op(move || {
                    keep(
                        key.sign_prehash(&[2; 64], b"context", Algorithm::Sha512, &mut rng3)
                            .expect("signs"),
                    );
                })
            });
            cases.add(name("sign_prehash_deterministic"), sign, move || {
                let key = key();
                op(move || {
                    keep(
                        key.sign_prehash_deterministic(&[2; 64], b"context", Algorithm::Sha512)
                            .expect("signs"),
                    );
                })
            });
            cases.add(name("sign_mu"), sign, move || {
                let key = key();
                op(move || {
                    keep(key.sign_mu(&[2; 64], &[3; 32]).expect("signs"));
                })
            });
        }
    }

    fn add_slh_dsa(cases: &mut Cases) {
        cases.family = "SLH-DSA";
        use slh_dsa::{ParameterSet, SigningKey};
        for set in ParameterSet::ALL {
            let n = set.n();
            let key = move || {
                SigningKey::from_seeds(set, &[1; 32][..n], &[2; 32][..n], &[3; 32][..n])
                    .expect("a key")
            };
            cases.add(format!("{} key generation", set.name()), 4192, move || {
                op(move || {
                    keep(key());
                })
            });
            cases.add(format!("{} signing", set.name()), 4192, move || {
                let key = key();
                op(move || {
                    keep(
                        key.sign_internal(&[4; 100], Some(&[5; 32][..n]))
                            .expect("signs"),
                    );
                })
            });
        }
    }
}

/// The hashes, MACs, and key derivations of the hash crate.
mod hashes {
    use super::{
        Algorithm, Blake2b, Blake2b512, Blake2bMac, Blake2s, Blake2s256, Blake2sMac, Cases, Digest,
        Hmac, Keccak224, Keccak256, Keccak384, Keccak512, Kmac128, Kmac256, Md5, Md5Sha1,
        Ripemd160, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha256_192,
        Sha384, Sha512, Sha512_224, Sha512_256, SipHash, hash, keep, op,
    };
    use oxi_ssl::symm::{Aes256, DesEde3};

    const AVX2: bool = cfg!(target_feature = "avx2");
    const KDF_WORDS: usize = 365;

    /// Runs `$f::<D>()` for every digest the KDFs and HMAC take.
    macro_rules! each_digest {
        ($f:ident) => {
            $f::<Md5>();
            $f::<Md5Sha1>();
            $f::<Sha1>();
            $f::<Sha224>();
            $f::<Sha256>();
            $f::<Sha256_192>();
            $f::<Sha384>();
            $f::<Sha512>();
            $f::<Sha512_224>();
            $f::<Sha512_256>();
            $f::<Sha3_224>();
            $f::<Sha3_256>();
            $f::<Sha3_384>();
            $f::<Sha3_512>();
            $f::<Keccak224>();
            $f::<Keccak256>();
            $f::<Keccak384>();
            $f::<Keccak512>();
            $f::<Ripemd160>();
            $f::<Blake2b512>();
            $f::<Blake2s256>();
        };
    }

    /// Bytes to hash.
    static DATA: [u8; 2048] = [7; 2048];

    /// Hashes `len` bytes with `D`, in one update.
    fn digest<D: Digest>(len: usize) {
        let mut hash = D::default();
        hash.update(&DATA[..len]);
        let mut out = D::ZEROED_OUTPUT;
        hash.finalize_into(&mut out);
        keep(&out);
    }

    fn hmac<D: Digest>() {
        let mut mac = Hmac::<D>::default();
        mac.set_key(&[1; 200]);
        mac.update(&[2; 1000]);
        let mut out = D::ZEROED_OUTPUT;
        mac.finalize_into(&mut out);
        mac.set_key(&[1; 16]);
        mac.update(&[2; 10]);
        keep(mac.verify(out.as_ref()));
    }

    fn hmac_drbg<D: Digest>() {
        let mut drbg = hash::hmac_drbg::HmacDrbg::<D>::new(&[1; 32], &[2; 16], b"personal");
        drbg.reseed(&[3; 32], b"additional");
        let mut out = [0u8; 100];
        drbg.generate(b"additional", &mut out);
        keep(&out);
    }

    /// Every algorithm the KDFs' `_dyn` functions take; those a KDF refuses
    /// return an error, which is ignored.
    fn each_algorithm(mut f: impl FnMut(Algorithm)) {
        for &algorithm in Algorithm::ALL {
            f(algorithm);
        }
    }

    pub fn add(cases: &mut Cases) {
        cases.add("SHA-256 one block at a time", 71, || {
            op(|| digest::<Sha256>(3 * 64))
        });
        cases.add("SHA-256 lanes", if AVX2 { 870 } else { 362 }, || {
            op(|| digest::<Sha256>(16 * 64))
        });
        cases.add("SHA-512 a block alone", 84, || op(|| digest::<Sha512>(100)));
        cases.add("SHA-512 paired", 161, || op(|| digest::<Sha512>(3 * 128)));
        cases.add("SHA-512 lanes", if AVX2 { 1050 } else { 161 }, || {
            op(|| digest::<Sha512>(8 * 128))
        });
        cases.add("SHA-1", 47, || op(|| digest::<Sha1>(1000)));
        cases.add("MD5", 75, || op(|| digest::<Md5>(1000)));
        cases.add("RIPEMD-160", 51, || op(|| digest::<Ripemd160>(1000)));
        cases.add("BLAKE2", 96, || {
            op(|| {
                digest::<Blake2b512>(1000);
                digest::<Blake2s256>(1000);
                for out_len in [20, 64] {
                    let mut hash = Blake2b::new(out_len).expect("a length");
                    hash.update(&[3; 300]);
                    let mut out = [0u8; 64];
                    hash.finalize_into(&mut out[..out_len]).expect("finishes");
                    keep(&out);
                }
                let mut hash = Blake2s::new(20).expect("a length");
                hash.update(&[3; 300]);
                let mut out = [0u8; 20];
                hash.finalize_into(&mut out).expect("finishes");
                let mut mac = Blake2bMac::new(&[1; 64], 64, b"salt", b"custom").expect("a MAC");
                mac.update(&[3; 300]);
                let mut tag = [0u8; 64];
                mac.finalize_into(&mut tag).expect("finishes");
                keep(mac.verify(&tag));
                let mut mac = Blake2sMac::new(&[1; 32], 32, b"salt", b"custom").expect("a MAC");
                mac.update(&[3; 300]);
                let mut tag = [0u8; 32];
                mac.finalize_into(&mut tag).expect("finishes");
                keep(mac.verify(&tag));
            })
        });
        cases.add("KMAC", 160, || {
            op(|| {
                let mut mac = Kmac128::new(&[1; 32], b"custom").expect("a MAC");
                mac.update(&[3; 300]);
                let mut tag = [0u8; 32];
                mac.finalize_into(&mut tag);
                mac.finalize_xof_into(&mut tag);
                keep(mac.verify(&tag));
                let mut mac = Kmac256::new(&[1; 64], b"custom").expect("a MAC");
                mac.update(&[3; 300]);
                let mut tag = [0u8; 64];
                mac.finalize_into(&mut tag);
                mac.finalize_xof_into(&mut tag);
                keep(mac.verify(&tag));
            })
        });
        cases.add("SipHash", 64, || {
            op(|| {
                for out_len in [8, 16] {
                    let mut mac = SipHash::new(&[1; 16], out_len, 2, 4).expect("a MAC");
                    mac.update(&[3; 37]);
                    mac.update(&[4; 100]);
                    let mut tag = [0u8; 16];
                    mac.finalize_into(&mut tag[..out_len]).expect("finishes");
                    keep(mac.verify(&tag[..out_len]));
                }
            })
        });
        cases.add("HMAC over every digest", 200, || {
            op(|| {
                each_digest!(hmac);
            })
        });
        cases.add("HKDF over every digest", 344, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut prk = [0u8; 64];
                    let mut okm = [0u8; 100];
                    let _ = hash::hkdf::extract_dyn(algorithm, b"salt", &[1; 32], &mut prk);
                    let _ = hash::hkdf::expand_dyn(algorithm, &prk, b"info", &mut okm);
                    let _ = hash::hkdf::derive_dyn(algorithm, b"salt", &[1; 32], b"info", &mut okm);
                    keep((&prk, &okm));
                });
            })
        });
        cases.add("PBKDF2 over every digest", 350, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut key = [0u8; 100];
                    let _ = hash::pbkdf2::derive_dyn(algorithm, &[1; 20], b"salt", 2, &mut key);
                    keep(&key);
                });
            })
        });
        cases.add("EVP_BytesToKey over every digest", 328, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut key = [0u8; 100];
                    let _ = hash::bytes_to_key::derive_dyn(
                        algorithm,
                        &[1; 20],
                        b"saltsalt",
                        2,
                        &mut key,
                    );
                    keep(&key);
                });
            })
        });
        add_kdfs(cases);
        cases.add("Argon2", 1443, || {
            op(|| {
                use hash::argon2::{self, Limits, Params, Variant, Version};
                for variant in [Variant::Argon2d, Variant::Argon2i, Variant::Argon2id] {
                    let params = Params {
                        variant,
                        passes: 2,
                        memory_kib: 32,
                        lanes: 2,
                        version: Version::V0x13,
                    };
                    let mut out = [0u8; 32];
                    argon2::derive(
                        &[1; 32],
                        b"saltsalt",
                        &[2; 16],
                        b"ad",
                        &params,
                        &Limits::default(),
                        &mut out,
                    )
                    .expect("derives");
                    keep(&out);
                }
            })
        });
    }

    fn add_kdfs(cases: &mut Cases) {
        cases.add("HMAC-DRBG over every digest", KDF_WORDS, || {
            op(|| {
                each_digest!(hmac_drbg);
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 100];
                    let _ = hash::hmac_drbg::derive_dyn(algorithm, &[1; 32], &[2; 16], &mut out);
                    keep(&out);
                });
            })
        });
        cases.add("IKEv2 KDF over every digest", KDF_WORDS, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 100];
                    let _ = hash::ikev2kdf::skeyseed_dyn(
                        algorithm,
                        &[1; 32],
                        &[2; 8],
                        &[3; 8],
                        &mut out[..64],
                    );
                    let _ = hash::ikev2kdf::rekey_skeyseed_dyn(
                        algorithm,
                        &[4; 32],
                        &[1; 32],
                        &[2; 8],
                        &[3; 8],
                        &mut out[..64],
                    );
                    let _ = hash::ikev2kdf::prf_plus_dyn(algorithm, &[1; 32], &[b"seed"], &mut out);
                    keep(&out);
                });
            })
        });
        cases.add("KBKDF", KDF_WORDS, || {
            let aes = Aes256::new(&[1; 32]);
            let des = DesEde3::new(&[1; 24]);
            op(move || {
                use hash::kbkdf::{self, Mode, Params};
                for mode in [Mode::Counter, Mode::Feedback] {
                    let params = Params {
                        mode,
                        label: b"label",
                        context: b"context",
                        ..Params::default()
                    };
                    let mut out = [0u8; 100];
                    each_algorithm(|algorithm| {
                        let _ = kbkdf::derive_hmac_dyn(algorithm, &[1; 32], &params, &mut out);
                    });
                    kbkdf::derive_cmac(&aes, &params, &mut out).expect("derives");
                    kbkdf::derive_cmac_64(&des, &params, &mut out).expect("derives");
                    keep(&out);
                }
                let mut out = [0u8; 100];
                kbkdf::derive_kmac128(&[1; 32], b"label", b"context", &mut out).expect("derives");
                kbkdf::derive_kmac256(&[1; 32], b"label", b"context", &mut out).expect("derives");
                keep(&out);
            })
        });
        cases.add("KRB5KDF", KDF_WORDS, || {
            let aes = Aes256::new(&[1; 32]);
            let des = DesEde3::new(&[1; 24]);
            op(move || {
                let mut out = [0u8; 32];
                hash::krb5kdf::derive(&aes, b"constant", &mut out).expect("derives");
                let mut out = [0u8; 24];
                hash::krb5kdf::derive_64(&des, b"constant", &mut out).expect("derives");
                keep(&out);
            })
        });
        cases.add("scrypt", KDF_WORDS, || {
            op(|| {
                use hash::scrypt::{self, Limits, Params};
                let params = Params { n: 64, r: 8, p: 2 };
                let mut out = [0u8; 64];
                scrypt::derive(&[1; 20], b"salt", &params, &Limits::default(), &mut out)
                    .expect("derives");
                keep(&out);
            })
        });
        cases.add("SNMP KDF over every digest", KDF_WORDS, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 64];
                    let _ = hash::snmpkdf::derive_dyn(
                        algorithm,
                        &[1; 20],
                        b"engine id",
                        &mut out[..algorithm.output_len()],
                    );
                    keep(&out);
                });
            })
        });
        cases.add("SRTP KDF", KDF_WORDS, || {
            op(|| {
                let mut out = [0u8; 32];
                hash::srtpkdf::derive(&[1; 32], &[2; 14], 0, &[3; 6], &mut out).expect("derives");
                keep(&out);
            })
        });
        cases.add("SSH KDF over every digest", KDF_WORDS, || {
            op(|| {
                use hash::sshkdf::KeyType;
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 100];
                    let _ = hash::sshkdf::derive_dyn(
                        algorithm,
                        &[1; 32],
                        b"exchange hash",
                        b"session id",
                        KeyType::EncryptionKeyClientToServer,
                        &mut out,
                    );
                    keep(&out);
                });
            })
        });
        cases.add("SSKDF over every digest", KDF_WORDS, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 100];
                    let _ = hash::sskdf::derive_hash_dyn(algorithm, &[1; 32], b"info", &mut out);
                    let _ = hash::sskdf::derive_hmac_dyn(
                        algorithm, &[1; 32], b"info", b"salt", &mut out,
                    );
                    keep(&out);
                });
                let mut out = [0u8; 100];
                hash::sskdf::derive_kmac128(&[1; 32], b"info", Some(b"salt"), None, &mut out)
                    .expect("derives");
                hash::sskdf::derive_kmac256(&[1; 32], b"info", None, Some(64), &mut out)
                    .expect("derives");
                keep(&out);
            })
        });
        cases.add("TLS 1.3 KDF over every digest", KDF_WORDS, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut prk = [0u8; 64];
                    let mut out = [0u8; 64];
                    let len = algorithm.output_len().min(64);
                    let _ = hash::tls13_kdf::extract_dyn(
                        algorithm,
                        &[0; 64][..len],
                        b"tls13 ",
                        b"derived",
                        Some(&[1; 32]),
                        &mut prk[..len],
                    );
                    let _ = hash::tls13_kdf::expand_dyn(
                        algorithm,
                        &prk[..len],
                        b"tls13 ",
                        b"key",
                        b"context",
                        &mut out,
                    );
                    keep((&prk, &out));
                });
            })
        });
        cases.add("TLS PRF over every digest", KDF_WORDS, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 100];
                    let _ = hash::tls1_prf::derive_dyn(algorithm, &[1; 48], b"seed", &mut out);
                    keep(&out);
                });
                let mut out = [0u8; 100];
                hash::tls1_prf::derive_md5_sha1(&[1; 48], b"seed", &mut out).expect("derives");
                keep(&out);
            })
        });
        cases.add("X9.42 KDF over every digest", KDF_WORDS, || {
            op(|| {
                use hash::x942kdf::{KeyWrap, OtherInfo};
                let other = OtherInfo {
                    party_u_info: b"u",
                    party_v_info: b"v",
                    supp_pub_info: None,
                    supp_priv_info: b"",
                    acvp_info: b"",
                };
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 32];
                    let _ = hash::x942kdf::derive_dyn(
                        algorithm,
                        &[1; 32],
                        KeyWrap::Aes256Wrap,
                        &other,
                        &mut out,
                    );
                    keep(&out);
                });
            })
        });
        cases.add("X9.63 KDF over every digest", KDF_WORDS, || {
            op(|| {
                each_algorithm(|algorithm| {
                    let mut out = [0u8; 100];
                    let _ = hash::x963kdf::derive_dyn(algorithm, &[1; 32], b"info", &mut out);
                    keep(&out);
                });
            })
        });
    }
}

/// The block ciphers, modes, stream ciphers, and MACs of the symmetric crate.
mod ciphers {
    use super::{
        Aead, Aes256, Aes256Ccm, Aes256Gcm, Aes256GcmSiv, Aes256Ocb, Aes256Siv, Aes256Xts, AesKw,
        AesKwp, Aria128, Aria192, Aria256, Aria256Ccm, Camellia128, Camellia192, Camellia256,
        Cases, Cfb1, Cfb8, Cfb64, Cfb128, ChaCha20, ChaCha20Poly1305, Cmac, Cmac64, CtsMode,
        DesEde3, DesEde3Wrap, Digest, Ghash, Ofb, Poly1305, Sha1, cbc_cts_decrypt, cbc_cts_encrypt,
        chacha20_block, chacha20_xor, keep, op,
    };

    const IV: &[u8; 16] = b"a public IV, 16B";

    /// Encrypts and decrypts 40 blocks with `$cipher`, keyed with a fresh
    /// key schedule.
    macro_rules! blocks {
        ($cipher:ty, $key:expr) => {{
            let cipher = <$cipher>::new($key);
            let mut blocks = [[7u8; 16]; 40];
            cipher.encrypt_blocks(&mut blocks);
            cipher.decrypt_blocks(&mut blocks);
            keep(&blocks);
        }};
    }

    fn sha1_checksum(key: &[u8], out: &mut [u8; 8]) {
        let digest = Sha1::digest(key);
        out.copy_from_slice(&digest[..8]);
    }

    pub fn add(cases: &mut Cases) {
        cases.add("ARIA", 170, || {
            op(|| {
                blocks!(Aria128, &[1; 16]);
                blocks!(Aria192, &[1; 24]);
                blocks!(Aria256, &[1; 32]);
            })
        });
        cases.add("Camellia", 303, || {
            op(|| {
                blocks!(Camellia128, &[1; 16]);
                blocks!(Camellia192, &[1; 24]);
                blocks!(Camellia256, &[1; 32]);
            })
        });
        cases.add("Triple DES key schedule and batch", 339, || {
            op(|| {
                let cipher = DesEde3::new(&[1; 24]);
                let mut blocks = [[7u8; 8]; 40];
                cipher.encrypt_blocks(&mut blocks);
                cipher.decrypt_blocks(&mut blocks);
                keep(&blocks);
            })
        });
        cases.add("Triple DES one block at a time", 38, || {
            let cipher = DesEde3::new(&[1; 24]);
            op(move || {
                let mut blocks = [[7u8; 8]; 5];
                cipher.encrypt_blocks(&mut blocks);
                cipher.decrypt_blocks(&mut blocks[..1]);
                keep(&blocks);
            })
        });
        cases.add("Triple DES key wrap", 240, || {
            let wrap = DesEde3Wrap::new(&[1; 24], sha1_checksum);
            let wrapped = wrap.wrap(&[2; 24], &[3; 8]).expect("wraps");
            op(move || {
                keep(wrap.wrap(&[2; 24], &[3; 8]).expect("wraps"));
                keep(wrap.unwrap(&wrapped).expect("unwraps"));
            })
        });
        cases.add("CCM", 243, || {
            op(|| {
                let mut tag = [0u8; 16];
                let mut data = [5u8; 100];
                let ccm = Aes256Ccm::new(&[1; 32]);
                ccm.encrypt_in_place_detached(&[2; 12], b"aad", &mut data, &mut tag)
                    .expect("seals");
                ccm.decrypt_in_place_detached(&[2; 12], b"aad", &mut data, &tag)
                    .expect("opens");
                let ccm = Aria256Ccm::new(&[1; 32]);
                ccm.encrypt_in_place_detached(&[2; 12], b"aad", &mut data, &mut tag)
                    .expect("seals");
                ccm.decrypt_in_place_detached(&[2; 12], b"aad", &mut data, &tag)
                    .expect("opens");
                keep(&data);
            })
        });
        cases.add("CFB", 183, || {
            let aes = Aes256::new(&[1; 32]);
            let des = DesEde3::new(&[1; 24]);
            op(move || {
                let mut data = [5u8; 100];
                Cfb128::new(&aes, IV).encrypt(&mut data);
                Cfb128::new(&aes, IV).decrypt(&mut data);
                Cfb8::new(&aes, IV).encrypt(&mut data);
                Cfb8::new(&aes, IV).decrypt(&mut data);
                let mut cfb1 = Cfb1::new(&aes, IV);
                cfb1.encrypt(&mut data);
                cfb1.encrypt_bits(&mut data, 13).expect("encrypts");
                let mut cfb1 = Cfb1::new(&aes, IV);
                cfb1.decrypt(&mut data);
                cfb1.decrypt_bits(&mut data, 13).expect("decrypts");
                Cfb64::new(&des, &[2; 8]).encrypt(&mut data);
                Cfb64::new(&des, &[2; 8]).decrypt(&mut data);
                keep(&data);
            })
        });
        cases.add("OFB", 114, || {
            let aes = Aes256::new(&[1; 32]);
            let des = DesEde3::new(&[1; 24]);
            op(move || {
                let mut data = [5u8; 100];
                Ofb::new(&aes, IV).apply_keystream(&mut data);
                Ofb::new(&des, &[2; 8]).apply_keystream(&mut data);
                keep(&data);
            })
        });
        cases.add("CBC-CTS", 320, || {
            let aes = Aes256::new(&[1; 32]);
            op(move || {
                for mode in [CtsMode::Cs1, CtsMode::Cs2, CtsMode::Cs3] {
                    let mut data = [5u8; 90];
                    cbc_cts_encrypt(&aes, IV, &mut data, mode).expect("encrypts");
                    cbc_cts_decrypt(&aes, IV, &mut data, mode).expect("decrypts");
                    keep(&data);
                }
            })
        });
        cases.add("CMAC", 155, || {
            let aes = Aes256::new(&[1; 32]);
            let des = DesEde3::new(&[1; 24]);
            op(move || {
                let mut cmac = Cmac::new(&aes);
                cmac.update(&[5; 100]);
                let mut tag = [0u8; 16];
                cmac.finalize_into(&mut tag);
                let mut cmac = Cmac64::new(&des);
                cmac.update(&[5; 100]);
                let mut tag64 = [0u8; 8];
                cmac.finalize_into(&mut tag64);
                keep((&tag, &tag64));
            })
        });
        cases.add("AES key wrap", 162, || {
            let aes = Aes256::new(&[1; 32]);
            op(move || {
                let wrapped = AesKw::new(&aes).wrap(&[2; 32]).expect("wraps");
                keep(AesKw::new(&aes).unwrap(&wrapped).expect("unwraps"));
                let wrapped = AesKwp::new(&aes).wrap(&[2; 27]).expect("wraps");
                keep(AesKwp::new(&aes).unwrap(&wrapped).expect("unwraps"));
            })
        });
        cases.add("GHASH", 80, || {
            op(|| {
                let mut ghash = Ghash::new(&[1; 16]);
                ghash.update_padded(&[5; 100]);
                let mut out = [0u8; 16];
                ghash.finalize_into(&mut out);
                keep(&out);
            })
        });
        cases.add("GCM", 200, || {
            op(|| {
                let gcm = Aes256Gcm::new(&[1; 32]);
                let mut data = [5u8; 100];
                let tag = gcm
                    .seal_in_place_detached(&[2; 12], b"aad", &mut data)
                    .expect("seals");
                gcm.open_in_place_detached(&[2; 12], b"aad", &mut data, &tag)
                    .expect("opens");
                let tag = gcm
                    .encrypt_in_place_detached(&[2; 16], b"aad", &mut data)
                    .expect("seals");
                gcm.decrypt_in_place_detached(&[2; 16], b"aad", &mut data, tag.as_ref())
                    .expect("opens");
                let mut sealer = Aes256Gcm::new(&[1; 32])
                    .sealer(&[2; 12], b"aad")
                    .expect("a sealer");
                sealer.update(&mut data).expect("seals");
                keep(sealer.finish());
                keep(&data);
            })
        });
        cases.add("GCM-SIV", 251, || {
            op(|| {
                let siv = Aes256GcmSiv::new(&[1; 32]);
                let mut data = [5u8; 100];
                let tag = siv
                    .seal_in_place_detached(&[2; 12], b"aad", &mut data)
                    .expect("seals");
                siv.open_in_place_detached(&[2; 12], b"aad", &mut data, &tag)
                    .expect("opens");
                keep(&data);
            })
        });
        cases.add("SIV", 210, || {
            op(|| {
                let siv = Aes256Siv::new(&[1; 64]);
                let mut data = [5u8; 100];
                let tag = siv
                    .encrypt_in_place_detached(&[b"aad", b"nonce"], &mut data)
                    .expect("seals");
                siv.decrypt_in_place_detached(&[b"aad", b"nonce"], &mut data, &tag)
                    .expect("opens");
                keep(&data);
            })
        });
        cases.add("OCB", 362, || {
            op(|| {
                let ocb = Aes256Ocb::new(&[1; 32]);
                let mut data = [5u8; 100];
                let mut tag = [0u8; 16];
                ocb.encrypt_in_place_detached(&[2; 12], b"aad", &mut data, &mut tag)
                    .expect("seals");
                ocb.decrypt_in_place_detached(&[2; 12], b"aad", &mut data, &tag)
                    .expect("opens");
                keep(&data);
            })
        });
        cases.add("XTS", 225, || {
            op(|| {
                let key: [u8; 64] = core::array::from_fn(|i| i as u8);
                let xts = Aes256Xts::new(&key).expect("a key");
                let mut data = [5u8; 100];
                xts.encrypt(&[2; 16], &mut data).expect("encrypts");
                xts.decrypt(&[2; 16], &mut data).expect("decrypts");
                keep(&data);
            })
        });
        cases.add("ChaCha20", 200, || {
            op(|| {
                let mut block = [0u8; 64];
                chacha20_block(&[1; 32], 1, &[2; 12], &mut block);
                let mut data = [5u8; 1000];
                chacha20_xor(&[1; 32], &[2; 12], 1, &mut data).expect("encrypts");
                ChaCha20::new(&[1; 32], &[2; 12], 1)
                    .apply_keystream(&mut data)
                    .expect("encrypts");
                keep((&block, &data));
            })
        });
        cases.add("ChaCha20-Poly1305", 304, || {
            op(|| {
                let aead = ChaCha20Poly1305::new(&[1; 32]);
                let mut data = [5u8; 100];
                let tag = aead
                    .seal_in_place_detached(&[2; 12], b"aad", &mut data)
                    .expect("seals");
                aead.open_in_place_detached(&[2; 12], b"aad", &mut data, &tag)
                    .expect("opens");
                let mut sealer = ChaCha20Poly1305::new(&[1; 32])
                    .sealer(&[2; 12], b"aad")
                    .expect("a sealer");
                sealer.update(&mut data).expect("seals");
                keep(sealer.finish());
                keep(&data);
            })
        });
        cases.add("Poly1305", 53, || {
            op(|| {
                let mut mac = Poly1305::new(&[1; 32]);
                mac.update(&[5; 100]);
                keep(mac.finalize());
            })
        });
    }
}

/// The stack wipes outside the three algorithm crates: PKCS #12's Triple
/// DES schemes and TLS 1.2's CBC MAC.
mod formats {
    use super::{Cases, keep, op};

    pub fn add(cases: &mut Cases) {
        cases.add("PKCS #12 Triple DES schemes", 4096, || {
            let file = super::super::pkcs12::legacy_file();
            op(move || {
                keep(super::super::pkcs12::legacy_file());
                super::super::pkcs12::read_legacy(&file);
            })
        });
        cases.add("TLS 1.2 CBC records", 512, || {
            let mut pairs = [2, 3, 4].map(super::super::tls_modes::handshaken);
            op(move || {
                for (client, server) in &mut pairs {
                    super::super::tls_modes::record_each_way(client, server);
                }
                keep(&pairs);
            })
        });
    }
}
