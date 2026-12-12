//! The table of benchmarked operations.
//!
//! Each row's `openssl` column tells `scripts/perf.py` how to read OpenSSL's
//! figure for the same work:
//!
//! - `speed ARGS => KIND:FIELD`: run `openssl speed -elapsed -mr ARGS` and
//!   read field FIELD of its `+KIND:` line, in bytes per second for `F` and
//!   operations per second for every other kind;
//! - `cli CALLS | HEAVY | LIGHT`: time `openssl HEAVY` and `openssl LIGHT`,
//!   which differ by CALLS calls of this operation's work, and divide the
//!   difference by CALLS (`{big}` is a 64 MiB file, `{empty}` an empty one);
//! - `tls`: a handshake, timed over loopback TCP;
//! - `-`: no OpenSSL figure.

use std::hint::black_box;

use oxi_ssl::cms::{ContentCipher, ContentInfo, DecryptOptions, DecryptionKey};
use oxi_ssl::hash::{
    self, Algorithm, Blake2bMac, Blake2sMac, Digest, Hasher, Hmac, Kmac128, Kmac256, Sha1,
    Sha3_256, Sha256, Sha384, Sha512, SipHash,
};
use oxi_ssl::pkcs::pkcs12::{Limits, Pfx};
use oxi_ssl::pkcs::{EncryptedPrivateKeyInfo, Pbes2Cipher, Pbes2Parameters, Pbkdf2Prf, PrivateKey};
use oxi_ssl::pkey::{dh, ec, ed448, ed25519, ml_dsa, ml_kem, rsa, slh_dsa, x448, x25519};
use oxi_ssl::symm::{
    Aead, Aes128, Aes128Gcm, Aes256, Aes256Gcm, BlockCipher, CbcDecryptor, CbcEncryptor, ChaCha20,
    ChaCha20Poly1305, Cmac, Ctr, DesEde3, Padding, Poly1305,
};

use crate::rng::Seeded;

/// The closure an operation's setup returns: one call does the work once.
pub type Body = Box<dyn FnMut()>;

pub struct Op {
    pub name: String,
    /// Bytes of input one call processes, or 0 for a per-call operation.
    pub bytes: usize,
    /// How many calls the regression gate counts (it divides the count by
    /// this), or 0 when the gate leaves the operation out.
    pub gate_calls: u64,
    pub openssl: String,
    pub build: Box<dyn Fn() -> Body>,
}

pub fn op(
    name: impl Into<String>,
    bytes: usize,
    gate_calls: u64,
    openssl: impl Into<String>,
    build: impl Fn() -> Body + 'static,
) -> Op {
    Op {
        name: name.into(),
        bytes,
        gate_calls,
        openssl: openssl.into(),
        build: Box::new(build),
    }
}

pub fn all() -> Vec<Op> {
    let mut ops = Vec::new();
    digests(&mut ops);
    macs(&mut ops);
    kdfs(&mut ops);
    ciphers(&mut ops);
    containers(&mut ops);
    pem_ops(&mut ops);
    curves(&mut ops);
    nist_curves(&mut ops);
    rsa_ops(&mut ops);
    dh_ops(&mut ops);
    ml_kem_ops(&mut ops);
    ml_dsa_ops(&mut ops);
    slh_dsa_ops(&mut ops);
    crate::tls::ops(&mut ops);
    ops
}

/// Message sizes for digests and MACs: one short message, where the
/// per-call cost shows, and the 16 KiB of a full TLS record.
const SIZES: [usize; 2] = [64, 16384];

/// A 64-byte message, the size signed in the public-key rows.
const MESSAGE: [u8; 64] = [0x5a; 64];

fn data(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i * 131 + 7) as u8).collect()
}

macro_rules! fixture {
    ($path:literal) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../oxi-ssl-conformance/vectors/oracle/4.1.1/",
            $path
        ))
        .as_slice()
    };
}
pub(crate) use fixture;

fn digests(ops: &mut Vec<Op>) {
    for &algorithm in Algorithm::ALL {
        let label = algorithm.name().replace('/', "-");
        for size in SIZES {
            let openssl = format!("speed -evp {} -bytes {size} => F:0", algorithm.name());
            ops.push(op(
                format!("digest/{label}/{size}"),
                size,
                1,
                openssl,
                move || {
                    let input = data(size);
                    let mut hasher = Hasher::new(algorithm);
                    let xof = algorithm.is_xof();
                    let mut out = vec![0u8; if xof { 32 } else { algorithm.output_len() }];
                    Box::new(move || {
                        hasher.update(black_box(&input));
                        let done = if xof {
                            hasher.finalize_xof_into(&mut out)
                        } else {
                            hasher.finalize_into(&mut out)
                        };
                        done.expect("digest");
                        black_box(&out);
                    })
                },
            ));
        }
    }
}

fn hmac<D: Digest + 'static>(ops: &mut Vec<Op>, label: &str, openssl_digest: &str) {
    for size in SIZES {
        ops.push(op(
            format!("mac/HMAC-{label}/{size}"),
            size,
            1,
            format!("speed -hmac {openssl_digest} -bytes {size} => F:0"),
            move || {
                let input = data(size);
                let mut mac = Hmac::<D>::default();
                mac.set_key(&[0x0b; 32]);
                let mut tag = D::ZEROED_OUTPUT;
                Box::new(move || {
                    mac.update(black_box(&input));
                    mac.finalize_into(&mut tag);
                    black_box(&tag);
                })
            },
        ));
    }
}

/// Runs `body` over a message of each size as one MAC: `body(message,
/// tag)` updates and finalizes a MAC keyed once at setup.
fn keyed_mac<M: 'static>(
    ops: &mut Vec<Op>,
    label: &str,
    openssl: impl Fn(usize) -> String,
    tag_len: usize,
    make: fn() -> M,
    body: fn(&mut M, &[u8], &mut [u8]),
) {
    for size in SIZES {
        ops.push(op(
            format!("mac/{label}/{size}"),
            size,
            1,
            openssl(size),
            move || {
                let input = data(size);
                let mut mac = make();
                let mut tag = vec![0u8; tag_len];
                Box::new(move || {
                    body(&mut mac, black_box(&input), &mut tag);
                    black_box(&tag);
                })
            },
        ));
    }
}

fn mac_cli(size: usize, name: &str, opts: &str) -> String {
    if size < 16384 {
        return "-".into();
    }
    let calls = (64 << 20) / size;
    format!("cli {calls} | mac {opts} -in {{big}} {name} | mac {opts} -in {{empty}} {name}")
}

const HEX32: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn macs(ops: &mut Vec<Op>) {
    hmac::<Sha1>(ops, "SHA1", "sha1");
    hmac::<Sha256>(ops, "SHA2-256", "sha256");
    hmac::<Sha384>(ops, "SHA2-384", "sha384");
    hmac::<Sha512>(ops, "SHA2-512", "sha512");
    hmac::<Sha3_256>(ops, "SHA3-256", "sha3-256");
    keyed_mac(
        ops,
        "KMAC128",
        |size| {
            mac_cli(
                size,
                "KMAC128",
                &format!("-macopt hexkey:{HEX32} -macopt size:32"),
            )
        },
        32,
        || Kmac128::new(&[0x0b; 32], b"").expect("key"),
        |mac, input, tag| {
            mac.update(input);
            mac.finalize_into(tag);
        },
    );
    keyed_mac(
        ops,
        "KMAC256",
        |size| {
            mac_cli(
                size,
                "KMAC256",
                &format!("-macopt hexkey:{HEX32} -macopt size:64"),
            )
        },
        64,
        || Kmac256::new(&[0x0b; 32], b"").expect("key"),
        |mac, input, tag| {
            mac.update(input);
            mac.finalize_into(tag);
        },
    );
    keyed_mac(
        ops,
        "BLAKE2BMAC",
        |size| mac_cli(size, "BLAKE2BMAC", &format!("-macopt hexkey:{HEX32}")),
        64,
        || Blake2bMac::new(&[0x0b; 32], 64, b"", b"").expect("key"),
        |mac, input, tag| {
            mac.update(input);
            mac.finalize_into(tag).expect("tag");
        },
    );
    keyed_mac(
        ops,
        "BLAKE2SMAC",
        |size| mac_cli(size, "BLAKE2SMAC", &format!("-macopt hexkey:{HEX32}")),
        32,
        || Blake2sMac::new(&[0x0b; 32], 32, b"", b"").expect("key"),
        |mac, input, tag| {
            mac.update(input);
            mac.finalize_into(tag).expect("tag");
        },
    );
    keyed_mac(
        ops,
        "SIPHASH",
        |size| mac_cli(size, "SIPHASH", &format!("-macopt hexkey:{}", &HEX32[..32])),
        16,
        || SipHash::new(&[0x0b; 16], 16, 2, 4).expect("key"),
        |mac, input, tag| {
            mac.update(input);
            mac.finalize_into(tag).expect("tag");
        },
    );
    keyed_mac(
        ops,
        "CMAC-AES-128",
        |size| format!("speed -cmac aes-128-cbc -bytes {size} => F:0"),
        16,
        || Cmac::new(Aes128::new(&[0x0b; 16])),
        |mac, input, tag| {
            mac.update(input);
            let tag: &mut [u8; 16] = tag.try_into().expect("16 bytes");
            mac.finalize_into(tag);
        },
    );
    for size in SIZES {
        ops.push(op(
            format!("mac/POLY1305/{size}"),
            size,
            1,
            mac_cli(size, "POLY1305", &format!("-macopt hexkey:{HEX32}")),
            move || {
                let input = data(size);
                Box::new(move || {
                    let mut mac = Poly1305::new(&[0x0b; 32]);
                    mac.update(black_box(&input));
                    black_box(mac.finalize());
                })
            },
        ));
    }
}

const SALT: [u8; 16] = [0x73; 16];
const KDF_OPTS: &str =
    "-kdfopt digest:SHA256 -kdfopt pass:password -kdfopt hexsalt:73737373737373737373737373737373";

fn kdfs(ops: &mut Vec<Op>) {
    let kdf = |ops: &mut Vec<Op>, name: &str, gate: u64, openssl: String, run: fn(&mut [u8])| {
        ops.push(op(format!("kdf/{name}"), 0, gate, openssl, move || {
            let mut out = vec![0u8; 64];
            Box::new(move || {
                run(&mut out);
                black_box(&out);
            })
        }));
    };
    kdf(ops, "HKDF-SHA2-256", 1, "-".into(), |out| {
        hash::hkdf::derive::<Sha256>(&SALT, &[0x0b; 32], b"benchmark info", &mut out[..32])
            .expect("hkdf");
    });
    kdf(
        ops,
        "PBKDF2-SHA2-256/10000",
        1,
        format!(
            "cli 100 | kdf -keylen 32 {KDF_OPTS} -kdfopt iter:1000000 PBKDF2 | kdf -keylen 32 {KDF_OPTS} -kdfopt iter:1 PBKDF2"
        ),
        |out| {
            hash::pbkdf2::derive::<Sha256>(b"password", &SALT, 10_000, &mut out[..32])
                .expect("pbkdf2");
        },
    );
    let scrypt_opts = "-keylen 64 -kdfopt pass:password -kdfopt hexsalt:73737373737373737373737373737373 -kdfopt r:8 -kdfopt p:1";
    kdf(
        ops,
        "SCRYPT/N16384-r8-p1",
        1,
        format!(
            "cli 1 | kdf {scrypt_opts} -kdfopt n:16384 SCRYPT | kdf {scrypt_opts} -kdfopt n:2 SCRYPT"
        ),
        |out| {
            let params = hash::scrypt::Params {
                n: 16384,
                r: 8,
                p: 1,
            };
            hash::scrypt::derive(b"password", &SALT, &params, &Default::default(), out)
                .expect("scrypt");
        },
    );
    // RFC 9106's second recommended setting for the table, and a sixteenth
    // of its memory for the gate, which runs the same code.
    let argon_opts = "-keylen 32 -kdfopt pass:password -kdfopt hexsalt:73737373737373737373737373737373 -kdfopt threads:1 -kdfopt iter:3 -kdfopt lanes:4";
    kdf(
        ops,
        "ARGON2ID/m65536-t3-p4",
        0,
        format!(
            "cli 1 | kdf {argon_opts} -kdfopt memcost:65536 ARGON2ID | kdf {argon_opts} -kdfopt memcost:32 ARGON2ID"
        ),
        |out| argon2id(65536, out),
    );
    kdf(ops, "ARGON2ID/m4096-t3-p4", 1, "-".into(), |out| {
        argon2id(4096, out);
    });
    kdf(ops, "SSKDF-SHA2-256", 1, "-".into(), |out| {
        hash::sskdf::derive_hash::<Sha256>(&[0x0b; 32], b"fixed info", &mut out[..32])
            .expect("sskdf");
    });
    kdf(ops, "X963KDF-SHA2-256", 1, "-".into(), |out| {
        hash::x963kdf::derive::<Sha256>(&[0x0b; 32], b"shared info", &mut out[..32]).expect("x963");
    });
    kdf(ops, "X942KDF-ASN1-SHA2-256", 1, "-".into(), |out| {
        let other = hash::x942kdf::OtherInfo::default();
        hash::x942kdf::derive::<Sha256>(
            &[0x0b; 32],
            hash::x942kdf::KeyWrap::Aes256Wrap,
            &other,
            &mut out[..32],
        )
        .expect("x942");
    });
    kdf(ops, "TLS1-PRF-SHA2-256", 1, "-".into(), |out| {
        hash::tls1_prf::derive::<Sha256>(&[0x0b; 48], &[0x0c; 77], &mut out[..48]).expect("prf");
    });
    kdf(ops, "KBKDF-HMAC-SHA2-256", 1, "-".into(), |out| {
        let params = hash::kbkdf::Params {
            label: b"label",
            context: b"context",
            ..Default::default()
        };
        hash::kbkdf::derive_hmac::<Sha256>(&[0x0b; 32], &params, &mut out[..32]).expect("kbkdf");
    });
    kdf(ops, "SSHKDF-SHA2-256", 1, "-".into(), |out| {
        hash::sshkdf::derive::<Sha256>(
            &[0x0b; 32],
            &[0x0c; 32],
            &[0x0d; 32],
            hash::sshkdf::KeyType::EncryptionKeyClientToServer,
            &mut out[..32],
        );
    });
}

fn argon2id(memory_kib: u32, out: &mut [u8]) {
    let mut params = hash::argon2::Params::new(hash::argon2::Variant::Argon2id);
    params.memory_kib = memory_kib;
    params.lanes = 4;
    hash::argon2::derive(
        b"password",
        &SALT,
        b"",
        b"",
        &params,
        &hash::argon2::Limits::default(),
        &mut out[..32],
    )
    .expect("argon2");
}

/// AEAD rows: the sizes of a short record, a 1 KiB one, and a full one.
const AEAD_SIZES: [usize; 3] = [64, 1024, 16384];

fn aead<A: Aead + 'static>(ops: &mut Vec<Op>, label: &str, openssl: &str, make: fn() -> A) {
    let aad = [0x17u8; 13];
    for size in AEAD_SIZES {
        ops.push(op(
            format!("aead/{label}/seal/{size}"),
            size,
            1,
            format!("speed -aead -evp {openssl} -bytes {size} => F:0"),
            move || {
                let cipher = make();
                let mut buffer = data(size);
                let nonce = [0u8; 12];
                Box::new(move || {
                    let tag = cipher
                        .seal_in_place_detached(&nonce, &aad, black_box(&mut buffer))
                        .expect("seal");
                    black_box(&tag);
                })
            },
        ));
        ops.push(op(
            format!("aead/{label}/open/{size}"),
            size,
            1,
            format!("speed -aead -evp {openssl} -bytes {size} -decrypt => F:0"),
            move || {
                let cipher = make();
                let nonce = [0u8; 12];
                let mut sealed = data(size);
                let tag = cipher
                    .seal_in_place_detached(&nonce, &aad, &mut sealed)
                    .expect("seal");
                let mut buffer = sealed.clone();
                Box::new(move || {
                    buffer.copy_from_slice(&sealed);
                    cipher
                        .open_in_place_detached(&nonce, &aad, black_box(&mut buffer), &tag)
                        .expect("open");
                    black_box(&buffer);
                })
            },
        ));
    }
}

fn block_modes<C: BlockCipher + 'static>(
    ops: &mut Vec<Op>,
    label: &str,
    openssl: &str,
    make: fn() -> C,
) {
    let size = 16384;
    let iv = [0x24u8; 16];
    ops.push(op(
        format!("cipher/{label}-CBC/encrypt/{size}"),
        size,
        1,
        format!("speed -evp {openssl}-cbc -bytes {size} => F:0"),
        move || {
            let input = data(size);
            let mut encryptor = CbcEncryptor::new(make(), &iv, Padding::None);
            let mut output = Vec::with_capacity(size);
            Box::new(move || {
                output.clear();
                encryptor.update(black_box(&input), &mut output);
                black_box(&output);
            })
        },
    ));
    ops.push(op(
        format!("cipher/{label}-CBC/decrypt/{size}"),
        size,
        1,
        format!("speed -evp {openssl}-cbc -bytes {size} -decrypt => F:0"),
        move || {
            let input = data(size);
            let mut decryptor = CbcDecryptor::new(make(), &iv, Padding::None);
            let mut output = Vec::with_capacity(size + 16);
            Box::new(move || {
                output.clear();
                decryptor.update(black_box(&input), &mut output);
                black_box(&output);
            })
        },
    ));
    ops.push(op(
        format!("cipher/{label}-CTR/{size}"),
        size,
        1,
        format!("speed -evp {openssl}-ctr -bytes {size} => F:0"),
        move || {
            let mut buffer = data(size);
            let mut ctr = Ctr::new(make(), &iv);
            Box::new(move || {
                ctr.apply_keystream(black_box(&mut buffer));
                black_box(&buffer);
            })
        },
    ));
}

fn ciphers(ops: &mut Vec<Op>) {
    aead(ops, "AES-128-GCM", "aes-128-gcm", || {
        Aes128Gcm::new(&[0x0b; 16])
    });
    aead(ops, "AES-256-GCM", "aes-256-gcm", || {
        Aes256Gcm::new(&[0x0b; 32])
    });
    aead(ops, "ChaCha20-Poly1305", "chacha20-poly1305", || {
        ChaCha20Poly1305::new(&[0x0b; 32])
    });
    block_modes(ops, "AES-128", "aes-128", || Aes128::new(&[0x0b; 16]));
    block_modes(ops, "AES-256", "aes-256", || Aes256::new(&[0x0b; 32]));
    let size = 16384;
    ops.push(op(
        format!("cipher/ChaCha20/{size}"),
        size,
        1,
        format!("speed -evp chacha20 -bytes {size} => F:0"),
        move || {
            let mut buffer = data(size);
            Box::new(move || {
                ChaCha20::new(&[0x0b; 32], &[0x24; 12], 1)
                    .apply_keystream(black_box(&mut buffer))
                    .expect("16 KiB is within the ChaCha20 counter");
                black_box(&buffer);
            })
        },
    ));
}

/// CBC over Triple DES's 8-byte blocks, and the containers that decrypt
/// with CBC: CMS content under a KEK recipient, PKCS #8 keys, and PKCS #12
/// files. The PKCS #8 rows at one iteration show the decryption past
/// PBKDF2; the oracle's own files, at its default 2,048, show what a reader
/// waits for.
fn containers(ops: &mut Vec<Op>) {
    let size = 16384;
    let iv = [0x24u8; 8];
    let key = [0x0bu8; 24];
    ops.push(op(
        format!("cipher/DES-EDE3-CBC/encrypt/{size}"),
        size,
        1,
        format!("speed -evp des-ede3-cbc -bytes {size} => F:0"),
        move || {
            let input = data(size);
            let mut encryptor = CbcEncryptor::new(DesEde3::new(&key), &iv, Padding::None);
            let mut output = Vec::with_capacity(size);
            Box::new(move || {
                output.clear();
                encryptor.update(black_box(&input), &mut output);
                black_box(&output);
            })
        },
    ));
    ops.push(op(
        format!("cipher/DES-EDE3-CBC/decrypt/{size}"),
        size,
        1,
        format!("speed -evp des-ede3-cbc -bytes {size} -decrypt => F:0"),
        move || {
            let input = data(size);
            let mut decryptor = CbcDecryptor::new(DesEde3::new(&key), &iv, Padding::None);
            let mut output = Vec::with_capacity(size + 8);
            Box::new(move || {
                output.clear();
                decryptor.update(black_box(&input), &mut output);
                black_box(&output);
            })
        },
    ));
    for (label, cipher) in [
        ("AES-256-CBC", ContentCipher::Aes256Cbc),
        ("DES-EDE3-CBC", ContentCipher::DesEde3Cbc),
    ] {
        ops.push(op(
            format!("cms/decrypt/{label}/{size}"),
            size,
            1,
            "-",
            move || {
                let content = data(size);
                let kek = [0x0bu8; 32];
                let message = oxi_ssl::cms::EnvelopedDataBuilder::new(&content)
                    .cipher(cipher)
                    .recipient(oxi_ssl::cms::Recipient::kek(&kek, b"bench"))
                    .build(&mut Seeded::new(1))
                    .expect("builds");
                let message = ContentInfo::from_ber(message.to_ber()).expect("parses");
                let mut rng = Seeded::new(2);
                Box::new(move || {
                    let key = DecryptionKey::Secret {
                        key: &kek,
                        id: None,
                    };
                    let plaintext = message
                        .decrypt(&key, &DecryptOptions::default(), &mut rng)
                        .expect("decrypts");
                    black_box(&plaintext);
                })
            },
        ));
    }
    let plain = fixture!("encrypted-keys/ML-DSA-65/plain.der");
    ops.push(op(
        format!("pkcs8/decrypt/AES-256-CBC/{}", plain.len()),
        plain.len(),
        1,
        "-",
        move || {
            let parameters = Pbes2Parameters {
                salt: vec![0x5a; 16],
                iterations: core::num::NonZeroU32::MIN,
                prf: Pbkdf2Prf::HMAC_SHA256,
                cipher: Pbes2Cipher::Aes256Cbc,
                iv: vec![0x24; 16],
            };
            let der =
                EncryptedPrivateKeyInfo::encrypt(plain, b"bench", &parameters).expect("encrypts");
            Box::new(move || {
                let info = EncryptedPrivateKeyInfo::from_der(black_box(&der)).expect("parses");
                black_box(info.decrypt(b"bench").expect("decrypts"));
            })
        },
    ));
    ops.push(op("pkcs8/decrypt/oracle-default", 0, 1, "-", || {
        let pem = oxi_ssl::pem::decode_labeled(
            fixture!("encrypted-keys/ML-DSA-65/aes-256-cbc-hmacWithSHA256.pem"),
            "ENCRYPTED PRIVATE KEY",
        )
        .expect("a PEM block");
        let der = pem.contents().to_vec();
        let passphrase = fixture!("encrypted-keys/passphrase.txt");
        Box::new(move || {
            let info = EncryptedPrivateKeyInfo::from_der(black_box(&der)).expect("parses");
            black_box(info.decrypt(passphrase).expect("decrypts"));
        })
    }));
    for (label, der) in [
        ("default", fixture!("pkcs12/files/default.p12")),
        ("3des-2des", fixture!("pkcs12/files/3des-2des.p12")),
    ] {
        ops.push(op(
            format!("pkcs12/decrypt_all/{label}"),
            0,
            1,
            "-",
            move || {
                Box::new(move || {
                    let pfx = Pfx::from_der(black_box(der), &Limits::default()).expect("parses");
                    black_box(
                        pfx.decrypt_all(b"oxi-ssl fixture passphrase")
                            .expect("decrypts"),
                    );
                })
            },
        ));
    }
}

/// PEM, which every command and library call that loads a key or a
/// certificate reads: a PKCS #8 RSA-4096 private key decoded and encoded,
/// and a bundle of 115 certificates decoded, about the size of a system
/// trust store (Debian's holds 112 in 167,431 bytes; this one is 225,492).
fn pem_ops(ops: &mut Vec<Op>) {
    let key = fixture!("keys/RSA-4096/priv.pem");
    ops.push(op(
        "pem/decode/RSA-4096-key",
        key.len(),
        1,
        "-",
        move || {
            Box::new(move || {
                black_box(
                    oxi_ssl::pem::decode_labeled(black_box(key), "PRIVATE KEY").expect("decodes"),
                );
            })
        },
    ));
    let bundle = fixture!("x509-path/hostile/deep-rsa/untrusted.pem");
    ops.push(op(
        "pem/decode_all/115-certificates",
        bundle.len(),
        1,
        "-",
        move || {
            Box::new(move || {
                let blocks = oxi_ssl::pem::decode_all(black_box(bundle)).expect("decodes");
                assert_eq!(blocks.len(), 115);
                black_box(blocks);
            })
        },
    ));
    let der = oxi_ssl::pem::decode_labeled(key, "PRIVATE KEY")
        .expect("decodes")
        .contents()
        .to_vec();
    ops.push(op(
        "pem/encode/RSA-4096-key",
        der.len(),
        1,
        "-",
        move || {
            let der = der.clone();
            Box::new(move || {
                black_box(oxi_ssl::pem::encode("PRIVATE KEY", black_box(&der)));
            })
        },
    ));
}

/// A public-key row: `setup` runs once, outside the measurement, and
/// returns the call.
fn pk(
    ops: &mut Vec<Op>,
    name: impl Into<String>,
    gate_calls: u64,
    openssl: impl Into<String>,
    build: impl Fn() -> Body + 'static,
) {
    ops.push(op(name, 0, gate_calls, openssl, build));
}

fn curves(ops: &mut Vec<Op>) {
    pk(ops, "pkey/X25519/keygen", 1, "speed X25519 => F8:0", || {
        let mut rng = Seeded::new(1);
        Box::new(move || {
            let key = x25519::PrivateKey::generate(&mut rng).expect("keygen");
            black_box(key.public_key());
        })
    });
    pk(
        ops,
        "pkey/X25519/derive",
        1,
        "speed ecdhx25519 => F5:0",
        || {
            let ours = x25519::PrivateKey::from_bytes(&[0x11; 32]);
            let peer = x25519::PrivateKey::from_bytes(&[0x22; 32]).public_key();
            Box::new(move || {
                black_box(ours.diffie_hellman(black_box(&peer)).expect("derive"));
            })
        },
    );
    pk(ops, "pkey/X448/keygen", 1, "speed X448 => F8:0", || {
        let mut rng = Seeded::new(1);
        Box::new(move || {
            let key = x448::PrivateKey::generate(&mut rng).expect("keygen");
            black_box(key.public_key());
        })
    });
    pk(ops, "pkey/X448/derive", 1, "speed ecdhx448 => F5:0", || {
        let ours = x448::PrivateKey::from_bytes(&[0x11; 56]);
        let peer = x448::PrivateKey::from_bytes(&[0x22; 56]).public_key();
        Box::new(move || {
            black_box(ours.diffie_hellman(black_box(&peer)).expect("derive"));
        })
    });
    pk(ops, "sig/Ed25519/keygen", 1, "-", || {
        let mut rng = Seeded::new(1);
        Box::new(move || {
            let key = ed25519::SigningKey::generate(&mut rng).expect("keygen");
            black_box(key.verifying_key());
        })
    });
    pk(ops, "sig/Ed25519/sign", 1, "speed ed25519 => F4:0", || {
        let key = ed25519::SigningKey::from_seed(&[0x42; 32]);
        Box::new(move || {
            black_box(key.sign(black_box(&MESSAGE)));
        })
    });
    pk(
        ops,
        "sig/Ed25519/verify",
        1,
        "speed ed25519 => F4:1",
        || {
            let key = ed25519::SigningKey::from_seed(&[0x42; 32]);
            let signature = key.sign(&MESSAGE);
            let public = key.verifying_key();
            Box::new(move || {
                public
                    .verify(black_box(&MESSAGE), black_box(&signature))
                    .expect("verify");
            })
        },
    );
    pk(ops, "sig/Ed448/keygen", 1, "-", || {
        let mut rng = Seeded::new(1);
        Box::new(move || {
            let key = ed448::SigningKey::generate(&mut rng).expect("keygen");
            black_box(key.verifying_key());
        })
    });
    pk(ops, "sig/Ed448/sign", 1, "speed ed448 => F4:0", || {
        let key = ed448::SigningKey::from_seed(&[0x42; 57]);
        Box::new(move || {
            black_box(key.sign(black_box(&MESSAGE)));
        })
    });
    pk(ops, "sig/Ed448/verify", 1, "speed ed448 => F4:1", || {
        let key = ed448::SigningKey::from_seed(&[0x42; 57]);
        let signature = key.sign(&MESSAGE);
        let public = key.verifying_key();
        Box::new(move || {
            public
                .verify(black_box(&MESSAGE), black_box(&signature))
                .expect("verify");
        })
    });
}

fn nist_curves(ops: &mut Vec<Op>) {
    for (curve, label, speed, digest) in [
        (ec::Curve::P256, "P-256", "p256", Algorithm::Sha256),
        (ec::Curve::P384, "P-384", "p384", Algorithm::Sha384),
        (ec::Curve::P521, "P-521", "p521", Algorithm::Sha512),
    ] {
        pk(
            ops,
            format!("pkey/ECDH-{label}/keygen"),
            1,
            "-",
            move || {
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(ec::PrivateKey::generate(curve, &mut rng).expect("keygen"));
                })
            },
        );
        pk(
            ops,
            format!("pkey/ECDH-{label}/derive"),
            1,
            format!("speed ecdh{speed} => F5:0"),
            move || {
                let mut rng = Seeded::new(1);
                let ours = ec::PrivateKey::generate(curve, &mut rng).expect("keygen");
                let peer = ec::PrivateKey::generate(curve, &mut rng).expect("keygen");
                let peer = *peer.public_key();
                Box::new(move || {
                    black_box(ours.diffie_hellman(black_box(&peer)).expect("derive"));
                })
            },
        );
        let digest_of = move || {
            let mut hasher = Hasher::new(digest);
            hasher.update(&MESSAGE);
            let mut out = vec![0u8; digest.output_len()];
            hasher.finalize_into(&mut out).expect("digest");
            out
        };
        pk(
            ops,
            format!("sig/ECDSA-{label}/sign"),
            1,
            format!("speed ecdsa{speed} => F4:0"),
            move || {
                let mut rng = Seeded::new(1);
                let key = ec::PrivateKey::generate(curve, &mut rng).expect("keygen");
                let digest = digest_of();
                Box::new(move || {
                    black_box(key.sign_digest(black_box(&digest), &mut rng).expect("sign"));
                })
            },
        );
        pk(
            ops,
            format!("sig/ECDSA-{label}/verify"),
            1,
            format!("speed ecdsa{speed} => F4:1"),
            move || {
                let mut rng = Seeded::new(1);
                let key = ec::PrivateKey::generate(curve, &mut rng).expect("keygen");
                let digest = digest_of();
                let signature = key.sign_digest(&digest, &mut rng).expect("sign");
                let public = *key.public_key();
                Box::new(move || {
                    public
                        .verify_digest(black_box(&digest), black_box(&signature))
                        .expect("verify");
                })
            },
        );
    }
}

fn rsa_key(bits: usize) -> rsa::RsaPrivateKey {
    let pem = match bits {
        2048 => fixture!("keys/RSA-2048/priv.pem"),
        3072 => fixture!("keys/RSA-3072/priv.pem"),
        _ => fixture!("keys/RSA-4096/priv.pem"),
    };
    match PrivateKey::from_pem(pem).expect("RSA key") {
        PrivateKey::Rsa(key) => key,
        _ => unreachable!("an RSA fixture"),
    }
}

/// The three-prime key of `bits` bits the 4.1.1 oracle wrote
/// (`scripts/key-fixtures.sh multiprime`).
fn rsa_three_prime_key(bits: usize) -> rsa::RsaPrivateKey {
    let pem = match bits {
        2048 => fixture!("keys/RSA-MULTIPRIME/priv-2048-3.pem"),
        _ => fixture!("keys/RSA-MULTIPRIME/priv-3072-3.pem"),
    };
    match PrivateKey::from_pem(pem).expect("RSA key") {
        PrivateKey::Rsa(key) => key,
        _ => unreachable!("an RSA fixture"),
    }
}

/// The private operations of three-prime keys (RFC 8017, section 3.2),
/// beside `openssl speed -primes 3`.
fn rsa_three_prime_ops(ops: &mut Vec<Op>) {
    for bits in [2048usize, 3072] {
        let speed = format!("speed -primes 3 rsa{bits}");
        let digest = Sha256::digest(&MESSAGE);
        pk(
            ops,
            format!("sig/RSA-{bits}-3P/sign"),
            1,
            format!("{speed} => F2:0"),
            move || {
                let key = rsa_three_prime_key(bits);
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(
                        key.sign_pkcs1v15(Algorithm::Sha256, black_box(&digest), &mut rng)
                            .expect("sign"),
                    );
                })
            },
        );
        pk(
            ops,
            format!("pkey/RSA-{bits}-3P/decrypt"),
            1,
            format!("{speed} => F2:3"),
            move || {
                let key = rsa_three_prime_key(bits);
                let mut rng = Seeded::new(1);
                let ciphertext = key
                    .public_key()
                    .encrypt_pkcs1v15(&MESSAGE[..32], &mut rng)
                    .expect("encrypt");
                Box::new(move || {
                    black_box(
                        key.decrypt_pkcs1v15(black_box(&ciphertext), &mut rng)
                            .expect("decrypt"),
                    );
                })
            },
        );
    }
}

fn rsa_ops(ops: &mut Vec<Op>) {
    rsa_three_prime_ops(ops);
    for bits in [2048usize, 3072, 4096] {
        let speed = format!("speed rsa{bits}");
        let digest = Sha256::digest(&MESSAGE);
        pk(
            ops,
            format!("pkey/RSA-{bits}/keygen"),
            if bits == 2048 { 4 } else { 0 },
            format!("{speed} => F9:0"),
            move || {
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(
                        rsa::RsaPrivateKey::generate(bits, &rsa::F4, &mut rng).expect("keygen"),
                    );
                })
            },
        );
        pk(
            ops,
            format!("sig/RSA-{bits}/sign"),
            1,
            format!("{speed} => F2:0"),
            move || {
                let key = rsa_key(bits);
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(
                        key.sign_pkcs1v15(Algorithm::Sha256, black_box(&digest), &mut rng)
                            .expect("sign"),
                    );
                })
            },
        );
        pk(ops, format!("sig/RSA-{bits}/sign-pss"), 1, "-", move || {
            let key = rsa_key(bits);
            let params = rsa::PssParams::new(Algorithm::Sha256);
            let mut rng = Seeded::new(1);
            Box::new(move || {
                black_box(
                    key.sign_pss(&params, black_box(&digest), &mut rng)
                        .expect("sign"),
                );
            })
        });
        pk(
            ops,
            format!("sig/RSA-{bits}/verify"),
            1,
            format!("{speed} => F2:1"),
            move || {
                let key = rsa_key(bits);
                let mut rng = Seeded::new(1);
                let signature = key
                    .sign_pkcs1v15(Algorithm::Sha256, &digest, &mut rng)
                    .expect("sign");
                let public = key.public_key().clone();
                Box::new(move || {
                    public
                        .verify_pkcs1v15(Algorithm::Sha256, black_box(&digest), &signature)
                        .expect("verify");
                })
            },
        );
        pk(
            ops,
            format!("pkey/RSA-{bits}/encrypt"),
            1,
            format!("{speed} => F2:2"),
            move || {
                let public = rsa_key(bits).public_key().clone();
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(
                        public
                            .encrypt_pkcs1v15(black_box(&MESSAGE[..32]), &mut rng)
                            .expect("encrypt"),
                    );
                })
            },
        );
        pk(
            ops,
            format!("pkey/RSA-{bits}/decrypt"),
            1,
            format!("{speed} => F2:3"),
            move || {
                let key = rsa_key(bits);
                let mut rng = Seeded::new(1);
                let ciphertext = key
                    .public_key()
                    .encrypt_pkcs1v15(&MESSAGE[..32], &mut rng)
                    .expect("encrypt");
                Box::new(move || {
                    black_box(
                        key.decrypt_pkcs1v15(black_box(&ciphertext), &mut rng)
                            .expect("decrypt"),
                    );
                })
            },
        );
        pk(
            ops,
            format!("pkey/RSA-{bits}/encrypt-oaep"),
            1,
            "-",
            move || {
                let public = rsa_key(bits).public_key().clone();
                let params = rsa::OaepParams::new(Algorithm::Sha256);
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(
                        public
                            .encrypt_oaep(&params, black_box(&MESSAGE[..32]), &mut rng)
                            .expect("encrypt"),
                    );
                })
            },
        );
        pk(
            ops,
            format!("pkey/RSA-{bits}/decrypt-oaep"),
            1,
            "-",
            move || {
                let key = rsa_key(bits);
                let params = rsa::OaepParams::new(Algorithm::Sha256);
                let mut rng = Seeded::new(1);
                let ciphertext = key
                    .public_key()
                    .encrypt_oaep(&params, &MESSAGE[..32], &mut rng)
                    .expect("encrypt");
                Box::new(move || {
                    black_box(
                        key.decrypt_oaep(&params, black_box(&ciphertext), &mut rng)
                            .expect("decrypt"),
                    );
                })
            },
        );
    }
}

fn dh_ops(ops: &mut Vec<Op>) {
    for (group, bits) in [
        (dh::Group::Ffdhe2048, 2048),
        (dh::Group::Ffdhe3072, 3072),
        (dh::Group::Ffdhe4096, 4096),
        (dh::Group::Ffdhe6144, 6144),
        (dh::Group::Ffdhe8192, 8192),
    ] {
        pk(
            ops,
            format!("pkey/DH-ffdhe{bits}/keygen"),
            1,
            "-",
            move || {
                let params = group.params();
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(dh::PrivateKey::generate(&params, &mut rng).expect("keygen"));
                })
            },
        );
        pk(
            ops,
            format!("pkey/DH-ffdhe{bits}/derive"),
            1,
            format!("speed ffdh{bits} => F7:0"),
            move || {
                let params = group.params();
                let mut rng = Seeded::new(1);
                let ours = dh::PrivateKey::generate(&params, &mut rng).expect("keygen");
                let peer = dh::PrivateKey::generate(&params, &mut rng).expect("keygen");
                let peer = peer.public_key().clone();
                Box::new(move || {
                    black_box(ours.diffie_hellman(black_box(&peer)).expect("derive"));
                })
            },
        );
    }
}

fn ml_kem_ops(ops: &mut Vec<Op>) {
    for &set in ml_kem::ParameterSet::ALL {
        let name = set.name();
        pk(
            ops,
            format!("kem/{name}/keygen"),
            1,
            format!("speed {name} => F8:0"),
            move || {
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(ml_kem::DecapsulationKey::generate(set, &mut rng).expect("keygen"));
                })
            },
        );
        pk(
            ops,
            format!("kem/{name}/encaps"),
            1,
            format!("speed {name} => F8:1"),
            move || {
                let key = ml_kem::DecapsulationKey::from_seed(set, &[0x42; 64]);
                let public = key.encapsulation_key().clone();
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(public.encapsulate(&mut rng).expect("encaps"));
                })
            },
        );
        pk(
            ops,
            format!("kem/{name}/decaps"),
            1,
            format!("speed {name} => F8:2"),
            move || {
                let key = ml_kem::DecapsulationKey::from_seed(set, &[0x42; 64]);
                let mut rng = Seeded::new(1);
                let (ciphertext, _) = key
                    .encapsulation_key()
                    .encapsulate(&mut rng)
                    .expect("encaps");
                Box::new(move || {
                    black_box(key.decapsulate(black_box(&ciphertext)).expect("decaps"));
                })
            },
        );
    }
    hybrid_kem(ops);
}

/// X25519MLKEM768 as TLS runs it: the client makes both key pairs, the
/// server encapsulates and makes an X25519 share, and the client
/// decapsulates and agrees.
fn hybrid_kem(ops: &mut Vec<Op>) {
    let set = ml_kem::ParameterSet::MlKem768;
    pk(
        ops,
        "kem/X25519MLKEM768/keygen",
        1,
        "speed X25519MLKEM768 => F8:0",
        move || {
            let mut rng = Seeded::new(1);
            Box::new(move || {
                black_box(ml_kem::DecapsulationKey::generate(set, &mut rng).expect("keygen"));
                black_box(
                    x25519::PrivateKey::generate(&mut rng)
                        .expect("keygen")
                        .public_key(),
                );
            })
        },
    );
    pk(
        ops,
        "kem/X25519MLKEM768/encaps",
        1,
        "speed X25519MLKEM768 => F8:1",
        move || {
            let key = ml_kem::DecapsulationKey::from_seed(set, &[0x42; 64]);
            let public = key.encapsulation_key().clone();
            let peer = x25519::PrivateKey::from_bytes(&[0x22; 32]).public_key();
            let mut rng = Seeded::new(1);
            Box::new(move || {
                black_box(public.encapsulate(&mut rng).expect("encaps"));
                let ours = x25519::PrivateKey::generate(&mut rng).expect("keygen");
                black_box(ours.public_key());
                black_box(ours.diffie_hellman(&peer).expect("derive"));
            })
        },
    );
    pk(
        ops,
        "kem/X25519MLKEM768/decaps",
        1,
        "speed X25519MLKEM768 => F8:2",
        move || {
            let key = ml_kem::DecapsulationKey::from_seed(set, &[0x42; 64]);
            let mut rng = Seeded::new(1);
            let (ciphertext, _) = key
                .encapsulation_key()
                .encapsulate(&mut rng)
                .expect("encaps");
            let ours = x25519::PrivateKey::from_bytes(&[0x11; 32]);
            let peer = x25519::PrivateKey::from_bytes(&[0x22; 32]).public_key();
            Box::new(move || {
                black_box(key.decapsulate(black_box(&ciphertext)).expect("decaps"));
                black_box(ours.diffie_hellman(&peer).expect("derive"));
            })
        },
    );
}

fn ml_dsa_ops(ops: &mut Vec<Op>) {
    for &set in ml_dsa::ParameterSet::ALL {
        let name = set.name();
        pk(
            ops,
            format!("sig/{name}/keygen"),
            1,
            format!("speed {name} => F9:0"),
            move || {
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(ml_dsa::SigningKey::generate(set, &mut rng).expect("keygen"));
                })
            },
        );
        // Hedged signing rejects a candidate a random number of times, so
        // the gate averages 16 signatures.
        pk(
            ops,
            format!("sig/{name}/sign"),
            16,
            format!("speed {name} => F9:1"),
            move || {
                let key = ml_dsa::SigningKey::from_seed(set, &[0x42; 32]);
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(key.sign(black_box(&MESSAGE), &[], &mut rng).expect("sign"));
                })
            },
        );
        pk(
            ops,
            format!("sig/{name}/verify"),
            1,
            format!("speed {name} => F9:2"),
            move || {
                let key = ml_dsa::SigningKey::from_seed(set, &[0x42; 32]);
                let mut rng = Seeded::new(1);
                let signature = key.sign(&MESSAGE, &[], &mut rng).expect("sign");
                let public = key.verifying_key();
                Box::new(move || {
                    public
                        .verify(black_box(&MESSAGE), &[], black_box(&signature))
                        .expect("verify");
                })
            },
        );
    }
}

fn slh_dsa_ops(ops: &mut Vec<Op>) {
    for set in slh_dsa::ParameterSet::ALL {
        let name = set.name();
        // The small (s) sets sign in tenths of a second, minutes under
        // callgrind; the gate counts the fast (f) sets, which run the same
        // code over smaller trees.
        let small = name.ends_with('s');
        let seed = move |byte: u8| vec![byte; set.n()];
        let key = move || {
            slh_dsa::SigningKey::from_seeds(set, &seed(1), &seed(2), &seed(3)).expect("seeds")
        };
        pk(
            ops,
            format!("sig/{name}/keygen"),
            u64::from(!small),
            format!("speed {name} => F9:0"),
            move || {
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(slh_dsa::SigningKey::generate(set, &mut rng).expect("keygen"));
                })
            },
        );
        pk(
            ops,
            format!("sig/{name}/sign"),
            u64::from(!small),
            format!("speed {name} => F9:1"),
            move || {
                let key = key();
                let mut rng = Seeded::new(1);
                Box::new(move || {
                    black_box(key.sign(black_box(&MESSAGE), &[], &mut rng).expect("sign"));
                })
            },
        );
        pk(
            ops,
            format!("sig/{name}/verify"),
            1,
            format!("speed {name} => F9:2"),
            move || {
                let key = key();
                let mut rng = Seeded::new(1);
                let signature = key.sign(&MESSAGE, &[], &mut rng).expect("sign");
                let public = key.verifying_key();
                Box::new(move || {
                    public
                        .verify(black_box(&MESSAGE), &[], black_box(&signature))
                        .expect("verify");
                })
            },
        );
    }
}
