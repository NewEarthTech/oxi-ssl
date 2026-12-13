//! The cases of the residue test, `tests/residue.rs`.
//!
//! Each case runs operations on secrets in a child process, the
//! `residue-child` binary, which then drops everything, says it is ready,
//! and blocks. The test, its parent, reads the child's writable memory
//! through `/proc/<pid>/mem` and looks for every secret the case names.
//! A case is two functions over the same random input: [`Case::run`],
//! which the child calls, and [`Case::secrets`], which the parent calls to
//! compute what the child must not leave behind.
//!
//! A value the parent cannot compute, such as a TLS traffic secret that
//! depends on both peers' randomness, the child reports: it prints the
//! value's hex, which holds none of its bytes. A reported value whose name
//! starts with `public ` is an input to the parent's computation, such as
//! a server random, and is never looked for.

use std::hint::black_box;
use std::sync::{Arc, Mutex};

use oxi_ssl::hash::sha256;
use oxi_ssl::hash::{
    Blake2b512, Blake2s256, Digest, Hmac, Md5, Ripemd160, Sha3_256, Sha256, Sha512, Shake256, Xof,
    XofReader,
};
use oxi_ssl::rand::{CtrDrbg, EntropySource, Rng, SystemRng};
use zeroize::{Zeroize, Zeroizing};

use crate::to_hex;

pub mod depth;

/// A value the parent looks for in the child's memory.
pub struct Secret {
    /// The name the report gives it.
    pub name: String,
    /// Its bytes as the operation's inputs and outputs hold them.
    pub bytes: Vec<u8>,
}

/// What a case leaves to the child after it returns.
#[derive(Default)]
pub struct Outcome {
    /// Buffers the child keeps alive until it exits: only the planted live
    /// residue uses this.
    pub kept: Vec<Vec<u8>>,
    /// Values only the child can learn, as (name, lowercase hex) pairs the
    /// child prints for the parent.
    pub reported: Vec<(String, String)>,
}

/// The values a child reported, decoded: (name, bytes).
pub type Reported = [(String, Vec<u8>)];

/// One run of operations on secrets.
pub struct Case {
    /// The name the child is started with and the report uses.
    pub name: &'static str,
    /// How many random bytes of input the parent sends.
    pub input_len: usize,
    /// Runs in the child on the input and drops every value it made.
    pub run: fn(&[u8], &mut Outcome),
    /// Runs in the parent on the same input and on what the child
    /// reported: every secret the operations handled.
    pub secrets: fn(&[u8], &Reported) -> Vec<Secret>,
}

const fn case(
    name: &'static str,
    input_len: usize,
    run: fn(&[u8], &mut Outcome),
    secrets: fn(&[u8], &Reported) -> Vec<Secret>,
) -> Case {
    Case {
        name,
        input_len,
        run,
        secrets,
    }
}

/// The case named `name`.
pub fn find(name: &str) -> Option<&'static Case> {
    CASES.iter().find(|case| case.name == name)
}

/// Runs `case` beneath a padding frame, so that what the child does after
/// it returns (printing, then blocking on stdin) writes over none of the
/// stack the operations left.
#[inline(never)]
pub fn run_beneath(case: &Case, input: &[u8], outcome: &mut Outcome) {
    let mut pad = [0u8; 32 * 1024];
    black_box(&mut pad);
    (case.run)(input, outcome);
    black_box(&mut pad);
}

fn secret(name: impl Into<String>, bytes: impl AsRef<[u8]>) -> Secret {
    Secret {
        name: name.into(),
        bytes: bytes.as_ref().to_vec(),
    }
}

fn array<const N: usize>(bytes: &[u8]) -> &[u8; N] {
    bytes.try_into().expect("the case's input is long enough")
}

/// The value the child reported under `name`.
fn reported<'a>(reported: &'a Reported, name: &str) -> &'a [u8] {
    reported
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, value)| value.as_slice())
        .unwrap_or_else(|| panic!("the child reported no {name}"))
}

/// An entropy source that has none: a DRBG instantiated from known input
/// with it is deterministic, so parent and child draw the same values.
pub struct NoEntropy;

impl EntropySource for NoEntropy {
    fn fill_entropy(&mut self, _: &mut [u8]) -> Result<(), oxi_ssl::rand::Error> {
        Err(oxi_ssl::rand::Error::EntropyUnavailable)
    }
}

/// The system's generator, keeping the hex of each value it draws for the
/// child to report: the parent cannot compute a draw, and a value drawn for
/// a secret (a content-encryption key, an ephemeral key, a countermeasure's
/// random key) must not be left behind.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<String>>>);

impl Rng for Recorder {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), oxi_ssl::rand::Error> {
        SystemRng.fill_bytes(dest)?;
        self.0.lock().expect("the draws").push(to_hex(dest));
        Ok(())
    }
}

impl Recorder {
    /// Reports each draw as `draw N`.
    fn report(&self, outcome: &mut Outcome) {
        let draws = core::mem::take(&mut *self.0.lock().expect("the draws"));
        for (index, hex) in draws.into_iter().enumerate() {
            outcome.reported.push((format!("draw {index}"), hex));
        }
    }
}

/// Every draw the child reported that does not appear in `public`, the
/// bytes it sent: a value drawn for a salt, an IV, or a random is public.
fn secret_draws(reported: &Reported, public: &[u8]) -> Vec<Secret> {
    reported
        .iter()
        .filter(|(name, value)| {
            name.starts_with("draw ")
                && !value.is_empty()
                && !public.windows(value.len()).any(|w| w == value)
        })
        .map(|(name, value)| secret(name.clone(), value))
        .collect()
}

/// GHASH's key H under the AES key `key`: the cipher of the zero block.
fn ghash_key(key: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 16];
    oxi_ssl::symm::Aes::new(key)
        .expect("an AES key")
        .encrypt_block(&mut h);
    h.to_vec()
}

/// A CTR_DRBG instantiated from the first 48 bytes of `seed`.
fn drbg(seed: &[u8]) -> CtrDrbg<NoEntropy> {
    CtrDrbg::instantiate(NoEntropy, &seed[..32], &seed[32..48], b"").expect("instantiates")
}

/// The digest of `parts`, concatenated, under `D`.
fn digest<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let mut hash = D::default();
    for part in parts {
        hash.update(part);
    }
    let mut out = D::ZEROED_OUTPUT;
    hash.finalize_into(&mut out);
    out.as_ref().to_vec()
}

/// `len` bytes of SHAKE256 over `parts`, concatenated.
fn shake256(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut xof = Shake256::default();
    for part in parts {
        xof.update(part);
    }
    let mut out = vec![0u8; len];
    xof.reader().read(&mut out);
    out
}

/// HMAC under `D` of `parts`, concatenated, keyed with `key`.
fn hmac<D: Digest>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = Hmac::<D>::default();
    mac.set_key(key);
    for part in parts {
        mac.update(part);
    }
    let mut out = D::ZEROED_OUTPUT;
    mac.finalize_into(&mut out);
    out.as_ref().to_vec()
}

/// What keying HMAC with `key` makes from it under a hash with blocks of
/// `block_len` bytes: the key XOR ipad and XOR opad blocks, and, for
/// SHA-256, the chaining values after each.
fn hmac_key_secrets(name: &str, key: &[u8], block_len: usize) -> Vec<Secret> {
    let mut block = if key.len() > block_len {
        if block_len == 64 {
            digest::<Sha256>(&[key])
        } else {
            digest::<Sha512>(&[key])
        }
    } else {
        key.to_vec()
    };
    block.resize(block_len, 0);
    let mut secrets = Vec::new();
    for (pad, label) in [(0x36u8, "ipad"), (0x5c, "opad")] {
        let padded: Vec<u8> = block.iter().map(|byte| byte ^ pad).collect();
        if block_len == 64 {
            let mut state = sha256::IV.map(|word| [word]);
            let mut words: [[u32; 1]; 16] =
                core::array::from_fn(|t| [u32::from_be_bytes(*array(&padded[4 * t..4 * t + 4]))]);
            sha256::compress(&mut state, &mut words);
            let chaining: Vec<u8> = state.iter().flat_map(|[word]| word.to_be_bytes()).collect();
            // The chaining value finishes to the block's own SHA-256.
            let mut last = state;
            let mut padding = [[0u32]; 16];
            padding[0] = [0x8000_0000];
            padding[15] = [512];
            sha256::compress(&mut last, &mut padding);
            let finished: Vec<u8> = last.iter().flat_map(|[word]| word.to_be_bytes()).collect();
            assert_eq!(finished, digest::<Sha256>(&[&padded]), "the chaining value");
            secrets.push(secret(format!("{name} {label} chaining value"), chaining));
        }
        secrets.push(secret(format!("{name} XOR {label}"), padded));
    }
    secrets
}

/// Arithmetic on little-endian integers, slow and plain, for the forms a
/// library holds a secret in that the parent must compute: residues
/// modulo a curve's prime or order, Montgomery forms, and limbs.
mod int {
    fn from_le(bytes: &[u8], limbs: usize) -> Vec<u64> {
        let mut out = vec![0u64; limbs];
        for (index, byte) in bytes.iter().enumerate() {
            out[index / 8] |= u64::from(*byte) << (8 * (index % 8));
        }
        out
    }

    fn to_le(limbs: &[u64], len: usize) -> Vec<u8> {
        limbs
            .iter()
            .flat_map(|limb| limb.to_le_bytes())
            .take(len)
            .collect()
    }

    fn not_less(a: &[u64], b: &[u64]) -> bool {
        for (x, y) in a.iter().zip(b).rev() {
            if x != y {
                return x > y;
            }
        }
        true
    }

    fn subtract(a: &mut [u64], b: &[u64]) {
        let mut borrow = false;
        for (x, y) in a.iter_mut().zip(b) {
            let (difference, first) = x.overflowing_sub(*y);
            let (difference, second) = difference.overflowing_sub(u64::from(borrow));
            *x = difference;
            borrow = first || second;
        }
    }

    fn add(a: &mut [u64], b: &[u64]) {
        let mut carry = false;
        for (x, y) in a.iter_mut().zip(b) {
            let (sum, first) = x.overflowing_add(*y);
            let (sum, second) = sum.overflowing_add(u64::from(carry));
            *x = sum;
            carry = first || second;
        }
    }

    fn double(a: &mut [u64], bit: bool) {
        let mut carry = u64::from(bit);
        for limb in a.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
    }

    fn bits(value: &[u8]) -> impl Iterator<Item = bool> + '_ {
        value
            .iter()
            .rev()
            .flat_map(|byte| (0..8).rev().map(move |bit| (byte >> bit) & 1 == 1))
    }

    /// `value` modulo `modulus`, at the modulus's length.
    pub fn reduce(value: &[u8], modulus: &[u8]) -> Vec<u8> {
        let limbs = modulus.len().div_ceil(8) + 1;
        let m = from_le(modulus, limbs);
        let mut r = vec![0u64; limbs];
        for bit in bits(value) {
            double(&mut r, bit);
            if not_less(&r, &m) {
                subtract(&mut r, &m);
            }
        }
        to_le(&r, modulus.len())
    }

    /// `a` times `b` modulo `modulus`.
    pub fn mul(a: &[u8], b: &[u8], modulus: &[u8]) -> Vec<u8> {
        let limbs = modulus.len().div_ceil(8) + 1;
        let m = from_le(modulus, limbs);
        let b = from_le(&reduce(b, modulus), limbs);
        let mut r = vec![0u64; limbs];
        for bit in bits(a) {
            double(&mut r, false);
            if not_less(&r, &m) {
                subtract(&mut r, &m);
            }
            if bit {
                add(&mut r, &b);
                if not_less(&r, &m) {
                    subtract(&mut r, &m);
                }
            }
        }
        to_le(&r, modulus.len())
    }

    /// `a` plus `b` modulo `modulus`.
    pub fn sum(a: &[u8], b: &[u8], modulus: &[u8]) -> Vec<u8> {
        let limbs = modulus.len().div_ceil(8) + 1;
        let m = from_le(modulus, limbs);
        let mut r = from_le(&reduce(a, modulus), limbs);
        add(&mut r, &from_le(&reduce(b, modulus), limbs));
        if not_less(&r, &m) {
            subtract(&mut r, &m);
        }
        to_le(&r, modulus.len())
    }

    /// The inverse of `a` modulo the prime `modulus`, by Fermat.
    pub fn invert(a: &[u8], modulus: &[u8]) -> Vec<u8> {
        let mut exponent = modulus.to_vec();
        let mut borrow = 2u16;
        for byte in &mut exponent {
            let value = u16::from(*byte);
            *byte = value.wrapping_sub(borrow) as u8;
            borrow = u16::from(value < borrow);
        }
        let mut r = reduce(&[1], modulus);
        for bit in bits(&exponent) {
            r = mul(&r, &r, modulus);
            if bit {
                r = mul(&r, a, modulus);
            }
        }
        r
    }

    /// `a` in Montgomery form for R = 2^(8 `r_len`): a R modulo `modulus`.
    pub fn montgomery(a: &[u8], modulus: &[u8], r_len: usize) -> Vec<u8> {
        let mut shifted = vec![0u8; r_len];
        shifted.extend_from_slice(a);
        reduce(&shifted, modulus)
    }

    /// `value` cut into `count` limbs of `bits` bits, each a little-endian
    /// 64-bit word.
    pub fn limbs(value: &[u8], bits: usize, count: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for index in 0..count {
            let mut limb = 0u64;
            for bit in 0..bits {
                let at = index * bits + bit;
                if at < 8 * value.len() && (value[at / 8] >> (at % 8)) & 1 == 1 {
                    limb |= 1 << bit;
                }
            }
            out.extend_from_slice(&limb.to_le_bytes());
        }
        out
    }

    /// Big-endian hex as little-endian bytes.
    pub fn le(hex: &str) -> Vec<u8> {
        let mut bytes = crate::hex(hex).expect("hex");
        bytes.reverse();
        bytes
    }

    /// Big-endian bytes as little-endian.
    pub fn reversed(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().rev().copied().collect()
    }
}

/// Every case: the planted residues first, then each family.
pub static CASES: &[Case] = &[
    case("planted live heap", 64, planted::live, planted::input),
    case("planted freed heap", 64, planted::freed, planted::input),
    case(
        "planted freed small heap",
        16,
        planted::freed,
        planted::input,
    ),
    case("planted dead stack", 64, planted::stack, planted::input),
    case("planted wiped", 64, planted::wiped, planted::input),
    case(
        "ML-KEM-512 key generation",
        96,
        ml_kem::generate::<0>,
        ml_kem::key_secrets::<0>,
    ),
    case(
        "ML-KEM-768 key generation",
        96,
        ml_kem::generate::<1>,
        ml_kem::key_secrets::<1>,
    ),
    case(
        "ML-KEM-1024 key generation",
        96,
        ml_kem::generate::<2>,
        ml_kem::key_secrets::<2>,
    ),
    case(
        "ML-KEM-512 expanded key load",
        96,
        ml_kem::load::<0>,
        ml_kem::key_secrets::<0>,
    ),
    case(
        "ML-KEM-768 expanded key load",
        96,
        ml_kem::load::<1>,
        ml_kem::key_secrets::<1>,
    ),
    case(
        "ML-KEM-1024 expanded key load",
        96,
        ml_kem::load::<2>,
        ml_kem::key_secrets::<2>,
    ),
    case(
        "ML-KEM-512 encapsulation and decapsulation",
        96,
        ml_kem::exchange::<0>,
        ml_kem::exchange_secrets::<0>,
    ),
    case(
        "ML-KEM-768 encapsulation and decapsulation",
        96,
        ml_kem::exchange::<1>,
        ml_kem::exchange_secrets::<1>,
    ),
    case(
        "ML-KEM-1024 encapsulation and decapsulation",
        96,
        ml_kem::exchange::<2>,
        ml_kem::exchange_secrets::<2>,
    ),
    case(
        "ML-DSA-44 key generation",
        128,
        ml_dsa::generate::<0>,
        ml_dsa::key_secrets::<0>,
    ),
    case(
        "ML-DSA-65 key generation",
        128,
        ml_dsa::generate::<1>,
        ml_dsa::key_secrets::<1>,
    ),
    case(
        "ML-DSA-87 key generation",
        128,
        ml_dsa::generate::<2>,
        ml_dsa::key_secrets::<2>,
    ),
    case(
        "ML-DSA-44 signing",
        128,
        ml_dsa::sign::<0>,
        ml_dsa::sign_secrets::<0>,
    ),
    case(
        "ML-DSA-65 signing",
        128,
        ml_dsa::sign::<1>,
        ml_dsa::sign_secrets::<1>,
    ),
    case(
        "ML-DSA-87 signing",
        128,
        ml_dsa::sign::<2>,
        ml_dsa::sign_secrets::<2>,
    ),
    case(
        "SLH-DSA-SHA2-128s key generation and signing",
        160,
        slh_dsa::sign::<0>,
        slh_dsa::secrets::<0>,
    ),
    case(
        "SLH-DSA-SHA2-128f key generation and signing",
        160,
        slh_dsa::sign::<1>,
        slh_dsa::secrets::<1>,
    ),
    case(
        "SLH-DSA-SHA2-192s key generation and signing",
        160,
        slh_dsa::sign::<2>,
        slh_dsa::secrets::<2>,
    ),
    case(
        "SLH-DSA-SHA2-192f key generation and signing",
        160,
        slh_dsa::sign::<3>,
        slh_dsa::secrets::<3>,
    ),
    case(
        "SLH-DSA-SHA2-256s key generation and signing",
        160,
        slh_dsa::sign::<4>,
        slh_dsa::secrets::<4>,
    ),
    case(
        "SLH-DSA-SHA2-256f key generation and signing",
        160,
        slh_dsa::sign::<5>,
        slh_dsa::secrets::<5>,
    ),
    case(
        "SLH-DSA-SHAKE-128s key generation and signing",
        160,
        slh_dsa::sign::<6>,
        slh_dsa::secrets::<6>,
    ),
    case(
        "SLH-DSA-SHAKE-128f key generation and signing",
        160,
        slh_dsa::sign::<7>,
        slh_dsa::secrets::<7>,
    ),
    case(
        "SLH-DSA-SHAKE-192s key generation and signing",
        160,
        slh_dsa::sign::<8>,
        slh_dsa::secrets::<8>,
    ),
    case(
        "SLH-DSA-SHAKE-192f key generation and signing",
        160,
        slh_dsa::sign::<9>,
        slh_dsa::secrets::<9>,
    ),
    case(
        "SLH-DSA-SHAKE-256s key generation and signing",
        160,
        slh_dsa::sign::<10>,
        slh_dsa::secrets::<10>,
    ),
    case(
        "SLH-DSA-SHAKE-256f key generation and signing",
        160,
        slh_dsa::sign::<11>,
        slh_dsa::secrets::<11>,
    ),
    case(
        "X25519 key generation and agreement",
        64,
        curves::x25519,
        curves::x25519_secrets,
    ),
    case(
        "X448 key generation and agreement",
        112,
        curves::x448,
        curves::x448_secrets,
    ),
    case(
        "Ed25519 key generation and signing",
        96,
        curves::ed25519,
        curves::ed25519_secrets,
    ),
    case(
        "Ed448 key generation and signing",
        121,
        curves::ed448,
        curves::ed448_secrets,
    ),
    case("P-256 ECDH", 132, nist::ecdh::<0>, nist::ecdh_secrets::<0>),
    case("P-384 ECDH", 132, nist::ecdh::<1>, nist::ecdh_secrets::<1>),
    case("P-521 ECDH", 132, nist::ecdh::<2>, nist::ecdh_secrets::<2>),
    case(
        "P-256 ECDSA with a given nonce",
        196,
        nist::ecdsa::<0>,
        nist::ecdsa_secrets::<0>,
    ),
    case(
        "P-384 ECDSA with a given nonce",
        196,
        nist::ecdsa::<1>,
        nist::ecdsa_secrets::<1>,
    ),
    case(
        "P-521 ECDSA with a given nonce",
        196,
        nist::ecdsa::<2>,
        nist::ecdsa_secrets::<2>,
    ),
    case(
        "P-256 ECDSA with the RFC 6979 nonce",
        196,
        nist::deterministic,
        nist::deterministic_secrets,
    ),
    case(
        "RSA-2048 key generation",
        160,
        rsa::generate,
        rsa::key_secrets,
    ),
    case(
        "RSA-2048 PKCS #1 v1.5 signature",
        160,
        rsa::sign_pkcs1v15,
        rsa::key_secrets,
    ),
    case(
        "RSA-2048 PSS signature",
        160,
        rsa::sign_pss,
        rsa::key_secrets,
    ),
    case(
        "RSA-2048 OAEP decryption",
        160,
        rsa::decrypt_oaep,
        rsa::oaep_secrets,
    ),
    case(
        "RSA-2048 PKCS #1 v1.5 decryption",
        160,
        rsa::decrypt_pkcs1v15,
        rsa::pkcs1v15_secrets,
    ),
    case(
        "RSA-2048 PKCS #1 v1.5 implicit rejection",
        160,
        rsa::reject_pkcs1v15,
        rsa::rejection_secrets,
    ),
    case(
        "FFDH ffdhe2048 key generation and agreement",
        48,
        ffdh::agree::<0>,
        ffdh::secrets::<0>,
    ),
    case(
        "FFDH ffdhe4096 key generation and agreement",
        48,
        ffdh::agree::<1>,
        ffdh::secrets::<1>,
    ),
    case(
        "AEAD AES-128-GCM seal and open",
        160,
        aead::gcm::<16>,
        aead::gcm_secrets::<16>,
    ),
    case(
        "AEAD AES-256-GCM seal and open",
        160,
        aead::gcm::<32>,
        aead::gcm_secrets::<32>,
    ),
    case(
        "AEAD ChaCha20-Poly1305 seal and open",
        160,
        aead::chacha,
        aead::chacha_secrets,
    ),
    case(
        "KDF HMAC-SHA-256",
        96,
        kdf::hmac_sha256,
        kdf::hmac_sha256_secrets,
    ),
    case(
        "KDF HMAC-SHA-512",
        160,
        kdf::hmac_sha512,
        kdf::hmac_sha512_secrets,
    ),
    case("KDF HKDF-SHA-256", 64, kdf::hkdf, kdf::hkdf_secrets),
    case(
        "KDF PBKDF2-HMAC-SHA-256",
        32,
        kdf::pbkdf2,
        kdf::pbkdf2_secrets,
    ),
    case("KDF scrypt", 32, kdf::scrypt, kdf::scrypt_secrets),
    case(
        "TLS 1.3 with TLS_AES_128_GCM_SHA256",
        160,
        tls::tls13::<0>,
        tls::tls13_secrets::<0>,
    ),
    case(
        "TLS 1.3 with TLS_AES_256_GCM_SHA384",
        160,
        tls::tls13::<1>,
        tls::tls13_secrets::<1>,
    ),
    case(
        "TLS 1.3 with TLS_CHACHA20_POLY1305_SHA256",
        160,
        tls::tls13::<2>,
        tls::tls13_secrets::<2>,
    ),
    case(
        "TLS 1.2 with ECDHE-ECDSA-AES128-GCM-SHA256",
        160,
        tls::tls12,
        tls::tls12_secrets,
    ),
    case(
        "TLS 1.2 with ECDHE-ECDSA-AES256-GCM-SHA384",
        232,
        tls_modes::run::<0>,
        tls_modes::secrets::<0>,
    ),
    case(
        "TLS 1.2 with ECDHE-ECDSA-CHACHA20-POLY1305",
        232,
        tls_modes::run::<1>,
        tls_modes::secrets::<1>,
    ),
    case(
        "TLS 1.2 with ECDHE-ECDSA-AES256-SHA384, MAC then encrypt",
        232,
        tls_modes::run::<2>,
        tls_modes::secrets::<2>,
    ),
    case(
        "TLS 1.2 with ECDHE-ECDSA-AES128-SHA256, MAC then encrypt",
        232,
        tls_modes::run::<3>,
        tls_modes::secrets::<3>,
    ),
    case(
        "TLS 1.2 with ECDHE-ECDSA-AES128-SHA, encrypt then MAC",
        232,
        tls_modes::run::<4>,
        tls_modes::secrets::<4>,
    ),
    case(
        "TLS 1.2 with AES128-GCM-SHA256",
        232,
        tls_modes::run::<5>,
        tls_modes::secrets::<5>,
    ),
    case(
        "TLS 1.2 with AES256-SHA",
        232,
        tls_modes::run::<6>,
        tls_modes::secrets::<6>,
    ),
    case(
        "TLS 1.2 with PSK-AES128-CCM8",
        232,
        tls_modes::run::<7>,
        tls_modes::secrets::<7>,
    ),
    case(
        "TLS 1.2 with ECDHE-PSK-CHACHA20-POLY1305",
        232,
        tls_modes::run::<8>,
        tls_modes::secrets::<8>,
    ),
    case(
        "TLS 1.2 with RSA-PSK-AES256-CBC-SHA384",
        232,
        tls_modes::run::<9>,
        tls_modes::secrets::<9>,
    ),
    case(
        "TLS 1.2 with DHE-RSA-AES128-GCM-SHA256",
        232,
        tls_modes::run::<10>,
        tls_modes::secrets::<10>,
    ),
    case(
        "TLS 1.2 with DHE-PSK-AES256-CBC-SHA384",
        232,
        tls_modes::run::<11>,
        tls_modes::secrets::<11>,
    ),
    case(
        "TLS 1.2 resumed by ticket, ECDHE-ECDSA-AES256-GCM-SHA384",
        232,
        tls_modes::run::<12>,
        tls_modes::secrets::<12>,
    ),
    case(
        "TLS 1.2 resumed by session ID, AES128-SHA256",
        232,
        tls_modes::run::<13>,
        tls_modes::secrets::<13>,
    ),
    case(
        "TLS 1.2 resumed by ticket, DHE-RSA-AES256-SHA",
        232,
        tls_modes::run::<14>,
        tls_modes::secrets::<14>,
    ),
    case(
        "TLS 1.3 with TLS_AES_128_CCM_SHA256",
        232,
        tls_modes::run::<15>,
        tls_modes::secrets::<15>,
    ),
    case(
        "TLS 1.3 with TLS_AES_128_CCM_8_SHA256",
        232,
        tls_modes::run::<16>,
        tls_modes::secrets::<16>,
    ),
    case(
        "TLS 1.3 resumed with 0-RTT data, TLS_AES_128_GCM_SHA256",
        232,
        tls_modes::run::<17>,
        tls_modes::secrets::<17>,
    ),
    case(
        "PKCS #8 encryption and decryption",
        80,
        pkcs::pkcs8,
        pkcs::pkcs8_secrets,
    ),
    case(
        "PKCS #12 export and decryption",
        80,
        pkcs::pkcs12,
        pkcs::pkcs12_secrets,
    ),
    case(
        "PKCS #12 legacy export and reading, a password outside ASCII",
        56,
        pkcs12::run::<true>,
        pkcs12::secrets::<true>,
    ),
    case(
        "PKCS #12 PBES2 export and reading, a password outside ASCII",
        56,
        pkcs12::run::<false>,
        pkcs12::secrets::<false>,
    ),
    case(
        "Cipher AES-256 in CFB1, CFB8, CFB128, OFB, and CTR",
        160,
        modes::run::<0>,
        modes::secrets::<0>,
    ),
    case(
        "Cipher AES-256 in CBC-CTS",
        160,
        modes::run::<1>,
        modes::secrets::<1>,
    ),
    case(
        "Cipher AES-256 key wrap, with and without padding",
        160,
        modes::run::<2>,
        modes::secrets::<2>,
    ),
    case(
        "Cipher AES-256 CMAC",
        160,
        modes::run::<3>,
        modes::secrets::<3>,
    ),
    case(
        "Cipher AES-256-SIV",
        160,
        modes::run::<4>,
        modes::secrets::<4>,
    ),
    case(
        "Cipher AES-256 in CCM",
        160,
        modes::run::<5>,
        modes::secrets::<5>,
    ),
    case(
        "Cipher AES-256 in OCB",
        160,
        modes::run::<6>,
        modes::secrets::<6>,
    ),
    case(
        "Cipher AES-256 in XTS",
        160,
        modes::run::<7>,
        modes::secrets::<7>,
    ),
    case(
        "Cipher AES-256-GCM-SIV",
        160,
        modes::run::<8>,
        modes::secrets::<8>,
    ),
    case(
        "Cipher Camellia-256, ARIA-256, and Triple DES in CBC",
        160,
        modes::run::<9>,
        modes::secrets::<9>,
    ),
    case(
        "MAC BLAKE2b, keyed and unkeyed",
        264,
        macs::blake2b,
        macs::blake2b_secrets,
    ),
    case(
        "MAC BLAKE2s, keyed and unkeyed",
        132,
        macs::blake2s,
        macs::blake2s_secrets,
    ),
    case("MAC KMAC128", 132, macs::kmac::<0>, macs::kmac_secrets::<0>),
    case("MAC KMAC256", 132, macs::kmac::<1>, macs::kmac_secrets::<1>),
    case("MAC SipHash", 77, macs::siphash, macs::siphash_secrets),
    case("Argon2d", 64, argon2::derive::<0>, argon2::secrets::<0>),
    case("Argon2i", 64, argon2::derive::<1>, argon2::secrets::<1>),
    case("Argon2id", 64, argon2::derive::<2>, argon2::secrets::<2>),
    case(
        "KDF over MD5",
        32,
        digests::derive::<Md5>,
        digests::secrets::<Md5>,
    ),
    case(
        "KDF over RIPEMD-160",
        32,
        digests::derive::<Ripemd160>,
        digests::secrets::<Ripemd160>,
    ),
    case(
        "KDF over BLAKE2b-512",
        32,
        digests::derive::<Blake2b512>,
        digests::secrets::<Blake2b512>,
    ),
    case(
        "KDF over BLAKE2s-256",
        32,
        digests::derive::<Blake2s256>,
        digests::secrets::<Blake2s256>,
    ),
    case(
        "KDF over SHA3-256",
        32,
        digests::derive::<Sha3_256>,
        digests::secrets::<Sha3_256>,
    ),
    case(
        "CMS AES-256-CBC to KTRI",
        148,
        cms::run::<0, 0>,
        cms::secrets::<0, 0>,
    ),
    case(
        "CMS AES-128-GCM to KTRI",
        148,
        cms::run::<0, 1>,
        cms::secrets::<0, 1>,
    ),
    case(
        "CMS DES-EDE3-CBC to KTRI",
        148,
        cms::run::<0, 2>,
        cms::secrets::<0, 2>,
    ),
    case(
        "CMS ChaCha20-Poly1305 to KTRI",
        148,
        cms::run::<0, 3>,
        cms::secrets::<0, 3>,
    ),
    case(
        "CMS AES-256-CBC to KTRI with OAEP",
        148,
        cms::run::<1, 0>,
        cms::secrets::<1, 0>,
    ),
    case(
        "CMS AES-128-GCM to KTRI with OAEP",
        148,
        cms::run::<1, 1>,
        cms::secrets::<1, 1>,
    ),
    case(
        "CMS DES-EDE3-CBC to KTRI with OAEP",
        148,
        cms::run::<1, 2>,
        cms::secrets::<1, 2>,
    ),
    case(
        "CMS ChaCha20-Poly1305 to KTRI with OAEP",
        148,
        cms::run::<1, 3>,
        cms::secrets::<1, 3>,
    ),
    case(
        "CMS AES-256-CBC to KARI on P-256",
        148,
        cms::run::<2, 0>,
        cms::secrets::<2, 0>,
    ),
    case(
        "CMS AES-128-GCM to KARI on P-256",
        148,
        cms::run::<2, 1>,
        cms::secrets::<2, 1>,
    ),
    case(
        "CMS DES-EDE3-CBC to KARI on P-256",
        148,
        cms::run::<2, 2>,
        cms::secrets::<2, 2>,
    ),
    case(
        "CMS ChaCha20-Poly1305 to KARI on P-256",
        148,
        cms::run::<2, 3>,
        cms::secrets::<2, 3>,
    ),
    case(
        "CMS AES-256-CBC to KARI on X25519",
        148,
        cms::run::<3, 0>,
        cms::secrets::<3, 0>,
    ),
    case(
        "CMS AES-128-GCM to KARI on X25519",
        148,
        cms::run::<3, 1>,
        cms::secrets::<3, 1>,
    ),
    case(
        "CMS DES-EDE3-CBC to KARI on X25519",
        148,
        cms::run::<3, 2>,
        cms::secrets::<3, 2>,
    ),
    case(
        "CMS ChaCha20-Poly1305 to KARI on X25519",
        148,
        cms::run::<3, 3>,
        cms::secrets::<3, 3>,
    ),
    case(
        "CMS AES-256-CBC to KEKRI",
        148,
        cms::run::<4, 0>,
        cms::secrets::<4, 0>,
    ),
    case(
        "CMS AES-128-GCM to KEKRI",
        148,
        cms::run::<4, 1>,
        cms::secrets::<4, 1>,
    ),
    case(
        "CMS DES-EDE3-CBC to KEKRI",
        148,
        cms::run::<4, 2>,
        cms::secrets::<4, 2>,
    ),
    case(
        "CMS ChaCha20-Poly1305 to KEKRI",
        148,
        cms::run::<4, 3>,
        cms::secrets::<4, 3>,
    ),
    case(
        "CMS AES-256-CBC to PWRI",
        148,
        cms::run::<5, 0>,
        cms::secrets::<5, 0>,
    ),
    case(
        "CMS AES-128-GCM to PWRI",
        148,
        cms::run::<5, 1>,
        cms::secrets::<5, 1>,
    ),
    case(
        "CMS DES-EDE3-CBC to PWRI",
        148,
        cms::run::<5, 2>,
        cms::secrets::<5, 2>,
    ),
    case(
        "CMS ChaCha20-Poly1305 to PWRI",
        148,
        cms::run::<5, 3>,
        cms::secrets::<5, 3>,
    ),
    case(
        "CMS AES-256-CBC to KEMRI with ML-KEM-768",
        148,
        cms::run::<6, 0>,
        cms::secrets::<6, 0>,
    ),
    case(
        "CMS AES-128-GCM to KEMRI with ML-KEM-768",
        148,
        cms::run::<6, 1>,
        cms::secrets::<6, 1>,
    ),
    case(
        "CMS DES-EDE3-CBC to KEMRI with ML-KEM-768",
        148,
        cms::run::<6, 2>,
        cms::secrets::<6, 2>,
    ),
    case(
        "CMS ChaCha20-Poly1305 to KEMRI with ML-KEM-768",
        148,
        cms::run::<6, 3>,
        cms::secrets::<6, 3>,
    ),
];

/// Residue planted on purpose, which the harness must find, and the same
/// copies wiped, which it must not.
mod planted {
    use super::{Outcome, Reported, Secret, Zeroize, Zeroizing, black_box, secret};

    pub fn input(input: &[u8], _: &Reported) -> Vec<Secret> {
        vec![secret("input", input)]
    }

    /// A copy the child keeps alive.
    pub fn live(input: &[u8], outcome: &mut Outcome) {
        outcome.kept.push(input.to_vec());
    }

    /// A copy in a plain `Vec`, freed unwiped.
    pub fn freed(input: &[u8], _: &mut Outcome) {
        let copy = input.to_vec();
        black_box(&copy);
    }

    /// A copy in a stack frame that returns unwiped.
    pub fn stack(input: &[u8], _: &mut Outcome) {
        copy_to_frame(input, false);
    }

    /// Both copies, each wiped before it goes.
    pub fn wiped(input: &[u8], _: &mut Outcome) {
        let copy = Zeroizing::new(input.to_vec());
        black_box(&copy);
        drop(copy);
        copy_to_frame(input, true);
    }

    #[inline(never)]
    fn copy_to_frame(input: &[u8], wipe: bool) {
        let mut frame = [0u8; 64];
        frame.copy_from_slice(&input[..64]);
        black_box(&mut frame);
        if wipe {
            frame.zeroize();
        }
    }
}

/// ML-KEM (FIPS 203). The input is d, z, and the encapsulation's m.
mod ml_kem {
    use oxi_ssl::hash::{Sha3_256, Sha3_512};
    use oxi_ssl::pkey::ml_kem::{DecapsulationKey, ParameterSet};

    use super::{Outcome, Reported, Secret, array, black_box, digest, secret, shake256};

    const SETS: [ParameterSet; 3] = [
        ParameterSet::MlKem512,
        ParameterSet::MlKem768,
        ParameterSet::MlKem1024,
    ];

    fn key<const SET: usize>(input: &[u8]) -> DecapsulationKey {
        DecapsulationKey::from_seed(SETS[SET], array(&input[..64]))
    }

    pub fn generate<const SET: usize>(input: &[u8], _: &mut Outcome) {
        black_box(&key::<SET>(input));
    }

    pub fn load<const SET: usize>(input: &[u8], _: &mut Outcome) {
        let expanded = key::<SET>(input).to_expanded();
        let loaded = DecapsulationKey::from_expanded(SETS[SET], &expanded).expect("loads");
        black_box(&loaded);
    }

    pub fn exchange<const SET: usize>(input: &[u8], _: &mut Outcome) {
        let key = key::<SET>(input);
        let (mut ciphertext, sent) = key
            .encapsulation_key()
            .encapsulate_internal(array(&input[64..]));
        let received = key.decapsulate(&ciphertext).expect("decapsulates");
        assert!(received == sent, "the shared secrets differ");
        ciphertext[0] ^= 1;
        black_box(&key.decapsulate(&ciphertext).expect("decapsulates"));
    }

    /// d, z, σ, and ŝ as encoded and as coefficients.
    pub fn key_secrets<const SET: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let rank = SETS[SET].encapsulation_key_len() / 384;
        let expanded = key::<SET>(input).to_expanded();
        let s_hat = &expanded[..384 * rank];
        let rank_byte = [u8::try_from(rank).expect("rank")];
        let rho_sigma = digest::<Sha3_512>(&[&input[..32], &rank_byte]);
        let coefficients: Vec<u8> = s_hat
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|&[b0, b1, b2]| {
                let low = u16::from(b0) | (u16::from(b1 & 0x0f) << 8);
                let high = u16::from(b1 >> 4) | (u16::from(b2) << 4);
                [low.to_le_bytes(), high.to_le_bytes()]
            })
            .flatten()
            .collect();
        vec![
            secret("d", &input[..32]),
            secret("z", &input[32..64]),
            secret("sigma", &rho_sigma[32..]),
            secret("s_hat encoded", s_hat),
            secret("s_hat coefficients", coefficients),
        ]
    }

    /// The key's secrets, m, K and r, and the implicit rejection's K̄.
    pub fn exchange_secrets<const SET: usize>(input: &[u8], reported: &Reported) -> Vec<Secret> {
        let key = key::<SET>(input);
        let (mut ciphertext, shared) = key
            .encapsulation_key()
            .encapsulate_internal(array(&input[64..]));
        let h = digest::<Sha3_256>(&[key.encapsulation_key().as_bytes()]);
        let k_r = digest::<Sha3_512>(&[&input[64..], &h]);
        ciphertext[0] ^= 1;
        let mut secrets = key_secrets::<SET>(input, reported);
        secrets.extend([
            secret("m", &input[64..]),
            secret("K", shared.as_bytes()),
            secret("r", &k_r[32..]),
            secret("K-bar", shake256(&[&input[32..64], &ciphertext], 32)),
        ]);
        secrets
    }
}

/// ML-DSA (FIPS 204). The input is ξ, rnd, and a message.
mod ml_dsa {
    use oxi_ssl::pkey::ml_dsa::{ParameterSet, SigningKey};

    use super::{Outcome, Reported, Secret, array, black_box, secret, shake256};

    /// Each set with k, l, the bytes of one packed polynomial of s1 or s2,
    /// and the bits of a coefficient of y (FIPS 204 Table 1).
    const SETS: [(ParameterSet, u8, u8, usize, usize); 3] = [
        (ParameterSet::MlDsa44, 4, 4, 96, 18),
        (ParameterSet::MlDsa65, 6, 5, 128, 20),
        (ParameterSet::MlDsa87, 8, 7, 96, 20),
    ];

    /// Polynomials as their 256 coefficients, each a little-endian i32.
    fn coefficients(values: impl Iterator<Item = i32>) -> Vec<u8> {
        values.flat_map(i32::to_le_bytes).collect()
    }

    /// Coefficient `index` of `width` bits from `packed`, least significant
    /// bit first (FIPS 204 Algorithm 19).
    fn unpack(packed: &[u8], width: usize, index: usize) -> i32 {
        (0..width).fold(0, |value, bit| {
            let at = index * width + bit;
            value | (i32::from((packed[at / 8] >> (at % 8)) & 1) << bit)
        })
    }

    fn key<const SET: usize>(input: &[u8]) -> SigningKey {
        SigningKey::from_seed(SETS[SET].0, array(&input[..32]))
    }

    pub fn generate<const SET: usize>(input: &[u8], _: &mut Outcome) {
        let key = key::<SET>(input);
        black_box(&key.to_expanded());
        black_box(&key);
    }

    pub fn sign<const SET: usize>(input: &[u8], _: &mut Outcome) {
        let key = key::<SET>(input);
        black_box(
            key.sign_internal(&input[64..], array(&input[32..64]))
                .expect("signs"),
        );
    }

    /// ξ, ρ', K, the packed s1, s2 and t0, and t0's coefficients.
    pub fn key_secrets<const SET: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let (_, k, l, packed_len, _) = SETS[SET];
        let expanded = key::<SET>(input).to_expanded();
        let seeds = shake256(&[&input[..32], &[k, l]], 128);
        assert_eq!(
            seeds[96..],
            expanded[32..64],
            "K is derived as FIPS 204 says"
        );
        let t0 = &expanded[128 + usize::from(k + l) * packed_len..];
        assert_eq!(t0.len(), usize::from(k) * 416, "t0 is the key's last part");
        let mut secrets = vec![
            secret("xi", &input[..32]),
            secret("rho'", &seeds[32..96]),
            secret("K", &seeds[96..]),
            secret("s1, s2, t0 packed", &expanded[128..]),
        ];
        for (index, packed) in t0.chunks(416).enumerate() {
            let t0 = coefficients((0..256).map(|i| 4096 - unpack(packed, 13, i)));
            secrets.push(secret(format!("t0[{index}] coefficients"), t0));
        }
        secrets
    }

    /// The key's secrets, rnd, ρ'', and the masks y of the first eight
    /// attempts (FIPS 204 Algorithm 34).
    pub fn sign_secrets<const SET: usize>(input: &[u8], reported: &Reported) -> Vec<Secret> {
        let (_, _, l, _, width) = SETS[SET];
        let gamma1 = 1i32 << (width - 1);
        let expanded = key::<SET>(input).to_expanded();
        let mu = shake256(&[&expanded[64..128], &input[64..]], 64);
        let rho2 = shake256(&[&expanded[32..64], &input[32..64], &mu], 64);
        let mut secrets = key_secrets::<SET>(input, reported);
        secrets.extend([secret("rnd", &input[32..64]), secret("rho''", &rho2)]);
        for attempt in 0..8u16 {
            for r in 0..u16::from(l) {
                let kappa = attempt * u16::from(l) + r;
                let packed = shake256(&[&rho2, &kappa.to_le_bytes()], 32 * width);
                let y = coefficients((0..256).map(|i| gamma1 - unpack(&packed, width, i)));
                secrets.push(secret(format!("y[{r}] of attempt {attempt}"), y));
            }
        }
        secrets
    }
}

/// SLH-DSA (FIPS 205). The input is SK.seed, SK.prf, PK.seed, opt_rand,
/// and a message, each n bytes from its own 32-byte slot.
mod slh_dsa {
    use oxi_ssl::pkey::slh_dsa::{ParameterSet, SigningKey};

    use super::{Outcome, Reported, Secret, black_box, digest, secret, shake256};
    use oxi_ssl::hash::Sha256;

    /// h′ and d of each set, in `ParameterSet::ALL`'s order (FIPS 205
    /// Table 2).
    const SHAPES: [(u32, u32); 12] = [
        (9, 7),
        (3, 22),
        (9, 7),
        (3, 22),
        (8, 8),
        (4, 17),
        (9, 7),
        (3, 22),
        (9, 7),
        (3, 22),
        (8, 8),
        (4, 17),
    ];

    fn seeds(set: ParameterSet, input: &[u8]) -> [&[u8]; 4] {
        let n = set.n();
        [0, 1, 2, 3].map(|slot| &input[32 * slot..32 * slot + n])
    }

    pub fn sign<const SET: usize>(input: &[u8], _: &mut Outcome) {
        let set = ParameterSet::ALL[SET];
        let [sk_seed, sk_prf, pk_seed, opt_rand] = seeds(set, input);
        let key = SigningKey::from_seeds(set, sk_seed, sk_prf, pk_seed).expect("a key");
        black_box(
            key.sign_internal(&input[128..], Some(opt_rand))
                .expect("signs"),
        );
    }

    /// SK.seed, SK.prf, and the WOTS+ secret values of the top XMSS tree,
    /// which key generation and signing both compute: of a tree of more
    /// than 32 leaves, those of the first 16 and the last 16. A WOTS+
    /// chain whose message digit is 0 signs with its secret value itself,
    /// which the signature then makes public: a value the signature holds
    /// is left out.
    pub fn secrets<const SET: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let set = ParameterSet::ALL[SET];
        let n = set.n();
        let [sk_seed, sk_prf, pk_seed, opt_rand] = seeds(set, input);
        let signature = SigningKey::from_seeds(set, sk_seed, sk_prf, pk_seed)
            .and_then(|key| key.sign_internal(&input[128..], Some(opt_rand)))
            .expect("signs");
        let (h_prime, d) = SHAPES[SET];
        let leaves = 1u32 << h_prime;
        let chains = 2 * n as u32 + 3;
        let shake = set.name().contains("SHAKE");
        let mut secrets = vec![secret("SK.seed", sk_seed), secret("SK.prf", sk_prf)];
        for leaf in (0..leaves).filter(|leaf| leaves <= 32 || *leaf < 16 || *leaf >= leaves - 16) {
            for chain in 0..chains {
                // WOTS_PRF addresses (FIPS 205 sections 4.2 and 11.2.1).
                let value = if shake {
                    let mut adrs = [0u8; 32];
                    adrs[..4].copy_from_slice(&(d - 1).to_be_bytes());
                    adrs[16..20].copy_from_slice(&5u32.to_be_bytes());
                    adrs[20..24].copy_from_slice(&leaf.to_be_bytes());
                    adrs[24..28].copy_from_slice(&chain.to_be_bytes());
                    shake256(&[pk_seed, &adrs, sk_seed], n)
                } else {
                    let mut adrs = [0u8; 22];
                    adrs[0] = u8::try_from(d - 1).expect("a layer");
                    adrs[9] = 5;
                    adrs[10..14].copy_from_slice(&leaf.to_be_bytes());
                    adrs[14..18].copy_from_slice(&chain.to_be_bytes());
                    let mut value =
                        digest::<Sha256>(&[pk_seed, &vec![0u8; 64 - n], &adrs, sk_seed]);
                    value.truncate(n);
                    value
                };
                if !signature.windows(n).any(|part| part == value.as_slice()) {
                    secrets.push(secret(
                        format!("WOTS+ secret, leaf {leaf}, chain {chain}"),
                        value,
                    ));
                }
            }
        }
        secrets
    }
}

/// X25519, X448, Ed25519, and Ed448 (RFC 7748 and RFC 8032).
mod curves {
    use oxi_ssl::hash::Sha512;
    use oxi_ssl::pkey::{ed448, ed25519, x448, x25519};

    use super::{Outcome, Reported, Secret, array, black_box, digest, int, secret, shake256};

    /// Ours and the peer's private keys are the input's two halves.
    pub fn x25519(input: &[u8], _: &mut Outcome) {
        let ours = x25519::PrivateKey::from_bytes(array(&input[..32]));
        let peer = x25519::PrivateKey::from_bytes(array(&input[32..]));
        let shared = ours.diffie_hellman(&peer.public_key()).expect("agrees");
        black_box(&shared);
    }

    pub fn x25519_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let ours = x25519::PrivateKey::from_bytes(array(&input[..32]));
        let peer = x25519::PrivateKey::from_bytes(array(&input[32..]));
        let shared = ours.diffie_hellman(&peer.public_key()).expect("agrees");
        let mut secrets = Vec::new();
        for (name, scalar) in [("ours", &input[..32]), ("peer's", &input[32..])] {
            let mut clamped = scalar.to_vec();
            clamped[0] &= 248;
            clamped[31] = (clamped[31] & 127) | 64;
            secrets.push(secret(format!("{name} private key"), scalar));
            secrets.push(secret(format!("{name} clamped scalar"), clamped));
        }
        secrets.push(secret("shared secret", shared.as_bytes()));
        secrets.push(secret(
            "shared secret as field limbs",
            int::limbs(shared.as_bytes(), 51, 5),
        ));
        secrets
    }

    pub fn x448(input: &[u8], _: &mut Outcome) {
        let ours = x448::PrivateKey::from_bytes(array(&input[..56]));
        let peer = x448::PrivateKey::from_bytes(array(&input[56..]));
        let shared = ours.diffie_hellman(&peer.public_key()).expect("agrees");
        black_box(&shared);
    }

    pub fn x448_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let ours = x448::PrivateKey::from_bytes(array(&input[..56]));
        let peer = x448::PrivateKey::from_bytes(array(&input[56..]));
        let shared = ours.diffie_hellman(&peer.public_key()).expect("agrees");
        let mut secrets = Vec::new();
        for (name, scalar) in [("ours", &input[..56]), ("peer's", &input[56..])] {
            let mut clamped = scalar.to_vec();
            clamped[0] &= 252;
            clamped[55] |= 128;
            secrets.push(secret(format!("{name} private key"), scalar));
            secrets.push(secret(format!("{name} clamped scalar"), clamped));
        }
        secrets.push(secret("shared secret", shared.as_bytes()));
        secrets.push(secret(
            "shared secret as field limbs",
            int::limbs(shared.as_bytes(), 56, 8),
        ));
        secrets
    }

    /// The input is the seed and a message.
    pub fn ed25519(input: &[u8], _: &mut Outcome) {
        let key = ed25519::SigningKey::from_seed(array(&input[..32]));
        black_box(key.sign(&input[32..]));
        black_box(&key);
    }

    /// The seed, its hash's scalar half clamped and its prefix half, the
    /// hash the nonce is reduced from, and the scalar and the nonce modulo
    /// the group order L, plain and in Montgomery form. A check that the
    /// signature's S is r + k s modulo L proves them right.
    pub fn ed25519_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let order = int::le("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
        let key = ed25519::SigningKey::from_seed(array(&input[..32]));
        let signature = key.sign(&input[32..]);
        let h = digest::<Sha512>(&[&input[..32]]);
        let mut scalar = h[..32].to_vec();
        scalar[0] &= 248;
        scalar[31] = (scalar[31] & 127) | 64;
        let nonce_hash = digest::<Sha512>(&[&h[32..], &input[32..]]);
        let s = int::reduce(&scalar, &order);
        let r = int::reduce(&nonce_hash, &order);
        let challenge = digest::<Sha512>(&[
            &signature[..32],
            key.verifying_key().as_bytes(),
            &input[32..],
        ]);
        let ks = int::mul(&challenge, &s, &order);
        assert_eq!(
            int::sum(&r, &ks, &order),
            signature[32..],
            "S = r + k s mod L"
        );
        vec![
            secret("seed", &input[..32]),
            secret("scalar", scalar),
            secret("prefix", &h[32..]),
            secret("nonce hash", nonce_hash),
            secret(
                "scalar mod L in Montgomery form",
                int::montgomery(&s, &order, 32),
            ),
            secret("nonce mod L", &r),
            secret(
                "nonce mod L in Montgomery form",
                int::montgomery(&r, &order, 32),
            ),
        ]
    }

    pub fn ed448(input: &[u8], _: &mut Outcome) {
        let key = ed448::SigningKey::from_seed(array(&input[..57]));
        black_box(key.sign(&input[57..]));
        black_box(&key);
    }

    pub fn ed448_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let order = int::le(
            "3fffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3",
        );
        let key = ed448::SigningKey::from_seed(array(&input[..57]));
        let signature = key.sign(&input[57..]);
        let h = shake256(&[&input[..57]], 114);
        let mut scalar = h[..57].to_vec();
        scalar[0] &= 252;
        scalar[55] |= 128;
        scalar[56] = 0;
        let dom4 = b"SigEd448\x00\x00";
        let nonce_hash = shake256(&[dom4, &h[57..], &input[57..]], 114);
        let s = int::reduce(&scalar, &order);
        let r = int::reduce(&nonce_hash, &order);
        let challenge = shake256(
            &[
                dom4,
                &signature[..57],
                key.verifying_key().as_bytes(),
                &input[57..],
            ],
            114,
        );
        let ks = int::mul(&challenge, &s, &order);
        assert_eq!(
            int::sum(&r, &ks, &order),
            signature[57..113],
            "S = r + k s mod L"
        );
        vec![
            secret("seed", &input[..57]),
            secret("scalar", scalar),
            secret("prefix", &h[57..]),
            secret("nonce hash", nonce_hash),
            secret(
                "scalar mod L in Montgomery form",
                int::montgomery(&s, &order, 56),
            ),
            secret("nonce mod L", &r),
            secret(
                "nonce mod L in Montgomery form",
                int::montgomery(&r, &order, 56),
            ),
        ]
    }
}

/// ECDH and ECDSA on P-256, P-384, and P-521. The input is two private
/// keys, a nonce, and a digest, each from a 66-byte slot.
mod nist {
    use oxi_ssl::hash::{Algorithm, Sha256};
    use oxi_ssl::pkey::ec::{Curve, PrivateKey};

    use super::{Outcome, Reported, Secret, Zeroizing, black_box, hmac, int, secret};

    const CURVES: [Curve; 3] = [Curve::P256, Curve::P384, Curve::P521];

    /// Each curve's prime p and order n, big-endian, and the bytes of R
    /// for its Montgomery forms: 2^64 to the number of 64-bit limbs.
    const CONSTANTS: [(&str, &str, usize); 3] = [
        (
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            32,
        ),
        (
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
             ffffffff0000000000000000ffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
             581a0db248b0a77aecec196accc52973",
            48,
        ),
        (
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             ffff",
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
             fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138\
             6409",
            72,
        ),
    ];

    /// p, n, and R's length for `CURVE`, little-endian; n is checked
    /// against the library, which takes n - 1 as a key and refuses n.
    fn constants<const CURVE: usize>() -> (Vec<u8>, Vec<u8>, usize) {
        let (p, n, r_len) = CONSTANTS[CURVE];
        let (p, n) = (int::le(p), int::le(n));
        let mut below = int::reversed(&n);
        *below.last_mut().expect("n") -= 1;
        assert!(PrivateKey::from_bytes(CURVES[CURVE], &int::reversed(&n)).is_err());
        assert!(PrivateKey::from_bytes(CURVES[CURVE], &below).is_ok());
        (p, n, r_len)
    }

    /// A scalar, big-endian, and its Montgomery form modulo n.
    fn scalar_secrets<const CURVE: usize>(name: &str, scalar: &[u8]) -> Vec<Secret> {
        let (_, n, r_len) = constants::<CURVE>();
        vec![
            secret(name, scalar),
            secret(
                format!("{name} in Montgomery form"),
                int::montgomery(&int::reversed(scalar), &n, r_len),
            ),
        ]
    }

    /// The scalar in 66-byte slot `slot`, cut to the order's length; P-521's
    /// top byte keeps one bit, so the value is below the order but for a
    /// chance of about 2^-260.
    fn scalar(curve: Curve, input: &[u8], slot: usize) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(input[66 * slot..66 * slot + curve.order_len()].to_vec());
        if curve == Curve::P521 {
            bytes[0] &= 1;
        }
        bytes
    }

    fn key(curve: Curve, input: &[u8], slot: usize) -> PrivateKey {
        PrivateKey::from_bytes(curve, &scalar(curve, input, slot)).expect("a key")
    }

    pub fn ecdh<const CURVE: usize>(input: &[u8], _: &mut Outcome) {
        let curve = CURVES[CURVE];
        let ours = key(curve, input, 0);
        let peer = key(curve, input, 1);
        black_box(&ours.diffie_hellman(peer.public_key()).expect("agrees"));
    }

    pub fn ecdh_secrets<const CURVE: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let curve = CURVES[CURVE];
        let (p, _, r_len) = constants::<CURVE>();
        let shared = key(curve, input, 0)
            .diffie_hellman(key(curve, input, 1).public_key())
            .expect("agrees");
        let mut secrets = scalar_secrets::<CURVE>("our private key", &scalar(curve, input, 0));
        secrets.extend(scalar_secrets::<CURVE>(
            "peer's private key",
            &scalar(curve, input, 1),
        ));
        secrets.push(secret("shared secret", shared.as_bytes()));
        secrets.push(secret(
            "shared secret in Montgomery form",
            int::montgomery(&int::reversed(shared.as_bytes()), &p, r_len),
        ));
        secrets
    }

    pub fn ecdsa<const CURVE: usize>(input: &[u8], _: &mut Outcome) {
        let curve = CURVES[CURVE];
        let key = key(curve, input, 0);
        let k = scalar(curve, input, 1);
        black_box(
            key.sign_digest_with_nonce(&input[132..196], &k)
                .expect("signs"),
        );
    }

    pub fn ecdsa_secrets<const CURVE: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let curve = CURVES[CURVE];
        let mut secrets = scalar_secrets::<CURVE>("private key", &scalar(curve, input, 0));
        secrets.extend(nonce_secrets::<CURVE>(&scalar(curve, input, 1)));
        secrets
    }

    /// The nonce k and its inverse modulo n, each plain and in Montgomery
    /// form.
    fn nonce_secrets<const CURVE: usize>(k: &[u8]) -> Vec<Secret> {
        let (_, n, _) = constants::<CURVE>();
        let inverse = int::reversed(&int::invert(&int::reversed(k), &n));
        let mut secrets = scalar_secrets::<CURVE>("nonce", k);
        secrets.extend(scalar_secrets::<CURVE>("nonce inverse", &inverse));
        secrets
    }

    pub fn deterministic(input: &[u8], _: &mut Outcome) {
        let key = key(Curve::P256, input, 0);
        let digest = &input[132..164];
        black_box(
            key.sign_digest_deterministic(digest, Algorithm::Sha256)
                .expect("signs"),
        );
    }

    /// The key and RFC 6979's secrets for P-256 with SHA-256: each HMAC key
    /// K and value V it steps through, and the nonce.
    pub fn deterministic_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        const ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        let x = scalar(Curve::P256, input, 0);
        let mut h1 = input[132..164].to_vec();
        if h1.as_slice() >= ORDER.as_slice() {
            let mut borrow = 0i16;
            for (byte, order) in h1.iter_mut().zip(ORDER).rev() {
                let difference = i16::from(*byte) - i16::from(order) - borrow;
                borrow = i16::from(difference < 0);
                *byte = difference.rem_euclid(256) as u8;
            }
        }
        let mut secrets = scalar_secrets::<0>("private key", &x);
        let mut v = vec![1u8; 32];
        let mut k = hmac::<Sha256>(&[0; 32], &[&v, &[0], &x, &h1]);
        v = hmac::<Sha256>(&k, &[&v]);
        k = hmac::<Sha256>(&k, &[&v, &[1], &x, &h1]);
        v = hmac::<Sha256>(&k, &[&v]);
        loop {
            secrets.push(secret("RFC 6979 K", &k));
            secrets.push(secret("RFC 6979 V", &v));
            v = hmac::<Sha256>(&k, &[&v]);
            let zero = v.iter().all(|&byte| byte == 0);
            if !zero && v.as_slice() < ORDER.as_slice() {
                secrets.extend(nonce_secrets::<0>(&v));
                return secrets;
            }
            k = hmac::<Sha256>(&k, &[&v, &[0]]);
            v = hmac::<Sha256>(&k, &[&v]);
        }
    }
}

/// RSA-2048. The input seeds a CTR_DRBG that generates the key, then
/// supplies the message, the OAEP seed, and the PKCS #1 v1.5 padding.
mod rsa {
    use oxi_ssl::hash::{Algorithm, Sha256};
    use oxi_ssl::pkey::rsa::{F4, OaepParams, PssParams, RsaPrivateKey};
    use oxi_ssl::rand::{Rng, SystemRng};

    use super::{
        Outcome, Reported, Secret, Zeroizing, black_box, digest, drbg, hmac, hmac_key_secrets,
        secret,
    };

    fn key(input: &[u8]) -> RsaPrivateKey {
        RsaPrivateKey::generate(2048, &F4, &mut drbg(input)).expect("a key")
    }

    pub fn generate(input: &[u8], _: &mut Outcome) {
        black_box(&key(input));
    }

    pub fn sign_pkcs1v15(input: &[u8], _: &mut Outcome) {
        let key = key(input);
        let digest = &input[48..80];
        black_box(
            key.sign_pkcs1v15(Algorithm::Sha256, digest, &mut SystemRng)
                .expect("signs"),
        );
    }

    pub fn sign_pss(input: &[u8], _: &mut Outcome) {
        let key = key(input);
        let params = PssParams::new(Algorithm::Sha256);
        black_box(
            key.sign_pss(&params, &input[48..80], &mut SystemRng)
                .expect("signs"),
        );
    }

    /// The message, at 48..80, and the OAEP seed, at 80..112.
    fn oaep_ciphertext(key: &RsaPrivateKey, input: &[u8]) -> Vec<u8> {
        let params = OaepParams::new(Algorithm::Sha256);
        key.public_key()
            .encrypt_oaep_with_seed(&params, &input[48..80], &input[80..112])
            .expect("encrypts")
    }

    pub fn decrypt_oaep(input: &[u8], _: &mut Outcome) {
        let key = key(input);
        let ciphertext = oaep_ciphertext(&key, input);
        let params = OaepParams::new(Algorithm::Sha256);
        let message = key
            .decrypt_oaep(&params, &ciphertext, &mut SystemRng)
            .expect("decrypts");
        assert!(*message == input[48..80], "the message differs");
    }

    /// The message, at 48..80, padded with nonzero bytes drawn from the
    /// key's generator.
    fn pkcs1v15_ciphertext(key: &RsaPrivateKey, input: &[u8]) -> Vec<u8> {
        let mut padding = Zeroizing::new(vec![0u8; 256 - 3 - 32]);
        let mut rng = drbg(&input[100..]);
        rng.fill_bytes(&mut padding).expect("draws");
        for byte in padding.iter_mut() {
            *byte |= 1;
        }
        key.public_key()
            .encrypt_pkcs1v15_with_padding(&input[48..80], &padding)
            .expect("encrypts")
    }

    pub fn decrypt_pkcs1v15(input: &[u8], _: &mut Outcome) {
        let key = key(input);
        let ciphertext = pkcs1v15_ciphertext(&key, input);
        let message = key
            .decrypt_pkcs1v15(&ciphertext, &mut SystemRng)
            .expect("decrypts");
        assert!(*message == input[48..80], "the message differs");
    }

    /// A ciphertext whose padding does not check: the message's encryption
    /// with one bit flipped.
    fn bad_ciphertext(key: &RsaPrivateKey, input: &[u8]) -> Vec<u8> {
        let mut ciphertext = pkcs1v15_ciphertext(key, input);
        ciphertext[255] ^= 1;
        ciphertext
    }

    pub fn reject_pkcs1v15(input: &[u8], _: &mut Outcome) {
        let key = key(input);
        let ciphertext = bad_ciphertext(&key, input);
        black_box(
            key.decrypt_pkcs1v15(&ciphertext, &mut SystemRng)
                .expect("decrypts"),
        );
    }

    /// p, q, d, dP, dQ and qInv.
    pub fn key_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let key = key(input);
        vec![
            secret("p", &*key.p()),
            secret("q", &*key.q()),
            secret("d", &*key.d()),
            secret("dP", &*key.dp()),
            secret("dQ", &*key.dq()),
            secret("qInv", &*key.qinv()),
        ]
    }

    /// The key, the message, the OAEP seed, and the encoded message.
    pub fn oaep_secrets(input: &[u8], reported: &Reported) -> Vec<Secret> {
        let key = key(input);
        let encoded = key
            .sign_raw(&oaep_ciphertext(&key, input), &mut SystemRng)
            .expect("the private operation");
        let mut secrets = key_secrets(input, reported);
        secrets.extend([
            secret("message", &input[48..80]),
            secret("seed", &input[80..112]),
            secret("encoded message", encoded),
        ]);
        secrets
    }

    /// The secrets of decrypting `ciphertext` with implicit rejection: the
    /// encoded message, and the key derivation key and what is derived
    /// from it (draft-irtf-cfrg-rsa-guidance section 7).
    fn rejection(key: &RsaPrivateKey, ciphertext: &[u8]) -> Vec<Secret> {
        let encoded = key
            .sign_raw(ciphertext, &mut SystemRng)
            .expect("the private operation");
        let mut d = vec![0u8; 256];
        let exponent = key.d();
        d[256 - exponent.len()..].copy_from_slice(&exponent);
        let d_hash = digest::<Sha256>(&[&d]);
        let kdk = hmac::<Sha256>(&d_hash, &[ciphertext]);
        let prf = |label: &[u8], len: usize| -> Vec<u8> {
            let bits = u16::try_from(len * 8).expect("bits").to_be_bytes();
            (0u16..)
                .take(len.div_ceil(32))
                .flat_map(|i| hmac::<Sha256>(&kdk, &[&i.to_be_bytes(), label, &bits]))
                .take(len)
                .collect()
        };
        let mut secrets = vec![
            secret("encoded message", encoded),
            secret("hash of d", &d_hash),
            secret("key derivation key", &kdk),
            secret("synthetic lengths", prf(b"length", 256)),
            secret("synthetic message", prf(b"message", 256)),
        ];
        secrets.extend(hmac_key_secrets("hash of d", &d_hash, 64));
        secrets.extend(hmac_key_secrets("key derivation key", &kdk, 64));
        secrets
    }

    pub fn pkcs1v15_secrets(input: &[u8], reported: &Reported) -> Vec<Secret> {
        let key = key(input);
        let mut secrets = key_secrets(input, reported);
        secrets.push(secret("message", &input[48..80]));
        secrets.extend(rejection(&key, &pkcs1v15_ciphertext(&key, input)));
        secrets
    }

    pub fn rejection_secrets(input: &[u8], reported: &Reported) -> Vec<Secret> {
        let key = key(input);
        let ciphertext = bad_ciphertext(&key, input);
        let returned = key
            .decrypt_pkcs1v15(&ciphertext, &mut SystemRng)
            .expect("decrypts");
        let mut secrets = key_secrets(input, reported);
        secrets.extend(rejection(&key, &ciphertext));
        if returned.len() >= 8 {
            secrets.push(secret("returned message", &*returned));
        }
        secrets
    }
}

/// Finite-field Diffie-Hellman over RFC 7919 groups. The input seeds a
/// CTR_DRBG that generates both private keys.
mod ffdh {
    use oxi_ssl::pkey::dh::{Group, PrivateKey};

    use super::{Outcome, Reported, Secret, black_box, drbg, secret};

    const GROUPS: [Group; 2] = [Group::Ffdhe2048, Group::Ffdhe4096];

    fn keys(group: Group, input: &[u8]) -> (PrivateKey, PrivateKey) {
        let params = group.params();
        let mut rng = drbg(input);
        let ours = PrivateKey::generate(&params, &mut rng).expect("a key");
        let peer = PrivateKey::generate(&params, &mut rng).expect("a key");
        (ours, peer)
    }

    pub fn agree<const GROUP: usize>(input: &[u8], _: &mut Outcome) {
        let (ours, peer) = keys(GROUPS[GROUP], input);
        black_box(&ours.diffie_hellman(peer.public_key()).expect("agrees"));
    }

    pub fn secrets<const GROUP: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let (ours, peer) = keys(GROUPS[GROUP], input);
        let shared = ours.diffie_hellman(peer.public_key()).expect("agrees");
        vec![
            secret("our private key", ours.to_bytes().as_bytes()),
            secret("peer's private key", peer.to_bytes().as_bytes()),
            secret("shared secret", shared.as_bytes()),
        ]
    }
}

/// AES-GCM and ChaCha20-Poly1305. The input is the key, at 0..32, the
/// nonce, at 32..44, and the plaintext, at 48..148.
mod aead {
    use oxi_ssl::symm::{
        Aead, Aes128, Aes128Gcm, Aes256, Aes256Gcm, ChaCha20Poly1305, chacha20_block,
    };

    use super::{Outcome, Reported, Secret, Zeroizing, array, black_box, secret};

    const AAD: &[u8] = b"additional data";

    fn plaintext(input: &[u8]) -> &[u8] {
        &input[48..148]
    }

    /// Seals and opens in place, then through the allocating calls.
    fn run(aead: &impl Aead, input: &[u8]) {
        let nonce = &input[32..44];
        let mut buffer = Zeroizing::new(plaintext(input).to_vec());
        let tag = aead
            .seal_in_place_detached(nonce, AAD, &mut buffer)
            .expect("seals");
        aead.open_in_place_detached(nonce, AAD, &mut buffer, &tag)
            .expect("opens");
        let sealed = aead.seal(nonce, AAD, plaintext(input)).expect("seals");
        let opened = Zeroizing::new(aead.open(nonce, AAD, &sealed).expect("opens"));
        assert!(*opened == *buffer, "the plaintexts differ");
    }

    /// The key, the plaintext, and its keystream.
    fn common(aead: &impl Aead, key: &[u8], input: &[u8]) -> Vec<Secret> {
        let sealed = aead
            .seal(&input[32..44], AAD, plaintext(input))
            .expect("seals");
        let keystream: Vec<u8> = sealed
            .iter()
            .zip(plaintext(input))
            .map(|(c, p)| c ^ p)
            .collect();
        vec![
            secret("key", key),
            secret("plaintext", plaintext(input)),
            secret("keystream", keystream),
        ]
    }

    pub fn gcm<const KEY: usize>(input: &[u8], _: &mut Outcome) {
        if KEY == 16 {
            let aead = Aes128Gcm::new(array(&input[..16]));
            run(&aead, input);
            black_box(&aead);
        } else {
            let aead = Aes256Gcm::new(array(&input[..32]));
            run(&aead, input);
            black_box(&aead);
        }
    }

    /// The common secrets, GHASH's key H, and the block that masks the tag.
    pub fn gcm_secrets<const KEY: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let mut h = [0u8; 16];
        let mut mask = [0u8; 16];
        mask[..12].copy_from_slice(&input[32..44]);
        mask[15] = 1;
        let mut secrets = if KEY == 16 {
            let aes = Aes128::new(array(&input[..16]));
            aes.encrypt_block(&mut h);
            aes.encrypt_block(&mut mask);
            common(&Aes128Gcm::new(array(&input[..16])), &input[..16], input)
        } else {
            let aes = Aes256::new(array(&input[..32]));
            aes.encrypt_block(&mut h);
            aes.encrypt_block(&mut mask);
            common(&Aes256Gcm::new(array(&input[..32])), &input[..32], input)
        };
        secrets.extend([secret("GHASH key H", h), secret("tag mask", mask)]);
        secrets
    }

    pub fn chacha(input: &[u8], _: &mut Outcome) {
        let aead = ChaCha20Poly1305::new(array(&input[..32]));
        run(&aead, input);
        black_box(&aead);
    }

    /// The common secrets and Poly1305's one-time key, r clamped and s.
    pub fn chacha_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let mut block = [0u8; 64];
        chacha20_block(array(&input[..32]), 0, array(&input[32..44]), &mut block);
        let mut r = block[..16].to_vec();
        for (byte, mask) in r.iter_mut().zip([
            0xff, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff, 0xff, 0x0f, 0xfc, 0xff,
            0xff, 0x0f,
        ]) {
            *byte &= mask;
        }
        let mut secrets = common(
            &ChaCha20Poly1305::new(array(&input[..32])),
            &input[..32],
            input,
        );
        secrets.extend([
            secret("Poly1305 r", &block[..16]),
            secret("Poly1305 r clamped", r),
            secret("Poly1305 s", &block[16..32]),
        ]);
        secrets
    }
}

/// HMAC, HKDF, PBKDF2, and scrypt.
mod kdf {
    use oxi_ssl::hash::{Hmac, Sha256, Sha512, hkdf, pbkdf2, scrypt};

    use super::{Outcome, Reported, Secret, Zeroizing, black_box, hmac, hmac_key_secrets, secret};

    pub fn hmac_sha256(input: &[u8], _: &mut Outcome) {
        let mut mac = Hmac::<Sha256>::default();
        mac.set_key(&input[..32]);
        mac.update(&input[32..]);
        let mut tag = Zeroizing::new([0u8; 32]);
        mac.finalize_into(&mut tag);
        black_box(&tag);
    }

    pub fn hmac_sha256_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let mut secrets = vec![secret("key", &input[..32])];
        secrets.extend(hmac_key_secrets("key", &input[..32], 64));
        secrets
    }

    pub fn hmac_sha512(input: &[u8], _: &mut Outcome) {
        let mut mac = Hmac::<Sha512>::default();
        mac.set_key(&input[..64]);
        mac.update(&input[64..]);
        let mut tag = Zeroizing::new([0u8; 64]);
        mac.finalize_into(&mut tag);
        black_box(&tag);
    }

    pub fn hmac_sha512_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let mut secrets = vec![secret("key", &input[..64])];
        secrets.extend(hmac_key_secrets("key", &input[..64], 128));
        secrets
    }

    const SALT: &[u8] = b"a public salt";

    /// IKM is the input's first half; info is its second.
    pub fn hkdf(input: &[u8], _: &mut Outcome) {
        let mut okm = Zeroizing::new([0u8; 64]);
        hkdf::derive::<Sha256>(SALT, &input[..32], &input[32..], &mut *okm).expect("derives");
        black_box(&okm);
    }

    pub fn hkdf_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let prk = hmac::<Sha256>(SALT, &[&input[..32]]);
        let mut okm = [0u8; 64];
        hkdf::derive::<Sha256>(SALT, &input[..32], &input[32..], &mut okm).expect("derives");
        let mut secrets = vec![
            secret("IKM", &input[..32]),
            secret("PRK", &prk),
            secret("OKM", okm),
        ];
        secrets.extend(hmac_key_secrets("PRK", &prk, 64));
        secrets
    }

    const ITERATIONS: u32 = 1000;

    pub fn pbkdf2(input: &[u8], _: &mut Outcome) {
        let mut key = Zeroizing::new([0u8; 48]);
        pbkdf2::derive::<Sha256>(input, SALT, ITERATIONS, &mut *key).expect("derives");
        black_box(&key);
    }

    /// The password, its HMAC keying, U_1 of each block, and the key.
    pub fn pbkdf2_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let mut key = [0u8; 48];
        pbkdf2::derive::<Sha256>(input, SALT, ITERATIONS, &mut key).expect("derives");
        let mut secrets = vec![secret("password", input), secret("derived key", key)];
        for block in [1u32, 2] {
            let u1 = hmac::<Sha256>(input, &[SALT, &block.to_be_bytes()]);
            secrets.push(secret(format!("U_1 of block {block}"), u1));
        }
        secrets.extend(hmac_key_secrets("password", input, 64));
        secrets
    }

    const SCRYPT: scrypt::Params = scrypt::Params {
        n: 1024,
        r: 8,
        p: 1,
    };

    pub fn scrypt(input: &[u8], _: &mut Outcome) {
        let mut key = Zeroizing::new([0u8; 64]);
        scrypt::derive(input, SALT, &SCRYPT, &scrypt::Limits::default(), &mut *key)
            .expect("derives");
        black_box(&key);
    }

    /// The password, B before and after ROMix's input, and the key.
    pub fn scrypt_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let mut key = [0u8; 64];
        scrypt::derive(input, SALT, &SCRYPT, &scrypt::Limits::default(), &mut key)
            .expect("derives");
        let mut b = vec![0u8; 1024];
        pbkdf2::derive::<Sha256>(input, SALT, 1, &mut b).expect("derives");
        let mut secrets = vec![
            secret("password", input),
            secret("B", b),
            secret("derived key", key),
        ];
        secrets.extend(hmac_key_secrets("password", input, 64));
        secrets
    }
}

/// TLS 1.3 and 1.2 between two connections in one process. The client
/// logs its secrets for the parent; the input holds the ticket key and the
/// application data each way.
mod tls {
    use oxi_ssl::hash::{Algorithm, Sha256, tls1_prf};
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::rand::SystemRng;
    use oxi_ssl::tls::{
        CertifiedKey, CipherSuite, ClientConfig, Connection, KeyLog, PathVerifier, ProtocolVersion,
        ServerConfig, TicketKey, Tls12CipherSuite, UnixTime, hkdf_expand_label,
    };
    use oxi_ssl::x509::{Certificate, TrustStore};

    use super::{
        Arc, Mutex, Outcome, Reported, Secret, Zeroizing, array, black_box, ghash_key,
        hmac_key_secrets, reported, secret, to_hex,
    };
    use crate::kat;

    const NOW: UnixTime = UnixTime(1_796_400_000);

    const SUITES: [(CipherSuite, Algorithm, usize); 3] = [
        (CipherSuite::Aes128GcmSha256, Algorithm::Sha256, 16),
        (CipherSuite::Aes256GcmSha384, Algorithm::Sha384, 32),
        (CipherSuite::ChaCha20Poly1305Sha256, Algorithm::Sha256, 32),
    ];

    /// The secrets a connection logs, as reported lines.
    #[derive(Default)]
    struct Log(Mutex<Vec<(String, String)>>);

    impl KeyLog for Log {
        fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]) {
            let mut lines = self.0.lock().expect("the log");
            let random = ("public client random".to_string(), to_hex(client_random));
            if !lines.contains(&random) {
                lines.push(random);
            }
            lines.push((label.to_string(), to_hex(secret)));
        }
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(kat::vectors_dir().join("oracle/4.1.1/tls/self").join(name)).expect("fixture")
    }

    /// A handshake between a client and a server with `name`'s certificate,
    /// then the input's application data each way, as `client` and
    /// `server` configure them.
    fn connect(
        name: &str,
        input: &[u8],
        outcome: &mut Outcome,
        client: impl FnOnce(oxi_ssl::tls::ClientConfigBuilder) -> oxi_ssl::tls::ClientConfigBuilder,
        server: impl FnOnce(oxi_ssl::tls::ServerConfigBuilder) -> oxi_ssl::tls::ServerConfigBuilder,
    ) {
        let certificate = Certificate::from_pem(&fixture(&format!("{name}.pem"))).expect("cert");
        let key = PrivateKey::from_pem(&fixture(&format!("{name}.key"))).expect("key");
        let mut store = TrustStore::new();
        store.add(certificate.clone());
        let log = Arc::new(Log::default());
        let client_config = client(
            ClientConfig::builder(Arc::new(PathVerifier::for_servers(store)))
                .server_name("localhost")
                .key_log(log.clone()),
        )
        .build()
        .expect("client config");
        let ticket_key = TicketKey::new(*array(&input[..16]), array(&input[16..48]));
        let server_config = server(
            ServerConfig::builder(vec![
                CertifiedKey::new(vec![certificate], key).expect("pair"),
            ])
            .ticket_key(ticket_key),
        )
        .build()
        .expect("server config");
        let mut client =
            Connection::client(Arc::new(client_config), Box::new(SystemRng), NOW).expect("client");
        let mut server = Connection::server(Arc::new(server_config), Box::new(SystemRng));
        let mut first = true;
        while client.is_handshaking() || server.is_handshaking() {
            server.receive(&client.take_output(), NOW).expect("server");
            let flight = server.take_output();
            if first {
                // The ServerHello's random: the record header, the
                // handshake header, and the version come first.
                let random = ("public server random".to_string(), to_hex(&flight[11..43]));
                outcome.reported.push(random);
                first = false;
            }
            client.receive(&flight, NOW).expect("client");
        }
        let mut received = Zeroizing::new(vec![0u8; 56]);
        client.send(&input[48..104]).expect("sends");
        server.receive(&client.take_output(), NOW).expect("server");
        assert_eq!(server.read(&mut received), 56);
        server.send(&input[104..160]).expect("sends");
        client.receive(&server.take_output(), NOW).expect("client");
        assert_eq!(client.read(&mut received), 56);
        client.close().expect("closes");
        server.receive(&client.take_output(), NOW).expect("server");
        black_box((&client, &server));
        drop((client, server));
        outcome
            .reported
            .extend(core::mem::take(&mut *log.0.lock().expect("the log")));
    }

    pub fn tls13<const SUITE: usize>(input: &[u8], outcome: &mut Outcome) {
        let (suite, _, _) = SUITES[SUITE];
        connect(
            "ed25519",
            input,
            outcome,
            |client| {
                client
                    .protocol_versions(&[ProtocolVersion::Tls13])
                    .cipher_suites(&[suite])
            },
            |server| {
                server
                    .protocol_versions(&[ProtocolVersion::Tls13])
                    .cipher_suites(&[suite])
            },
        );
    }

    /// The ticket key, the application data, and every secret the client
    /// logged with the key and IV derived from each traffic secret.
    pub fn tls13_secrets<const SUITE: usize>(input: &[u8], reported: &Reported) -> Vec<Secret> {
        let (_, hash, key_len) = SUITES[SUITE];
        let mut secrets = common(input);
        for (label, value) in reported
            .iter()
            .filter(|(label, _)| !label.starts_with("public "))
        {
            secrets.push(secret(label.clone(), value));
            if label.contains("TRAFFIC_SECRET") {
                let mut key = vec![0u8; key_len];
                hkdf_expand_label(hash, value, b"key", b"", &mut key).expect("derives");
                let mut iv = [0u8; 12];
                hkdf_expand_label(hash, value, b"iv", b"", &mut iv).expect("derives");
                if SUITE < 2 {
                    secrets.push(secret(format!("{label} GHASH key"), ghash_key(&key)));
                }
                secrets.push(secret(format!("{label} key"), key));
                secrets.push(secret(format!("{label} IV"), iv));
            }
            if label.contains("HANDSHAKE_TRAFFIC_SECRET") {
                let mut finished = vec![0u8; hash.output_len()];
                hkdf_expand_label(hash, value, b"finished", b"", &mut finished).expect("derives");
                let name = format!("{label} Finished key");
                secrets.extend(hmac_key_secrets(&name, &finished, hash.block_len()));
                secrets.push(secret(name, finished));
            }
        }
        secrets
    }

    fn common(input: &[u8]) -> Vec<Secret> {
        vec![
            secret("ticket key", &input[16..48]),
            secret("client's application data", &input[48..104]),
            secret("server's application data", &input[104..160]),
        ]
    }

    pub fn tls12(input: &[u8], outcome: &mut Outcome) {
        let suite = [Tls12CipherSuite::EcdheEcdsaAes128GcmSha256];
        connect(
            "ecdsa_secp256r1_sha256",
            input,
            outcome,
            |client| {
                client
                    .protocol_versions(&[ProtocolVersion::Tls12])
                    .tls12_cipher_suites(&suite)
            },
            |server| {
                server
                    .protocol_versions(&[ProtocolVersion::Tls12])
                    .tls12_cipher_suites(&suite)
            },
        );
    }

    /// The ticket key, the application data, the master secret, and the
    /// write keys of the key block (RFC 5246 section 6.3).
    pub fn tls12_secrets(input: &[u8], reported_values: &Reported) -> Vec<Secret> {
        let master = reported(reported_values, "CLIENT_RANDOM");
        let mut seed = reported(reported_values, "public server random").to_vec();
        seed.extend_from_slice(reported(reported_values, "public client random"));
        let mut label_seed = b"key expansion".to_vec();
        label_seed.extend_from_slice(&seed);
        let mut block = [0u8; 40];
        tls1_prf::derive::<Sha256>(master, &label_seed, &mut block).expect("derives");
        let mut secrets = common(input);
        secrets.extend(hmac_key_secrets("master secret", master, 64));
        secrets.extend([
            secret("master secret", master),
            secret("client write key", &block[..16]),
            secret("server write key", &block[16..32]),
            secret("client GHASH key", ghash_key(&block[..16])),
            secret("server GHASH key", ghash_key(&block[16..32])),
        ]);
        secrets
    }
}

/// Encrypted PKCS #8 and PKCS #12 files. The input is a P-256 private key
/// and the password.
mod pkcs {
    use oxi_ssl::hash::pbkdf2;
    use oxi_ssl::pkcs::pkcs12::{BagValue, Export, ExportOptions, KeyBag, Limits, Pfx};
    use oxi_ssl::pkcs::{EncryptOptions, EncryptedPrivateKeyInfo, PrivateKey};
    use oxi_ssl::pkey::ec::{self, Curve};
    use oxi_ssl::rand::SystemRng;

    use super::{
        Outcome, Reported, Secret, Zeroizing, black_box, hmac_key_secrets, reported, secret, to_hex,
    };

    fn key(input: &[u8]) -> PrivateKey {
        PrivateKey::from(ec::PrivateKey::from_bytes(Curve::P256, &input[..32]).expect("a key"))
    }

    /// The password: 16 printable ASCII characters, so that its BMPString
    /// form is plain.
    fn password(input: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(input[32..48].iter().map(|byte| b'!' + byte % 94).collect())
    }

    pub fn pkcs8(input: &[u8], outcome: &mut Outcome) {
        let password = password(input);
        let der = key(input)
            .to_encrypted_der(&password, &EncryptOptions::default(), &mut SystemRng)
            .expect("encrypts");
        let loaded = PrivateKey::from_encrypted_der(&der, &password).expect("decrypts");
        black_box(&loaded);
        outcome
            .reported
            .push(("public file".to_string(), to_hex(&der)));
    }

    /// The key, the password and its HMAC keying, and the key the password
    /// derives for the cipher.
    pub fn pkcs8_secrets(input: &[u8], reported_values: &Reported) -> Vec<Secret> {
        let file = reported(reported_values, "public file");
        let parameters = EncryptedPrivateKeyInfo::from_der(file)
            .and_then(|info| info.parameters())
            .expect("PBES2 parameters");
        let password = password(input);
        let mut kek = vec![0u8; parameters.cipher.key_len()];
        pbkdf2::derive_dyn(
            parameters.prf.digest(),
            &password,
            &parameters.salt,
            parameters.iterations.get(),
            &mut kek,
        )
        .expect("derives");
        let mut secrets = vec![
            secret("private key", &input[..32]),
            secret("password", &password),
            secret("key-encryption key", kek),
        ];
        secrets.extend(hmac_key_secrets("password", &password, 64));
        secrets
    }

    pub fn pkcs12(input: &[u8], _: &mut Outcome) {
        let password = password(input);
        let mut export = Export::default();
        export.key = Some(KeyBag::from_key(&key(input)));
        let der = export
            .to_der(Some(&password), &ExportOptions::openssl(), &mut SystemRng)
            .expect("exports");
        let pfx = Pfx::from_der(&der, &Limits::default()).expect("reads");
        let (_, bags) = pfx.decrypt_all(&password).expect("decrypts");
        let mut keys = 0;
        for bag in bags {
            let key = match &bag.value {
                BagValue::ShroudedKey(shrouded) => pfx
                    .decrypt_key(shrouded, Some(&password))
                    .expect("decrypts"),
                BagValue::Key(key) => KeyBag::from_der(key.as_der()).expect("a key bag"),
                _ => continue,
            };
            black_box(PrivateKey::from_der(key.as_der()).expect("a key"));
            keys += 1;
        }
        assert_eq!(keys, 1, "the file holds one key");
    }

    /// The key, and the password as given and as the BMPString PKCS #12's
    /// key derivation reads.
    pub fn pkcs12_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let password = password(input);
        let bmp: Vec<u8> = password
            .iter()
            .flat_map(|&byte| [0, byte])
            .chain([0, 0])
            .collect();
        let mut secrets = vec![
            secret("private key", &input[..32]),
            secret("password", &password),
            secret("password as a BMPString", bmp),
        ];
        secrets.extend(hmac_key_secrets("password", &password, 64));
        secrets
    }
}

/// Keyed and unkeyed BLAKE2, KMAC, and SipHash. The input is the key, then
/// the message. The library keeps each state on the heap and does not
/// expose it, so the parent computes the states from the specifications
/// (RFC 7693, SP 800-185, and SipHash's paper) and checks each against the
/// library's output first.
mod macs {
    use oxi_ssl::hash::{
        Blake2b, Blake2b512, Blake2bMac, Blake2s, Blake2s256, Blake2sMac, Digest, Kmac128, Kmac256,
        SipHash, keccak_f1600, sha256,
    };

    use super::{Outcome, Reported, Secret, Zeroizing, black_box, secret};

    /// BLAKE2b's initial value, SHA-512's.
    const BLAKE2B_IV: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];

    /// The message schedule's permutations (RFC 7693 section 2.7).
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];

    /// The columns and diagonals G mixes, in order.
    const MIXES: [[usize; 4]; 8] = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ];

    /// Defines `$name(key, message, out_len)`: the chaining value of
    /// BLAKE2 with `$word` words after each block it compresses, the key's
    /// block first, as little-endian bytes. The last is the output.
    macro_rules! blake2_chain {
        ($name:ident, $word:ty, $rounds:literal, [$r1:literal, $r2:literal, $r3:literal, $r4:literal]) => {
            fn $name(iv: [$word; 8], key: &[u8], message: &[u8], out_len: usize) -> Vec<Vec<u8>> {
                const WORD: usize = core::mem::size_of::<$word>();
                const BLOCK: usize = 16 * WORD;
                let mut h = iv;
                h[0] ^= 0x0101_0000 ^ ((key.len() as $word) << 8) ^ out_len as $word;
                let mut data = Vec::new();
                if !key.is_empty() {
                    data.extend_from_slice(key);
                    data.resize(BLOCK, 0);
                }
                data.extend_from_slice(message);
                let blocks = data.len().div_ceil(BLOCK).max(1);
                let mut states = Vec::new();
                for index in 0..blocks {
                    let start = index * BLOCK;
                    let end = data.len().min(start + BLOCK);
                    let mut block = [0u8; BLOCK];
                    block[..end - start].copy_from_slice(&data[start..end]);
                    let m: [$word; 16] = core::array::from_fn(|i| {
                        <$word>::from_le_bytes(*super::array(&block[WORD * i..WORD * (i + 1)]))
                    });
                    let mut v = [0; 16];
                    v[..8].copy_from_slice(&h);
                    v[8..].copy_from_slice(&iv);
                    let count = end as u128;
                    v[12] ^= count as $word;
                    v[13] ^= (count >> (8 * WORD)) as $word;
                    if index + 1 == blocks {
                        v[14] = !v[14];
                    }
                    for round in 0..$rounds {
                        let s = &SIGMA[round % 10];
                        for (i, [a, b, c, d]) in MIXES.into_iter().enumerate() {
                            v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[s[2 * i]]);
                            v[d] = (v[d] ^ v[a]).rotate_right($r1);
                            v[c] = v[c].wrapping_add(v[d]);
                            v[b] = (v[b] ^ v[c]).rotate_right($r2);
                            v[a] = v[a].wrapping_add(v[b]).wrapping_add(m[s[2 * i + 1]]);
                            v[d] = (v[d] ^ v[a]).rotate_right($r3);
                            v[c] = v[c].wrapping_add(v[d]);
                            v[b] = (v[b] ^ v[c]).rotate_right($r4);
                        }
                    }
                    for i in 0..8 {
                        h[i] ^= v[i] ^ v[i + 8];
                    }
                    states.push(h.iter().flat_map(|word| word.to_le_bytes()).collect());
                }
                states
            }
        };
    }

    blake2_chain!(blake2b_chain, u64, 12, [32, 24, 16, 63]);
    blake2_chain!(blake2s_chain, u32, 10, [16, 12, 8, 7]);

    /// The keyed MAC (tag and verify), the fixed-length digest, and the
    /// half-length digest of the message, as one BLAKE2 variant runs them.
    macro_rules! blake2_run {
        ($mac:ty, $fixed:ty, $var:ty, $full:literal, $input:expr) => {{
            let (key, message) = $input.split_at($full);
            let mut mac = <$mac>::new(key, $full, &[], &[]).expect("a key");
            mac.update(message);
            let mut tag = Zeroizing::new([0u8; $full]);
            mac.finalize_into(&mut *tag).expect("a tag");
            mac.update(message);
            assert!(mac.verify(&*tag), "the tag verifies");
            let mut hash = <$fixed>::default();
            hash.update(message);
            let mut out = Zeroizing::new(<$fixed>::ZEROED_OUTPUT);
            hash.finalize_into(&mut out);
            let mut half = <$var>::new($full / 2).expect("a length");
            half.update(message);
            let mut half_out = Zeroizing::new([0u8; $full / 2]);
            half.finalize_into(&mut *half_out).expect("an output");
            black_box((&mac, &tag, &hash, &out, &half, &half_out));
            [
                Zeroizing::new(tag.to_vec()),
                Zeroizing::new(AsRef::<[u8]>::as_ref(&*out).to_vec()),
                Zeroizing::new(half_out.to_vec()),
            ]
        }};
    }

    /// The key, the message, and every chaining value of the three runs,
    /// each run's last checked against the library's output.
    fn blake2_secrets(
        key: &[u8],
        message: &[u8],
        chain: impl Fn(&[u8], &[u8], usize) -> Vec<Vec<u8>>,
        full: usize,
        outputs: [Zeroizing<Vec<u8>>; 3],
    ) -> Vec<Secret> {
        let mut secrets = vec![secret("key", key), secret("message", message)];
        let runs = [
            ("keyed", key, full),
            ("unkeyed", &[][..], full),
            ("half-length", &[][..], full / 2),
        ];
        for ((label, key, len), output) in runs.into_iter().zip(outputs) {
            let states = chain(key, message, len);
            let last = states.last().expect("a block");
            assert_eq!(last[..len], **output, "the {label} chaining values");
            for (index, state) in states.iter().enumerate() {
                secrets.push(secret(format!("{label} chaining value {index}"), state));
            }
        }
        secrets
    }

    pub fn blake2b(input: &[u8], _: &mut Outcome) {
        blake2_run!(Blake2bMac, Blake2b512, Blake2b, 64, input);
    }

    pub fn blake2b_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let outputs = blake2_run!(Blake2bMac, Blake2b512, Blake2b, 64, input);
        let (key, message) = input.split_at(64);
        let chain = |key: &[u8], message: &[u8], len| blake2b_chain(BLAKE2B_IV, key, message, len);
        blake2_secrets(key, message, chain, 64, outputs)
    }

    pub fn blake2s(input: &[u8], _: &mut Outcome) {
        blake2_run!(Blake2sMac, Blake2s256, Blake2s, 32, input);
    }

    pub fn blake2s_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let outputs = blake2_run!(Blake2sMac, Blake2s256, Blake2s, 32, input);
        let (key, message) = input.split_at(32);
        let chain = |key: &[u8], message: &[u8], len| blake2s_chain(sha256::IV, key, message, len);
        blake2_secrets(key, message, chain, 32, outputs)
    }

    /// The customization string the KMAC cases use.
    const CUSTOM: &[u8] = b"a customization string";

    /// left_encode (SP 800-185 section 2.3.1).
    fn left_encode(x: usize) -> Vec<u8> {
        let bytes = (x as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|&&byte| byte == 0).count().min(7);
        let mut out = vec![(8 - skip) as u8];
        out.extend_from_slice(&bytes[skip..]);
        out
    }

    /// right_encode (SP 800-185 section 2.3.1).
    fn right_encode(x: usize) -> Vec<u8> {
        let mut out = left_encode(x);
        out.rotate_left(1);
        out
    }

    /// encode_string (SP 800-185 section 2.3.2).
    fn encode_string(bytes: &[u8]) -> Vec<u8> {
        let mut out = left_encode(8 * bytes.len());
        out.extend_from_slice(bytes);
        out
    }

    /// bytepad (SP 800-185 section 2.3.3).
    fn bytepad(parts: &[&[u8]], rate: usize) -> Vec<u8> {
        let mut out = left_encode(rate);
        for part in parts {
            out.extend_from_slice(part);
        }
        out.resize(out.len().next_multiple_of(rate), 0);
        out
    }

    /// Absorbs whole `rate`-byte blocks into `lanes`, and returns the lanes
    /// as they were before the last permutation.
    fn absorb(lanes: &mut [u64; 25], data: &[u8], rate: usize) -> [u64; 25] {
        let mut before = *lanes;
        for block in data.chunks(rate) {
            for (lane, word) in lanes.iter_mut().zip(block.chunks(8)) {
                *lane ^= u64::from_le_bytes(*super::array(word));
            }
            before = *lanes;
            keccak_f1600(lanes);
        }
        before
    }

    fn lane_bytes(lanes: &[u64; 25]) -> Vec<u8> {
        lanes.iter().flat_map(|lane| lane.to_le_bytes()).collect()
    }

    const KMAC_RATES: [usize; 2] = [168, 136];

    /// KMAC's tag, then its XOF output, and the tag verified, under the
    /// input's key.
    fn kmac_run<const SET: usize>(input: &[u8]) -> [Zeroizing<Vec<u8>>; 2] {
        let (key, message) = input.split_at(32);
        let mut tag = Zeroizing::new(vec![0u8; 32 * (SET + 1)]);
        let mut xof = Zeroizing::new(vec![0u8; 64]);
        if SET == 0 {
            let mut mac = Kmac128::new(key, CUSTOM).expect("a key");
            mac.update(message);
            mac.finalize_into(&mut tag);
            mac.update(message);
            assert!(mac.verify(&tag), "the tag verifies");
            mac.update(message);
            mac.finalize_xof_into(&mut xof);
            black_box(&mac);
        } else {
            let mut mac = Kmac256::new(key, CUSTOM).expect("a key");
            mac.update(message);
            mac.finalize_into(&mut tag);
            mac.update(message);
            assert!(mac.verify(&tag), "the tag verifies");
            mac.update(message);
            mac.finalize_xof_into(&mut xof);
            black_box(&mac);
        }
        [tag, xof]
    }

    pub fn kmac<const SET: usize>(input: &[u8], _: &mut Outcome) {
        black_box(kmac_run::<SET>(input));
    }

    /// The key, the message, the keyed state before and after its last
    /// permutation, and the outputs; the keyed state is checked by
    /// finishing it to the library's tag.
    pub fn kmac_secrets<const SET: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let rate = KMAC_RATES[SET];
        let (key, message) = input.split_at(32);
        let [tag, xof] = kmac_run::<SET>(input);
        let mut keyed = [0u64; 25];
        let mut prefix = bytepad(&[&encode_string(b"KMAC"), &encode_string(CUSTOM)], rate);
        prefix.extend(bytepad(&[&encode_string(key)], rate));
        let before = absorb(&mut keyed, &prefix, rate);
        let mut rest = message.to_vec();
        rest.extend(right_encode(8 * tag.len()));
        rest.push(0x04);
        rest.resize(rest.len().next_multiple_of(rate), 0);
        *rest.last_mut().expect("a byte") |= 0x80;
        let mut finished = keyed;
        absorb(&mut finished, &rest, rate);
        assert_eq!(lane_bytes(&finished)[..tag.len()], **tag, "the keyed state");
        vec![
            secret("key", key),
            secret("message", message),
            secret("keyed state", lane_bytes(&keyed)),
            secret("keyed state before its permutation", lane_bytes(&before)),
            secret("tag", &*tag),
            secret("XOF output", &*xof),
        ]
    }

    /// SipHash's four words after the key, after each message word, and
    /// before finalization, with the output: SipHash-2-4 with a 16-byte or
    /// an 8-byte output.
    fn siphash_states(key: &[u8], message: &[u8], out_len: usize) -> (Vec<Vec<u8>>, Vec<u8>) {
        fn round(v: &mut [u64; 4]) {
            v[0] = v[0].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(13) ^ v[0];
            v[0] = v[0].rotate_left(32);
            v[2] = v[2].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(16) ^ v[2];
            v[0] = v[0].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(21) ^ v[0];
            v[2] = v[2].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(17) ^ v[2];
            v[2] = v[2].rotate_left(32);
        }
        let bytes = |v: &[u64; 4]| v.iter().flat_map(|word| word.to_le_bytes()).collect();
        let k0 = u64::from_le_bytes(*super::array(&key[..8]));
        let k1 = u64::from_le_bytes(*super::array(&key[8..]));
        let mut v = [
            k0 ^ 0x736f_6d65_7073_6575,
            k1 ^ 0x646f_7261_6e64_6f6d,
            k0 ^ 0x6c79_6765_6e65_7261,
            k1 ^ 0x7465_6462_7974_6573,
        ];
        if out_len == 16 {
            v[1] ^= 0xee;
        }
        let mut states = vec![bytes(&v)];
        let (words, rest) = message.as_chunks::<8>();
        let mut last = [0u8; 8];
        last[..rest.len()].copy_from_slice(rest);
        last[7] = message.len() as u8;
        for word in words.iter().chain([&last]) {
            let m = u64::from_le_bytes(*word);
            v[3] ^= m;
            round(&mut v);
            round(&mut v);
            v[0] ^= m;
            states.push(bytes(&v));
        }
        v[2] ^= if out_len == 16 { 0xee } else { 0xff };
        let mut out = Vec::new();
        for half in 0..out_len / 8 {
            if half == 1 {
                v[1] ^= 0xdd;
            }
            for _ in 0..4 {
                round(&mut v);
            }
            out.extend_from_slice(&(v[0] ^ v[1] ^ v[2] ^ v[3]).to_le_bytes());
        }
        (states, out)
    }

    /// SipHash-2-4 of the message with a 16-byte and an 8-byte output.
    fn siphash_run(input: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
        let (key, message) = input.split_at(16);
        let mut outputs = Vec::new();
        for len in [16, 8] {
            let mut mac = SipHash::new(key, len, 0, 0).expect("a key");
            mac.update(&message[..20]);
            mac.update(&message[20..]);
            let mut out = Zeroizing::new(vec![0u8; len]);
            mac.finalize_into(&mut out).expect("an output");
            mac.update(message);
            assert!(mac.verify(&out), "the output verifies");
            black_box(&mac);
            outputs.push(out);
        }
        outputs
    }

    pub fn siphash(input: &[u8], _: &mut Outcome) {
        black_box(siphash_run(input));
    }

    /// The key, the message, and each state of both output lengths, checked
    /// against the library's outputs.
    pub fn siphash_secrets(input: &[u8], _: &Reported) -> Vec<Secret> {
        let (key, message) = input.split_at(16);
        let outputs = siphash_run(input);
        let mut secrets = vec![secret("key", key), secret("message", message)];
        for (len, output) in [16, 8].into_iter().zip(outputs) {
            let (states, out) = siphash_states(key, message, len);
            assert_eq!(out, **output, "the {len}-byte states");
            for (index, state) in states.iter().enumerate() {
                secrets.push(secret(format!("{len}-byte state {index}"), state));
            }
            secrets.push(secret(format!("{len}-byte output"), out));
        }
        secrets
    }
}

/// Argon2 (RFC 9106) over two lanes of 16 KiB each, two passes. The input
/// is the password, then the secret value K.
mod argon2 {
    use oxi_ssl::hash::argon2::{self, Limits, Params, Variant, Version};
    use oxi_ssl::hash::{Blake2b, Blake2b512};

    use super::{Outcome, Reported, Secret, Zeroizing, black_box, digest, secret};

    const SALT: &[u8] = b"a public salt";
    const AD: &[u8] = b"associated data";
    const TAG_LEN: usize = 32;

    const VARIANTS: [Variant; 3] = [Variant::Argon2d, Variant::Argon2i, Variant::Argon2id];

    fn params<const V: usize>() -> Params {
        Params {
            variant: VARIANTS[V],
            passes: 2,
            memory_kib: 32,
            lanes: 2,
            version: Version::V0x13,
        }
    }

    fn tag<const V: usize>(input: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(vec![0u8; TAG_LEN]);
        argon2::derive(
            &input[..32],
            SALT,
            &input[32..],
            AD,
            &params::<V>(),
            &Limits::default(),
            &mut out,
        )
        .expect("derives");
        out
    }

    pub fn derive<const V: usize>(input: &[u8], _: &mut Outcome) {
        black_box(tag::<V>(input));
    }

    /// BLAKE2b with a `len`-byte output of `parts`, concatenated.
    fn blake2b(len: usize, parts: &[&[u8]]) -> Vec<u8> {
        let mut hash = Blake2b::new(len).expect("a length");
        for part in parts {
            hash.update(part);
        }
        let mut out = vec![0u8; len];
        hash.finalize_into(&mut out).expect("an output");
        out
    }

    /// H' (RFC 9106 section 3.3) of `parts` for a 1 KiB block: the block,
    /// and each V_i it is cut from.
    fn h_prime(parts: &[&[u8]]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let length = 1024u32.to_le_bytes();
        let mut first: Vec<&[u8]> = vec![&length];
        first.extend_from_slice(parts);
        let mut vs = vec![blake2b(64, &first)];
        for _ in 2..=31 {
            let next = blake2b(64, &[vs.last().expect("a V")]);
            vs.push(next);
        }
        let mut block: Vec<u8> = vs[..30].iter().flat_map(|v| v[..32].to_vec()).collect();
        block.extend_from_slice(&vs[30]);
        (block, vs)
    }

    /// The password, K, H_0, the first two blocks of each lane with the
    /// values of H' they come from, and the tag.
    pub fn secrets<const V: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let params = params::<V>();
        let (password, key) = input.split_at(32);
        let mut h0_input = Vec::new();
        let y = V as u32;
        for word in [
            params.lanes,
            TAG_LEN as u32,
            params.memory_kib,
            params.passes,
            0x13,
            y,
        ] {
            h0_input.extend_from_slice(&word.to_le_bytes());
        }
        for part in [password, SALT, key, AD] {
            h0_input.extend_from_slice(&(part.len() as u32).to_le_bytes());
            h0_input.extend_from_slice(part);
        }
        let h0 = digest::<Blake2b512>(&[&h0_input]);
        let mut secrets = vec![
            secret("password", password),
            secret("K", key),
            secret("H_0", &h0),
            secret("tag", &*tag::<V>(input)),
        ];
        for lane in 0..params.lanes {
            for column in 0u32..2 {
                let (block, vs) = h_prime(&[&h0, &column.to_le_bytes(), &lane.to_le_bytes()]);
                secrets.push(secret(format!("B[{lane}][{column}]"), block));
                for (index, v) in vs.iter().enumerate() {
                    secrets.push(secret(format!("V_{} of B[{lane}][{column}]", index + 1), v));
                }
            }
        }
        secrets
    }
}

/// The key derivation functions that run under the hash crate's
/// `KDF_STACK_WORDS`, over each digest that came with them: MD5,
/// RIPEMD-160, BLAKE2b-512, BLAKE2s-256, and SHA3-256 for Keccak. The input
/// is the secret Z every one of them takes.
mod digests {
    use oxi_ssl::hash::sshkdf::KeyType;
    use oxi_ssl::hash::{Digest, hkdf, hmac_drbg, kbkdf, pbkdf2, sshkdf, sskdf, tls1_prf, x963kdf};

    use super::{Outcome, Reported, Secret, Zeroizing, black_box, hmac, secret};

    const SALT: &[u8] = b"a public salt";
    const INFO: &[u8] = b"public fixed information";
    const SEED: &[u8] = b"a public seed of the TLS PRF";
    const EXCHANGE_HASH: &[u8] = b"a public SSH exchange hash";
    const SESSION_ID: &[u8] = b"a public SSH session id";
    const NONCE: &[u8] = b"a public nonce";
    const OUT: usize = 48;

    const NAMES: [&str; 9] = [
        "PBKDF2",
        "HKDF",
        "SSKDF hash",
        "SSKDF HMAC",
        "X9.63",
        "TLS1-PRF",
        "KBKDF",
        "SSHKDF",
        "HMAC-DRBG-KDF",
    ];

    /// Each KDF's output over `D`, in `NAMES`' order.
    fn outputs<D: Digest>(z: &[u8]) -> Zeroizing<Vec<[u8; OUT]>> {
        let mut out = Zeroizing::new(vec![[0u8; OUT]; 9]);
        let [
            pbkdf2,
            hkdf,
            sskdf_hash,
            sskdf_hmac,
            x963,
            prf,
            kbkdf,
            sshkdf,
            drbg,
        ] = &mut out[..]
        else {
            unreachable!("nine outputs")
        };
        pbkdf2::derive::<D>(z, SALT, 2, pbkdf2).expect("PBKDF2");
        hkdf::derive::<D>(SALT, z, INFO, hkdf).expect("HKDF");
        sskdf::derive_hash::<D>(z, INFO, sskdf_hash).expect("SSKDF hash");
        sskdf::derive_hmac::<D>(z, INFO, SALT, sskdf_hmac).expect("SSKDF HMAC");
        x963kdf::derive::<D>(z, INFO, x963).expect("X9.63");
        tls1_prf::derive::<D>(z, SEED, prf).expect("TLS1-PRF");
        let params = kbkdf::Params {
            label: SALT,
            context: INFO,
            ..kbkdf::Params::default()
        };
        kbkdf::derive_hmac::<D>(z, &params, kbkdf).expect("KBKDF");
        let key_type = KeyType::EncryptionKeyClientToServer;
        sshkdf::derive::<D>(z, EXCHANGE_HASH, SESSION_ID, key_type, sshkdf);
        hmac_drbg::derive::<D>(z, NONCE, drbg).expect("HMAC-DRBG-KDF");
        out
    }

    pub fn derive<D: Digest>(input: &[u8], _: &mut Outcome) {
        black_box(outputs::<D>(input));
    }

    /// `key` XOR ipad and XOR opad, in `D`'s block.
    fn keying<D: Digest>(name: &str, key: &[u8]) -> Vec<Secret> {
        let mut block = key.to_vec();
        block.resize(D::BLOCK_LEN, 0);
        [(0x36u8, "ipad"), (0x5c, "opad")]
            .into_iter()
            .map(|(pad, label)| {
                let padded: Vec<u8> = block.iter().map(|byte| byte ^ pad).collect();
                secret(format!("{name} XOR {label}"), padded)
            })
            .collect()
    }

    /// Z and its HMAC keying, every output, HKDF's PRK and its keying,
    /// PBKDF2's U_1, the TLS PRF's A(1) and A(2), and HMAC_DRBG's every K
    /// and V, checked against the library's output.
    pub fn secrets<D: Digest>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let z = input;
        let outputs = outputs::<D>(z);
        let mut secrets = vec![secret("Z", z)];
        secrets.extend(keying::<D>("Z", z));
        for (name, output) in NAMES.iter().zip(outputs.iter()) {
            secrets.push(secret(format!("{name} output"), output));
        }
        let prk = hmac::<D>(SALT, &[z]);
        secrets.extend(keying::<D>("PRK", &prk));
        secrets.push(secret("PRK", prk));
        secrets.push(secret(
            "PBKDF2 U_1",
            hmac::<D>(z, &[SALT, &1u32.to_be_bytes()]),
        ));
        let a1 = hmac::<D>(z, &[SEED]);
        let a2 = hmac::<D>(z, &[&a1]);
        secrets.push(secret("TLS1-PRF A(1)", &a1));
        secrets.push(secret("TLS1-PRF A(2)", &a2));
        // HMAC_DRBG (SP 800-90A section 10.1.2): instantiate, one request,
        // and the update that ends it.
        let mut k = vec![0u8; D::OUTPUT_LEN];
        let mut v = vec![1u8; D::OUTPUT_LEN];
        let mut states = Vec::new();
        for round in [0u8, 1] {
            k = hmac::<D>(&k, &[&v, &[round], z, NONCE]);
            v = hmac::<D>(&k, &[&v]);
            states.push((k.clone(), v.clone()));
        }
        let mut generated = Vec::new();
        while generated.len() < OUT {
            v = hmac::<D>(&k, &[&v]);
            generated.extend_from_slice(&v);
            states.push((k.clone(), v.clone()));
        }
        k = hmac::<D>(&k, &[&v, &[0]]);
        v = hmac::<D>(&k, &[&v]);
        states.push((k, v));
        assert_eq!(generated[..OUT], outputs[8], "HMAC_DRBG's states");
        for (index, (k, v)) in states.into_iter().enumerate() {
            secrets.extend(keying::<D>(&format!("HMAC_DRBG K {index}"), &k));
            secrets.push(secret(format!("HMAC_DRBG K {index}"), k));
            secrets.push(secret(format!("HMAC_DRBG V {index}"), v));
        }
        secrets
    }
}

/// CMS enveloped messages, built and decrypted in the child: each recipient
/// kind under each content cipher OpenSSL's `cms` command writes by default
/// or names, with the system's generator recorded. The input is the
/// content, the key-encryption key, and the password.
mod cms {
    use oxi_ssl::cms::{
        Content, ContentCipher, ContentInfo, DecryptOptions, DecryptionKey, EnvelopedDataBuilder,
        KeyTransportPadding, KeyWrap, Recipient, RecipientInfo,
    };
    use oxi_ssl::hash::{Sha1, Sha256, hkdf, pbkdf2, x963kdf};
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::{ec, x25519};
    use oxi_ssl::symm::{Aes, AesKw};
    use oxi_ssl::x509::Certificate;

    use super::{
        Outcome, Recorder, Reported, Secret, Zeroizing, array, black_box, hmac, reported, secret,
        secret_draws, to_hex,
    };
    use crate::kat;

    const CIPHERS: [ContentCipher; 4] = [
        ContentCipher::Aes256Cbc,
        ContentCipher::Aes128Gcm,
        ContentCipher::DesEde3Cbc,
        ContentCipher::ChaCha20Poly1305,
    ];

    /// The recipient kinds, by the holder's fixture where there is one:
    /// key transport with PKCS #1 v1.5 and with OAEP, key agreement on
    /// P-256 and X25519, a key-encryption key, a password, and ML-KEM-768.
    const HOLDERS: [&str; 7] = ["RSA", "RSA", "ecdh", "x25519", "", "", "kem"];
    const KTRI: usize = 0;
    const KTRI_OAEP: usize = 1;
    const KARI_P256: usize = 2;
    const KARI_X25519: usize = 3;
    const KEKRI: usize = 4;
    const PWRI: usize = 5;

    const KEK_ID: &[u8] = b"a KEK identifier";

    fn fixture(kind: &str, name: &str) -> Vec<u8> {
        let path = kat::vectors_dir()
            .join("oracle")
            .join("4.1.1")
            .join("cms")
            .join(kind)
            .join(format!("{name}.pem"));
        std::fs::read(path).expect("a fixture")
    }

    fn content(input: &[u8]) -> &[u8] {
        &input[..100]
    }

    fn kek(input: &[u8]) -> &[u8] {
        &input[100..132]
    }

    /// The password: 16 printable ASCII characters.
    fn password(input: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            input[132..148]
                .iter()
                .map(|byte| b'!' + byte % 94)
                .collect(),
        )
    }

    pub fn run<const KIND: usize, const CIPHER: usize>(input: &[u8], outcome: &mut Outcome) {
        let holder = HOLDERS[KIND];
        let certificate = (!holder.is_empty())
            .then(|| Certificate::from_pem(&fixture("certs", holder)).expect("a certificate"));
        let key = (!holder.is_empty())
            .then(|| PrivateKey::from_pem(&fixture("keys", holder)).expect("a key"));
        let password = password(input);
        let recipient = match KIND {
            KEKRI => Recipient::kek(kek(input), KEK_ID),
            PWRI => Recipient::password(&password),
            KTRI_OAEP => Recipient::certificate(certificate.as_ref().expect("a certificate"))
                .padding(KeyTransportPadding::oaep()),
            _ => Recipient::certificate(certificate.as_ref().expect("a certificate")),
        };
        let recorder = Recorder::default();
        let message = EnvelopedDataBuilder::new(content(input))
            .cipher(CIPHERS[CIPHER])
            .recipient(recipient)
            .build(&mut recorder.clone())
            .expect("builds");
        let decryption = match KIND {
            KEKRI => DecryptionKey::Secret {
                key: kek(input),
                id: Some(KEK_ID),
            },
            PWRI => DecryptionKey::Password(&password),
            _ => DecryptionKey::PrivateKey {
                key: key.as_ref().expect("a key"),
                certificate: certificate.as_ref(),
            },
        };
        let options = DecryptOptions::default();
        let plain = message
            .decrypt(&decryption, &options, &mut recorder.clone())
            .expect("decrypts");
        assert_eq!(**plain, *content(input), "the content");
        drop(plain);
        if KIND == KTRI || KIND == KTRI_OAEP {
            // Another RSA key: its padding check fails, and the
            // countermeasure's random key stands in for the content key.
            let other = PrivateKey::from_pem(&fixture("keys", "rsa2")).expect("a key");
            let wrong = DecryptionKey::PrivateKey {
                key: &other,
                certificate: None,
            };
            black_box(
                message
                    .decrypt(&wrong, &options, &mut recorder.clone())
                    .ok(),
            );
        }
        outcome
            .reported
            .push(("public message".to_string(), to_hex(message.to_ber())));
        recorder.report(outcome);
    }

    /// A DER SEQUENCE of `body`, which is short.
    fn sequence(body: &[u8]) -> Vec<u8> {
        let mut out = vec![0x30, u8::try_from(body.len()).expect("a short body")];
        out.extend_from_slice(body);
        out
    }

    /// AES key wrap's unwrap of `wrapped` under `kek`.
    fn unwrap(kek: &[u8], wrapped: &[u8]) -> Vec<u8> {
        AesKw::new(Aes::new(kek).expect("an AES key"))
            .unwrap(wrapped)
            .expect("the key-encryption key unwraps the content key")
    }

    /// The content, every draw the message does not show (the content key,
    /// ephemeral keys, padding, blinding, and the countermeasure's random
    /// key), and what the recipient's kind derives: the shared secret and
    /// the key-encryption key, or the password, its HMAC keying, and the
    /// key it derives. Each key-encryption key is checked by unwrapping the
    /// content key with it, where the wrap is AES's.
    pub fn secrets<const KIND: usize, const CIPHER: usize>(
        input: &[u8],
        reported_values: &Reported,
    ) -> Vec<Secret> {
        let message = reported(reported_values, "public message");
        let info = ContentInfo::from_ber(message).expect("the message");
        let recipients = match info.content() {
            Content::EnvelopedData(enveloped) => enveloped.recipient_infos(),
            Content::AuthEnvelopedData(enveloped) => enveloped.recipient_infos(),
            _ => panic!("an enveloped message"),
        };
        let [recipient] = recipients else {
            panic!("one recipient")
        };
        let draws: Vec<&[u8]> = reported_values
            .iter()
            .filter(|(name, _)| name.starts_with("draw "))
            .map(|(_, value)| value.as_slice())
            .collect();
        let mut secrets = vec![secret("content", content(input))];
        secrets.extend(secret_draws(reported_values, message));
        if CIPHERS[CIPHER] == ContentCipher::DesEde3Cbc {
            // A Triple DES key is wrapped with odd parity set (RFC 3217).
            let parity =
                |byte: u8| (byte & 0xfe) | u8::from((byte & 0xfe).count_ones().is_multiple_of(2));
            for draw in draws.iter().filter(|draw| draw.len() == 24) {
                let odd: Vec<u8> = draw.iter().map(|&byte| parity(byte)).collect();
                secrets.push(secret("a 24-byte draw with odd parity", odd));
            }
        }
        let holder = || PrivateKey::from_pem(&fixture("keys", HOLDERS[KIND])).expect("a key");
        let wrap = KeyWrap::for_cipher(CIPHERS[CIPHER]);
        let (kek, wrapped) = match recipient {
            RecipientInfo::KeyTransport(_) => return secrets,
            RecipientInfo::KeyAgreement(kari) => {
                let public = kari.originator().public_key().expect("an ephemeral key");
                let shared = match holder() {
                    PrivateKey::Ec { key, .. } => {
                        let peer =
                            ec::PublicKey::from_sec1(ec::Curve::P256, public).expect("a point");
                        key.diffie_hellman(&peer)
                            .expect("agrees")
                            .as_bytes()
                            .to_vec()
                    }
                    PrivateKey::X25519(key) => {
                        let peer = x25519::PublicKey::from_bytes(array(public));
                        key.diffie_hellman(&peer)
                            .expect("agrees")
                            .as_bytes()
                            .to_vec()
                    }
                    _ => panic!("a key agreement key"),
                };
                // ECC-CMS-SharedInfo (RFC 5753 section 7.2), with no ukm.
                let mut body = wrap.identifier().to_der();
                body.extend_from_slice(&[0xa2, 0x06, 0x04, 0x04]);
                body.extend_from_slice(&(8 * wrap.kek_len() as u32).to_be_bytes());
                let shared_info = sequence(&body);
                let mut kek = vec![0u8; wrap.kek_len()];
                // OpenSSL's default schemes: X9.63 over SHA-1 on P-256, over
                // SHA-256 on X25519.
                match KIND {
                    KARI_P256 => x963kdf::derive::<Sha1>(&shared, &shared_info, &mut kek),
                    KARI_X25519 => x963kdf::derive::<Sha256>(&shared, &shared_info, &mut kek),
                    _ => unreachable!("a key agreement kind"),
                }
                .expect("derives");
                secrets.push(secret("shared secret", shared));
                let wrapped = kari.recipient_encrypted_keys()[0].encrypted_key().to_vec();
                (kek, wrapped)
            }
            RecipientInfo::Kek(kekri) => (kek(input).to_vec(), kekri.encrypted_key().to_vec()),
            RecipientInfo::Password(pwri) => {
                let parameters = pwri
                    .key_derivation_algorithm()
                    .and_then(|algorithm| algorithm.parameters())
                    .expect("PBKDF2's parameters");
                // PBKDF2-params (RFC 8018 appendix A.2) as OpenSSL writes
                // them: the salt, the iteration count, and the default PRF,
                // HMAC-SHA-1.
                let fields = &parameters[2..];
                let salt = &fields[2..2 + usize::from(fields[1])];
                let count = &fields[2 + salt.len()..];
                assert_eq!(count[0], 0x02, "an iteration count");
                assert_eq!(
                    count.len(),
                    2 + usize::from(count[1]),
                    "no key length or PRF"
                );
                let iterations = count[2..]
                    .iter()
                    .fold(0u32, |n, &byte| n << 8 | u32::from(byte));
                assert!(draws.contains(&salt), "the salt is a draw");
                let password = password(input);
                let mut kek = vec![0u8; 32];
                pbkdf2::derive::<Sha1>(&password, salt, iterations, &mut kek).expect("derives");
                let u1 = hmac::<Sha1>(&password, &[salt, &1u32.to_be_bytes()]);
                secrets.extend([
                    secret("password", &*password),
                    secret("key-encryption key", kek),
                    secret("PBKDF2's U_1", u1),
                ]);
                let mut block = password.to_vec();
                block.resize(64, 0);
                for (pad, label) in [(0x36u8, "ipad"), (0x5c, "opad")] {
                    let padded: Vec<u8> = block.iter().map(|byte| byte ^ pad).collect();
                    secrets.push(secret(format!("password XOR {label}"), padded));
                }
                return secrets;
            }
            RecipientInfo::Kem(kemri) => {
                let PrivateKey::MlKem(key) = holder() else {
                    panic!("an ML-KEM key")
                };
                let shared = key
                    .decapsulate(kemri.kem_ciphertext())
                    .expect("decapsulates")
                    .as_bytes()
                    .to_vec();
                // CMSORIforKEMOtherInfo (RFC 9629 section 5), with no ukm,
                // under HKDF-SHA-256, the default.
                let kek_len = usize::try_from(kemri.kek_length()).expect("a length");
                let mut body = kemri.wrap().to_der();
                body.extend_from_slice(&[0x02, 0x01, u8::try_from(kek_len).expect("short")]);
                let mut kek = vec![0u8; kek_len];
                hkdf::derive::<Sha256>(&[], &shared, &sequence(&body), &mut kek).expect("derives");
                secrets.push(secret("shared secret", shared));
                (kek, kemri.encrypted_key().to_vec())
            }
            _ => panic!("a known recipient"),
        };
        if wrap != KeyWrap::DesEde3 || KIND == KEKRI {
            let cek = unwrap(&kek, &wrapped);
            assert!(draws.contains(&cek.as_slice()), "the content key is a draw");
            secrets.push(secret("content-encryption key", cek));
        }
        secrets.push(secret("key-encryption key", kek));
        secrets
    }
}

/// PKCS #12 files under a password outside ASCII, written with OpenSSL's
/// legacy schemes (Triple DES under the appendix B derivation, a SHA-1
/// MAC) or its PBES2 defaults, then read with the password, refused under
/// a wrong one, and read again through `decrypt_with`. The input is a P-256
/// private key and the characters of the two passwords.
mod pkcs12 {
    use std::num::NonZeroU32;

    use oxi_ssl::hash::{Algorithm, pbkdf2};
    use oxi_ssl::pkcs::pkcs12::{
        self, BagValue, Encryption, EncryptionScheme, Export, ExportOptions, KeyBag, Limits,
        MacAlgorithm, MacOptions, Pfx, Pkcs12PbeCipher, SafeBag,
    };
    use oxi_ssl::pkcs::{EncryptedPrivateKeyInfo, Pbes2Parameters, PrivateKey};
    use oxi_ssl::pkey::ec::{self, Curve};
    use oxi_ssl::rand::SystemRng;
    use oxi_ssl::symm::{Aes256, DesEde3, Padding, cbc_decrypt};
    use oxi_ssl::x509::Certificate;

    use super::{Outcome, Reported, Secret, Zeroizing, array, black_box, reported, secret, to_hex};
    use crate::kat;

    fn key(input: &[u8]) -> PrivateKey {
        PrivateKey::from(ec::PrivateKey::from_bytes(Curve::P256, &input[..32]).expect("a key"))
    }

    /// A password of a character for each of `bytes`: Latin-1 letters,
    /// Cyrillic letters, and printable ASCII, as UTF-8.
    fn password(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(3 * bytes.len()));
        for &byte in bytes {
            let code = match byte % 3 {
                0 => 0xc0 + u32::from(byte % 32),
                1 => 0x410 + u32::from(byte % 32),
                _ => u32::from(b'!' + byte % 94),
            };
            let mut buf = [0u8; 4];
            let c = char::from_u32(code).expect("a character");
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
        out
    }

    fn passwords(input: &[u8]) -> [Zeroizing<Vec<u8>>; 2] {
        [password(&input[32..44]), password(&input[44..56])]
    }

    fn options<const LEGACY: bool>() -> ExportOptions {
        let mut options = ExportOptions::openssl();
        if LEGACY {
            let iterations = NonZeroU32::new(2048).expect("nonzero");
            let legacy = Encryption::Pkcs12Pbe {
                cipher: Pkcs12PbeCipher::DesEde3Cbc,
                iterations,
            };
            options.key_encryption = Some(legacy);
            options.cert_encryption = Some(legacy);
            options.mac = Some(MacOptions::Hmac {
                digest: Algorithm::Sha1,
                iterations,
                salt_len: 8,
            });
        }
        options
    }

    /// The keys among `bags`, each shrouded one decrypted, each parsed.
    fn open_keys(pfx: &Pfx, bags: &[SafeBag], password: Option<&[u8]>) -> usize {
        let mut keys = 0;
        for bag in bags {
            let key = match &bag.value {
                BagValue::ShroudedKey(shrouded) => {
                    pfx.decrypt_key(shrouded, password).expect("decrypts")
                }
                BagValue::Key(key) => KeyBag::from_der(key.as_der()).expect("a key bag"),
                _ => continue,
            };
            black_box(PrivateKey::from_der(key.as_der()).expect("a key"));
            keys += 1;
        }
        keys
    }

    pub fn run<const LEGACY: bool>(input: &[u8], outcome: &mut Outcome) {
        let [password, wrong] = passwords(input);
        let path = kat::vectors_dir()
            .join("oracle")
            .join("4.1.1")
            .join("cms")
            .join("certs")
            .join("ecdh.pem");
        let certificate =
            Certificate::from_pem(&std::fs::read(path).expect("a fixture")).expect("a certificate");
        let mut export = Export::default();
        export.key = Some(KeyBag::from_key(&key(input)));
        export.certificate = Some(certificate.to_der().to_vec());
        let der = export
            .to_der(Some(&password), &options::<LEGACY>(), &mut SystemRng)
            .expect("exports");
        let pfx = Pfx::from_der(&der, &Limits::default()).expect("reads");
        let (resolved, bags) = pfx.decrypt_all(&password).expect("decrypts");
        assert_eq!(open_keys(&pfx, &bags, resolved.password()), 1, "one key");
        drop(bags);
        let bags = pfx.decrypt_with(resolved.password()).expect("decrypts");
        assert_eq!(open_keys(&pfx, &bags, resolved.password()), 1, "one key");
        drop(bags);
        assert!(pfx.decrypt_all(&wrong).is_err(), "a wrong password fails");
        black_box((&pfx, &resolved));
        outcome
            .reported
            .push(("public file".to_string(), to_hex(&der)));
    }

    /// The depth test's file: a P-256 key and a certificate under the
    /// legacy schemes, Triple DES under appendix B with a SHA-1 MAC, and
    /// the password `password`.
    pub fn legacy_file() -> Vec<u8> {
        let path = kat::vectors_dir()
            .join("oracle")
            .join("4.1.1")
            .join("cms")
            .join("certs")
            .join("ecdh.pem");
        let certificate =
            Certificate::from_pem(&std::fs::read(path).expect("a fixture")).expect("a certificate");
        let mut export = Export::default();
        export.key = Some(KeyBag::from_key(&key(&[7; 32])));
        export.certificate = Some(certificate.to_der().to_vec());
        export
            .to_der(Some(b"password"), &options::<true>(), &mut SystemRng)
            .expect("exports")
    }

    /// Reads [`legacy_file`]'s certificate and key.
    pub fn read_legacy(der: &[u8]) {
        let pfx = Pfx::from_der(der, &Limits::default()).expect("reads");
        let (resolved, bags) = pfx.decrypt_all(b"password").expect("decrypts");
        assert_eq!(open_keys(&pfx, &bags, resolved.password()), 1, "one key");
        black_box((&pfx, &resolved, &bags));
    }

    /// The BMPString PKCS #12's derivation reads: UTF-16, big-endian, with
    /// its terminator.
    fn bmp(utf8: &[u8]) -> Vec<u8> {
        let text = std::str::from_utf8(utf8).expect("UTF-8");
        let mut out: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        out.extend_from_slice(&[0, 0]);
        out
    }

    /// The legacy form OpenSSL tries after the password: its bytes read as
    /// ISO 8859-1, written as UTF-8.
    fn latin1_as_utf8(password: &[u8]) -> Vec<u8> {
        let text: String = password.iter().map(|&byte| char::from(byte)).collect();
        text.into_bytes()
    }

    fn keying(name: &str, key: &[u8], block_len: usize) -> Vec<Secret> {
        let mut block = key.to_vec();
        block.resize(block_len, 0);
        [(0x36u8, "ipad"), (0x5c, "opad")]
            .into_iter()
            .map(|(pad, label)| {
                let padded: Vec<u8> = block.iter().map(|byte| byte ^ pad).collect();
                secret(format!("{name} XOR {label}"), padded)
            })
            .collect()
    }

    /// The Triple DES key and IV of appendix B over SHA-1.
    fn pbe_key_iv(password: &[u8], salt: &[u8], iterations: u32) -> (Vec<u8>, Vec<u8>) {
        let bmp = bmp(password);
        let mut key = vec![0u8; 24];
        let mut iv = vec![0u8; 8];
        pkcs12::derive_key(Algorithm::Sha1, 1, &bmp, salt, iterations, &mut key).expect("derives");
        pkcs12::derive_key(Algorithm::Sha1, 2, &bmp, salt, iterations, &mut iv).expect("derives");
        (key, iv)
    }

    /// PBES2's key, from the password's bytes as given.
    fn pbes2_key(password: &[u8], parameters: &Pbes2Parameters) -> Vec<u8> {
        let mut key = vec![0u8; parameters.cipher.key_len()];
        pbkdf2::derive_dyn(
            parameters.prf.digest(),
            password,
            &parameters.salt,
            parameters.iterations.get(),
            &mut key,
        )
        .expect("derives");
        key
    }

    /// The key, both passwords in each form the reader computes (as given,
    /// as a BMPString, the legacy form, and its BMPString), the MAC key each
    /// form derives with its HMAC keying, and the cipher key (and, for the
    /// legacy scheme, the IV) of each encrypted part. The shrouded key's
    /// key and IV are checked by decrypting it with them.
    pub fn secrets<const LEGACY: bool>(input: &[u8], reported_values: &Reported) -> Vec<Secret> {
        let file = reported(reported_values, "public file");
        let pfx = Pfx::from_der(file, &Limits::default()).expect("reads");
        let mac = &pfx.mac_data().expect("a MAC").parameters;
        let MacAlgorithm::Hmac(digest) = mac.algorithm else {
            panic!("an HMAC")
        };
        let mut secrets = vec![secret("private key", &input[..32])];
        let [password, wrong] = passwords(input);
        for (name, given) in [("password", &password), ("wrong password", &wrong)] {
            let legacy = latin1_as_utf8(given);
            for (form, bytes) in [("", given.to_vec()), (" in the legacy form", legacy)] {
                let bmp = bmp(&bytes);
                let mut mac_key = vec![0u8; digest.output_len()];
                let iterations = mac.iterations.get();
                pkcs12::derive_key(digest, 3, &bmp, &mac.salt, iterations, &mut mac_key)
                    .expect("derives");
                let label = format!("{name}{form}");
                let key_name = format!("{label}'s MAC key");
                secrets.extend(keying(&key_name, &mac_key, digest.block_len()));
                secrets.extend([
                    secret(label.clone(), bytes),
                    secret(format!("{label} as a BMPString"), bmp),
                    secret(key_name, mac_key),
                ]);
            }
        }
        let mut schemes = Vec::new();
        for safe in pfx.safes().expect("safes") {
            let contents = safe.contents(Some(&password)).expect("opens");
            if let Some(scheme) = contents.encryption {
                schemes.push(("the certificates' safe", scheme));
            }
            for bag in &contents.bags {
                let BagValue::ShroudedKey(shrouded) = &bag.value else {
                    continue;
                };
                let scheme = shrouded.scheme().expect("a scheme");
                let plain = pfx
                    .decrypt_key(shrouded, Some(&password))
                    .expect("decrypts");
                let data = EncryptedPrivateKeyInfo::from_der(shrouded.as_der())
                    .expect("an EncryptedPrivateKeyInfo")
                    .encrypted_data;
                let opened = match &scheme {
                    EncryptionScheme::Pkcs12Pbe(parameters) => {
                        let iterations = parameters.iterations.get();
                        let (key, iv) = pbe_key_iv(&password, &parameters.salt, iterations);
                        cbc_decrypt(DesEde3::new(array(&key)), array(&iv), data, Padding::Pkcs7)
                    }
                    EncryptionScheme::Pbes2(parameters) => {
                        let key = pbes2_key(&password, parameters);
                        let cipher = Aes256::new(array(&key));
                        cbc_decrypt(cipher, array(&parameters.iv), data, Padding::Pkcs7)
                    }
                    _ => panic!("a PKCS #12 or PBES2 scheme"),
                }
                .expect("the derived key decrypts the shrouded key");
                assert_eq!(opened, plain.as_der(), "the derived key and IV");
                schemes.push(("the shrouded key", scheme));
            }
        }
        assert_eq!(schemes.len(), 2, "two encrypted parts");
        for (part, scheme) in schemes {
            match scheme {
                EncryptionScheme::Pkcs12Pbe(parameters) => {
                    let iterations = parameters.iterations.get();
                    let (key, iv) = pbe_key_iv(&password, &parameters.salt, iterations);
                    secrets.push(secret(format!("{part}'s key"), key));
                    secrets.push(secret(format!("{part}'s IV"), iv));
                }
                EncryptionScheme::Pbes2(parameters) => {
                    secrets.push(secret(
                        format!("{part}'s key"),
                        pbes2_key(&password, &parameters),
                    ));
                }
                _ => panic!("a PKCS #12 or PBES2 scheme"),
            }
        }
        secrets
    }
}

/// TLS 1.2 under each key exchange, record protection, and resumption the
/// TLS notes name, and TLS 1.3 under AES-CCM and with resumption and 0-RTT
/// data, between two connections in one process. The client logs its
/// secrets for the parent, the child records every value either side's
/// generator draws, and every byte that passes between them, with the
/// handshake messages the client sends and receives, goes to the parent as
/// public. The input is the ticket key, the application data each way, the
/// PSK, and the 0-RTT data.
mod tls_modes {
    use oxi_ssl::hash::{Algorithm, tls1_prf};
    use oxi_ssl::pkcs::PrivateKey;
    use oxi_ssl::pkey::x25519;
    use oxi_ssl::tls::{
        CertifiedKey, CipherSuite, ClientConfig, ClientConfigBuilder, Connection, ExternalPsk,
        KeyLog, MemorySessionStore, Message, MessageCallback, MessageKind, PathVerifier,
        ProtocolVersion, ServerConfig, ServerConfigBuilder, TicketKey, Tls12CipherSuite, UnixTime,
        hkdf_expand_label,
    };
    use oxi_ssl::x509::{Certificate, TrustStore};

    use super::{
        Arc, Mutex, Outcome, Recorder, Reported, Secret, Zeroizing, array, black_box, digest,
        ghash_key, hmac_key_secrets, reported, secret, secret_draws, to_hex,
    };
    use crate::kat;

    const NOW: UnixTime = UnixTime(1_796_400_000);
    const EXPORT_LABEL: &[u8] = b"EXPERIMENTAL residue";
    const EXPORT_CONTEXT: &[u8] = b"a context";

    /// How a TLS 1.2 suite's key block is cut: the MAC key, the write key,
    /// and the fixed IV, each in bytes, then the PRF's hash and the MAC's
    /// block, 0 for an AEAD.
    #[derive(Clone, Copy)]
    struct Block12 {
        mac: usize,
        key: usize,
        iv: usize,
        prf: Algorithm,
        mac_block: usize,
        gcm: bool,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Resume {
        No,
        Ticket,
        SessionId,
        EarlyData,
    }

    #[derive(Clone, Copy)]
    enum Version {
        Tls12(Tls12CipherSuite, Block12),
        Tls13(CipherSuite, Algorithm, usize),
    }

    /// One mode: the server's certificate, the version and suite, whether
    /// encrypt-then-MAC is on, whether both sides hold the PSK, and how the
    /// second handshake, if any, resumes.
    #[derive(Clone, Copy)]
    struct Mode {
        certificate: &'static str,
        version: Version,
        encrypt_then_mac: bool,
        psk: bool,
        resume: Resume,
    }

    const fn aead(key: usize, iv: usize, prf: Algorithm) -> Block12 {
        Block12 {
            mac: 0,
            key,
            iv,
            prf,
            mac_block: 0,
            gcm: false,
        }
    }

    const fn gcm(key: usize, prf: Algorithm) -> Block12 {
        Block12 {
            gcm: true,
            ..aead(key, 4, prf)
        }
    }

    const fn cbc(mac: usize, key: usize, prf: Algorithm, mac_block: usize) -> Block12 {
        Block12 {
            mac,
            key,
            iv: 0,
            prf,
            mac_block,
            gcm: false,
        }
    }

    const ECDSA: &str = "ecdsa_secp256r1_sha256";
    const RSA: &str = "rsa_pss_rsae";

    const fn tls12(
        certificate: &'static str,
        suite: Tls12CipherSuite,
        block: Block12,
        encrypt_then_mac: bool,
        psk: bool,
        resume: Resume,
    ) -> Mode {
        Mode {
            certificate,
            version: Version::Tls12(suite, block),
            encrypt_then_mac,
            psk,
            resume,
        }
    }

    const fn tls13(suite: CipherSuite, key: usize, resume: Resume) -> Mode {
        Mode {
            certificate: "ed25519",
            version: Version::Tls13(suite, Algorithm::Sha256, key),
            encrypt_then_mac: true,
            psk: false,
            resume,
        }
    }

    use Algorithm::{Sha256, Sha384};
    use Resume::{EarlyData, No, SessionId, Ticket};
    use Tls12CipherSuite as S;

    const MODES: [Mode; 18] = [
        tls12(
            ECDSA,
            S::EcdheEcdsaAes256GcmSha384,
            gcm(32, Sha384),
            true,
            false,
            No,
        ),
        tls12(
            ECDSA,
            S::EcdheEcdsaChaCha20Poly1305,
            aead(32, 12, Sha256),
            true,
            false,
            No,
        ),
        tls12(
            ECDSA,
            S::EcdheEcdsaAes256CbcSha384,
            cbc(48, 32, Sha384, 128),
            false,
            false,
            No,
        ),
        tls12(
            ECDSA,
            S::EcdheEcdsaAes128CbcSha256,
            cbc(32, 16, Sha256, 64),
            false,
            false,
            No,
        ),
        tls12(
            ECDSA,
            S::EcdheEcdsaAes128CbcSha,
            cbc(20, 16, Sha256, 64),
            true,
            false,
            No,
        ),
        tls12(RSA, S::RsaAes128GcmSha256, gcm(16, Sha256), true, false, No),
        tls12(
            RSA,
            S::RsaAes256CbcSha,
            cbc(20, 32, Sha256, 64),
            true,
            false,
            No,
        ),
        tls12(ECDSA, S::PskAes128Ccm8, aead(16, 4, Sha256), true, true, No),
        tls12(
            ECDSA,
            S::EcdhePskChaCha20Poly1305,
            aead(32, 12, Sha256),
            true,
            true,
            No,
        ),
        tls12(
            RSA,
            S::RsaPskAes256CbcSha384,
            cbc(48, 32, Sha384, 128),
            true,
            true,
            No,
        ),
        tls12(
            RSA,
            S::DheRsaAes128GcmSha256,
            gcm(16, Sha256),
            true,
            false,
            No,
        ),
        tls12(
            ECDSA,
            S::DhePskAes256CbcSha384,
            cbc(48, 32, Sha384, 128),
            true,
            true,
            No,
        ),
        tls12(
            ECDSA,
            S::EcdheEcdsaAes256GcmSha384,
            gcm(32, Sha384),
            true,
            false,
            Ticket,
        ),
        tls12(
            RSA,
            S::RsaAes128CbcSha256,
            cbc(32, 16, Sha256, 64),
            true,
            false,
            SessionId,
        ),
        tls12(
            RSA,
            S::DheRsaAes256CbcSha,
            cbc(20, 32, Sha256, 64),
            true,
            false,
            Ticket,
        ),
        tls13(CipherSuite::Aes128CcmSha256, 16, No),
        tls13(CipherSuite::Aes128Ccm8Sha256, 16, No),
        tls13(CipherSuite::Aes128GcmSha256, 16, EarlyData),
    ];

    /// The secrets the client logs, each named by its label and the client
    /// random of the handshake that made it.
    #[derive(Default)]
    struct Log(Mutex<Vec<(String, String)>>);

    impl KeyLog for Log {
        fn log(&self, label: &str, client_random: &[u8; 32], secret: &[u8]) {
            let name = format!("log {label} {}", to_hex(client_random));
            self.0.lock().expect("the log").push((name, to_hex(secret)));
        }
    }

    /// The handshake messages the client sends and receives, decrypted:
    /// nothing in them is secret from the peer, whose copy holds the same
    /// bytes, and a ticket a TLS 1.3 server sends goes back in the clear
    /// when the client resumes with it.
    #[derive(Default)]
    struct Messages(Mutex<Vec<u8>>);

    impl MessageCallback for Messages {
        fn message(&self, message: &Message<'_>) {
            if matches!(message.kind, MessageKind::Handshake) {
                let mut messages = self.0.lock().expect("the messages");
                messages.extend_from_slice(message.bytes);
            }
        }
    }

    fn fixture(name: &str) -> Vec<u8> {
        let path = kat::vectors_dir()
            .join("oracle")
            .join("4.1.1")
            .join("tls")
            .join("self")
            .join(name);
        std::fs::read(path).expect("a fixture")
    }

    fn psk(input: &[u8]) -> ExternalPsk {
        ExternalPsk::new(b"residue", &input[160..192]).expect("a PSK")
    }

    fn configs(
        mode: Mode,
        input: &[u8],
        log: Arc<Log>,
        messages: Arc<Messages>,
    ) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let certificate = Certificate::from_pem(&fixture(&format!("{}.pem", mode.certificate)))
            .expect("a certificate");
        let key =
            PrivateKey::from_pem(&fixture(&format!("{}.key", mode.certificate))).expect("a key");
        let mut store = TrustStore::new();
        store.add(certificate.clone());
        let mut client: ClientConfigBuilder =
            ClientConfig::builder(Arc::new(PathVerifier::for_servers(store)))
                .server_name("localhost")
                .key_log(log)
                .message_callback(messages);
        let mut server: ServerConfigBuilder = ServerConfig::builder(vec![
            CertifiedKey::new(vec![certificate], key).expect("pair"),
        ])
        .ticket_key(TicketKey::new(*array(&input[..16]), array(&input[16..48])));
        match mode.version {
            Version::Tls12(suite, _) => {
                client = client
                    .protocol_versions(&[ProtocolVersion::Tls12])
                    .tls12_cipher_suites(&[suite])
                    .encrypt_then_mac(mode.encrypt_then_mac);
                server = server
                    .protocol_versions(&[ProtocolVersion::Tls12])
                    .tls12_cipher_suites(&[suite])
                    .encrypt_then_mac(mode.encrypt_then_mac);
            }
            Version::Tls13(suite, _, _) => {
                client = client
                    .protocol_versions(&[ProtocolVersion::Tls13])
                    .cipher_suites(&[suite]);
                server = server
                    .protocol_versions(&[ProtocolVersion::Tls13])
                    .cipher_suites(&[suite]);
            }
        }
        if mode.psk {
            client = client.psk(psk(input));
            server = server.psk(psk(input));
        }
        if mode.resume != Resume::No {
            client = client.session_store(Arc::new(MemorySessionStore::new(8)));
        }
        if mode.resume == Resume::SessionId {
            client = client.tls12_session_tickets(false);
        }
        if mode.resume == Resume::EarlyData {
            client = client.early_data(true);
            server = server.max_early_data(16_384);
        }
        (
            Arc::new(client.build().expect("client config")),
            Arc::new(server.build().expect("server config")),
        )
    }

    /// One handshake, the application data each way, an export, and a
    /// close, every byte between the two sides added to `wire`. The second
    /// handshake of a mode resumes the first's session, with the 0-RTT data
    /// when `early` is set.
    fn connect(
        configs: &(Arc<ClientConfig>, Arc<ServerConfig>),
        recorder: &Recorder,
        input: &[u8],
        (index, early): (usize, bool),
        wire: &mut Vec<u8>,
        outcome: &mut Outcome,
    ) {
        let rng = Box::new(recorder.clone());
        let mut client = Connection::client(Arc::clone(&configs.0), rng, NOW).expect("client");
        let mut server = Connection::server(Arc::clone(&configs.1), Box::new(recorder.clone()));
        if early {
            client
                .send_early_data(&input[192..232])
                .expect("0-RTT data");
        }
        let mut received = Zeroizing::new(vec![0u8; 56]);
        let mut first = true;
        while client.is_handshaking() || server.is_handshaking() {
            let flight = client.take_output();
            wire.extend_from_slice(&flight);
            server.receive(&flight, NOW).expect("server");
            let answer = server.take_output();
            wire.extend_from_slice(&answer);
            if first {
                // Each hello's random follows the record header, the
                // handshake header, and the version.
                for (side, hello) in [("client", &flight), ("server", &answer)] {
                    let random = to_hex(&hello[11..43]);
                    outcome
                        .reported
                        .push((format!("public {side} random {index}"), random));
                }
                first = false;
            }
            client.receive(&answer, NOW).expect("client");
        }
        assert_eq!(client.is_resumed(), index > 0, "resumption");
        if early {
            assert_eq!(server.read_early_data(&mut received), 40, "0-RTT data");
        }
        client.send(&input[48..104]).expect("sends");
        let flight = client.take_output();
        wire.extend_from_slice(&flight);
        server.receive(&flight, NOW).expect("server");
        assert_eq!(server.read(&mut received), 56);
        server.send(&input[104..160]).expect("sends");
        let flight = server.take_output();
        wire.extend_from_slice(&flight);
        client.receive(&flight, NOW).expect("client");
        assert_eq!(client.read(&mut received), 56);
        let mut exported = Zeroizing::new([0u8; 32]);
        client
            .export_keying_material(EXPORT_LABEL, Some(EXPORT_CONTEXT), &mut *exported)
            .expect("exports");
        outcome
            .reported
            .push((format!("check exporter {index}"), to_hex(&*exported)));
        client.close().expect("closes");
        let flight = client.take_output();
        wire.extend_from_slice(&flight);
        server.receive(&flight, NOW).expect("server");
        black_box((&client, &server));
    }

    /// A client and a server through a full handshake under `MODES[mode]`,
    /// for the depth test.
    pub fn handshaken(mode: usize) -> (Connection, Connection) {
        let input: Vec<u8> = (0..232u8).map(|i| i ^ 0x5a).collect();
        let log = Arc::new(Log::default());
        let configs = configs(MODES[mode], &input, log, Arc::new(Messages::default()));
        let rng = Box::new(Recorder::default());
        let mut client = Connection::client(Arc::clone(&configs.0), rng, NOW).expect("client");
        let mut server = Connection::server(Arc::clone(&configs.1), Box::new(Recorder::default()));
        while client.is_handshaking() || server.is_handshaking() {
            let flight = client.take_output();
            server.receive(&flight, NOW).expect("server");
            let answer = server.take_output();
            client.receive(&answer, NOW).expect("client");
        }
        (client, server)
    }

    /// One record of application data each way between a [`handshaken`]
    /// pair.
    pub fn record_each_way(client: &mut Connection, server: &mut Connection) {
        let mut received = [0u8; 100];
        client.send(&[1; 100]).expect("sends");
        let flight = client.take_output();
        server.receive(&flight, NOW).expect("server");
        assert_eq!(server.read(&mut received), 100);
        server.send(&[2; 100]).expect("sends");
        let flight = server.take_output();
        client.receive(&flight, NOW).expect("client");
        assert_eq!(client.read(&mut received), 100);
        black_box(&received);
    }

    pub fn run<const MODE: usize>(input: &[u8], outcome: &mut Outcome) {
        let mode = MODES[MODE];
        let log = Arc::new(Log::default());
        let messages = Arc::new(Messages::default());
        let recorder = Recorder::default();
        let mut wire = Vec::new();
        {
            let configs = configs(mode, input, Arc::clone(&log), Arc::clone(&messages));
            connect(&configs, &recorder, input, (0, false), &mut wire, outcome);
            if mode.resume != Resume::No {
                let early = mode.resume == Resume::EarlyData;
                connect(&configs, &recorder, input, (1, early), &mut wire, outcome);
            }
        }
        outcome
            .reported
            .extend(core::mem::take(&mut *log.0.lock().expect("the log")));
        wire.extend_from_slice(&messages.0.lock().expect("the messages"));
        outcome
            .reported
            .push(("public wire".to_string(), to_hex(&wire)));
        recorder.report(outcome);
    }

    /// `key` XOR ipad and XOR opad in a block of `block_len` bytes, with
    /// SHA-256's chaining values when the hash is SHA-256.
    fn keying(name: &str, key: &[u8], block_len: usize, sha256: bool) -> Vec<Secret> {
        if sha256 {
            return hmac_key_secrets(name, key, 64);
        }
        let mut block = key.to_vec();
        block.resize(block_len, 0);
        [(0x36u8, "ipad"), (0x5c, "opad")]
            .into_iter()
            .map(|(pad, label)| {
                let padded: Vec<u8> = block.iter().map(|byte| byte ^ pad).collect();
                secret(format!("{name} XOR {label}"), padded)
            })
            .collect()
    }

    /// The application data, the 0-RTT data, the ticket key, the PSK and
    /// the pre-master secret it makes alone, every draw neither the wire
    /// nor a handshake message shows, the X25519 shared secret of the
    /// shares the wire shows, and for each handshake every secret the
    /// client logged with what the record layer and the exporter derive
    /// from it: TLS 1.2's key block and the HMAC keying of the master
    /// secret and the MAC keys, TLS 1.3's keys, IVs, and Finished keys with
    /// their HMAC keying. Each exporter output is checked against the
    /// child's.
    pub fn secrets<const MODE: usize>(input: &[u8], values: &Reported) -> Vec<Secret> {
        let mode = MODES[MODE];
        let wire = reported(values, "public wire");
        let mut secrets = vec![
            secret("ticket key", &input[16..48]),
            secret("client's application data", &input[48..104]),
            secret("server's application data", &input[104..160]),
        ];
        if mode.psk {
            secrets.push(secret("PSK", &input[160..192]));
        }
        if let Version::Tls12(S::PskAes128Ccm8, block) = mode.version {
            // RFC 4279 section 2: N zero bytes, then the PSK, each with its
            // length.
            let mut premaster = vec![0, 32];
            premaster.extend_from_slice(&[0; 32]);
            premaster.extend_from_slice(&[0, 32]);
            premaster.extend_from_slice(&input[160..192]);
            let sha256 = block.prf == Sha256;
            let block_len = block.prf.block_len();
            secrets.extend(keying(
                "PSK pre-master secret",
                &premaster,
                block_len,
                sha256,
            ));
            secrets.push(secret("PSK pre-master secret", premaster));
        }
        if mode.resume == Resume::EarlyData {
            secrets.push(secret("0-RTT data", &input[192..232]));
        }
        secrets.extend(secret_draws(values, wire));
        let shares: Vec<x25519::PrivateKey> = values
            .iter()
            .filter(|(name, value)| name.starts_with("draw ") && value.len() == 32)
            .map(|(_, value)| x25519::PrivateKey::from_bytes(array(value)))
            .filter(|key| {
                let public = key.public_key();
                wire.windows(32).any(|w| w == public.as_bytes())
            })
            .collect();
        // Every pair: those of one handshake agree on its secret, and the
        // rest are needles that match nothing.
        for (index, a) in shares.iter().enumerate() {
            for b in &shares[index + 1..] {
                let shared = a.diffie_hellman(&b.public_key()).expect("agrees");
                if let Version::Tls12(_, block) = mode.version {
                    // The pre-master secret of ECDHE, which keys the PRF.
                    let (len, sha256) = (block.prf.block_len(), block.prf == Sha256);
                    let name = "X25519 shared secret";
                    secrets.extend(keying(name, shared.as_bytes(), len, sha256));
                }
                secrets.push(secret("X25519 shared secret", shared.as_bytes()));
            }
        }
        let mut index = 0;
        while let Some((_, client_random)) = values
            .iter()
            .find(|(name, _)| *name == format!("public client random {index}"))
        {
            let server_random = reported(values, &format!("public server random {index}"));
            let check = reported(values, &format!("check exporter {index}"));
            let suffix = format!(" {}", to_hex(client_random));
            let logged: Vec<(&str, &[u8])> = values
                .iter()
                .filter_map(|(name, value)| {
                    let label = name.strip_prefix("log ")?.strip_suffix(suffix.as_str())?;
                    Some((label, value.as_slice()))
                })
                .collect();
            assert!(!logged.is_empty(), "handshake {index} logged its secrets");
            let exported = match mode.version {
                Version::Tls12(_, block) => {
                    let [("CLIENT_RANDOM", master)] = logged[..] else {
                        panic!("one master secret")
                    };
                    tls12_secrets(block, master, client_random, server_random, &mut secrets)
                }
                Version::Tls13(suite, hash, key_len) => {
                    let gcm = suite == CipherSuite::Aes128GcmSha256;
                    tls13_secrets((hash, key_len, gcm), &logged, &mut secrets)
                }
            };
            assert_eq!(exported, check, "the exporter of handshake {index}");
            secrets.push(secret(format!("exporter output {index}"), exported));
            index += 1;
        }
        assert_eq!(
            index,
            1 + usize::from(mode.resume != Resume::No),
            "handshakes"
        );
        secrets
    }

    /// The master secret, its HMAC keying, and the key block (RFC 5246
    /// section 6.3), then the exporter's output (RFC 5705).
    fn tls12_secrets(
        block: Block12,
        master: &[u8],
        client_random: &[u8],
        server_random: &[u8],
        secrets: &mut Vec<Secret>,
    ) -> Vec<u8> {
        let sha256 = block.prf == Sha256;
        secrets.extend(keying(
            "master secret",
            master,
            block.prf.block_len(),
            sha256,
        ));
        secrets.push(secret("master secret", master));
        let mut seed = b"key expansion".to_vec();
        seed.extend_from_slice(server_random);
        seed.extend_from_slice(client_random);
        let mut key_block = vec![0u8; 2 * (block.mac + block.key + block.iv)];
        tls1_prf::derive_dyn(block.prf, master, &seed, &mut key_block).expect("derives");
        let (macs, rest) = key_block.split_at(2 * block.mac);
        let (keys, ivs) = rest.split_at(2 * block.key);
        for (side, index) in [("client", 0), ("server", 1)] {
            if block.mac > 0 {
                let mac = &macs[index * block.mac..(index + 1) * block.mac];
                let name = format!("{side} MAC key");
                secrets.extend(keying(&name, mac, block.mac_block, block.mac == 32));
                secrets.push(secret(name, mac));
            }
            let key = &keys[index * block.key..(index + 1) * block.key];
            if block.gcm {
                secrets.push(secret(format!("{side} GHASH key"), ghash_key(key)));
            }
            secrets.push(secret(format!("{side} write key"), key));
            if block.iv > 0 {
                let iv = &ivs[index * block.iv..(index + 1) * block.iv];
                secrets.push(secret(format!("{side} write IV"), iv));
            }
        }
        let mut seed = EXPORT_LABEL.to_vec();
        seed.extend_from_slice(client_random);
        seed.extend_from_slice(server_random);
        seed.extend_from_slice(&(EXPORT_CONTEXT.len() as u16).to_be_bytes());
        seed.extend_from_slice(EXPORT_CONTEXT);
        let mut exported = vec![0u8; 32];
        tls1_prf::derive_dyn(block.prf, master, &seed, &mut exported).expect("derives");
        exported
    }

    /// Each logged secret, each traffic secret's key and IV, each handshake
    /// traffic secret's Finished key with its HMAC keying, then the
    /// exporter's output (RFC 8446 section 7.5).
    fn tls13_secrets(
        (hash, key_len, gcm): (Algorithm, usize, bool),
        logged: &[(&str, &[u8])],
        secrets: &mut Vec<Secret>,
    ) -> Vec<u8> {
        let mut exported = Vec::new();
        for &(label, value) in logged {
            secrets.push(secret(label, value));
            if label.contains("TRAFFIC_SECRET") {
                let mut key = vec![0u8; key_len];
                hkdf_expand_label(hash, value, b"key", b"", &mut key).expect("derives");
                let mut iv = [0u8; 12];
                hkdf_expand_label(hash, value, b"iv", b"", &mut iv).expect("derives");
                if gcm {
                    secrets.push(secret(format!("{label} GHASH key"), ghash_key(&key)));
                }
                secrets.push(secret(format!("{label} key"), key));
                secrets.push(secret(format!("{label} IV"), iv));
            }
            if label.contains("HANDSHAKE_TRAFFIC_SECRET") {
                let mut finished = vec![0u8; hash.output_len()];
                hkdf_expand_label(hash, value, b"finished", b"", &mut finished).expect("derives");
                let name = format!("{label} Finished key");
                secrets.extend(keying(&name, &finished, hash.block_len(), hash == Sha256));
                secrets.push(secret(name, finished));
            }
            if label == "EXPORTER_SECRET" {
                let empty = digest::<oxi_ssl::hash::Sha256>(&[]);
                let context = digest::<oxi_ssl::hash::Sha256>(&[EXPORT_CONTEXT]);
                let mut derived = vec![0u8; hash.output_len()];
                hkdf_expand_label(hash, value, EXPORT_LABEL, &empty, &mut derived)
                    .expect("derives");
                exported = vec![0u8; 32];
                hkdf_expand_label(hash, &derived, b"exporter", &context, &mut exported)
                    .expect("derives");
                secrets.push(secret("exporter's derived secret", derived));
            }
        }
        exported
    }
}

/// The tier 3 AES modes under AES-256, and CBC under the tier 3 block
/// ciphers, each encrypting and decrypting in place. The input is two
/// 32-byte keys, then the plaintext; IVs, nonces, and tweaks are public.
mod modes {
    use oxi_ssl::symm::{
        Aead, Aes256, Aes256GcmSiv, Aes256Siv, Aes256Xts, AesCcm, AesKw, AesKwp, AesOcb, Aria,
        Camellia, Cfb1, Cfb8, Cfb128, Cmac, Ctr, CtsMode, DesEde3, Ofb, Padding, cbc_cts_decrypt,
        cbc_cts_encrypt, cbc_decrypt, cbc_encrypt,
    };

    use super::{Outcome, Reported, Secret, Zeroizing, array, black_box, secret};

    const IV: &[u8; 16] = b"a public IV, 16B";
    const NONCE: &[u8; 12] = b"public nonce";
    const AAD: &[u8] = b"public associated data";

    fn keys(input: &[u8]) -> (&[u8; 32], &[u8; 32]) {
        (array(&input[..32]), array(&input[32..64]))
    }

    fn plaintext(input: &[u8]) -> &[u8] {
        &input[64..160]
    }

    /// The case's ciphertexts, each made in place from the plaintext and
    /// opened again: what the child runs, and what the parent reads the
    /// keystreams from.
    fn run_mode<const MODE: usize>(input: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
        let (k1, k2) = keys(input);
        let plain = plaintext(input);
        let mut out = Vec::new();
        let buffer = || Zeroizing::new(plain.to_vec());
        match MODE {
            0 => {
                let mut data = buffer();
                Cfb128::new(Aes256::new(k1), IV).encrypt(&mut data);
                let mut back = Zeroizing::new(data.to_vec());
                Cfb128::new(Aes256::new(k1), IV).decrypt(&mut back);
                assert_eq!(*back, plain, "CFB128");
                out.push(data);
                let mut data = buffer();
                Cfb8::new(Aes256::new(k1), IV).encrypt(&mut data);
                let mut back = Zeroizing::new(data.to_vec());
                Cfb8::new(Aes256::new(k1), IV).decrypt(&mut back);
                assert_eq!(*back, plain, "CFB8");
                out.push(data);
                let mut data = buffer();
                Cfb1::new(Aes256::new(k1), IV).encrypt(&mut data);
                let mut back = Zeroizing::new(data.to_vec());
                Cfb1::new(Aes256::new(k1), IV).decrypt(&mut back);
                assert_eq!(*back, plain, "CFB1");
                out.push(data);
                for ctr in [false, true] {
                    let mut data = buffer();
                    let mut back;
                    if ctr {
                        Ctr::new(Aes256::new(k1), IV).apply_keystream(&mut data);
                        back = Zeroizing::new(data.to_vec());
                        Ctr::new(Aes256::new(k1), IV).apply_keystream(&mut back);
                    } else {
                        Ofb::new(Aes256::new(k1), IV).apply_keystream(&mut data);
                        back = Zeroizing::new(data.to_vec());
                        Ofb::new(Aes256::new(k1), IV).apply_keystream(&mut back);
                    }
                    assert_eq!(*back, plain, "OFB and CTR");
                    out.push(data);
                }
            }
            1 => {
                for mode in [CtsMode::Cs1, CtsMode::Cs2, CtsMode::Cs3] {
                    let mut data = Zeroizing::new(plain[..90].to_vec());
                    cbc_cts_encrypt(Aes256::new(k1), IV, &mut data, mode).expect("CTS");
                    let mut back = Zeroizing::new(data.to_vec());
                    cbc_cts_decrypt(Aes256::new(k1), IV, &mut back, mode).expect("CTS");
                    assert_eq!(*back, plain[..90], "CTS");
                    out.push(data);
                }
            }
            2 => {
                let wrapped = AesKw::new(Aes256::new(k1)).wrap(k2).expect("wraps");
                let back = Zeroizing::new(
                    AesKw::new(Aes256::new(k1))
                        .unwrap(&wrapped)
                        .expect("unwraps"),
                );
                assert_eq!(*back, k2, "KW");
                let padded = AesKwp::new(Aes256::new(k1)).wrap(&k2[..27]).expect("wraps");
                let back = Zeroizing::new(
                    AesKwp::new(Aes256::new(k1))
                        .unwrap(&padded)
                        .expect("unwraps"),
                );
                assert_eq!(*back, k2[..27], "KWP");
                out.push(Zeroizing::new(wrapped));
                out.push(Zeroizing::new(padded));
            }
            3 => {
                let mut cmac = Cmac::new(Aes256::new(k1));
                cmac.update(plain);
                let mut tag = Zeroizing::new([0u8; 16]);
                cmac.finalize_into(&mut tag);
                black_box(&cmac);
                out.push(Zeroizing::new(tag.to_vec()));
            }
            4 => {
                let mut key = Zeroizing::new([0u8; 64]);
                key[..32].copy_from_slice(k1);
                key[32..].copy_from_slice(k2);
                let siv = Aes256Siv::new(&key);
                let mut data = buffer();
                let tag = siv
                    .encrypt_in_place_detached(&[AAD, &NONCE[..]], &mut data)
                    .expect("seals");
                let mut back = Zeroizing::new(data.to_vec());
                siv.decrypt_in_place_detached(&[AAD, &NONCE[..]], &mut back, &tag)
                    .expect("opens");
                assert_eq!(*back, plain, "SIV");
                black_box(&siv);
                out.push(data);
            }
            5 | 6 | 8 => {
                let mut data = buffer();
                let mut back;
                match MODE {
                    5 => {
                        let ccm = AesCcm::with_cipher(Aes256::new(k1));
                        let mut tag = [0u8; 16];
                        ccm.encrypt_in_place_detached(NONCE, AAD, &mut data, &mut tag)
                            .expect("seals");
                        back = Zeroizing::new(data.to_vec());
                        ccm.decrypt_in_place_detached(NONCE, AAD, &mut back, &tag)
                            .expect("opens");
                    }
                    6 => {
                        let ocb = AesOcb::with_cipher(Aes256::new(k1));
                        let mut tag = [0u8; 16];
                        ocb.encrypt_in_place_detached(NONCE, AAD, &mut data, &mut tag)
                            .expect("seals");
                        back = Zeroizing::new(data.to_vec());
                        ocb.decrypt_in_place_detached(NONCE, AAD, &mut back, &tag)
                            .expect("opens");
                        black_box(&ocb);
                    }
                    _ => {
                        let siv = Aes256GcmSiv::new(k1);
                        let tag = siv
                            .seal_in_place_detached(NONCE, AAD, &mut data)
                            .expect("seals");
                        back = Zeroizing::new(data.to_vec());
                        siv.open_in_place_detached(NONCE, AAD, &mut back, &tag)
                            .expect("opens");
                        black_box(&siv);
                    }
                }
                assert_eq!(*back, plain, "CCM, OCB, and GCM-SIV");
                out.push(data);
            }
            7 => {
                let mut key = Zeroizing::new([0u8; 64]);
                key[..32].copy_from_slice(k1);
                key[32..].copy_from_slice(k2);
                let xts = Aes256Xts::new(&key).expect("two halves");
                let mut data = buffer();
                xts.encrypt(IV, &mut data).expect("encrypts");
                let mut back = Zeroizing::new(data.to_vec());
                xts.decrypt(IV, &mut back).expect("decrypts");
                assert_eq!(*back, plain, "XTS");
                black_box(&xts);
                out.push(data);
            }
            _ => {
                let camellia = || Camellia::new(k1).expect("a key");
                let aria = || Aria::new(k1).expect("a key");
                let des = || DesEde3::new(array(&k1[..24]));
                let iv8: &[u8; 8] = array(&IV[..8]);
                let pkcs7 = Padding::Pkcs7;
                let sealed = [
                    cbc_encrypt(camellia(), IV, plain, pkcs7).expect("CBC"),
                    cbc_encrypt(aria(), IV, plain, pkcs7).expect("CBC"),
                    cbc_encrypt(des(), iv8, plain, pkcs7).expect("CBC"),
                ];
                let opened = [
                    Zeroizing::new(cbc_decrypt(camellia(), IV, &sealed[0], pkcs7).expect("CBC")),
                    Zeroizing::new(cbc_decrypt(aria(), IV, &sealed[1], pkcs7).expect("CBC")),
                    Zeroizing::new(cbc_decrypt(des(), iv8, &sealed[2], pkcs7).expect("CBC")),
                ];
                for back in &opened {
                    assert_eq!(**back, plain, "CBC");
                }
                out.extend(sealed.into_iter().map(Zeroizing::new));
            }
        }
        out
    }

    pub fn run<const MODE: usize>(input: &[u8], _: &mut Outcome) {
        black_box(run_mode::<MODE>(input));
    }

    /// One block encrypted under AES-256.
    fn encrypt(key: &[u8; 32], block: &[u8; 16]) -> [u8; 16] {
        let mut out = *block;
        Aes256::new(key).encrypt_block(&mut out);
        out
    }

    /// Doubling in GF(2^128), big-endian, as CMAC and OCB double.
    fn double(block: &[u8; 16]) -> [u8; 16] {
        let value = u128::from_be_bytes(*block);
        let reduced = (value << 1) ^ if value >> 127 == 1 { 0x87 } else { 0 };
        reduced.to_be_bytes()
    }

    /// Multiplication by α in GF(2^128), little-endian, as XTS steps its
    /// tweak.
    fn times_alpha(block: &[u8; 16]) -> [u8; 16] {
        let value = u128::from_le_bytes(*block);
        let reduced = (value << 1) ^ if value >> 127 == 1 { 0x87 } else { 0 };
        reduced.to_le_bytes()
    }

    fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
        a.iter().zip(b).map(|(x, y)| x ^ y).collect()
    }

    /// The keys, the plaintext, and what each mode derives from them: the
    /// keystream of each stream mode (plaintext XOR ciphertext), CMAC's
    /// and OCB's L and its doublings, XTS's encrypted tweak, its steps,
    /// and the masked plaintext, and GCM-SIV's per-nonce keys.
    pub fn secrets<const MODE: usize>(input: &[u8], _: &Reported) -> Vec<Secret> {
        let (k1, k2) = keys(input);
        let plain = plaintext(input);
        let outputs = run_mode::<MODE>(input);
        let mut secrets = vec![secret("first key", k1), secret("plaintext", plain)];
        let stream = |secrets: &mut Vec<Secret>, name: &str, output: &[u8]| {
            secrets.push(secret(format!("{name} keystream"), xor(plain, output)));
        };
        match MODE {
            0 => {
                for (name, output) in ["CFB128", "CFB8", "CFB1", "OFB", "CTR"]
                    .iter()
                    .zip(&outputs)
                {
                    stream(&mut secrets, name, output);
                }
            }
            2 => secrets.push(secret("wrapped key", k2)),
            3 | 6 => {
                let l = encrypt(k1, &[0; 16]);
                let mut value = l;
                secrets.push(secret("L", l));
                for index in 0..4 {
                    value = double(&value);
                    secrets.push(secret(format!("L doubled {} times", index + 1), value));
                }
            }
            4 => {
                secrets.push(secret("second key", k2));
                stream(&mut secrets, "SIV's CTR", &outputs[0]);
            }
            5 => stream(&mut secrets, "CCM", &outputs[0]),
            7 => {
                secrets.push(secret("second key", k2));
                let mut tweak = encrypt(k2, IV);
                for (index, block) in plain.chunks(16).enumerate() {
                    secrets.push(secret(format!("tweak {index}"), tweak));
                    secrets.push(secret(format!("masked block {index}"), xor(block, &tweak)));
                    tweak = times_alpha(&tweak);
                }
            }
            8 => {
                // RFC 8452 section 4: each key is the first halves of the
                // blocks E(LE32(i) || nonce).
                let halves: Vec<[u8; 16]> = (0u32..6)
                    .map(|i| {
                        let mut block = [0u8; 16];
                        block[..4].copy_from_slice(&i.to_le_bytes());
                        block[4..].copy_from_slice(NONCE);
                        encrypt(k1, &block)
                    })
                    .collect();
                let half = |range: core::ops::Range<usize>| -> Vec<u8> {
                    halves[range].iter().flat_map(|b| b[..8].to_vec()).collect()
                };
                secrets.push(secret("message-authentication key", half(0..2)));
                secrets.push(secret("message-encryption key", half(2..6)));
                stream(&mut secrets, "GCM-SIV", &outputs[0]);
            }
            _ => {}
        }
        secrets
    }
}
