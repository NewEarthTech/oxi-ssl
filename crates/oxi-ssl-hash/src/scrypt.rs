//! scrypt (RFC 7914), as OpenSSL's SCRYPT computes it.
//!
//! `scrypt(P, S, N, r, p)` stretches PBKDF2-HMAC-SHA-256 with one
//! iteration through `p` independent runs of ROMix, each over a block of
//! `128 r` bytes that it mixes with BlockMix built on Salsa20/8. ROMix
//! fills `N` blocks of memory, then reads them back `N` times.
//!
//! # Constant time
//!
//! ROMix reads its memory at `Integerify(X) mod N`, an index computed from
//! the password: scrypt is defined to index by its data, which is what makes
//! it memory-hard, so the address of each read in its second loop depends on
//! the secret. That is the one exception, `xor_integerified_block`;
//! Salsa20/8, BlockMix, and the PBKDF2 around them do not branch or index
//! on secret data.
//!
//! # Limits
//!
//! [`Params`] takes OpenSSL's checks: N a power of two above 1 and below
//! 2^(16r), r and p at least 1, and `p r` below 2^30. [`Limits`] holds the
//! two the caller sets, both checked before anything is allocated or
//! derived: OpenSSL's `maxmem_bytes`, against the `128 r (N + p + 2)` bytes
//! the derivation allocates, and the work, `N r p`, which memory does not
//! bound: p multiplies the time without the memory.
//!
//! The memory blocks, the PBKDF2 output, and the working blocks live in
//! zeroizing storage, and the derivation runs under a stack wipe.

use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::stack::{KDF_STACK_WORDS, wiping_stack};
use crate::{Error, Sha256, pbkdf2};

/// The cost parameters of scrypt, with OpenSSL's defaults from
/// [`Default`]: N = 2^20, r = 8, p = 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// N, the CPU and memory cost: a power of two, at least 2 (OpenSSL's
    /// `n`).
    pub n: u64,
    /// r, the block size in 128-byte units (OpenSSL's `r`).
    pub r: u32,
    /// p, the parallelization (OpenSSL's `p`).
    pub p: u32,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            n: 1 << 20,
            r: 8,
            p: 1,
        }
    }
}

/// The work a caller lets scrypt do, checked before it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most memory the derivation may allocate, in bytes: OpenSSL's
    /// `maxmem_bytes`, and its default of 1025 MiB.
    pub max_memory: u64,
    /// The most work, `N r p`, the number of 128-byte blocks ROMix mixes
    /// twice. Defaults to 2^24, twice OpenSSL's default parameters, about
    /// six seconds on one core of a Ryzen 7 6800H.
    pub max_work: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_memory: 1025 << 20,
            max_work: 1 << 24,
        }
    }
}

impl Params {
    /// The memory the derivation allocates, in bytes: `128 r (N + p + 2)`,
    /// the N blocks of ROMix, the p blocks of B, and two working blocks.
    /// It is the amount OpenSSL checks `maxmem_bytes` against.
    pub fn memory(&self) -> u128 {
        128 * u128::from(self.r) * (u128::from(self.n) + u128::from(self.p) + 2)
    }

    /// The work, `N r p`.
    pub fn work(&self) -> u128 {
        u128::from(self.n) * u128::from(self.r) * u128::from(self.p)
    }

    /// RFC 7914 section 2 and OpenSSL's checks on N, r, and p.
    fn check(&self) -> Result<(), Error> {
        let (n, r, p) = (self.n, self.r, self.p);
        if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
            return Err(Error::InvalidParameter);
        }
        // N < 2^(128 r / 8).
        if 16 * u64::from(r) < 64 && n >= 1 << (16 * r) {
            return Err(Error::InvalidParameter);
        }
        // p <= (2^32 - 1) * 32 / (128 r), as an integer bound.
        if u64::from(p) * u64::from(r) >= 1 << 30 {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// The checks [`derive()`] makes before it allocates or derives anything,
/// for an output of `out_len` bytes, so that a caller can make them before
/// it allocates the output.
///
/// # Errors
///
/// As for [`derive()`], but for memory that cannot be allocated.
pub fn check(params: &Params, limits: &Limits, out_len: usize) -> Result<(), Error> {
    params.check()?;
    if (out_len as u64).div_ceil(32) > u64::from(u32::MAX) {
        return Err(Error::OutputTooLong);
    }
    if params.memory() > u128::from(limits.max_memory) {
        return Err(Error::MemoryLimit);
    }
    if params.work() > u128::from(limits.max_work) {
        return Err(Error::WorkLimit);
    }
    // Each buffer is part of the memory, so its length fits a usize too.
    if usize::try_from(params.memory()).is_err() {
        return Err(Error::MemoryLimit);
    }
    Ok(())
}

/// Fills `out` with scrypt of `password` and `salt` under `params`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `params` breaks a rule of RFC 7914 that
/// OpenSSL checks; [`Error::OutputTooLong`] if `out` is longer than 2^32 −
/// 1 SHA-256 blocks; [`Error::MemoryLimit`] if the memory is over
/// `limits.max_memory` or cannot be allocated; and [`Error::WorkLimit`] if
/// the work is over `limits.max_work`. `out` is then unchanged.
pub fn derive(
    password: &[u8],
    salt: &[u8],
    params: &Params,
    limits: &Limits,
    out: &mut [u8],
) -> Result<(), Error> {
    check(params, limits, out.len())?;
    let words = 32 * params.r as usize;
    let n = usize::try_from(params.n).map_err(|_| Error::MemoryLimit)?;
    let p = params.p as usize;
    let mut v = zeroed(n.checked_mul(words).ok_or(Error::MemoryLimit)?)?;
    let mut b = Zeroizing::new(Vec::new());
    b.try_reserve_exact(128 * params.r as usize * p)
        .map_err(|_| Error::MemoryLimit)?;
    b.resize(128 * params.r as usize * p, 0);
    let mut work = zeroed(2 * words)?;
    // The closure takes the slices and N by value, so the constant-time scan
    // of a caller (scripts/ct-scans/pkcs8.scan) reads their lengths as the
    // public values they are.
    let (b, work, v, n) = (&mut **b, &mut **work, &mut **v, params.n);
    wiping_stack::<KDF_STACK_WORDS, _>(move || stretch(password, salt, b, work, v, n, out))
}

/// The body of [`derive()`] on buffers allocated and checked: B from
/// PBKDF2, ROMix over each of its p blocks, with `work` holding the two
/// working blocks X and Y, and the output from PBKDF2 over B. Out of line,
/// so the constant-time scan (scripts/ct-scans/scrypt.scan) sees the
/// lengths as parameters.
#[inline(never)]
fn stretch(
    password: &[u8],
    salt: &[u8],
    b: &mut [u8],
    work: &mut [u32],
    v: &mut [u32],
    n: u64,
    out: &mut [u8],
) -> Result<(), Error> {
    pbkdf2::derive::<Sha256>(password, salt, 1, b)?;
    let (x, y) = work.split_at_mut(work.len() / 2);
    for chunk in b.chunks_mut(4 * x.len()) {
        for (word, bytes) in x.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        ro_mix(x, y, v, n);
        for (bytes, word) in chunk.as_chunks_mut::<4>().0.iter_mut().zip(x.iter()) {
            *bytes = word.to_le_bytes();
        }
    }
    pbkdf2::derive::<Sha256>(password, b, 1, out)
}

/// A zeroizing buffer of `len` zero words, or [`Error::MemoryLimit`] if it
/// cannot be allocated.
fn zeroed(len: usize) -> Result<Zeroizing<Vec<u32>>, Error> {
    let mut words = Zeroizing::new(Vec::new());
    words
        .try_reserve_exact(len)
        .map_err(|_| Error::MemoryLimit)?;
    words.resize(len, 0);
    Ok(words)
}

/// ROMix (RFC 7914 section 5) of the block `x` in place, with `y` a
/// working block and `v` the memory of `n` blocks.
fn ro_mix(x: &mut [u32], y: &mut [u32], v: &mut [u32], n: u64) {
    let words = x.len();
    for block in v.chunks_exact_mut(words) {
        block.copy_from_slice(x);
        block_mix(x, y);
    }
    for _ in 0..n {
        xor_integerified_block(x, v, n);
        block_mix(x, y);
    }
}

/// `X ^= V[Integerify(X) mod N]`: Integerify is the first 64 bits of the
/// last 64-byte block of X, little-endian. The index, and so the address
/// of the read, depends on the password: the one secret-dependent access
/// scrypt is defined to make (module docs). The constant-time scan names
/// this function public.
fn xor_integerified_block(x: &mut [u32], v: &[u32], n: u64) {
    let words = x.len();
    let last = words - 16;
    let j = (u64::from(x[last]) | u64::from(x[last + 1]) << 32) & (n - 1);
    let block = &v[j as usize * words..][..words];
    for (word, other) in x.iter_mut().zip(block) {
        *word ^= other;
    }
}

/// BlockMix with Salsa20/8 (RFC 7914 section 4) of `b` in place, `y` the
/// same size as scratch: each 64-byte block is XORed into the running
/// value X and mixed, and the results go to the even then the odd
/// positions.
fn block_mix(b: &mut [u32], y: &mut [u32]) {
    let blocks = b.len() / 16;
    let mut x = Zeroizing::new([0u32; 16]);
    x.copy_from_slice(&b[b.len() - 16..]);
    for (i, block) in b.as_chunks::<16>().0.iter().enumerate() {
        for (word, input) in x.iter_mut().zip(block) {
            *word ^= input;
        }
        salsa20_8(&mut x);
        let at = if i % 2 == 0 {
            i / 2
        } else {
            blocks / 2 + i / 2
        };
        y[16 * at..16 * at + 16].copy_from_slice(&x[..]);
    }
    b.copy_from_slice(y);
}

/// The Salsa20/8 core (RFC 7914 section 3): eight rounds, then the input
/// added back.
fn salsa20_8(b: &mut [u32; 16]) {
    let mut x = *b;
    macro_rules! quarter {
        ($a:literal, $b:literal, $c:literal, $d:literal) => {
            x[$b] ^= x[$a].wrapping_add(x[$d]).rotate_left(7);
            x[$c] ^= x[$b].wrapping_add(x[$a]).rotate_left(9);
            x[$d] ^= x[$c].wrapping_add(x[$b]).rotate_left(13);
            x[$a] ^= x[$d].wrapping_add(x[$c]).rotate_left(18);
        };
    }
    for _ in 0..4 {
        quarter!(0, 4, 8, 12);
        quarter!(5, 9, 13, 1);
        quarter!(10, 14, 2, 6);
        quarter!(15, 3, 7, 11);
        quarter!(0, 1, 2, 3);
        quarter!(5, 6, 7, 4);
        quarter!(10, 11, 8, 9);
        quarter!(15, 12, 13, 14);
    }
    for (word, mixed) in b.iter_mut().zip(x) {
        *word = word.wrapping_add(mixed);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Limits, Params, block_mix, derive, ro_mix, salsa20_8};
    use crate::Error;

    fn hex(text: &str) -> Vec<u8> {
        let text: alloc::string::String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn words(bytes: &[u8]) -> Vec<u32> {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_le_bytes(*b))
            .collect()
    }

    /// RFC 7914 section 8.
    #[test]
    fn salsa20_8_matches_rfc_7914() {
        let input = words(&hex(
            "7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1d
             ee24f319df9b3d8514121e4b5ac5aa3276021d2909c74829edebc68db8b8c25e",
        ));
        let mut block: [u32; 16] = input.try_into().expect("16 words");
        salsa20_8(&mut block);
        assert_eq!(
            block[..],
            words(&hex(
                "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29
                 b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81"
            ))
        );
    }

    /// RFC 7914 section 9, r = 1.
    #[test]
    fn block_mix_matches_rfc_7914() {
        let mut b = words(&hex(
            "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad
             89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7
             894991447213bb226c25b54da86370fbcd984380374666bb8ffcb5bf40c254b0
             67d27c51ce4ad5fed829c90b505a571b7f4d1cad6a523cda770e67bceaaf7e89",
        ));
        let mut y = alloc::vec![0u32; b.len()];
        block_mix(&mut b, &mut y);
        assert_eq!(
            b,
            words(&hex(
                "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29
                 b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81
                 20edc975323881a80540f64c162dcd3c21077cfe5f8d5fe2b1a4168f953678b7
                 7d3b3d803b60e4ab920996e59b4d53b65d2a225877d5edf5842cb9f14eefe425"
            ))
        );
    }

    /// RFC 7914 section 10, r = 1, N = 16.
    #[test]
    fn ro_mix_matches_rfc_7914() {
        let mut x = words(&hex(
            "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad
             89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7
             894991447213bb226c25b54da86370fbcd984380374666bb8ffcb5bf40c254b0
             67d27c51ce4ad5fed829c90b505a571b7f4d1cad6a523cda770e67bceaaf7e89",
        ));
        let mut y = alloc::vec![0u32; x.len()];
        let mut v = alloc::vec![0u32; 16 * x.len()];
        ro_mix(&mut x, &mut y, &mut v, 16);
        assert_eq!(
            x,
            words(&hex(
                "79ccc193629debca047f0b70604bf6b62ce3dd4a9626e355fafc6198e6ea2b46
                 d58413673b99b029d665c357601fb426a0b2f4bba200ee9f0a43d19b571a9c71
                 ef1142e65d5a266fddca832ce59faa7cac0b9cf1be2bffca300d01ee387619c4
                 ae12fd4438f203a0e4e1c47ec314861f4e9087cb33396a6873e8f9d2539a4b8e"
            ))
        );
    }

    /// RFC 7914 section 12, the three vectors that fit OpenSSL's default
    /// memory limit (the fourth, N = 2^20, r = 8, p = 1, is in the
    /// conformance tests).
    #[test]
    fn scrypt_matches_rfc_7914() {
        type Case = (&'static [u8], &'static [u8], u64, u32, u32, &'static str);
        let cases: [Case; 3] = [
            (
                b"",
                b"",
                16,
                1,
                1,
                "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442
                 fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
            ),
            (
                b"password",
                b"NaCl",
                1024,
                8,
                16,
                "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162
                 2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
            ),
            (
                b"pleaseletmein",
                b"SodiumChloride",
                16384,
                8,
                1,
                "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2
                 d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
            ),
        ];
        for (password, salt, n, r, p, expected) in cases {
            let mut out = [0u8; 64];
            let params = Params { n, r, p };
            derive(password, salt, &params, &Limits::default(), &mut out).expect("valid");
            assert_eq!(out[..], hex(expected), "N = {n}");
        }
    }

    #[test]
    fn parameters_openssl_refuses_are_refused() {
        let mut out = [5u8; 16];
        let limits = Limits::default();
        let refused = [
            Params { n: 0, r: 1, p: 1 },
            Params { n: 1, r: 1, p: 1 },
            Params { n: 3, r: 1, p: 1 },
            Params { n: 16, r: 0, p: 1 },
            Params { n: 16, r: 1, p: 0 },
            Params {
                n: 1 << 16,
                r: 1,
                p: 1,
            },
            Params {
                n: 1 << 32,
                r: 2,
                p: 1,
            },
            Params {
                n: 2,
                r: 1,
                p: 1 << 30,
            },
            Params {
                n: 2,
                r: 2,
                p: 1 << 29,
            },
        ];
        for params in refused {
            assert_eq!(
                derive(b"p", b"s", &params, &limits, &mut out),
                Err(Error::InvalidParameter),
                "{params:?}"
            );
        }
        for params in [
            Params { n: 2, r: 1, p: 1 },
            Params {
                n: 1 << 15,
                r: 1,
                p: 1,
            },
            Params {
                n: 1 << 31,
                r: 2,
                p: 1,
            },
            Params {
                n: 1 << 63,
                r: 4,
                p: 1,
            },
            Params {
                n: 2,
                r: 1,
                p: (1 << 30) - 1,
            },
        ] {
            assert_eq!(params.check(), Ok(()), "{params:?}");
        }
        assert_eq!(out, [5; 16]);
    }

    /// The memory is 128 r (N + p + 2) bytes, which OpenSSL checks
    /// against maxmem_bytes, and the work is N r p.
    #[test]
    fn the_limits_are_checked_before_anything_is_derived() {
        let params = Params {
            n: 1024,
            r: 8,
            p: 1,
        };
        assert_eq!(params.memory(), 1_051_648);
        let mut out = [5u8; 16];
        let at_memory = Limits {
            max_memory: 1_051_648,
            max_work: u64::MAX,
        };
        assert_eq!(derive(b"p", b"s", &params, &at_memory, &mut out), Ok(()));
        let below = Limits {
            max_memory: 1_051_647,
            ..at_memory
        };
        let mut refused = [5u8; 16];
        assert_eq!(
            derive(b"p", b"s", &params, &below, &mut refused),
            Err(Error::MemoryLimit)
        );
        let at_work = Limits {
            max_memory: u64::MAX,
            max_work: 8192,
        };
        assert_eq!(derive(b"p", b"s", &params, &at_work, &mut out), Ok(()));
        let below = Limits {
            max_work: 8191,
            ..at_work
        };
        assert_eq!(
            derive(b"p", b"s", &params, &below, &mut refused),
            Err(Error::WorkLimit)
        );
        assert_eq!(refused, [5; 16]);
        let huge = Params {
            n: 1 << 40,
            r: 8,
            p: 1,
        };
        assert_eq!(
            derive(b"p", b"s", &huge, &Limits::default(), &mut refused),
            Err(Error::MemoryLimit)
        );
    }

    /// r = 2^27 makes a block 2^32 words, which wraps a 32-bit usize, and
    /// with N = 2^29 the memory is over 2^63 bytes, more than either target
    /// can allocate. Both refuse it before allocating anything.
    #[test]
    fn memory_past_the_address_space_is_refused() {
        let params = Params {
            n: 1 << 29,
            r: 1 << 27,
            p: 1,
        };
        let unlimited = Limits {
            max_memory: u64::MAX,
            max_work: u64::MAX,
        };
        let mut out = [5u8; 32];
        assert_eq!(
            derive(b"p", b"s", &params, &unlimited, &mut out),
            Err(Error::MemoryLimit)
        );
        assert_eq!(out, [5; 32]);
    }
}
