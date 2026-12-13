//! OpenSSL's legacy password-based key derivation, `EVP_BytesToKey`, as
//! EVP_BytesToKey(3) defines it and `openssl enc` runs it without `-pbkdf2`
//! or `-iter`.
//!
//! The output is `D_1 || D_2 || ...`, cut to the length asked for, where
//! `D_i = HASH^count(D_(i-1) || password || salt)`, `D_0` is empty, and
//! `HASH^1(x)` is `HASH(x)`, `HASH^2(x)` is `HASH(HASH(x))`, and so on. The
//! caller splits the output into the cipher's key and then its IV. With MD5,
//! one round, and no more output than one digest it is PKCS #5 v1.5's PBKDF1;
//! anything longer is OpenSSL's own extension, and so is any other hash.
//!
//! [`derive()`] is generic over the hash; [`derive_dyn`] takes an
//! [`Algorithm`] chosen at run time. Both run under a stack wipe, and every
//! intermediate digest lives in a zeroizing value, so nothing derived from
//! the password outlives the call outside `out`.
//!
//! # Examples
//!
//! ```
//! use oxi_ssl_hash::{Sha256, bytes_to_key};
//!
//! // `openssl enc -aes-128-cbc -k x -S 0100000000000000 -P` prints this
//! // key and IV.
//! let mut key_iv = [0u8; 32];
//! bytes_to_key::derive::<Sha256>(b"x", &[1, 0, 0, 0, 0, 0, 0, 0], 1, &mut key_iv)?;
//! assert_eq!(key_iv[..4], [0xe4, 0xbe, 0xcd, 0xf7]);
//! # Ok::<(), oxi_ssl_hash::Error>(())
//! ```

use zeroize::Zeroizing;

use crate::hkdf::with_digest;
use crate::stack::wiping_stack;
use crate::{Algorithm, Digest, Error};

/// The stack a derivation may use, in 64-bit words: at least one and a half
/// times the 1,136 bytes a derivation over any digest writes below its wipe in
/// the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = 328;

/// Fill `out` from `password` and `salt` with `count` rounds of `D` per
/// block. `salt` is the 8-byte salt `openssl enc` uses, or empty for none.
///
/// # Errors
///
/// [`Error::ZeroIterations`] if `count` is zero; `out` is then unchanged.
pub fn derive<D: Digest>(
    password: &[u8],
    salt: &[u8],
    count: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    if count == 0 {
        return Err(Error::ZeroIterations);
    }
    wiping_stack::<STACK_WORDS, _>(move || blocks::<D>(password, salt, count, out));
    Ok(())
}

/// The blocks of [`derive()`], once `count` is checked. Out of line, so the
/// constant-time scan (scripts/ct-scans/kdfs.scan) roots it for each hash.
#[inline(never)]
fn blocks<D: Digest>(password: &[u8], salt: &[u8], count: u32, out: &mut [u8]) {
    let mut state = D::default();
    let mut block = Zeroizing::new(D::ZEROED_OUTPUT);
    for (index, chunk) in out.chunks_mut(D::OUTPUT_LEN).enumerate() {
        if index > 0 {
            state.update((*block).as_ref());
        }
        state.update(password);
        state.update(salt);
        state.finalize_into(&mut block);
        for _ in 1..count {
            state.update((*block).as_ref());
            state.finalize_into(&mut block);
        }
        chunk.copy_from_slice(&(*block).as_ref()[..chunk.len()]);
    }
}

/// [`derive()`] with the hash chosen at run time.
///
/// # Errors
///
/// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, and the errors of
/// [`derive()`].
pub fn derive_dyn(
    algorithm: Algorithm,
    password: &[u8],
    salt: &[u8],
    count: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    with_digest!(algorithm, D => derive::<D>(password, salt, count, out))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{derive, derive_dyn};
    use crate::{Algorithm, Digest, Error, Sha1, Sha256};

    /// EVP_BytesToKey(3) written out with a fresh hash per call.
    fn spec<D: Digest>(password: &[u8], salt: &[u8], count: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut previous: Vec<u8> = Vec::new();
        while out.len() < len {
            let mut input = previous.clone();
            input.extend_from_slice(password);
            input.extend_from_slice(salt);
            let mut block = D::digest(&input).as_ref().to_vec();
            for _ in 1..count {
                block = D::digest(&block).as_ref().to_vec();
            }
            out.extend_from_slice(&block);
            previous = block;
        }
        out.truncate(len);
        out
    }

    #[test]
    fn matches_the_man_page_definition() {
        for count in [1, 2, 5] {
            for len in [0, 1, 19, 20, 21, 40, 41, 48, 65] {
                for salt in [&b""[..], b"saltsalt"] {
                    let mut key = alloc::vec![0u8; len];
                    derive::<Sha1>(b"password", salt, count, &mut key).expect("valid");
                    assert_eq!(key, spec::<Sha1>(b"password", salt, count, len));
                }
            }
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// Keys and IVs `openssl enc -P` prints, 4.1.1 and 3.5.10 alike:
    /// `-aes-128-cbc -k x -S 0100000000000000` (SHA-256, one block),
    /// `-aes-128-cbc -k x -S 0102030405060708 -md sha1` (two SHA-1 blocks,
    /// the second chained on the first), and `-aes-256-cbc -k x -S
    /// 0102030405060708 -md sha3-512` (one block cut to 48 bytes).
    #[test]
    fn matches_openssl_enc() {
        let cases = [
            (
                Algorithm::Sha256,
                [1, 0, 0, 0, 0, 0, 0, 0],
                "E4BECDF769C23F0CE20F948CD69DDD254781129BEF1941C064A6F858FEDF645A",
            ),
            (
                Algorithm::Sha1,
                [1, 2, 3, 4, 5, 6, 7, 8],
                "03F3925DFD39DEFA07EB13E3577B48E34E5CFADD3A437A16342B5B3291B827AE",
            ),
            (
                Algorithm::Sha3_512,
                [1, 2, 3, 4, 5, 6, 7, 8],
                "13194A7909A45BEC81D1861AEEEF8DE8EB0B9AB926F74BF62ABF2F3D3101327C\
                 F9C8875554DCDA4BE324953C01563F7D",
            ),
        ];
        for (algorithm, salt, expected) in cases {
            let expected = hex(&expected.replace(' ', ""));
            let mut key_iv = alloc::vec![0u8; expected.len()];
            derive_dyn(algorithm, b"x", &salt, 1, &mut key_iv).expect("valid");
            assert_eq!(key_iv, expected, "{algorithm:?}");
        }
    }

    #[test]
    fn zero_rounds_are_refused() {
        let mut key = [5u8; 16];
        assert_eq!(
            derive::<Sha256>(b"p", b"", 0, &mut key),
            Err(Error::ZeroIterations)
        );
        assert_eq!(key, [5; 16]);
    }

    #[test]
    fn the_runtime_function_matches_the_generic_one() {
        let mut generic = [0u8; 45];
        let mut runtime = [0u8; 45];
        derive::<Sha256>(b"p", b"12345678", 3, &mut generic).expect("valid");
        derive_dyn(Algorithm::Sha256, b"p", b"12345678", 3, &mut runtime).expect("valid");
        assert_eq!(generic, runtime);
        assert_eq!(
            derive_dyn(Algorithm::Shake128, b"p", b"", 1, &mut runtime),
            Err(Error::NotFixedLength)
        );
    }
}
