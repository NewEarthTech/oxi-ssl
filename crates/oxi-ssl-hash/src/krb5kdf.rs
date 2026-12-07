//! The key derivation of Kerberos 5's simplified profile (RFC 3961 §5.1),
//! as OpenSSL's KRB5KDF computes it over a block cipher:
//!
//! `DR(Key, Constant) = k-truncate(K1 | K2 | ...)`, with `K1 = E(Key,
//! n-fold(Constant))` and `Ki+1 = E(Key, Ki)`, each block encrypted from
//! the cipher's initial state, so CBC with a zero IV and ECB agree. The
//! constant is n-folded (RFC 3961 §5.1) to the block size when it is
//! shorter. [`des3_random_to_key`] is Triple DES's random-to-key (RFC 3961
//! §6.3.1), which turns 168 bits of `DR` into a key with parity bits; for
//! the AES, Camellia, and ARIA profiles random-to-key is the identity.
//!
//! [`derive()`] runs over a 16-byte block cipher and [`derive_64`] over an
//! 8-byte one, each under a stack wipe.

use alloc::vec;

use oxi_ssl_symm::{BLOCK_SIZE, BlockCipher};
use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use crate::Error;
use crate::stack::{KDF_STACK_WORDS, wiping_stack};

/// `DR(Key, constant)` over the 16-byte block cipher `cipher`, keyed with
/// `Key`, into `out`.
///
/// # Errors
///
/// [`Error::InvalidParameter`] if `constant` is empty or longer than a
/// block. `out` is then unchanged.
pub fn derive(cipher: &dyn BlockCipher, constant: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut block = [0u8; BLOCK_SIZE];
    folded(constant, &mut block)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| blocks(cipher, &block, out));
    Ok(())
}

/// [`derive()`] over an 8-byte block cipher, Triple DES.
///
/// # Errors
///
/// As for [`derive()`], with 8-byte blocks.
pub fn derive_64(
    cipher: &dyn BlockCipher<8>,
    constant: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let mut block = [0u8; 8];
    folded(constant, &mut block)?;
    wiping_stack::<KDF_STACK_WORDS, _>(|| blocks_64(cipher, &block, out));
    Ok(())
}

/// The constant, n-folded to a block.
fn folded(constant: &[u8], block: &mut [u8]) -> Result<(), Error> {
    if constant.is_empty() || constant.len() > block.len() {
        return Err(Error::InvalidParameter);
    }
    n_fold(constant, block);
    Ok(())
}

/// The blocks of [`derive()`]. Out of line, so the constant-time scan
/// (scripts/ct-scans/kdf-ciphers.scan) roots it.
#[inline(never)]
fn blocks(cipher: &dyn BlockCipher, folded: &[u8; BLOCK_SIZE], out: &mut [u8]) {
    chain(cipher, folded, out);
}

/// The blocks of [`derive_64`]. Out of line, so the constant-time scan
/// roots it.
#[inline(never)]
fn blocks_64(cipher: &dyn BlockCipher<8>, folded: &[u8; 8], out: &mut [u8]) {
    chain(cipher, folded, out);
}

#[inline(always)]
fn chain<const N: usize>(cipher: &dyn BlockCipher<N>, folded: &[u8; N], out: &mut [u8]) {
    let mut block = *folded;
    for chunk in out.chunks_mut(N) {
        cipher.encrypt_blocks(core::slice::from_mut(&mut block));
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    block.zeroize();
}

/// n-fold (RFC 3961 §5.1): `input` repeated to the least common multiple
/// of its length and `out`'s, each copy rotated 13 bits further right than
/// the one before, then cut into `out.len()`-byte pieces added together in
/// ones' complement. The input is a public constant. Its work and memory
/// grow with that least common multiple, so it stays private to
/// [`folded`], which bounds both lengths by a block.
fn n_fold(input: &[u8], out: &mut [u8]) {
    let (k, n) = (input.len(), out.len());
    if k == 0 || n == 0 {
        out.fill(0);
        return;
    }
    let lcm = k / gcd(k, n) * n;
    let bits = 8 * k;
    let mut repeated = vec![0u8; lcm];
    for (copy, piece) in repeated.chunks_exact_mut(k).enumerate() {
        let rotation = (13 * copy) % bits;
        for (bit, byte) in (0..bits).map(|bit| (bit, bit / 8)) {
            let from = (bit + bits - rotation) % bits;
            let value = (input[from / 8] >> (7 - from % 8)) & 1;
            piece[byte] |= value << (7 - bit % 8);
        }
    }
    let mut sum = vec![0u32; n];
    for piece in repeated.chunks_exact(n) {
        for (total, &byte) in sum.iter_mut().zip(piece) {
            *total += u32::from(byte);
        }
    }
    // Carry right to left, around the end, until nothing carries.
    loop {
        let mut carry = 0u32;
        for total in sum.iter_mut().rev() {
            *total += carry;
            carry = *total >> 8;
            *total &= 0xff;
        }
        if carry == 0 {
            break;
        }
        if let Some(last) = sum.last_mut() {
            *last += carry;
        }
    }
    for (byte, total) in out.iter_mut().zip(sum) {
        *byte = total as u8;
    }
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// Triple DES's random-to-key (RFC 3961 §6.3.1): each 7 bytes of `random`
/// become 8 bytes of `key`, the first seven with their low bit replaced by
/// an odd-parity bit, and the eighth holding those seven low bits (the
/// first byte's in bit 1 up to the seventh's in bit 7) and its own parity
/// bit. Constant time. Out of line, so the constant-time scan
/// (scripts/ct-scans/kdf-ciphers.scan) roots it.
#[inline(never)]
pub fn des3_random_to_key(random: &[u8; 21], key: &mut [u8; 24]) {
    for (bits, des) in random
        .as_chunks::<7>()
        .0
        .iter()
        .zip(key.as_chunks_mut::<8>().0)
    {
        let mut last = 0u8;
        for (index, (&byte, out)) in bits.iter().zip(des.iter_mut()).enumerate() {
            last |= (byte & 1) << (index + 1);
            *out = with_parity(byte & 0xfe);
        }
        des[7] = with_parity(last);
    }
}

/// `byte` with its low bit set to make the number of ones odd. Out of
/// line, so the constant-time scan roots it.
#[inline(never)]
fn with_parity(byte: u8) -> u8 {
    let mut folded = byte >> 1;
    folded ^= folded >> 4;
    folded ^= folded >> 2;
    folded ^= folded >> 1;
    let even = Choice::from(!folded & 1);
    byte | u8::conditional_select(&0, &1, even)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use oxi_ssl_symm::{Aes128, DesEde3};

    use super::{derive, derive_64, des3_random_to_key, n_fold};
    use crate::Error;

    fn hex(text: &str) -> alloc::vec::Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    /// RFC 3961, appendix A.1.
    #[test]
    fn n_fold_examples() {
        for (input, bits, expected) in [
            (&b"012345"[..], 64, "be072631276b1955"),
            (b"password", 56, "78a07b6caf85fa"),
            (b"Rough Consensus, and Running Code", 64, "bb6ed30870b7f0e0"),
            (
                b"password",
                168,
                "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e",
            ),
            (
                b"MASSACHVSETTS INSTITVTE OF TECHNOLOGY",
                192,
                "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b",
            ),
            (b"Q", 168, "518a54a215a8452a518a54a215a8452a518a54a215"),
            (b"ba", 168, "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
            (b"kerberos", 64, "6b65726265726f73"),
            (b"kerberos", 128, "6b65726265726f737b9b5b2b93132b93"),
            (
                b"kerberos",
                168,
                "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4",
            ),
        ] {
            let mut out = vec![0u8; bits / 8];
            n_fold(input, &mut out);
            assert_eq!(out, hex(expected), "{bits}-fold");
        }
    }

    /// RFC 3961, appendix A.3, the first example: DR and DK of a Triple DES
    /// key for the usage 0000000155.
    #[test]
    fn des3_derivation_of_rfc_3961() {
        let key: [u8; 24] = hex("dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92")
            .try_into()
            .expect("24 bytes");
        let cipher = DesEde3::new(&key);
        let mut dr = [0u8; 21];
        derive_64(&cipher, &hex("0000000155"), &mut dr).expect("valid");
        assert_eq!(
            dr[..],
            hex("935079d14490a75c3093c4a6e8c3b049c71e6ee705")[..]
        );
        let mut dk = [0u8; 24];
        des3_random_to_key(&dr, &mut dk);
        assert_eq!(
            dk[..],
            hex("925179d04591a79b5d3192c4a7e9c289b049c71f6ee604cd")[..]
        );
    }

    /// RFC 3962, appendix B: the AES-128 key of the first string-to-key
    /// example, DK of its PBKDF2 output with the constant "kerberos".
    #[test]
    fn aes_derivation_of_rfc_3962() {
        let tkey: [u8; 16] = hex("cdedb5281bb2f801565a1122b2563515")
            .try_into()
            .expect("16 bytes");
        let mut key = [0u8; 16];
        derive(&Aes128::new(&tkey), b"kerberos", &mut key).expect("valid");
        assert_eq!(key[..], hex("42263c6e89f4fc28b8df68ee09799f15")[..]);
        // A constant a block long is not folded: K1 is its encryption.
        let mut out = [0u8; 16];
        derive(&Aes128::new(&tkey), &[7; 16], &mut out).expect("valid");
        let mut block = [7u8; 16];
        Aes128::new(&tkey).encrypt_block(&mut block);
        assert_eq!(out, block);
        let mut out = [1u8; 16];
        assert_eq!(
            derive(&Aes128::new(&tkey), b"", &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            derive(&Aes128::new(&tkey), &[0; 17], &mut out),
            Err(Error::InvalidParameter)
        );
        assert_eq!(out, [1; 16]);
    }
}
