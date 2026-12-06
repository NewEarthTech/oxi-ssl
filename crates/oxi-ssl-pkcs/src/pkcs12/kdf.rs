//! The key derivation of RFC 7292, appendix B.2, which the PKCS #12
//! encryption schemes and the PKCS #12 MAC key their ciphers and HMAC with.

use alloc::boxed::Box;
use alloc::vec;

use oxi_ssl_hash::{Algorithm, Digest};
use zeroize::Zeroizing;

/// The purpose byte of appendix B.3: key material for a cipher.
pub(crate) const ID_KEY: u8 = 1;
/// The purpose byte for an initialization vector.
pub(crate) const ID_IV: u8 = 2;
/// The purpose byte for a MAC key.
pub(crate) const ID_MAC: u8 = 3;

/// Runs `$body` with `$d` the [`Digest`] type of a fixed-output hash, or
/// gives `None` for SHAKE.
macro_rules! with_digest {
    ($digest:expr, $d:ident => $body:expr) => {
        match $digest {
            Algorithm::Sha1 => with_digest!(@run oxi_ssl_hash::Sha1, $d, $body),
            Algorithm::Sha224 => with_digest!(@run oxi_ssl_hash::Sha224, $d, $body),
            Algorithm::Sha256 => with_digest!(@run oxi_ssl_hash::Sha256, $d, $body),
            Algorithm::Sha384 => with_digest!(@run oxi_ssl_hash::Sha384, $d, $body),
            Algorithm::Sha512 => with_digest!(@run oxi_ssl_hash::Sha512, $d, $body),
            Algorithm::Sha512_224 => with_digest!(@run oxi_ssl_hash::Sha512_224, $d, $body),
            Algorithm::Sha512_256 => with_digest!(@run oxi_ssl_hash::Sha512_256, $d, $body),
            Algorithm::Sha3_224 => with_digest!(@run oxi_ssl_hash::Sha3_224, $d, $body),
            Algorithm::Sha3_256 => with_digest!(@run oxi_ssl_hash::Sha3_256, $d, $body),
            Algorithm::Sha3_384 => with_digest!(@run oxi_ssl_hash::Sha3_384, $d, $body),
            Algorithm::Sha3_512 => with_digest!(@run oxi_ssl_hash::Sha3_512, $d, $body),
            Algorithm::Md5 => with_digest!(@run oxi_ssl_hash::Md5, $d, $body),
            Algorithm::Md5Sha1 => with_digest!(@run oxi_ssl_hash::Md5Sha1, $d, $body),
            Algorithm::Ripemd160 => with_digest!(@run oxi_ssl_hash::Ripemd160, $d, $body),
            Algorithm::Sha256_192 => with_digest!(@run oxi_ssl_hash::Sha256_192, $d, $body),
            Algorithm::Blake2b512 => with_digest!(@run oxi_ssl_hash::Blake2b512, $d, $body),
            Algorithm::Blake2s256 => with_digest!(@run oxi_ssl_hash::Blake2s256, $d, $body),
            Algorithm::Keccak224 => with_digest!(@run oxi_ssl_hash::Keccak224, $d, $body),
            Algorithm::Keccak256 => with_digest!(@run oxi_ssl_hash::Keccak256, $d, $body),
            Algorithm::Keccak384 => with_digest!(@run oxi_ssl_hash::Keccak384, $d, $body),
            Algorithm::Keccak512 => with_digest!(@run oxi_ssl_hash::Keccak512, $d, $body),
            _ => None,
        }
    };
    (@run $digest:ty, $d:ident, $body:expr) => {{
        type $d = $digest;
        $body
    }};
}

/// Fills `out` with appendix B.2's derivation under hash `digest`: `id`
/// repeated over a block (D), then the salt and the BMPString password each
/// repeated to a whole number of blocks (I = S || P); each output block is
/// `iterations` hashes of D || I, after which I is advanced by that block.
/// The block length is the hash's input block, its rate for SHA-3, as
/// OpenSSL takes it.
///
/// `password` is the BMPString form, already terminated ([`super::password::Bmp`]).
/// Every buffer that holds the password or a block of output is wiped on
/// drop, the hash state and the chaining value live on the heap, and no
/// branch, loop bound, or index depends on a secret byte.
///
/// Returns `None` for an extendable-output hash, which has no fixed output.
/// Kept out of line, and not generic, so that a constant-time scan can start
/// at it.
#[inline(never)]
pub(crate) fn derive(
    digest: Algorithm,
    id: u8,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Option<()> {
    with_digest!(digest, D => {
        blocks::<D>(digest.block_len(), id, password, salt, iterations, out);
        Some(())
    })
}

/// The derivation of [`derive`] with the hash `D`, whose input block is
/// `block` bytes.
fn blocks<D: Digest>(
    block: usize,
    id: u8,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) {
    let mut chain = Box::new(Zeroizing::new(D::ZEROED_OUTPUT));
    let salt_len = block * salt.len().div_ceil(block);
    let password_len = block * password.len().div_ceil(block);
    let mut input = Zeroizing::new(vec![0u8; salt_len + password_len]);
    salted_input(password, salt, input.split_at_mut(salt_len));
    let diversifier = vec![id; block];
    let mut hash = Box::new(D::default());
    let mut blocks = out.chunks_mut(D::OUTPUT_LEN).peekable();
    while let Some(out_block) = blocks.next() {
        hash.update(&diversifier);
        hash.update(&input);
        hash.finalize_into(&mut chain);
        for _ in 1..iterations {
            hash.update((**chain).as_ref());
            hash.finalize_into(&mut chain);
        }
        out_block.copy_from_slice(&(**chain).as_ref()[..out_block.len()]);
        if blocks.peek().is_some() {
            for input_block in input.chunks_exact_mut(block) {
                add_one_plus(input_block, (**chain).as_ref());
            }
        }
    }
}

/// I = S || P of appendix B.2, steps 2 to 4: the salt and the password each
/// repeated over their parts of the input, each a whole number of blocks,
/// which the caller sizes from the public lengths. Kept out of line so that
/// a constant-time scan can start at it.
#[inline(never)]
fn salted_input(password: &[u8], salt: &[u8], (salt_part, password_part): (&mut [u8], &mut [u8])) {
    for (byte, &from) in salt_part.iter_mut().zip(salt.iter().cycle()) {
        *byte = from;
    }
    for (byte, &from) in password_part.iter_mut().zip(password.iter().cycle()) {
        *byte = from;
    }
}

/// Step 6C of appendix B.2: `block = (block + B + 1) mod 2^(8v)`, with B the
/// hash output repeated to the block's length, both read big-endian. The
/// carry runs through every byte whatever the values. Kept out of line so
/// that a constant-time scan can start at it.
#[inline(never)]
fn add_one_plus(block: &mut [u8], chain: &[u8]) {
    let mut carry = 1u16;
    let repeated = chain.iter().cycle().take(block.len());
    let mut addends = Zeroizing::new(vec![0u8; block.len()]);
    for (addend, &byte) in addends.iter_mut().zip(repeated) {
        *addend = byte;
    }
    for (byte, &addend) in block.iter_mut().zip(addends.iter()).rev() {
        let sum = u16::from(*byte) + u16::from(addend) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
}

#[cfg(test)]
mod tests {
    use oxi_ssl_hash::Algorithm;

    use super::{ID_IV, ID_KEY, ID_MAC, derive};
    use crate::pkcs12::password::Bmp;

    fn hex(text: &str) -> alloc::vec::Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    /// `openssl kdf -keylen L -kdfopt digest:SHA1 -kdfopt hexpass:<bmp>
    /// -kdfopt hexsalt:0a58cf64530d823f -kdfopt iter:1 -kdfopt id:N
    /// PKCS12KDF`, from both oracles: the password "smeg" (with its
    /// terminator), a 24-byte key, an 8-byte IV, and a 20-byte MAC key.
    #[test]
    fn matches_the_oracle() {
        let password = Bmp::new(Some(b"smeg"));
        let password = password.as_bytes();
        let salt = hex("0a58cf64530d823f");
        let mut key = [0u8; 24];
        derive(Algorithm::Sha1, ID_KEY, password, &salt, 1, &mut key).expect("derives");
        assert_eq!(
            key.as_slice(),
            hex("8aaae6297b6cb04642ab5b077851284eb7128f1a2a7fbca3")
        );
        let mut iv = [0u8; 8];
        derive(Algorithm::Sha1, ID_IV, password, &salt, 1, &mut iv).expect("derives");
        assert_eq!(iv.as_slice(), hex("79993dfe048d3b76"));
        let mut mac = [0u8; 20];
        derive(Algorithm::Sha1, ID_MAC, password, &salt, 1, &mut mac).expect("derives");
        assert_eq!(
            mac.as_slice(),
            hex("9ba6ef317b8cb9f4760ab2fa2e51c066f0dce645")
        );
        assert_eq!(
            derive(Algorithm::Shake128, ID_KEY, password, &salt, 1, &mut mac),
            None
        );
        assert_eq!(
            crate::pkcs12::derive_key(Algorithm::Sha1, ID_KEY, password, &salt, 0, &mut mac),
            Err(crate::pkcs12::Error::InvalidParameters)
        );
        assert_eq!(
            crate::pkcs12::derive_key(Algorithm::Shake256, ID_KEY, password, &salt, 1, &mut mac),
            Err(crate::pkcs12::Error::UnsupportedMac)
        );
    }
}
