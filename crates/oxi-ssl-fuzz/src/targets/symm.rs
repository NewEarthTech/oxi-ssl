//! AES key unwrapping, KW and KWP (NIST SP 800-38F, RFC 3394, RFC 5649).
//!
//! The first input byte picks the key-encryption key: its value repeated,
//! at 128, 192, or 256 bits by the byte modulo 3. The rest is the wrapped
//! key, unwrapped both ways.

use oxi_ssl_symm::{Aes128, Aes192, Aes256, AesKw, AesKwp, BlockCipher};

use super::{Outcome, combine, round_trip};

/// Whatever unwraps writes back to the same ciphertext: both schemes are
/// deterministic under their default IVs.
pub(crate) fn key_wrap(input: &[u8]) -> Outcome {
    let Some((&control, wrapped)) = input.split_first() else {
        return Outcome::Rejected;
    };
    let key = [control; 32];
    match control % 3 {
        0 => both(&key[..16], Aes128::new, wrapped),
        1 => both(&key[..24], Aes192::new, wrapped),
        _ => both(&key, Aes256::new, wrapped),
    }
}

fn both<C: BlockCipher, const N: usize>(
    key: &[u8],
    cipher: fn(&[u8; N]) -> C,
    wrapped: &[u8],
) -> Outcome {
    let Ok(key) = <&[u8; N]>::try_from(key) else {
        return Outcome::Rejected;
    };
    let kw = AesKw::new(cipher(key));
    let kwp = AesKwp::new(cipher(key));
    combine([
        match kw.unwrap(wrapped) {
            Ok(plain) => round_trip("KW", wrapped, &kw.wrap(&plain).unwrap_or_default()),
            Err(_) => Outcome::Rejected,
        },
        match kwp.unwrap(wrapped) {
            Ok(plain) => round_trip("KWP", wrapped, &kwp.wrap(&plain).unwrap_or_default()),
            Err(_) => Outcome::Rejected,
        },
    ])
}

/// Key data wrapped under each key size, by both schemes.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for control in 0u8..3 {
        let key = [control; 32];
        let data: [&[u8]; 4] = [&[0x11; 16], &[0x22; 24], &[0x33; 32], b"ForPasi"];
        for plain in data {
            let wrapped = match control {
                0 => wrap_both(&key[..16], Aes128::new, plain),
                1 => wrap_both(&key[..24], Aes192::new, plain),
                _ => wrap_both(&key, Aes256::new, plain),
            };
            for one in wrapped {
                let mut seed = vec![control];
                seed.extend_from_slice(&one);
                seeds.push(seed);
            }
        }
    }
    seeds
}

fn wrap_both<C: BlockCipher, const N: usize>(
    key: &[u8],
    cipher: fn(&[u8; N]) -> C,
    plain: &[u8],
) -> Vec<Vec<u8>> {
    let Ok(key) = <&[u8; N]>::try_from(key) else {
        return Vec::new();
    };
    [
        AesKw::new(cipher(key)).wrap(plain).ok(),
        AesKwp::new(cipher(key)).wrap(plain).ok(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
