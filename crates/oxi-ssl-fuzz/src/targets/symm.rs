//! Key unwrapping: AES's KW and KWP (NIST SP 800-38F, RFC 3394, RFC 5649)
//! and Triple DES's (RFC 3217).
//!
//! The first input byte picks the key-encryption key: its value repeated,
//! at 128, 192, or 256 bits by the byte modulo 3 for AES, and at 192 bits
//! for Triple DES. The rest is the wrapped key, unwrapped all three ways.

use oxi_ssl_hash::{Digest, Sha1};
use oxi_ssl_symm::{
    Aes128, Aes192, Aes256, AesKw, AesKwp, BlockCipher, DES3_WRAP_IV, DesEde3, DesEde3Wrap,
    Padding, cbc_decrypt,
};

use super::{Outcome, combine, round_trip};

/// Whatever unwraps writes back to the same ciphertext: the AES schemes
/// are deterministic under their default IVs, and Triple DES's wraps again
/// under the IV its outer pass hides.
pub(crate) fn key_wrap(input: &[u8]) -> Outcome {
    let Some((&control, wrapped)) = input.split_first() else {
        return Outcome::Rejected;
    };
    let key = [control; 32];
    let aes = match control % 3 {
        0 => both(&key[..16], Aes128::new, wrapped),
        1 => both(&key[..24], Aes192::new, wrapped),
        _ => both(&key, Aes256::new, wrapped),
    };
    combine([aes, triple_des(&[control; 24], wrapped)])
}

/// RFC 3217's checksum.
fn sha1_checksum(key: &[u8], checksum: &mut [u8; 8]) {
    checksum.copy_from_slice(&Sha1::digest(key)[..8]);
}

/// Triple DES's unwrap of `wrapped`, and its wrap again under the IV of
/// RFC 3217's inner pass, which undoing the outer pass and the reversal
/// shows.
fn triple_des(kek: &[u8; 24], wrapped: &[u8]) -> Outcome {
    let wrap = DesEde3Wrap::new(kek, sha1_checksum);
    let Ok(key) = wrap.unwrap(wrapped) else {
        return Outcome::Rejected;
    };
    let Ok(mut temp2) = cbc_decrypt(&DesEde3::new(kek), &DES3_WRAP_IV, wrapped, Padding::None)
    else {
        return Outcome::Rejected;
    };
    temp2.reverse();
    let mut iv = [0u8; 8];
    iv.copy_from_slice(temp2.get(..8).unwrap_or(&[0; 8]));
    round_trip(
        "DES3-WRAP",
        wrapped,
        &wrap.wrap(&key, &iv).unwrap_or_default(),
    )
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
            if plain.len().is_multiple_of(8) {
                let wrap = DesEde3Wrap::new(&[control; 24], sha1_checksum);
                let mut seed = vec![control];
                seed.extend_from_slice(&wrap.wrap(plain, &[0x5d; 8]).unwrap_or_default());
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
