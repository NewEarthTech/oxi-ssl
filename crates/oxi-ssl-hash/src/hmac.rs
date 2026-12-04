//! HMAC (FIPS 198-1, RFC 2104).

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::Digest;

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5c;

/// HMAC over the fixed-output hash `D`.
///
/// `new` absorbs the key into an inner state, `H(K0 ^ ipad)`, and an outer
/// state, `H(K0 ^ opad)`, so the key itself is not kept. Both states zeroize
/// on drop. A clone starts another message under the same key without
/// absorbing the key again, as HKDF and PBKDF2 do for every block.
///
/// # Examples
///
/// ```
/// use oxi_ssl_hash::{Hmac, Sha256};
///
/// let mut mac = Hmac::<Sha256>::new(b"key");
/// mac.update(b"The quick brown fox jumps over the lazy dog");
/// let tag = mac.finalize();
/// assert_eq!(tag[..4], [0xf7, 0xbc, 0x83, 0xf4]);
/// ```
#[derive(Clone)]
pub struct Hmac<D: Digest> {
    inner: D,
    outer: D,
}

impl<D: Digest> Hmac<D> {
    /// Starts an HMAC with `key`. A key longer than `D::BLOCK_LEN` bytes is
    /// hashed first and a shorter one is padded with zeros (FIPS 198-1
    /// section 4, steps 1 to 3).
    pub fn new(key: &[u8]) -> Self {
        let mut hashed = (key.len() > D::BLOCK_LEN).then(|| D::digest(key));
        let key = match &hashed {
            Some(hashed) => hashed.as_ref(),
            None => key,
        };
        let mut inner = D::default();
        let mut outer = D::default();
        absorb_padded_key(&mut inner, key, IPAD);
        absorb_padded_key(&mut outer, key, OPAD);
        if let Some(hashed) = hashed.as_mut() {
            hashed.as_mut().zeroize();
        }
        Self { inner, outer }
    }

    /// Feeds message bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// The full-length tag, `H((K0 ^ opad) || H((K0 ^ ipad) || message))`.
    pub fn finalize(self) -> D::Output {
        let Self { inner, mut outer } = self;
        let mut inner_hash = inner.finalize();
        outer.update(inner_hash.as_ref());
        inner_hash.as_mut().zeroize();
        outer.finalize()
    }

    /// Whether `tag` equals the full-length tag, compared in constant time.
    /// A truncated or extended tag never verifies.
    pub fn verify(self, tag: &[u8]) -> bool {
        let mut computed = self.finalize();
        let matches = computed.as_ref().ct_eq(tag).into();
        computed.as_mut().zeroize();
        matches
    }
}

/// Absorbs `K0 ^ pad`, where `K0` is `key` padded with zeros to the block
/// length, through a small buffer that is wiped afterwards.
fn absorb_padded_key<D: Digest>(state: &mut D, key: &[u8], pad: u8) {
    let mut chunk = [0u8; 32];
    for part in key.chunks(chunk.len()) {
        for (out, byte) in chunk.iter_mut().zip(part) {
            *out = byte ^ pad;
        }
        state.update(&chunk[..part.len()]);
    }
    chunk.fill(pad);
    let mut remaining = D::BLOCK_LEN.saturating_sub(key.len());
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        state.update(&chunk[..take]);
        remaining -= take;
    }
    chunk.zeroize();
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::Hmac;
    use crate::{
        Digest, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512,
        Sha512_224, Sha512_256,
    };

    /// HMAC built step by step as FIPS 198-1 section 4 writes it, with the
    /// padded key `K0` held whole.
    fn fips_198_1<D: Digest>(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut k0 = if key.len() > D::BLOCK_LEN {
            D::digest(key).as_ref().to_vec()
        } else {
            key.to_vec()
        };
        k0.resize(D::BLOCK_LEN, 0);
        let mut inner = D::default();
        inner.update(&k0.iter().map(|byte| byte ^ 0x36).collect::<Vec<_>>());
        inner.update(message);
        let mut outer = D::default();
        outer.update(&k0.iter().map(|byte| byte ^ 0x5c).collect::<Vec<_>>());
        outer.update(inner.finalize().as_ref());
        outer.finalize().as_ref().to_vec()
    }

    fn tag<D: Digest>(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut mac = Hmac::<D>::new(key);
        mac.update(message);
        mac.finalize().as_ref().to_vec()
    }

    /// Compares `Hmac<D>` with the FIPS 198-1 construction for keys shorter
    /// than, equal to, and longer than the block.
    fn check_keys_around_the_block<D: Digest>() {
        let block = D::BLOCK_LEN;
        for key_len in [0, 1, block - 1, block, block + 1, 2 * block + 5] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 3) as u8).collect();
            let message = b"what do ya want for nothing?";
            assert_eq!(
                tag::<D>(&key, message),
                fips_198_1::<D>(&key, message),
                "block {block}, key {key_len} bytes"
            );
        }
    }

    #[test]
    fn keys_shorter_equal_and_longer_than_the_block_follow_fips_198_1() {
        check_keys_around_the_block::<Sha1>();
        check_keys_around_the_block::<Sha224>();
        check_keys_around_the_block::<Sha256>();
        check_keys_around_the_block::<Sha384>();
        check_keys_around_the_block::<Sha512>();
        check_keys_around_the_block::<Sha512_224>();
        check_keys_around_the_block::<Sha512_256>();
        check_keys_around_the_block::<Sha3_224>();
        check_keys_around_the_block::<Sha3_256>();
        check_keys_around_the_block::<Sha3_384>();
        check_keys_around_the_block::<Sha3_512>();
    }

    #[test]
    fn short_key_matches_rfc_4231_test_case_1() {
        let expected = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(tag::<Sha256>(&[0x0b; 20], b"Hi There"), expected);
    }

    #[test]
    fn key_longer_than_the_block_matches_rfc_4231_test_case_6() {
        let expected = [
            0x80, 0xb2, 0x42, 0x63, 0xc7, 0xc1, 0xa3, 0xeb, 0xb7, 0x14, 0x93, 0xc1, 0xdd, 0x7b,
            0xe8, 0xb4, 0x9b, 0x46, 0xd1, 0xf4, 0x1b, 0x4a, 0xee, 0xc1, 0x12, 0x1b, 0x01, 0x37,
            0x83, 0xf8, 0xf3, 0x52, 0x6b, 0x56, 0xd0, 0x37, 0xe0, 0x5f, 0x25, 0x98, 0xbd, 0x0f,
            0xd2, 0x21, 0x5d, 0x6a, 0x1e, 0x52, 0x95, 0xe6, 0x4f, 0x73, 0xf6, 0x3f, 0x0a, 0xec,
            0x8b, 0x91, 0x5a, 0x98, 0x5d, 0x78, 0x65, 0x98,
        ];
        let message = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(tag::<Sha512>(&[0xaa; 131], message), expected);
    }

    fn verify(tag: &[u8]) -> bool {
        let mut mac = Hmac::<Sha256>::new(b"key");
        mac.update(b"message");
        mac.verify(tag)
    }

    fn correct_tag() -> Vec<u8> {
        tag::<Sha256>(b"key", b"message")
    }

    #[test]
    fn verify_accepts_the_full_tag() {
        assert!(verify(&correct_tag()));
    }

    #[test]
    fn verify_rejects_a_tag_with_one_flipped_bit() {
        let mut tag = correct_tag();
        tag[31] ^= 0x01;
        assert!(!verify(&tag));
    }

    #[test]
    fn verify_rejects_a_truncated_tag() {
        let tag = correct_tag();
        assert!(!verify(&tag[..16]));
    }

    #[test]
    fn verify_rejects_an_extended_tag() {
        let mut tag = correct_tag();
        tag.push(0);
        assert!(!verify(&tag));
    }
}
