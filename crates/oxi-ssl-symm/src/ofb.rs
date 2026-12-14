//! OFB mode (NIST SP 800-38A §6.4) over 16-byte and 8-byte block ciphers.

use alloc::boxed::Box;

use zeroize::Zeroize;

use crate::stack::wiping_stack;
use crate::{BLOCK_SIZE, BlockCipher};

/// The stack an OFB call may use, in 64-bit words: at least one and a half
/// times the 488 bytes a call writes below its wipe in the deepest of the three
/// x86-64 builds the depth test measures (`docs/research/residue.md`, "Stack
/// depth").
const STACK_WORDS: usize = 114;

/// OFB mode as `openssl enc -aes-128-ofb` and `-des-ede3-ofb` run it: the
/// keystream is E_K(IV), E_K(E_K(IV)), and so on, and encryption and
/// decryption both XOR it into the data. `N` is the cipher's block size.
///
/// Each keystream block is the input to the next, so the stream runs one
/// block cipher call at a time. Calls may split the data anywhere. The
/// current keystream block lives in one heap allocation, so moving the value
/// leaves none of it behind, and it is zeroized on drop.
///
/// ```
/// use oxi_ssl_symm::{Aes, Ofb};
///
/// let mut data = *b"attack at dawn";
/// Ofb::new(Aes::new(&[1; 32])?, &[0; 16]).apply_keystream(&mut data);
/// Ofb::new(Aes::new(&[1; 32])?, &[0; 16]).apply_keystream(&mut data);
/// assert_eq!(&data, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct Ofb<C, const N: usize = BLOCK_SIZE> {
    cipher: C,
    /// The current keystream block, or the IV before the first; its bytes
    /// `used..` are not used yet.
    keystream: Box<[u8; N]>,
    used: usize,
}

impl<const N: usize, C: BlockCipher<N>> Ofb<C, N> {
    /// Start the keystream at `iv`.
    pub fn new(cipher: C, iv: &[u8; N]) -> Self {
        let mut keystream = Box::new([0; N]);
        keystream.copy_from_slice(iv);
        Self {
            cipher,
            keystream,
            used: N,
        }
    }

    /// XOR the next `data.len()` bytes of keystream into `data`.
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        let Self {
            cipher,
            keystream,
            used,
        } = self;
        let at = *used;
        *used = wiping_stack::<STACK_WORDS, _>(move || C::ofb_apply(cipher, keystream, at, data));
    }
}

impl<C, const N: usize> Drop for Ofb<C, N> {
    fn drop(&mut self) {
        self.keystream.zeroize();
    }
}

/// XOR the keystream from `keystream` and `used` (see [`Ofb`]) into `data`;
/// returns the new `used`.
#[inline(always)]
fn apply<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    keystream: &mut [u8; N],
    used: usize,
    data: &mut [u8],
) -> usize {
    let take = (N - used).min(data.len());
    let (head, rest) = data.split_at_mut(take);
    for (byte, key) in head.iter_mut().zip(&keystream[used..]) {
        *byte ^= key;
    }
    let mut at = used + take;
    for chunk in rest.chunks_mut(N) {
        cipher.encrypt_blocks(core::slice::from_mut(keystream));
        for (byte, key) in chunk.iter_mut().zip(keystream.iter()) {
            *byte ^= key;
        }
        at = chunk.len();
    }
    at
}

/// [`apply`] for 16-byte blocks.
#[inline(never)]
pub(crate) fn ofb_apply(
    cipher: &dyn BlockCipher,
    keystream: &mut [u8; BLOCK_SIZE],
    used: usize,
    data: &mut [u8],
) -> usize {
    apply(cipher, keystream, used, data)
}

/// [`apply`] for 8-byte blocks.
#[inline(never)]
pub(crate) fn ofb_apply_64(
    cipher: &dyn BlockCipher<8>,
    keystream: &mut [u8; 8],
    used: usize,
    data: &mut [u8],
) -> usize {
    apply(cipher, keystream, used, data)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::Ofb;
    use crate::testing::TestRng;
    use crate::{Aes128, BLOCK_SIZE};

    /// NIST SP 800-38A F.4.1 and F.4.2.
    #[test]
    fn ofb_matches_sp_800_38a_f_4_1_and_f_4_2() {
        let key = 0x2b7e_1516_28ae_d2a6_abf7_1588_09cf_4f3c_u128.to_be_bytes();
        let iv = 0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f_u128.to_be_bytes();
        let plaintext: Vec<u8> = [
            0x6bc1_bee2_2e40_9f96_e93d_7e11_7393_172a_u128,
            0xae2d_8a57_1e03_ac9c_9eb7_6fac_45af_8e51,
            0x30c8_1c46_a35c_e411_e5fb_c119_1a0a_52ef,
            0xf69f_2445_df4f_9b17_ad2b_417b_e66c_3710,
        ]
        .iter()
        .flat_map(|block| block.to_be_bytes())
        .collect();
        let expected: Vec<u8> = [
            0x3b3f_d92e_b72d_ad20_3334_49f8_e83c_fb4a_u128,
            0x7789_508d_1691_8f03_f53c_52da_c54e_d825,
            0x9740_051e_9c5f_ecf6_4344_f7a8_2260_edcc,
            0x304c_6528_f659_c778_66a5_10d9_c1d6_ae5e,
        ]
        .iter()
        .flat_map(|block| block.to_be_bytes())
        .collect();
        let mut data = plaintext.clone();
        Ofb::new(Aes128::new(&key), &iv).apply_keystream(&mut data);
        assert_eq!(data, expected);
        Ofb::new(Aes128::new(&key), &iv).apply_keystream(&mut data);
        assert_eq!(data, plaintext);
    }

    #[test]
    fn keystream_does_not_depend_on_how_calls_split_the_data() {
        let mut rng = TestRng(32);
        let cipher = Aes128::new(&[8; 16]);
        let data = rng.bytes(300);
        let mut keystream = Vec::new();
        let mut block = [5u8; BLOCK_SIZE];
        while keystream.len() < data.len() {
            cipher.encrypt_block(&mut block);
            keystream.extend_from_slice(&block);
        }
        let expected: Vec<u8> = data.iter().zip(&keystream).map(|(d, k)| d ^ k).collect();
        for first in [0, 1, 15, 16, 17, 100] {
            for second in [0, 1, 16, 31, 150] {
                let mut split = data.clone();
                let mut ofb = Ofb::new(&cipher, &[5; 16]);
                let (a, rest) = split.split_at_mut(first);
                let (b, c) = rest.split_at_mut(second);
                ofb.apply_keystream(a);
                ofb.apply_keystream(b);
                ofb.apply_keystream(c);
                assert_eq!(split, expected, "split at {first} and {}", first + second);
            }
        }
    }

    #[test]
    fn moving_an_ofb_stream_copies_no_keystream() {
        assert_eq!(size_of::<Ofb<Aes128>>(), 3 * size_of::<usize>());
    }
}
