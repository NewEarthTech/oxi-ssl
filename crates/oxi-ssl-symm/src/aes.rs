//! AES (FIPS 197) in constant time.
//!
//! The cipher is bitsliced: the round functions run on four blocks at a time
//! as Boolean circuits over 64-bit words (see the [`bitslice`] module), so no
//! table lookup, branch, or loop bound depends on the key or the data. The
//! multi-block methods fill all four lanes; the one-block methods use one.

pub(crate) mod bitslice;

use alloc::boxed::Box;
use core::fmt;

use zeroize::Zeroize;

use self::bitslice::{LANES, State};
use crate::Error;

/// The size of an AES block in bytes.
pub const BLOCK_SIZE: usize = 16;

/// Round constants `Rcon[i] = x^(i-1)` in GF(2^8), FIPS 197 §5.2.
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Words in the longest key schedule, AES-256's: 4 (Nr + 1) = 60.
const MAX_WORDS: usize = 60;

/// The round keys of one AES key, bitsliced and replicated into every lane.
/// `N` is the number of round keys, Nr + 1. They live in one heap
/// allocation, so moving a cipher copies a pointer, not the round keys, and
/// they are zeroized on drop.
struct KeySchedule<const N: usize> {
    round_keys: Box<[State; N]>,
}

impl<const N: usize> KeySchedule<N> {
    /// Expand `key` and pack each round key straight into its slot in a
    /// zeroed allocation. Every temporary that holds key material is
    /// zeroized before this returns.
    fn new(key: &[u8]) -> Self {
        let mut schedule = Self {
            round_keys: Box::new([[0; 8]; N]),
        };
        let mut words = [[0u8; 4]; MAX_WORDS];
        expand_key(key, &mut words[..4 * N]);
        let mut lanes = [[0u8; BLOCK_SIZE]; LANES];
        for (round_key, four_words) in schedule.round_keys.iter_mut().zip(words.as_chunks::<4>().0)
        {
            for lane in &mut lanes {
                lane.copy_from_slice(four_words.as_flattened());
            }
            bitslice::pack(&lanes, round_key);
        }
        lanes.zeroize();
        words.zeroize();
        schedule
    }

    fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        for_each_batch(blocks, |q| bitslice::encrypt(&self.round_keys, q));
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        for_each_batch(blocks, |q| bitslice::decrypt(&self.round_keys, q));
    }
}

impl<const N: usize> Drop for KeySchedule<N> {
    fn drop(&mut self) {
        self.round_keys.zeroize();
    }
}

/// Run `cipher` over `blocks`, four at a time. The number of blocks is public,
/// so a short last batch only changes how many lanes are copied back.
fn for_each_batch(blocks: &mut [[u8; BLOCK_SIZE]], cipher: impl Fn(&mut State)) {
    let mut batch = [[0u8; BLOCK_SIZE]; LANES];
    let mut q = [0u64; 8];
    for chunk in blocks.chunks_mut(LANES) {
        batch[..chunk.len()].copy_from_slice(chunk);
        bitslice::pack(&batch, &mut q);
        cipher(&mut q);
        bitslice::unpack(&mut q, &mut batch);
        chunk.copy_from_slice(&batch[..chunk.len()]);
    }
    q.zeroize();
    batch.zeroize();
}

/// KeyExpansion (FIPS 197 §5.2): fill `words` with the first `words.len()`
/// words of the key schedule of `key`, computing each word in place. `key`
/// is 16, 24, or 32 bytes long, which the public constructors ensure.
fn expand_key(key: &[u8], words: &mut [[u8; 4]]) {
    let nk = key.len() / 4;
    for (word, chunk) in words.iter_mut().zip(key.as_chunks::<4>().0) {
        *word = *chunk;
    }
    for i in nk..words.len() {
        let (earlier, rest) = words.split_at_mut(i);
        let word = &mut rest[0];
        *word = earlier[i - 1];
        if i % nk == 0 {
            word.rotate_left(1);
            sub_word(word);
            word[0] ^= RCON[i / nk - 1];
        } else if nk > 6 && i % nk == 4 {
            sub_word(word);
        }
        for (byte, before) in word.iter_mut().zip(&earlier[i - nk]) {
            *byte ^= before;
        }
    }
}

/// SubWord (FIPS 197 §5.2) in place: the S-box on each byte of a key word,
/// through the same bitsliced circuit as the cipher, so key expansion is
/// constant time too. The word's bytes ride in lanes 0 to 3 of row 0.
fn sub_word(word: &mut [u8; 4]) {
    let mut q: State = [0; 8];
    for (bit, plane) in q.iter_mut().enumerate() {
        for (lane, byte) in word.iter().enumerate() {
            *plane |= u64::from((byte >> bit) & 1) << lane;
        }
    }
    bitslice::sub_bytes(&mut q);
    for (lane, byte) in word.iter_mut().enumerate() {
        *byte = 0;
        for (bit, plane) in q.iter().enumerate() {
            *byte |= (((plane >> lane) & 1) as u8) << bit;
        }
    }
    q.zeroize();
}

macro_rules! aes_cipher {
    ($name:ident, $bits:literal, $key_len:literal, $round_keys:literal) => {
        #[doc = concat!("AES-", $bits, ": a ", $key_len, "-byte key, expanded once into its round keys.")]
        ///
        /// The expanded key lives in one heap allocation, which is zeroized
        /// when the value drops; moving the value copies a pointer, not the
        /// key. Encryption and decryption run in constant time; see the crate
        /// docs.
        pub struct $name {
            schedule: KeySchedule<$round_keys>,
        }

        impl $name {
            #[doc = concat!("Expand a ", $key_len, "-byte key.")]
            pub fn new(key: &[u8; $key_len]) -> Self {
                Self {
                    schedule: KeySchedule::new(key),
                }
            }

            /// Encrypt one block in place.
            pub fn encrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
                self.schedule.encrypt_blocks(core::slice::from_mut(block));
            }

            /// Decrypt one block in place.
            pub fn decrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
                self.schedule.decrypt_blocks(core::slice::from_mut(block));
            }

            /// Encrypt each block in place, four blocks per pass of the cipher.
            pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                self.schedule.encrypt_blocks(blocks);
            }

            /// Decrypt each block in place, four blocks per pass of the cipher.
            pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                self.schedule.decrypt_blocks(blocks);
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

aes_cipher!(Aes128, "128", 16, 11);
aes_cipher!(Aes192, "192", 24, 13);
aes_cipher!(Aes256, "256", 32, 15);

/// AES with the key size chosen at run time from the key's length.
#[derive(Debug)]
pub enum Aes {
    /// A 16-byte key.
    Aes128(Aes128),
    /// A 24-byte key.
    Aes192(Aes192),
    /// A 32-byte key.
    Aes256(Aes256),
}

impl Aes {
    /// Expand `key`, choosing AES-128, AES-192, or AES-256 by its length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidKeyLength`] unless `key` is 16, 24, or 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if let Ok(key) = key.try_into() {
            return Ok(Self::Aes128(Aes128::new(key)));
        }
        if let Ok(key) = key.try_into() {
            return Ok(Self::Aes192(Aes192::new(key)));
        }
        if let Ok(key) = key.try_into() {
            return Ok(Self::Aes256(Aes256::new(key)));
        }
        Err(Error::InvalidKeyLength { len: key.len() })
    }

    /// Encrypt one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        self.encrypt_blocks(core::slice::from_mut(block));
    }

    /// Decrypt one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        self.decrypt_blocks(core::slice::from_mut(block));
    }

    /// Encrypt each block in place, four blocks per pass of the cipher.
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        match self {
            Self::Aes128(cipher) => cipher.encrypt_blocks(blocks),
            Self::Aes192(cipher) => cipher.encrypt_blocks(blocks),
            Self::Aes256(cipher) => cipher.encrypt_blocks(blocks),
        }
    }

    /// Decrypt each block in place, four blocks per pass of the cipher.
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        match self {
            Self::Aes128(cipher) => cipher.decrypt_blocks(blocks),
            Self::Aes192(cipher) => cipher.decrypt_blocks(blocks),
            Self::Aes256(cipher) => cipher.decrypt_blocks(blocks),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{Aes, Aes128, Aes192, Aes256, BLOCK_SIZE, MAX_WORDS, expand_key};
    use crate::Error;

    /// splitmix64: a small deterministic generator for test inputs.
    struct TestRng(u64);

    impl TestRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn fill(&mut self, bytes: &mut [u8]) {
            for chunk in bytes.chunks_mut(8) {
                let word = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        }
    }

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let digits = core::str::from_utf8(pair).unwrap();
            *byte = u8::from_str_radix(digits, 16).unwrap();
        }
        out
    }

    fn last_round_key<const N: usize>(key: &[u8]) -> [u8; BLOCK_SIZE] {
        let mut words = [[0u8; 4]; MAX_WORDS];
        expand_key(key, &mut words[..4 * N]);
        words[4 * N - 4..4 * N].as_flattened().try_into().unwrap()
    }

    #[test]
    fn expand_key_matches_fips_197_appendix_a1() {
        let key = hex::<16>("2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(
            last_round_key::<11>(&key),
            hex("d014f9a8c9ee2589e13f0cc8b6630ca6")
        );
    }

    #[test]
    fn expand_key_matches_fips_197_appendix_a2() {
        let key = hex::<24>("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b");
        assert_eq!(
            last_round_key::<13>(&key),
            hex("e98ba06f448c773c8ecc720401002202")
        );
    }

    #[test]
    fn expand_key_matches_fips_197_appendix_a3() {
        let key = hex::<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        assert_eq!(
            last_round_key::<15>(&key),
            hex("fe4890d1e6188d0b046df344706c631e")
        );
    }

    fn random_key_round_trips(key_len: usize) {
        let mut rng = TestRng(key_len as u64);
        for _ in 0..64 {
            let mut key = [0u8; 32];
            rng.fill(&mut key[..key_len]);
            let cipher = Aes::new(&key[..key_len]).unwrap();
            let mut block = [0u8; BLOCK_SIZE];
            rng.fill(&mut block);
            let original = block;
            cipher.encrypt_block(&mut block);
            assert_ne!(block, original);
            cipher.decrypt_block(&mut block);
            assert_eq!(block, original);
        }
    }

    #[test]
    fn decrypt_inverts_encrypt_for_random_aes128_keys() {
        random_key_round_trips(16);
    }

    #[test]
    fn decrypt_inverts_encrypt_for_random_aes192_keys() {
        random_key_round_trips(24);
    }

    #[test]
    fn decrypt_inverts_encrypt_for_random_aes256_keys() {
        random_key_round_trips(32);
    }

    /// For every count of blocks from 0 to 9 (empty, short, full, and mixed
    /// batches), the multi-block methods equal the one-block methods.
    fn multi_block_matches_one_block(cipher: &Aes, rng: &mut TestRng) {
        for count in 0..10 {
            let mut blocks = vec![[0u8; BLOCK_SIZE]; count];
            rng.fill(blocks.as_flattened_mut());
            let mut one_by_one = blocks.clone();
            for block in &mut one_by_one {
                cipher.encrypt_block(block);
            }
            let mut together = blocks.clone();
            cipher.encrypt_blocks(&mut together);
            assert_eq!(together, one_by_one, "encrypt, {count} blocks");

            for block in &mut one_by_one {
                cipher.decrypt_block(block);
            }
            cipher.decrypt_blocks(&mut together);
            assert_eq!(together, one_by_one, "decrypt, {count} blocks");
            assert_eq!(together, blocks, "round trip, {count} blocks");
        }
    }

    #[test]
    fn multi_block_path_equals_one_block_path_for_every_key_size() {
        let mut rng = TestRng(7);
        for key_len in [16, 24, 32] {
            let mut key = [0u8; 32];
            rng.fill(&mut key[..key_len]);
            let cipher = Aes::new(&key[..key_len]).unwrap();
            multi_block_matches_one_block(&cipher, &mut rng);
        }
    }

    #[test]
    fn aes_new_picks_the_variant_by_key_length() {
        assert!(matches!(Aes::new(&[0; 16]), Ok(Aes::Aes128(_))));
        assert!(matches!(Aes::new(&[0; 24]), Ok(Aes::Aes192(_))));
        assert!(matches!(Aes::new(&[0; 32]), Ok(Aes::Aes256(_))));
    }

    #[test]
    fn aes_new_rejects_other_key_lengths() {
        for len in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
            assert_eq!(
                Aes::new(&vec![0; len]).err(),
                Some(Error::InvalidKeyLength { len })
            );
        }
    }

    #[test]
    fn fixed_size_types_agree_with_the_enum() {
        let mut block = [0x5a; BLOCK_SIZE];
        let mut expected = block;
        Aes128::new(&[1; 16]).encrypt_block(&mut block);
        Aes::new(&[1; 16]).unwrap().encrypt_block(&mut expected);
        assert_eq!(block, expected);
        Aes192::new(&[2; 24]).encrypt_block(&mut block);
        Aes::new(&[2; 24]).unwrap().encrypt_block(&mut expected);
        assert_eq!(block, expected);
        Aes256::new(&[3; 32]).encrypt_block(&mut block);
        Aes::new(&[3; 32]).unwrap().encrypt_block(&mut expected);
        assert_eq!(block, expected);
    }

    /// The round keys stay behind one pointer, so a move copies no key.
    #[test]
    fn moving_a_cipher_copies_a_pointer_not_the_round_keys() {
        let pointer = size_of::<usize>();
        assert_eq!(size_of::<Aes128>(), pointer);
        assert_eq!(size_of::<Aes192>(), pointer);
        assert_eq!(size_of::<Aes256>(), pointer);
        assert!(size_of::<Aes>() <= 2 * pointer);
    }
}
