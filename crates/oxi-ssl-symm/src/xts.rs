//! XTS-AES (IEEE 1619, NIST SP 800-38E), the disk encryption mode.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroize;

use crate::doubling::double_le;
use crate::stack::wiping_stack;
use crate::{Aes128, Aes256, BLOCK_SIZE, BlockCipher, Error};

/// The longest data unit, 2^20 blocks (SP 800-38E §5), in bytes.
pub const XTS_MAX_DATA_UNIT: usize = BLOCK_SIZE << 20;

/// Blocks per call to the block cipher.
const BATCH: usize = 16;

/// The stack an XTS call may use, in 64-bit words: at least one and a half
/// times the 1,128 bytes a call writes below its wipe in the deepest of the
/// three x86-64 builds the depth test measures (`docs/research/residue.md`,
/// "Stack depth").
const STACK_WORDS: usize = 225;

/// XTS-AES over a block cipher `C`: one key for the data, one for the
/// tweak, the two halves of the XTS key.
///
/// [`Aes128Xts`] and [`Aes256Xts`] take keys of 32 and 64 bytes, as
/// OpenSSL's `AES-128-XTS` and `AES-256-XTS` do, and refuse a key whose two
/// halves are equal, as OpenSSL does. Each call encrypts or decrypts one
/// data unit in place, from one block to 2^20 blocks, with ciphertext
/// stealing when its length is not a whole number of blocks. The tweak is
/// the 16 bytes OpenSSL takes as the IV: the data unit's sequence number,
/// little-endian, for IEEE 1619.
///
/// Both expanded keys live in heap allocations, zeroized on drop. Every
/// call runs under a stack wipe.
///
/// ```
/// use oxi_ssl_symm::Aes128Xts;
///
/// let mut key = [7; 32];
/// key[16..].fill(9);
/// let xts = Aes128Xts::new(&key)?;
/// let mut sector = [0x5a; 512];
/// xts.encrypt(&[1; 16], &mut sector)?;
/// xts.decrypt(&[1; 16], &mut sector)?;
/// assert_eq!(sector, [0x5a; 512]);
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub struct AesXts<C> {
    data: C,
    tweak: C,
}

/// XTS-AES-128: a 32-byte key.
pub type Aes128Xts = AesXts<Aes128>;
/// XTS-AES-256: a 64-byte key.
pub type Aes256Xts = AesXts<Aes256>;

impl<C: BlockCipher> AesXts<C> {
    /// Encrypt the data unit `data` in place under the tweak `tweak`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] when `data` is shorter than a block and
    /// [`Error::MessageTooLong`] when it is longer than
    /// [`XTS_MAX_DATA_UNIT`]; then `data` is unchanged.
    pub fn encrypt(&self, tweak: &[u8; BLOCK_SIZE], data: &mut [u8]) -> Result<(), Error> {
        check_length(data.len())?;
        wiping_stack::<STACK_WORDS, _>(|| xts_encrypt(&self.data, &self.tweak, tweak, data));
        Ok(())
    }

    /// Decrypt the data unit `data` in place under the tweak `tweak`.
    ///
    /// # Errors
    ///
    /// As [`AesXts::encrypt`].
    pub fn decrypt(&self, tweak: &[u8; BLOCK_SIZE], data: &mut [u8]) -> Result<(), Error> {
        check_length(data.len())?;
        wiping_stack::<STACK_WORDS, _>(|| xts_decrypt(&self.data, &self.tweak, tweak, data));
        Ok(())
    }
}

fn check_length(len: usize) -> Result<(), Error> {
    if len < BLOCK_SIZE {
        return Err(Error::InvalidInputLength { len });
    }
    if len > XTS_MAX_DATA_UNIT {
        return Err(Error::MessageTooLong);
    }
    Ok(())
}

/// Refuse a key whose halves are equal. The comparison ran in constant
/// time; the branch here only reveals its result.
fn refuse_equal(equal: Choice) -> Result<(), Error> {
    if bool::from(equal) {
        return Err(Error::EqualKeyHalves);
    }
    Ok(())
}

macro_rules! aes_xts {
    ($cipher:ty, $key_len:literal, $half:literal) => {
        impl AesXts<$cipher> {
            #[doc = concat!("Use a ", $key_len, "-byte XTS key: its first ", $half, " bytes key the data, the rest the tweak.")]
            ///
            /// # Errors
            ///
            /// [`Error::EqualKeyHalves`] when the two halves are equal.
            pub fn new(key: &[u8; $key_len]) -> Result<Self, Error> {
                wiping_stack::<STACK_WORDS, _>(|| {
                    let halves = key.as_chunks::<$half>().0;
                    refuse_equal(halves[0].ct_eq(&halves[1]))?;
                    Ok(Self {
                        data: <$cipher>::new(&halves[0]),
                        tweak: <$cipher>::new(&halves[1]),
                    })
                })
            }
        }
    };
}

aes_xts!(Aes128, 32, 16);
aes_xts!(Aes256, 64, 32);

impl<C> fmt::Debug for AesXts<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesXts").finish_non_exhaustive()
    }
}

fn xor(block: &mut [u8; BLOCK_SIZE], with: &[u8; BLOCK_SIZE]) {
    for (byte, other) in block.iter_mut().zip(with) {
        *byte ^= other;
    }
}

/// XTS on whole blocks in place: C_j = CIPH(P_j ⊕ T_j) ⊕ T_j with T_{j+1} =
/// T_j·α, or its inverse. Leaves `t` as the tweak of the next block.
fn whole_blocks(
    cipher: &dyn BlockCipher,
    decrypt: bool,
    t: &mut [u8; BLOCK_SIZE],
    blocks: &mut [[u8; BLOCK_SIZE]],
) {
    let mut tweaks = [[0u8; BLOCK_SIZE]; BATCH];
    for batch in blocks.chunks_mut(BATCH) {
        for (block, tweak) in batch.iter_mut().zip(&mut tweaks) {
            *tweak = *t;
            xor(block, tweak);
            double_le(t);
        }
        if decrypt {
            cipher.decrypt_blocks(batch);
        } else {
            cipher.encrypt_blocks(batch);
        }
        for (block, tweak) in batch.iter_mut().zip(&tweaks) {
            xor(block, tweak);
        }
    }
    tweaks.zeroize();
}

/// One block of XTS under the tweak `t`.
fn one_block(
    cipher: &dyn BlockCipher,
    decrypt: bool,
    t: &[u8; BLOCK_SIZE],
    block: &mut [u8; BLOCK_SIZE],
) {
    xor(block, t);
    if decrypt {
        cipher.decrypt_blocks(core::slice::from_mut(block));
    } else {
        cipher.encrypt_blocks(core::slice::from_mut(block));
    }
    xor(block, t);
}

/// XTS-AES-Enc (SP 800-38E, IEEE 1619 §5.3) on one data unit of at least
/// one block.
#[inline(never)]
fn xts_encrypt(
    data_cipher: &dyn BlockCipher,
    tweak_cipher: &dyn BlockCipher,
    tweak: &[u8; BLOCK_SIZE],
    data: &mut [u8],
) {
    let mut t = *tweak;
    tweak_cipher.encrypt_blocks(core::slice::from_mut(&mut t));
    let partial = data.len() % BLOCK_SIZE;
    let whole = data.len() / BLOCK_SIZE - usize::from(partial > 0);
    let (head, tail) = data.split_at_mut(BLOCK_SIZE * whole);
    whole_blocks(data_cipher, false, &mut t, head.as_chunks_mut().0);
    if partial > 0 {
        // Ciphertext stealing: CC = the last whole block encrypted; its
        // first bytes are the last, partial ciphertext block, and its other
        // bytes fill the last plaintext block, which is encrypted under the
        // next tweak and takes the place of the last whole block.
        let (last_whole, last) = tail.split_at_mut(BLOCK_SIZE);
        let Ok(last_whole) = <&mut [u8; BLOCK_SIZE]>::try_from(last_whole) else {
            return;
        };
        one_block(data_cipher, false, &t, last_whole);
        let mut stolen = *last_whole;
        stolen[..partial].copy_from_slice(last);
        last.copy_from_slice(&last_whole[..partial]);
        double_le(&mut t);
        one_block(data_cipher, false, &t, &mut stolen);
        *last_whole = stolen;
        stolen.zeroize();
    }
    t.zeroize();
}

/// XTS-AES-Dec (SP 800-38E, IEEE 1619 §5.4) on one data unit of at least
/// one block.
#[inline(never)]
fn xts_decrypt(
    data_cipher: &dyn BlockCipher,
    tweak_cipher: &dyn BlockCipher,
    tweak: &[u8; BLOCK_SIZE],
    data: &mut [u8],
) {
    let mut t = *tweak;
    tweak_cipher.encrypt_blocks(core::slice::from_mut(&mut t));
    let partial = data.len() % BLOCK_SIZE;
    let whole = data.len() / BLOCK_SIZE - usize::from(partial > 0);
    let (head, tail) = data.split_at_mut(BLOCK_SIZE * whole);
    whole_blocks(data_cipher, true, &mut t, head.as_chunks_mut().0);
    if partial > 0 {
        // The last whole ciphertext block was encrypted under the next
        // tweak: decrypt it to PP, whose first bytes are the last partial
        // plaintext and whose other bytes complete the stolen block.
        let (last_whole, last) = tail.split_at_mut(BLOCK_SIZE);
        let Ok(last_whole) = <&mut [u8; BLOCK_SIZE]>::try_from(last_whole) else {
            return;
        };
        let mut next = t;
        double_le(&mut next);
        one_block(data_cipher, true, &next, last_whole);
        let mut stolen = *last_whole;
        stolen[..partial].copy_from_slice(last);
        last.copy_from_slice(&last_whole[..partial]);
        one_block(data_cipher, true, &t, &mut stolen);
        *last_whole = stolen;
        stolen.zeroize();
        next.zeroize();
    }
    t.zeroize();
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Aes128Xts, Aes256Xts, XTS_MAX_DATA_UNIT};
    use crate::testing::TestRng;
    use crate::{Aes128, Error};

    fn key() -> [u8; 32] {
        let mut key = [0u8; 32];
        TestRng(80).fill(&mut key);
        key
    }

    /// XTS as IEEE 1619 §5.3 defines it, one block at a time with the tweak
    /// as a little-endian integer, and ciphertext stealing.
    fn reference(key: &[u8; 32], tweak: &[u8; 16], data: &[u8]) -> Vec<u8> {
        let data_key = Aes128::new(key[..16].try_into().unwrap());
        let tweak_key = Aes128::new(key[16..].try_into().unwrap());
        let mut t = *tweak;
        tweak_key.encrypt_block(&mut t);
        let mut t = u128::from_le_bytes(t);
        let encrypt = |block: &mut [u8; 16], t: u128| {
            let tb = t.to_le_bytes();
            for (b, k) in block.iter_mut().zip(tb) {
                *b ^= k;
            }
            data_key.encrypt_block(block);
            for (b, k) in block.iter_mut().zip(tb) {
                *b ^= k;
            }
        };
        let double = |t: u128| (t << 1) ^ if t >> 127 == 1 { 0x87 } else { 0 };
        let mut out = Vec::new();
        let whole = data.len() / 16;
        let partial = data.len() % 16;
        let plain_whole = if partial > 0 { whole - 1 } else { whole };
        for block in data[..16 * plain_whole].chunks(16) {
            let mut b: [u8; 16] = block.try_into().unwrap();
            encrypt(&mut b, t);
            out.extend_from_slice(&b);
            t = double(t);
        }
        if partial > 0 {
            let mut cc: [u8; 16] = data[16 * plain_whole..16 * whole].try_into().unwrap();
            encrypt(&mut cc, t);
            let mut pp = cc;
            pp[..partial].copy_from_slice(&data[16 * whole..]);
            encrypt(&mut pp, double(t));
            out.extend_from_slice(&pp);
            out.extend_from_slice(&cc[..partial]);
        }
        out
    }

    #[test]
    fn every_length_matches_the_definition_and_inverts() {
        let mut rng = TestRng(81);
        let key = key();
        let xts = Aes128Xts::new(&key).unwrap();
        for len in (16..=80).chain([255, 256, 257, 512, 4096 + 5]) {
            let data = rng.bytes(len);
            let tweak: [u8; 16] = rng.bytes(16).try_into().unwrap();
            let mut buffer = data.clone();
            xts.encrypt(&tweak, &mut buffer).unwrap();
            assert_eq!(buffer, reference(&key, &tweak, &data), "{len} bytes");
            xts.decrypt(&tweak, &mut buffer).unwrap();
            assert_eq!(buffer, data, "{len} bytes");
        }
    }

    #[test]
    fn equal_key_halves_are_refused() {
        assert!(matches!(
            Aes128Xts::new(&[7; 32]),
            Err(Error::EqualKeyHalves)
        ));
        assert!(matches!(
            Aes256Xts::new(&[7; 64]),
            Err(Error::EqualKeyHalves)
        ));
        let mut key = [7; 64];
        key[63] = 8;
        assert!(Aes256Xts::new(&key).is_ok());
    }

    #[test]
    fn data_units_from_one_block_to_two_to_the_20_blocks() {
        assert_eq!(XTS_MAX_DATA_UNIT, 16 << 20);
        let xts = Aes128Xts::new(&key()).unwrap();
        for len in 0..16 {
            let mut data = alloc::vec![1; len];
            assert_eq!(
                xts.encrypt(&[0; 16], &mut data),
                Err(Error::InvalidInputLength { len })
            );
            assert_eq!(
                xts.decrypt(&[0; 16], &mut data),
                Err(Error::InvalidInputLength { len })
            );
            assert_eq!(data, alloc::vec![1; len]);
        }
        let mut data = alloc::vec![2u8; XTS_MAX_DATA_UNIT + 1];
        assert_eq!(xts.encrypt(&[0; 16], &mut data), Err(Error::MessageTooLong));
        assert!(data.iter().all(|&byte| byte == 2));
        xts.encrypt(&[0; 16], &mut data[..XTS_MAX_DATA_UNIT])
            .unwrap();
        xts.decrypt(&[0; 16], &mut data[..XTS_MAX_DATA_UNIT])
            .unwrap();
        assert!(data.iter().all(|&byte| byte == 2));
    }
}
