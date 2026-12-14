//! CFB mode (NIST SP 800-38A §6.3) with 1-bit, 8-bit, and full-block
//! segments, over 16-byte and 8-byte block ciphers.
//!
//! Each mode is a stream: calls may split the data anywhere, and the output
//! does not depend on where. Encryption feeds each ciphertext segment back
//! into the next cipher input, so it runs one block cipher call at a time.
//! Decryption knows every cipher input up front, the ciphertext, so it runs
//! [`BATCH`] inputs per call.
//!
//! The shift register of each mode lives in one heap allocation, zeroized on
//! drop. Every call runs under a stack wipe, which clears the keystream
//! blocks the call left on the stack.
//!
//! Each mode's work is a generic body over the block size `N`, compiled
//! into one non-generic core per block size (`cfb128_encrypt` and
//! `cfb64_encrypt`, `cfb8_encrypt` and `cfb8_encrypt_64`, and so on), which
//! [`BlockCipher`]'s sealed supertrait picks from the cipher's block size.

use alloc::boxed::Box;

use zeroize::Zeroize;

use crate::stack::wiping_stack;
use crate::{BLOCK_SIZE, BlockCipher, Error};

/// Cipher inputs encrypted per call to the block cipher when decrypting.
const BATCH: usize = 16;

/// The stack a CFB call may use, in 64-bit words: at least one and a half times
/// the 224 bytes a call writes below its wipe in the deepest of the three
/// x86-64 builds the depth test measures (`docs/research/residue.md`, "Stack
/// depth").
const STACK_WORDS: usize = 183;

/// CFB with full-block segments over an `N`-byte block cipher: CFB128 for
/// AES, Camellia, and ARIA ([`Cfb128`]), CFB64 for Triple DES ([`Cfb64`]).
pub struct Cfb<C, const N: usize> {
    cipher: C,
    /// With `used` = N, the previous ciphertext block (the IV at first),
    /// which the next byte encrypts into a keystream block. Otherwise bytes
    /// `..used` are the current block's ciphertext and bytes `used..` the
    /// rest of its keystream.
    register: Box<[u8; N]>,
    used: usize,
}

/// CFB with 128-bit segments, as `openssl enc -aes-128-cfb` runs it.
///
/// ```
/// use oxi_ssl_symm::{Aes, Cfb128};
///
/// let mut data = *b"attack at dawn";
/// Cfb128::new(Aes::new(&[1; 16])?, &[0; 16]).encrypt(&mut data);
/// Cfb128::new(Aes::new(&[1; 16])?, &[0; 16]).decrypt(&mut data);
/// assert_eq!(&data, b"attack at dawn");
/// # Ok::<(), oxi_ssl_symm::Error>(())
/// ```
pub type Cfb128<C> = Cfb<C, BLOCK_SIZE>;

/// CFB with 64-bit segments over a 64-bit block cipher, as
/// `openssl enc -des-ede3-cfb` runs it.
pub type Cfb64<C> = Cfb<C, 8>;

impl<const N: usize, C: BlockCipher<N>> Cfb<C, N> {
    /// Start a stream under `cipher` with `iv`.
    pub fn new(cipher: C, iv: &[u8; N]) -> Self {
        let mut register = Box::new([0; N]);
        register.copy_from_slice(iv);
        Self {
            cipher,
            register,
            used: N,
        }
    }

    /// Encrypt the next `data.len()` bytes of the stream in place.
    pub fn encrypt(&mut self, data: &mut [u8]) {
        let Self {
            cipher,
            register,
            used,
        } = self;
        let at = *used;
        *used = wiping_stack::<STACK_WORDS, _>(move || C::cfb_encrypt(cipher, register, at, data));
    }

    /// Decrypt the next `data.len()` bytes of the stream in place.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        let Self {
            cipher,
            register,
            used,
        } = self;
        let at = *used;
        *used = wiping_stack::<STACK_WORDS, _>(move || C::cfb_decrypt(cipher, register, at, data));
    }
}

impl<C, const N: usize> Drop for Cfb<C, N> {
    fn drop(&mut self) {
        self.register.zeroize();
    }
}

/// XOR the unused keystream bytes of `register` from `used` into `data`, and
/// leave the ciphertext in their place. Returns how many bytes it took.
#[inline(always)]
fn finish_block<const N: usize>(
    register: &mut [u8; N],
    used: usize,
    data: &mut [u8],
    decrypt: bool,
) -> usize {
    let take = (N - used).min(data.len());
    for (byte, key) in data[..take]
        .iter_mut()
        .zip(&mut register[used..used + take])
    {
        let input = *byte;
        *byte ^= *key;
        *key = if decrypt { input } else { *byte };
    }
    take
}

/// Full-block CFB encryption of `data` in place from the state `register`
/// and `used` (see [`Cfb`]); returns the new `used`.
#[inline(always)]
fn cfb_encrypt<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    register: &mut [u8; N],
    used: usize,
    data: &mut [u8],
) -> usize {
    let take = finish_block(register, used, data, false);
    let mut used = used + take;
    let mut rest = &mut data[take..];
    while !rest.is_empty() {
        cipher.encrypt_blocks(core::slice::from_mut(register));
        let (block, tail) = rest.split_at_mut(rest.len().min(N));
        used = finish_block(register, 0, block, false);
        rest = tail;
    }
    used
}

/// Full-block CFB decryption of `data` in place; see [`cfb_encrypt`].
#[inline(always)]
fn cfb_decrypt<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    register: &mut [u8; N],
    used: usize,
    data: &mut [u8],
) -> usize {
    let take = finish_block(register, used, data, true);
    let mut used = used + take;
    let (blocks, rest) = data[take..].as_chunks_mut::<N>();
    let mut keystream = [[0u8; N]; BATCH];
    for batch in blocks.chunks_mut(BATCH) {
        // The cipher inputs are the ciphertext blocks before each block.
        let count = batch.len();
        keystream[0] = *register;
        keystream[1..count].copy_from_slice(&batch[..count - 1]);
        register.copy_from_slice(&batch[count - 1]);
        cipher.encrypt_blocks(&mut keystream[..count]);
        for (block, key) in batch.iter_mut().zip(&keystream) {
            for (byte, key) in block.iter_mut().zip(key) {
                *byte ^= key;
            }
        }
    }
    keystream.zeroize();
    if !rest.is_empty() {
        cipher.encrypt_blocks(core::slice::from_mut(register));
        used = finish_block(register, 0, rest, true);
    }
    used
}

/// CFB with 8-bit segments, as `openssl enc -aes-128-cfb8` and
/// `-des-ede3-cfb8` run it: one block cipher call per byte.
pub struct Cfb8<C, const N: usize = BLOCK_SIZE> {
    cipher: C,
    /// The last N bytes of ciphertext, the IV at first.
    register: Box<[u8; N]>,
}

impl<const N: usize, C: BlockCipher<N>> Cfb8<C, N> {
    /// Start a stream under `cipher` with `iv`.
    pub fn new(cipher: C, iv: &[u8; N]) -> Self {
        let mut register = Box::new([0; N]);
        register.copy_from_slice(iv);
        Self { cipher, register }
    }

    /// Encrypt the next `data.len()` bytes of the stream in place.
    pub fn encrypt(&mut self, data: &mut [u8]) {
        let Self { cipher, register } = self;
        wiping_stack::<STACK_WORDS, _>(|| C::cfb8_encrypt(cipher, register, data));
    }

    /// Decrypt the next `data.len()` bytes of the stream in place.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        let Self { cipher, register } = self;
        wiping_stack::<STACK_WORDS, _>(|| C::cfb8_decrypt(cipher, register, data));
    }
}

impl<C, const N: usize> Drop for Cfb8<C, N> {
    fn drop(&mut self) {
        self.register.zeroize();
    }
}

#[inline(always)]
fn cfb8_encrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    register: &mut [u8; N],
    data: &mut [u8],
) {
    let mut keystream = [0u8; N];
    for byte in data {
        keystream = *register;
        cipher.encrypt_blocks(core::slice::from_mut(&mut keystream));
        *byte ^= keystream[0];
        register.copy_within(1.., 0);
        register[N - 1] = *byte;
    }
    keystream.zeroize();
}

#[inline(always)]
fn cfb8_decrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    register: &mut [u8; N],
    data: &mut [u8],
) {
    let mut inputs = [[0u8; N]; BATCH];
    let mut window = [0u8; BLOCK_SIZE + BATCH];
    for chunk in data.chunks_mut(BATCH) {
        // The input for byte i is the N bytes of IV and ciphertext before it.
        let count = chunk.len();
        window[..N].copy_from_slice(register);
        window[N..N + count].copy_from_slice(chunk);
        for (i, input) in inputs[..count].iter_mut().enumerate() {
            input.copy_from_slice(&window[i..i + N]);
        }
        register.copy_from_slice(&window[count..count + N]);
        cipher.encrypt_blocks(&mut inputs[..count]);
        for (byte, keystream) in chunk.iter_mut().zip(&inputs) {
            *byte ^= keystream[0];
        }
    }
    inputs.zeroize();
}

/// The most bytes one CFB1 core call takes: the most whose bit count fits a
/// `usize`, 2^29 − 1 on a 32-bit target. Longer data takes several calls.
const CFB1_CHUNK: usize = usize::MAX / 8;

/// CFB with 1-bit segments, as `openssl enc -aes-128-cfb1` and
/// `-des-ede3-cfb1` run it: one block cipher call per bit, taking the bits
/// of each byte from the most significant down.
pub struct Cfb1<C, const N: usize = BLOCK_SIZE> {
    cipher: C,
    /// The last 8N bits of ciphertext, the IV at first.
    register: Box<[u8; N]>,
}

impl<const N: usize, C: BlockCipher<N>> Cfb1<C, N> {
    /// Start a stream under `cipher` with `iv`.
    pub fn new(cipher: C, iv: &[u8; N]) -> Self {
        let mut register = Box::new([0; N]);
        register.copy_from_slice(iv);
        Self { cipher, register }
    }

    /// Encrypt the next `8 * data.len()` bits of the stream in place.
    pub fn encrypt(&mut self, data: &mut [u8]) {
        let Self { cipher, register } = self;
        wiping_stack::<STACK_WORDS, _>(|| {
            for chunk in data.chunks_mut(CFB1_CHUNK) {
                C::cfb1_encrypt(cipher, register, chunk, 8 * chunk.len());
            }
        });
    }

    /// Decrypt the next `8 * data.len()` bits of the stream in place.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        let Self { cipher, register } = self;
        wiping_stack::<STACK_WORDS, _>(|| {
            for chunk in data.chunks_mut(CFB1_CHUNK) {
                C::cfb1_decrypt(cipher, register, chunk, 8 * chunk.len());
            }
        });
    }

    /// Encrypt the next `bits` bits of the stream in place: the first `bits`
    /// bits of `data`, most significant first. The bits of the last byte
    /// past them are left as they are.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] when `data` holds fewer than `bits`
    /// bits; then nothing changes.
    pub fn encrypt_bits(&mut self, data: &mut [u8], bits: usize) -> Result<(), Error> {
        check_bits(data, bits)?;
        let Self { cipher, register } = self;
        wiping_stack::<STACK_WORDS, _>(|| C::cfb1_encrypt(cipher, register, data, bits));
        Ok(())
    }

    /// Decrypt the next `bits` bits of the stream in place; see
    /// [`Cfb1::encrypt_bits`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInputLength`] when `data` holds fewer than `bits`
    /// bits; then nothing changes.
    pub fn decrypt_bits(&mut self, data: &mut [u8], bits: usize) -> Result<(), Error> {
        check_bits(data, bits)?;
        let Self { cipher, register } = self;
        wiping_stack::<STACK_WORDS, _>(|| C::cfb1_decrypt(cipher, register, data, bits));
        Ok(())
    }
}

impl<C, const N: usize> Drop for Cfb1<C, N> {
    fn drop(&mut self) {
        self.register.zeroize();
    }
}

fn check_bits(data: &[u8], bits: usize) -> Result<(), Error> {
    if bits.div_ceil(8) > data.len() {
        return Err(Error::InvalidInputLength { len: data.len() });
    }
    Ok(())
}

/// The position of bit `i` of a bit string in its bytes, most significant
/// bit first: the byte index and the shift that brings the bit to bit 0.
const fn bit_position(i: usize) -> (usize, u32) {
    (i / 8, 7 - (i % 8) as u32)
}

#[inline(always)]
fn cfb1_encrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    register: &mut [u8; N],
    data: &mut [u8],
    bits: usize,
) {
    let mut keystream = [0u8; N];
    for i in 0..bits {
        let (byte, shift) = bit_position(i);
        keystream.copy_from_slice(register);
        cipher.encrypt_blocks(core::slice::from_mut(&mut keystream));
        data[byte] ^= (keystream[0] >> 7) << shift;
        shift_in(register, (data[byte] >> shift) & 1);
    }
    keystream.zeroize();
}

#[inline(always)]
fn cfb1_decrypt_body<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    register: &mut [u8; N],
    data: &mut [u8],
    bits: usize,
) {
    let mut inputs = [[0u8; N]; BATCH];
    let mut start = 0;
    while start < bits {
        // The input for each bit is the 8N bits of IV and ciphertext before it.
        let count = (bits - start).min(BATCH);
        for (i, input) in (start..).zip(&mut inputs[..count]) {
            input.copy_from_slice(register);
            let (byte, shift) = bit_position(i);
            shift_in(register, (data[byte] >> shift) & 1);
        }
        cipher.encrypt_blocks(&mut inputs[..count]);
        for (i, keystream) in (start..).zip(&inputs[..count]) {
            let (byte, shift) = bit_position(i);
            data[byte] ^= (keystream[0] >> 7) << shift;
        }
        start += count;
    }
    inputs.zeroize();
}

/// Shift `register` left by one bit and put `bit` in the lowest place.
fn shift_in<const N: usize>(register: &mut [u8; N], bit: u8) {
    for i in 0..N - 1 {
        register[i] = (register[i] << 1) | (register[i + 1] >> 7);
    }
    register[N - 1] = (register[N - 1] << 1) | bit;
}

/// The non-generic cores, one per mode, direction, and block size.
macro_rules! cores {
    ($n:expr; $cfb_encrypt:ident, $cfb_decrypt:ident, $cfb8_encrypt:ident,
     $cfb8_decrypt:ident, $cfb1_encrypt:ident, $cfb1_decrypt:ident) => {
        #[inline(never)]
        pub(crate) fn $cfb_encrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            register: &mut [u8; $n],
            used: usize,
            data: &mut [u8],
        ) -> usize {
            cfb_encrypt(cipher, register, used, data)
        }

        #[inline(never)]
        pub(crate) fn $cfb_decrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            register: &mut [u8; $n],
            used: usize,
            data: &mut [u8],
        ) -> usize {
            cfb_decrypt(cipher, register, used, data)
        }

        #[inline(never)]
        pub(crate) fn $cfb8_encrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            register: &mut [u8; $n],
            data: &mut [u8],
        ) {
            cfb8_encrypt_body(cipher, register, data);
        }

        #[inline(never)]
        pub(crate) fn $cfb8_decrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            register: &mut [u8; $n],
            data: &mut [u8],
        ) {
            cfb8_decrypt_body(cipher, register, data);
        }

        #[inline(never)]
        pub(crate) fn $cfb1_encrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            register: &mut [u8; $n],
            data: &mut [u8],
            bits: usize,
        ) {
            cfb1_encrypt_body(cipher, register, data, bits);
        }

        #[inline(never)]
        pub(crate) fn $cfb1_decrypt(
            cipher: &dyn BlockCipher<{ $n }>,
            register: &mut [u8; $n],
            data: &mut [u8],
            bits: usize,
        ) {
            cfb1_decrypt_body(cipher, register, data, bits);
        }
    };
}

cores!(BLOCK_SIZE; cfb128_encrypt, cfb128_decrypt, cfb8_encrypt, cfb8_decrypt, cfb1_encrypt,
    cfb1_decrypt);
cores!(8; cfb64_encrypt, cfb64_decrypt, cfb8_encrypt_64, cfb8_decrypt_64, cfb1_encrypt_64,
    cfb1_decrypt_64);

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{BATCH, CFB1_CHUNK, Cfb1, Cfb8, Cfb128};
    use crate::testing::TestRng;
    use crate::{Aes128, BLOCK_SIZE, Error};

    /// The key, IV, and plaintext of NIST SP 800-38A Appendix F.
    const KEY: [u8; 16] = 0x2b7e_1516_28ae_d2a6_abf7_1588_09cf_4f3c_u128.to_be_bytes();
    const IV: [u8; 16] = 0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f_u128.to_be_bytes();
    const PLAINTEXT: [u128; 4] = [
        0x6bc1_bee2_2e40_9f96_e93d_7e11_7393_172a,
        0xae2d_8a57_1e03_ac9c_9eb7_6fac_45af_8e51,
        0x30c8_1c46_a35c_e411_e5fb_c119_1a0a_52ef,
        0xf69f_2445_df4f_9b17_ad2b_417b_e66c_3710,
    ];

    fn plaintext() -> Vec<u8> {
        PLAINTEXT
            .iter()
            .flat_map(|block| block.to_be_bytes())
            .collect()
    }

    #[test]
    fn cfb128_matches_sp_800_38a_f_3_13_and_f_3_14() {
        let expected: Vec<u8> = [
            0x3b3f_d92e_b72d_ad20_3334_49f8_e83c_fb4a_u128,
            0xc8a6_4537_a0b3_a93f_cde3_cdad_9f1c_e58b,
            0x2675_1f67_a3cb_b140_b180_8cf1_87a4_f4df,
            0xc04b_0535_7c5d_1c0e_eac4_c66f_9ff7_f2e6,
        ]
        .iter()
        .flat_map(|block| block.to_be_bytes())
        .collect();
        let mut data = plaintext();
        Cfb128::new(Aes128::new(&KEY), &IV).encrypt(&mut data);
        assert_eq!(data, expected);
        Cfb128::new(Aes128::new(&KEY), &IV).decrypt(&mut data);
        assert_eq!(data, plaintext());
    }

    #[test]
    fn cfb8_matches_sp_800_38a_f_3_7_and_f_3_8() {
        let expected = [
            0x3b, 0x79, 0x42, 0x4c, 0x9c, 0x0d, 0xd4, 0x36, 0xba, 0xce, 0x9e, 0x0e, 0xd4, 0x58,
            0x6a, 0x4f, 0x32, 0xb9,
        ];
        let mut data = plaintext()[..18].to_vec();
        Cfb8::new(Aes128::new(&KEY), &IV).encrypt(&mut data);
        assert_eq!(data, expected);
        Cfb8::new(Aes128::new(&KEY), &IV).decrypt(&mut data);
        assert_eq!(data, plaintext()[..18]);
    }

    #[test]
    fn cfb1_matches_sp_800_38a_f_3_1_and_f_3_2() {
        let mut data = [0x6b, 0xc1];
        Cfb1::new(Aes128::new(&KEY), &IV).encrypt(&mut data);
        assert_eq!(data, [0x68, 0xb3]);
        Cfb1::new(Aes128::new(&KEY), &IV).decrypt(&mut data);
        assert_eq!(data, [0x6b, 0xc1]);
    }

    /// CFB-s as SP 800-38A §6.3 defines it, one segment of `s` bits at a time
    /// through the one-block cipher call; `s` is 8 or 128 here.
    fn reference(cipher: &Aes128, iv: &[u8; 16], data: &[u8], s: usize, decrypt: bool) -> Vec<u8> {
        let mut register = *iv;
        let mut out = Vec::new();
        for segment in data.chunks(s / 8) {
            let mut keystream = register;
            cipher.encrypt_block(&mut keystream);
            let output: Vec<u8> = segment.iter().zip(keystream).map(|(d, k)| d ^ k).collect();
            let ciphertext = if decrypt { segment } else { &output[..] };
            let mut next = register.to_vec();
            next.extend_from_slice(ciphertext);
            register.copy_from_slice(&next[next.len() - 16..]);
            out.extend_from_slice(&output);
        }
        out
    }

    /// Every split into three calls, and every length across the batch
    /// boundaries, gives the reference output in both directions.
    #[test]
    fn cfb8_and_cfb128_match_the_definition_however_calls_split_the_data() {
        let mut rng = TestRng(30);
        let cipher = Aes128::new(&[9; 16]);
        let iv = [4; 16];
        let data = rng.bytes(BATCH * BLOCK_SIZE * 2 + 37);
        for s in [8, 128] {
            let encrypted = reference(&cipher, &iv, &data, s, false);
            let decrypted = reference(&cipher, &iv, &encrypted, s, true);
            assert_eq!(decrypted, data);
            for first in [0, 1, 15, 16, 17, 255, 256, 300] {
                for second in [0, 1, 16, 33, 200] {
                    let mut buffer = data.clone();
                    let (a, rest) = buffer.split_at_mut(first);
                    let (b, c) = rest.split_at_mut(second);
                    let mut back = encrypted.clone();
                    let (x, rest) = back.split_at_mut(first);
                    let (y, z) = rest.split_at_mut(second);
                    if s == 8 {
                        let mut enc = Cfb8::new(&cipher, &iv);
                        let mut dec = Cfb8::new(&cipher, &iv);
                        for (part, other) in [(a, x), (b, y), (c, z)] {
                            enc.encrypt(part);
                            dec.decrypt(other);
                        }
                    } else {
                        let mut enc = Cfb128::new(&cipher, &iv);
                        let mut dec = Cfb128::new(&cipher, &iv);
                        for (part, other) in [(a, x), (b, y), (c, z)] {
                            enc.encrypt(part);
                            dec.decrypt(other);
                        }
                    }
                    assert_eq!(buffer, encrypted, "CFB{s}, split at {first}, {second}");
                    assert_eq!(back, data, "CFB{s}, split at {first}, {second}");
                }
            }
        }
    }

    /// CFB1 a bit at a time as SP 800-38A defines it.
    fn reference_cfb1(cipher: &Aes128, iv: &[u8; 16], data: &[u8], bits: usize) -> Vec<u8> {
        let mut register = u128::from_be_bytes(*iv);
        let mut out = data.to_vec();
        for i in 0..bits {
            let mut keystream = register.to_be_bytes();
            cipher.encrypt_block(&mut keystream);
            out[i / 8] ^= (keystream[0] >> 7) << (7 - i % 8);
            register = (register << 1) | u128::from((out[i / 8] >> (7 - i % 8)) & 1);
        }
        out
    }

    #[test]
    fn cfb1_bit_calls_match_the_definition() {
        let mut rng = TestRng(31);
        let cipher = Aes128::new(&[3; 16]);
        let iv = [6; 16];
        let data = rng.bytes(40);
        let bits = 8 * data.len();
        let encrypted = reference_cfb1(&cipher, &iv, &data, bits);
        for split in [0, 1, 7, 8, 9, 13, 64, 200, bits] {
            let mut buffer = data.clone();
            let mut back = encrypted.clone();
            let mut enc = Cfb1::new(&cipher, &iv);
            let mut dec = Cfb1::new(&cipher, &iv);
            // A call that ends mid-byte leaves the rest of the byte for the
            // next call, which starts at bit 0 of its own slice; so split on
            // the byte holding bit `split` and run the remainder bits there.
            let (byte, offset) = (split / 8, split % 8);
            enc.encrypt_bits(&mut buffer[..byte], 8 * byte).unwrap();
            dec.decrypt_bits(&mut back[..byte], 8 * byte).unwrap();
            if offset > 0 {
                enc.encrypt_bits(&mut buffer[byte..], offset).unwrap();
                dec.decrypt_bits(&mut back[byte..], offset).unwrap();
                // The rest of that byte is not part of this call.
                let mut tail_enc = buffer[byte] << offset;
                let mut tail_dec = back[byte] << offset;
                enc.encrypt_bits(core::slice::from_mut(&mut tail_enc), 8 - offset)
                    .unwrap();
                dec.decrypt_bits(core::slice::from_mut(&mut tail_dec), 8 - offset)
                    .unwrap();
                let keep = 0xffu8 << (8 - offset);
                buffer[byte] = (buffer[byte] & keep) | (tail_enc >> offset);
                back[byte] = (back[byte] & keep) | (tail_dec >> offset);
                enc.encrypt(&mut buffer[byte + 1..]);
                dec.decrypt(&mut back[byte + 1..]);
            } else {
                enc.encrypt(&mut buffer[byte..]);
                dec.decrypt(&mut back[byte..]);
            }
            assert_eq!(buffer, encrypted, "split at bit {split}");
            assert_eq!(back, data, "split at bit {split}");
        }
    }

    #[test]
    fn cfb1_bit_calls_leave_the_bits_past_the_count() {
        let cipher = Aes128::new(&[3; 16]);
        let mut data = [0xff, 0xff];
        Cfb1::new(&cipher, &[0; 16])
            .encrypt_bits(&mut data, 3)
            .unwrap();
        assert_eq!(data[0] & 0x1f, 0x1f);
        assert_eq!(data[1], 0xff);
    }

    /// A core call counts the bits of its chunk in a usize: the longest
    /// chunk's 8 bits a byte fit, and one byte more would wrap, as 2^29 bytes
    /// in one call did on a 32-bit target.
    #[test]
    fn the_longest_cfb1_chunk_counts_its_bits_in_a_usize() {
        assert_eq!(CFB1_CHUNK.checked_mul(8), Some(usize::MAX - 7));
        assert_eq!((CFB1_CHUNK + 1).checked_mul(8), None);
    }

    #[test]
    fn cfb1_refuses_more_bits_than_the_data_holds() {
        let cipher = Aes128::new(&[3; 16]);
        let mut data = [7; 2];
        let mut cfb = Cfb1::new(&cipher, &[0; 16]);
        assert_eq!(
            cfb.encrypt_bits(&mut data, 17),
            Err(Error::InvalidInputLength { len: 2 })
        );
        assert_eq!(
            cfb.decrypt_bits(&mut data, 17),
            Err(Error::InvalidInputLength { len: 2 })
        );
        assert_eq!(data, [7; 2]);
        cfb.encrypt_bits(&mut data, 16).unwrap();
    }

    /// The shift register stays behind a pointer, so moving a stream copies
    /// no keystream.
    #[test]
    fn moving_a_stream_copies_no_register() {
        let pointer = size_of::<usize>();
        assert_eq!(size_of::<Cfb128<Aes128>>(), 3 * pointer);
        assert_eq!(size_of::<Cfb8<Aes128>>(), 2 * pointer);
        assert_eq!(size_of::<Cfb1<Aes128>>(), 2 * pointer);
    }
}
