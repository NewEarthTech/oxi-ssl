//! The block cipher the modes run over.

use alloc::vec::Vec;

use crate::{Aes, Aes128, Aes192, Aes256, BLOCK_SIZE, cbc, cfb, ofb};

pub(crate) mod sealed {
    use alloc::vec::Vec;

    use crate::BlockCipher;

    pub trait Sealed {}

    /// The non-generic cores of the modes that run over either block size,
    /// one set for 16-byte blocks and one for 8-byte blocks, picked by the
    /// cipher's block size. Each core takes the cipher as
    /// `&dyn BlockCipher<N>`, so it is in the library's code whatever cipher
    /// a caller picks.
    pub trait Width<const N: usize> {
        fn cbc_encrypt_in_place(
            cipher: &dyn BlockCipher<N>,
            chain: &mut [u8; N],
            blocks: &mut [[u8; N]],
        ) where
            Self: Sized;

        fn cbc_decrypt_in_place(
            cipher: &dyn BlockCipher<N>,
            chain: &mut [u8; N],
            blocks: &mut [[u8; N]],
        ) where
            Self: Sized;

        fn cbc_encrypt(
            cipher: &dyn BlockCipher<N>,
            chain: &mut [u8; N],
            blocks: &[[u8; N]],
            output: &mut Vec<u8>,
        ) where
            Self: Sized;

        fn cbc_decrypt(
            cipher: &dyn BlockCipher<N>,
            chain: &mut [u8; N],
            held: &mut [u8; N],
            holding: &mut bool,
            pkcs7: bool,
            ciphertext: &[[u8; N]],
            output: &mut Vec<u8>,
        ) where
            Self: Sized;

        fn cfb_encrypt(
            cipher: &dyn BlockCipher<N>,
            register: &mut [u8; N],
            used: usize,
            data: &mut [u8],
        ) -> usize
        where
            Self: Sized;

        fn cfb_decrypt(
            cipher: &dyn BlockCipher<N>,
            register: &mut [u8; N],
            used: usize,
            data: &mut [u8],
        ) -> usize
        where
            Self: Sized;

        fn cfb8_encrypt(cipher: &dyn BlockCipher<N>, register: &mut [u8; N], data: &mut [u8])
        where
            Self: Sized;

        fn cfb8_decrypt(cipher: &dyn BlockCipher<N>, register: &mut [u8; N], data: &mut [u8])
        where
            Self: Sized;

        fn cfb1_encrypt(
            cipher: &dyn BlockCipher<N>,
            register: &mut [u8; N],
            data: &mut [u8],
            bits: usize,
        ) where
            Self: Sized;

        fn cfb1_decrypt(
            cipher: &dyn BlockCipher<N>,
            register: &mut [u8; N],
            data: &mut [u8],
            bits: usize,
        ) where
            Self: Sized;

        fn ofb_apply(
            cipher: &dyn BlockCipher<N>,
            keystream: &mut [u8; N],
            used: usize,
            data: &mut [u8],
        ) -> usize
        where
            Self: Sized;
    }
}

/// A block cipher with `N`-byte blocks that the modes run over: 16 bytes,
/// the default, for AES ([`Aes128`], [`Aes192`], [`Aes256`], [`Aes`]),
/// Camellia, and ARIA, and 8 bytes for Triple DES; or a reference to one.
/// The trait is sealed.
///
/// CBC, CFB with full-block, 8-bit, and 1-bit segments, OFB, and CMAC
/// ([`Cmac`](crate::Cmac), [`Cmac64`](crate::Cmac64)) run over either block
/// size. CTR, CBC with ciphertext stealing, the AEADs, key wrap, and XTS
/// take 16-byte blocks.
pub trait BlockCipher<const N: usize = BLOCK_SIZE>: sealed::Sealed + sealed::Width<N> {
    /// Encrypt each block in place.
    fn encrypt_blocks(&self, blocks: &mut [[u8; N]]);

    /// Decrypt each block in place.
    fn decrypt_blocks(&self, blocks: &mut [[u8; N]]);
}

impl<T: ?Sized> sealed::Width<BLOCK_SIZE> for T {
    fn cbc_encrypt_in_place(
        cipher: &dyn BlockCipher,
        chain: &mut [u8; BLOCK_SIZE],
        blocks: &mut [[u8; BLOCK_SIZE]],
    ) {
        cbc::cbc_encrypt_blocks(cipher, chain, blocks);
    }

    fn cbc_decrypt_in_place(
        cipher: &dyn BlockCipher,
        chain: &mut [u8; BLOCK_SIZE],
        blocks: &mut [[u8; BLOCK_SIZE]],
    ) {
        cbc::cbc_decrypt_blocks(cipher, chain, blocks);
    }

    fn cbc_encrypt(
        cipher: &dyn BlockCipher,
        chain: &mut [u8; BLOCK_SIZE],
        blocks: &[[u8; BLOCK_SIZE]],
        output: &mut Vec<u8>,
    ) {
        cbc::cbc_encrypt_update(cipher, chain, blocks, output);
    }

    fn cbc_decrypt(
        cipher: &dyn BlockCipher,
        chain: &mut [u8; BLOCK_SIZE],
        held: &mut [u8; BLOCK_SIZE],
        holding: &mut bool,
        pkcs7: bool,
        ciphertext: &[[u8; BLOCK_SIZE]],
        output: &mut Vec<u8>,
    ) {
        cbc::cbc_decrypt_update(cipher, chain, held, holding, pkcs7, ciphertext, output);
    }

    fn cfb_encrypt(
        cipher: &dyn BlockCipher,
        register: &mut [u8; BLOCK_SIZE],
        used: usize,
        data: &mut [u8],
    ) -> usize {
        cfb::cfb128_encrypt(cipher, register, used, data)
    }

    fn cfb_decrypt(
        cipher: &dyn BlockCipher,
        register: &mut [u8; BLOCK_SIZE],
        used: usize,
        data: &mut [u8],
    ) -> usize {
        cfb::cfb128_decrypt(cipher, register, used, data)
    }

    fn cfb8_encrypt(cipher: &dyn BlockCipher, register: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        cfb::cfb8_encrypt(cipher, register, data);
    }

    fn cfb8_decrypt(cipher: &dyn BlockCipher, register: &mut [u8; BLOCK_SIZE], data: &mut [u8]) {
        cfb::cfb8_decrypt(cipher, register, data);
    }

    fn cfb1_encrypt(
        cipher: &dyn BlockCipher,
        register: &mut [u8; BLOCK_SIZE],
        data: &mut [u8],
        bits: usize,
    ) {
        cfb::cfb1_encrypt(cipher, register, data, bits);
    }

    fn cfb1_decrypt(
        cipher: &dyn BlockCipher,
        register: &mut [u8; BLOCK_SIZE],
        data: &mut [u8],
        bits: usize,
    ) {
        cfb::cfb1_decrypt(cipher, register, data, bits);
    }

    fn ofb_apply(
        cipher: &dyn BlockCipher,
        keystream: &mut [u8; BLOCK_SIZE],
        used: usize,
        data: &mut [u8],
    ) -> usize {
        ofb::ofb_apply(cipher, keystream, used, data)
    }
}

impl<T: ?Sized> sealed::Width<8> for T {
    fn cbc_encrypt_in_place(
        cipher: &dyn BlockCipher<8>,
        chain: &mut [u8; 8],
        blocks: &mut [[u8; 8]],
    ) {
        cbc::cbc_encrypt_blocks_64(cipher, chain, blocks);
    }

    fn cbc_decrypt_in_place(
        cipher: &dyn BlockCipher<8>,
        chain: &mut [u8; 8],
        blocks: &mut [[u8; 8]],
    ) {
        cbc::cbc_decrypt_blocks_64(cipher, chain, blocks);
    }

    fn cbc_encrypt(
        cipher: &dyn BlockCipher<8>,
        chain: &mut [u8; 8],
        blocks: &[[u8; 8]],
        output: &mut Vec<u8>,
    ) {
        cbc::cbc_encrypt_update_64(cipher, chain, blocks, output);
    }

    fn cbc_decrypt(
        cipher: &dyn BlockCipher<8>,
        chain: &mut [u8; 8],
        held: &mut [u8; 8],
        holding: &mut bool,
        pkcs7: bool,
        ciphertext: &[[u8; 8]],
        output: &mut Vec<u8>,
    ) {
        cbc::cbc_decrypt_update_64(cipher, chain, held, holding, pkcs7, ciphertext, output);
    }

    fn cfb_encrypt(
        cipher: &dyn BlockCipher<8>,
        register: &mut [u8; 8],
        used: usize,
        data: &mut [u8],
    ) -> usize {
        cfb::cfb64_encrypt(cipher, register, used, data)
    }

    fn cfb_decrypt(
        cipher: &dyn BlockCipher<8>,
        register: &mut [u8; 8],
        used: usize,
        data: &mut [u8],
    ) -> usize {
        cfb::cfb64_decrypt(cipher, register, used, data)
    }

    fn cfb8_encrypt(cipher: &dyn BlockCipher<8>, register: &mut [u8; 8], data: &mut [u8]) {
        cfb::cfb8_encrypt_64(cipher, register, data);
    }

    fn cfb8_decrypt(cipher: &dyn BlockCipher<8>, register: &mut [u8; 8], data: &mut [u8]) {
        cfb::cfb8_decrypt_64(cipher, register, data);
    }

    fn cfb1_encrypt(
        cipher: &dyn BlockCipher<8>,
        register: &mut [u8; 8],
        data: &mut [u8],
        bits: usize,
    ) {
        cfb::cfb1_encrypt_64(cipher, register, data, bits);
    }

    fn cfb1_decrypt(
        cipher: &dyn BlockCipher<8>,
        register: &mut [u8; 8],
        data: &mut [u8],
        bits: usize,
    ) {
        cfb::cfb1_decrypt_64(cipher, register, data, bits);
    }

    fn ofb_apply(
        cipher: &dyn BlockCipher<8>,
        keystream: &mut [u8; 8],
        used: usize,
        data: &mut [u8],
    ) -> usize {
        ofb::ofb_apply_64(cipher, keystream, used, data)
    }
}

macro_rules! block_cipher {
    ($($cipher:ty),*) => {
        $(
            impl sealed::Sealed for $cipher {}

            impl BlockCipher for $cipher {
                fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                    <$cipher>::encrypt_blocks(self, blocks);
                }

                fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
                    <$cipher>::decrypt_blocks(self, blocks);
                }
            }
        )*
    };
}

block_cipher!(Aes128, Aes192, Aes256, Aes);

impl<C: sealed::Sealed + ?Sized> sealed::Sealed for &C {}

/// A reference to a block cipher is one, for each block size, a
/// `&dyn BlockCipher` included, so a mode can run over a cipher chosen at
/// run time.
macro_rules! by_reference {
    ($($n:expr),*) => {
        $(
            impl<C: BlockCipher<{ $n }> + ?Sized> BlockCipher<{ $n }> for &C {
                fn encrypt_blocks(&self, blocks: &mut [[u8; $n]]) {
                    (**self).encrypt_blocks(blocks);
                }

                fn decrypt_blocks(&self, blocks: &mut [[u8; $n]]) {
                    (**self).decrypt_blocks(blocks);
                }
            }
        )*
    };
}

by_reference!(BLOCK_SIZE, 8);
