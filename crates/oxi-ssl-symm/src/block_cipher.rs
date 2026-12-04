//! The block cipher the modes run over.

use crate::{Aes, Aes128, Aes192, Aes256, BLOCK_SIZE};

mod sealed {
    pub trait Sealed {}
}

/// A 128-bit block cipher that GCM, CBC, and CTR run over: AES with a key
/// size fixed at compile time ([`Aes128`], [`Aes192`], [`Aes256`]) or chosen
/// at run time ([`Aes`]), or a reference to one. The trait is sealed.
pub trait BlockCipher: sealed::Sealed {
    /// Encrypt each block in place.
    fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]);

    /// Decrypt each block in place.
    fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]);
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

impl<C: BlockCipher> sealed::Sealed for &C {}

impl<C: BlockCipher> BlockCipher for &C {
    fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        (**self).encrypt_blocks(blocks);
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_SIZE]]) {
        (**self).decrypt_blocks(blocks);
    }
}
