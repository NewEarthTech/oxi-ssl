//! SHA-3 hash functions and SHAKE extendable-output functions (FIPS 202
//! section 6).
//!
//! Each is Keccak[c] with capacity `c` twice its security strength, so the
//! rate is `200 - c / 8` bytes. SHA-3 appends the domain bits `01` before
//! padding and SHAKE appends `1111`.

use crate::keccak::Sponge;
use crate::{Digest, Xof, XofReader};

const SHA3_SUFFIX: u8 = 0x06;
const SHAKE_SUFFIX: u8 = 0x1f;

/// SHA3-224.
#[derive(Clone)]
pub struct Sha3_224(Sponge<144>);

impl Default for Sha3_224 {
    fn default() -> Self {
        Self(Sponge::new())
    }
}

impl Digest for Sha3_224 {
    const OUTPUT_LEN: usize = 28;
    const BLOCK_LEN: usize = 144;
    type Output = [u8; 28];

    fn update(&mut self, data: &[u8]) {
        self.0.absorb(data);
    }

    fn finalize(mut self) -> [u8; 28] {
        let mut out = [0u8; 28];
        self.0.pad(SHA3_SUFFIX);
        self.0.squeeze(&mut out);
        out
    }
}

/// SHA3-256.
#[derive(Clone)]
pub struct Sha3_256(Sponge<136>);

impl Default for Sha3_256 {
    fn default() -> Self {
        Self(Sponge::new())
    }
}

impl Digest for Sha3_256 {
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 136;
    type Output = [u8; 32];

    fn update(&mut self, data: &[u8]) {
        self.0.absorb(data);
    }

    fn finalize(mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.0.pad(SHA3_SUFFIX);
        self.0.squeeze(&mut out);
        out
    }
}

/// SHA3-384.
#[derive(Clone)]
pub struct Sha3_384(Sponge<104>);

impl Default for Sha3_384 {
    fn default() -> Self {
        Self(Sponge::new())
    }
}

impl Digest for Sha3_384 {
    const OUTPUT_LEN: usize = 48;
    const BLOCK_LEN: usize = 104;
    type Output = [u8; 48];

    fn update(&mut self, data: &[u8]) {
        self.0.absorb(data);
    }

    fn finalize(mut self) -> [u8; 48] {
        let mut out = [0u8; 48];
        self.0.pad(SHA3_SUFFIX);
        self.0.squeeze(&mut out);
        out
    }
}

/// SHA3-512.
#[derive(Clone)]
pub struct Sha3_512(Sponge<72>);

impl Default for Sha3_512 {
    fn default() -> Self {
        Self(Sponge::new())
    }
}

impl Digest for Sha3_512 {
    const OUTPUT_LEN: usize = 64;
    const BLOCK_LEN: usize = 72;
    type Output = [u8; 64];

    fn update(&mut self, data: &[u8]) {
        self.0.absorb(data);
    }

    fn finalize(mut self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.0.pad(SHA3_SUFFIX);
        self.0.squeeze(&mut out);
        out
    }
}

/// SHAKE128, with a rate of 168 bytes.
#[derive(Clone)]
pub struct Shake128(Sponge<168>);

impl Default for Shake128 {
    fn default() -> Self {
        Self(Sponge::new())
    }
}

impl Xof for Shake128 {
    type Reader = Shake128Reader;

    fn update(&mut self, data: &[u8]) {
        self.0.absorb(data);
    }

    fn finalize_xof(mut self) -> Shake128Reader {
        self.0.pad(SHAKE_SUFFIX);
        Shake128Reader(self.0)
    }
}

/// The output stream of [`Shake128`].
pub struct Shake128Reader(Sponge<168>);

impl XofReader for Shake128Reader {
    fn read(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

/// SHAKE256, with a rate of 136 bytes.
#[derive(Clone)]
pub struct Shake256(Sponge<136>);

impl Default for Shake256 {
    fn default() -> Self {
        Self(Sponge::new())
    }
}

impl Xof for Shake256 {
    type Reader = Shake256Reader;

    fn update(&mut self, data: &[u8]) {
        self.0.absorb(data);
    }

    fn finalize_xof(mut self) -> Shake256Reader {
        self.0.pad(SHAKE_SUFFIX);
        Shake256Reader(self.0)
    }
}

/// The output stream of [`Shake256`].
pub struct Shake256Reader(Sponge<136>);

impl XofReader for Shake256Reader {
    fn read(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{Shake128, Shake256};
    use crate::{Xof, XofReader};

    fn stream<X: Xof>(len: usize) -> Vec<u8> {
        let mut xof = X::default();
        xof.update(b"split reads");
        let mut out = vec![0u8; len];
        xof.finalize_xof().read(&mut out);
        out
    }

    /// Reads `stream`'s length in two calls split at every offset and checks
    /// each pair continues the one-call stream.
    fn check_split_reads<X: Xof>(rate: usize) {
        let expected = stream::<X>(2 * rate + 5);
        for split in 0..=expected.len() {
            let mut xof = X::default();
            xof.update(b"split reads");
            let mut reader = xof.finalize_xof();
            let mut out = vec![0u8; expected.len()];
            let (head, tail) = out.split_at_mut(split);
            reader.read(head);
            reader.read(tail);
            assert_eq!(out, expected, "rate {rate}, split at {split}");
        }
    }

    #[test]
    fn shake128_reads_split_at_every_offset_continue_one_stream() {
        check_split_reads::<Shake128>(168);
    }

    #[test]
    fn shake256_reads_split_at_every_offset_continue_one_stream() {
        check_split_reads::<Shake256>(136);
    }

    #[test]
    fn byte_at_a_time_reads_continue_one_stream() {
        let expected = stream::<Shake128>(400);
        let mut xof = Shake128::default();
        xof.update(b"split reads");
        let mut reader = xof.finalize_xof();
        let bytes: Vec<u8> = (0..expected.len())
            .map(|_| {
                let mut byte = [0u8];
                reader.read(&mut byte);
                byte[0]
            })
            .collect();
        assert_eq!(bytes, expected);
    }
}
