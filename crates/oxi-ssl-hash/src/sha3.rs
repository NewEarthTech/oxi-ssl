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

/// Defines a public SHA-3 hash function over a sponge of rate `$rate`.
macro_rules! sha3 {
    ($(#[$doc:meta])* $name:ident, $out:literal, $rate:literal) => {
        $(#[$doc])*
        pub struct $name(Sponge<$rate>);

        impl Clone for $name {
            fn clone(&self) -> Self {
                Self(self.0.clone())
            }

            fn clone_from(&mut self, source: &Self) {
                self.0.clone_from(&source.0);
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self(Sponge::new())
            }
        }

        impl Digest for $name {
            const OUTPUT_LEN: usize = $out;
            const BLOCK_LEN: usize = $rate;
            type Output = [u8; $out];
            const ZEROED_OUTPUT: [u8; $out] = [0; $out];

            fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            fn finalize_into(&mut self, out: &mut [u8; $out]) {
                self.0.pad(SHA3_SUFFIX);
                self.0.squeeze(out);
                self.0.reset();
            }
        }
    };
}

sha3!(
    /// SHA3-224.
    Sha3_224,
    28,
    144
);
sha3!(
    /// SHA3-256.
    Sha3_256,
    32,
    136
);
sha3!(
    /// SHA3-384.
    Sha3_384,
    48,
    104
);
sha3!(
    /// SHA3-512.
    Sha3_512,
    64,
    72
);

/// Defines a public SHAKE function over a sponge of rate `$rate`, and the
/// reader its by-value `finalize_xof` returns.
macro_rules! shake {
    ($(#[$doc:meta])* $name:ident, $reader:ident, $rate:literal) => {
        $(#[$doc])*
        pub struct $name(Sponge<$rate>);

        impl Clone for $name {
            fn clone(&self) -> Self {
                Self(self.0.clone())
            }

            fn clone_from(&mut self, source: &Self) {
                self.0.clone_from(&source.0);
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self(Sponge::new())
            }
        }

        impl Xof for $name {
            type Reader = $reader;

            fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            fn reader(&mut self) -> impl XofReader {
                self.0.reader(SHAKE_SUFFIX)
            }

            fn finalize_xof(mut self) -> $reader {
                self.0.pad(SHAKE_SUFFIX);
                $reader(self.0)
            }
        }

        #[doc = concat!("The output stream [`Xof::finalize_xof`] returns for [`", stringify!($name), "`], which owns the state.")]
        pub struct $reader(Sponge<$rate>);

        impl XofReader for $reader {
            fn read(&mut self, out: &mut [u8]) {
                self.0.squeeze(out);
            }
        }
    };
}

shake!(
    /// SHAKE128, with a rate of 168 bytes.
    Shake128,
    Shake128Reader,
    168
);
shake!(
    /// SHAKE256, with a rate of 136 bytes.
    Shake256,
    Shake256Reader,
    136
);

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{
        SHA3_SUFFIX, SHAKE_SUFFIX, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256,
    };
    use crate::{Digest, Xof, XofReader, keccak_f1600};

    /// Keccak[c] as FIPS 202 Algorithm 8 writes it, a byte at a time over a
    /// message padded whole: the reference the lane-wise sponge must match.
    fn reference(rate: usize, suffix: u8, message: &[u8], out_len: usize) -> Vec<u8> {
        let mut padded = message.to_vec();
        padded.push(suffix);
        while !padded.len().is_multiple_of(rate) {
            padded.push(0);
        }
        *padded.last_mut().expect("at least one byte") ^= 0x80;
        let mut state = [0u64; 25];
        for block in padded.chunks(rate) {
            for (i, &byte) in block.iter().enumerate() {
                state[i / 8] ^= u64::from(byte) << (8 * (i % 8));
            }
            keccak_f1600(&mut state);
        }
        let mut out = Vec::with_capacity(out_len);
        while out.len() < out_len {
            for i in 0..rate.min(out_len - out.len()) {
                out.push(state[i / 8].to_le_bytes()[i % 8]);
            }
            if out.len() < out_len {
                keccak_f1600(&mut state);
            }
        }
        out
    }

    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 167 + 13) as u8).collect()
    }

    /// Every message length up to two blocks and a byte, absorbed whole and
    /// in two parts split at every third byte, against the reference.
    fn check_sha3<D: Digest>() {
        let message = message(2 * D::BLOCK_LEN + 1);
        let mut state = D::default();
        let mut out = D::ZEROED_OUTPUT;
        for len in 0..=message.len() {
            let expected = reference(D::BLOCK_LEN, SHA3_SUFFIX, &message[..len], D::OUTPUT_LEN);
            state.update(&message[..len]);
            state.finalize_into(&mut out);
            assert_eq!(out.as_ref(), expected, "{len} bytes");
            for split in (0..=len).step_by(3) {
                state.update(&message[..split]);
                state.update(&message[split..len]);
                state.finalize_into(&mut out);
                assert_eq!(out.as_ref(), expected, "{len} bytes split at {split}");
            }
        }
    }

    #[test]
    fn sha3_matches_the_fips_202_sponge_at_every_length() {
        check_sha3::<Sha3_224>();
        check_sha3::<Sha3_256>();
        check_sha3::<Sha3_384>();
        check_sha3::<Sha3_512>();
    }

    /// Every message length up to two blocks and a byte, and output read in
    /// pieces of 1, 7, 8, 9, and 13 bytes across three blocks, against the
    /// reference.
    fn check_shake<X: Xof>(rate: usize) {
        let message = message(2 * rate + 1);
        let mut xof = X::default();
        for len in 0..=message.len() {
            let expected = reference(rate, SHAKE_SUFFIX, &message[..len], 3 * rate + 5);
            for piece in [1, 7, 8, 9, 13] {
                xof.update(&message[..len / 2]);
                xof.update(&message[len / 2..len]);
                let mut reader = xof.reader();
                let mut out = vec![0u8; expected.len()];
                for chunk in out.chunks_mut(piece) {
                    reader.read(chunk);
                }
                drop(reader);
                assert_eq!(out, expected, "rate {rate}, {len} bytes, pieces of {piece}");
            }
        }
    }

    #[test]
    fn shake_matches_the_fips_202_sponge_at_every_length_and_read_size() {
        check_shake::<Shake128>(168);
        check_shake::<Shake256>(136);
    }

    fn stream<X: Xof>(len: usize) -> Vec<u8> {
        let mut xof = X::default();
        xof.update(b"split reads");
        let mut out = vec![0u8; len];
        xof.reader().read(&mut out);
        out
    }

    /// Reads `stream`'s length in two calls split at every offset and checks
    /// each pair continues the one-call stream.
    fn check_split_reads<X: Xof>(rate: usize) {
        let expected = stream::<X>(2 * rate + 5);
        for split in 0..=expected.len() {
            let mut xof = X::default();
            xof.update(b"split reads");
            let mut reader = xof.reader();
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
        let mut reader = xof.reader();
        let bytes: Vec<u8> = (0..expected.len())
            .map(|_| {
                let mut byte = [0u8];
                reader.read(&mut byte);
                byte[0]
            })
            .collect();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn dropping_the_reader_resets_the_xof_for_a_new_message() {
        let mut xof = Shake256::default();
        xof.update(b"first message");
        let mut first = [0u8; 300];
        xof.reader().read(&mut first);
        xof.update(b"split reads");
        let mut second = vec![0u8; 300];
        xof.reader().read(&mut second);
        assert_eq!(second, stream::<Shake256>(300));
    }

    #[test]
    fn the_owning_reader_gives_the_same_stream() {
        let mut xof = Shake128::default();
        xof.update(b"split reads");
        let mut out = vec![0u8; 400];
        xof.finalize_xof().read(&mut out);
        assert_eq!(out, stream::<Shake128>(400));
    }
}
