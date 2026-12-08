//! SHA-3 hash functions and SHAKE extendable-output functions (FIPS 202
//! section 6), and the original Keccak hash functions OpenSSL names
//! KECCAK-224 to KECCAK-512.
//!
//! Each is Keccak[c] with capacity `c` twice its security strength, so the
//! rate is `200 - c / 8` bytes. SHA-3 appends the domain bits `01` before
//! padding and SHAKE appends `1111`. The Keccak functions are the SHA-3
//! submission's (The Keccak reference, version 3.0, section 1.1): the same
//! sponges with pad10*1 alone and no domain bits, as Ethereum uses
//! KECCAK-256. CSHAKE-KECCAK-128 and -256, which OpenSSL also names
//! KECCAK-KMAC-128 and -256, are the SHAKE sponges with cSHAKE's domain
//! bits `00`: `KECCAK[c](M || 00, d)`, which KMAC runs over (SP 800-185
//! appendix A).

use crate::cshake::CSHAKE_SUFFIX;
use crate::keccak::Sponge;
use crate::{Digest, Xof, XofReader};

const SHA3_SUFFIX: u8 = 0x06;
pub(crate) const SHAKE_SUFFIX: u8 = 0x1f;
/// The first bit of pad10*1 alone: the original Keccak has no domain bits.
const KECCAK_SUFFIX: u8 = 0x01;

/// Defines a public fixed-length hash function over a sponge of rate
/// `$rate`, padded with `$suffix`.
macro_rules! sha3 {
    ($(#[$doc:meta])* $name:ident, $out:literal, $rate:literal, $suffix:expr) => {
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
                self.0.pad($suffix);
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
    144,
    SHA3_SUFFIX
);
sha3!(
    /// SHA3-256.
    Sha3_256,
    32,
    136,
    SHA3_SUFFIX
);
sha3!(
    /// SHA3-384.
    Sha3_384,
    48,
    104,
    SHA3_SUFFIX
);
sha3!(
    /// SHA3-512.
    Sha3_512,
    64,
    72,
    SHA3_SUFFIX
);

sha3!(
    /// KECCAK-224, the original Keccak with a 448-bit capacity.
    Keccak224,
    28,
    144,
    KECCAK_SUFFIX
);
sha3!(
    /// KECCAK-256, the original Keccak with a 512-bit capacity: the hash
    /// Ethereum calls Keccak-256.
    Keccak256,
    32,
    136,
    KECCAK_SUFFIX
);
sha3!(
    /// KECCAK-384, the original Keccak with a 768-bit capacity.
    Keccak384,
    48,
    104,
    KECCAK_SUFFIX
);
sha3!(
    /// KECCAK-512, the original Keccak with a 1024-bit capacity.
    Keccak512,
    64,
    72,
    KECCAK_SUFFIX
);

/// Defines a public extendable-output function over a sponge of rate
/// `$rate`, padded with `$suffix`.
macro_rules! shake {
    ($(#[$doc:meta])* $name:ident, $rate:literal, $suffix:expr) => {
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
            fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            fn reader(&mut self) -> impl XofReader {
                self.0.reader($suffix)
            }
        }
    };
}

shake!(
    /// SHAKE128, with a rate of 168 bytes.
    Shake128,
    168,
    SHAKE_SUFFIX
);
shake!(
    /// SHAKE256, with a rate of 136 bytes.
    Shake256,
    136,
    SHAKE_SUFFIX
);
shake!(
    /// CSHAKE-KECCAK-128, which OpenSSL also names KECCAK-KMAC-128 and
    /// KECCAK-KMAC128: `KECCAK[256](M || 00, d)`, with a rate of 168 bytes.
    KeccakKmac128,
    168,
    CSHAKE_SUFFIX
);
shake!(
    /// CSHAKE-KECCAK-256, which OpenSSL also names KECCAK-KMAC-256 and
    /// KECCAK-KMAC256: `KECCAK[512](M || 00, d)`, with a rate of 136 bytes.
    KeccakKmac256,
    136,
    CSHAKE_SUFFIX
);

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{
        CSHAKE_SUFFIX, KECCAK_SUFFIX, Keccak224, Keccak256, Keccak384, Keccak512, KeccakKmac128,
        KeccakKmac256, SHA3_SUFFIX, SHAKE_SUFFIX, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128,
        Shake256,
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
    fn check_sha3<D: Digest>(suffix: u8) {
        let message = message(2 * D::BLOCK_LEN + 1);
        let mut state = D::default();
        let mut out = D::ZEROED_OUTPUT;
        for len in 0..=message.len() {
            let expected = reference(D::BLOCK_LEN, suffix, &message[..len], D::OUTPUT_LEN);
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
        check_sha3::<Sha3_224>(SHA3_SUFFIX);
        check_sha3::<Sha3_256>(SHA3_SUFFIX);
        check_sha3::<Sha3_384>(SHA3_SUFFIX);
        check_sha3::<Sha3_512>(SHA3_SUFFIX);
    }

    #[test]
    fn keccak_matches_the_sponge_with_pad10star1_alone_at_every_length() {
        check_sha3::<Keccak224>(KECCAK_SUFFIX);
        check_sha3::<Keccak256>(KECCAK_SUFFIX);
        check_sha3::<Keccak384>(KECCAK_SUFFIX);
        check_sha3::<Keccak512>(KECCAK_SUFFIX);
    }

    /// The empty-message digests of the Keccak team's ShortMsgKAT files
    /// (KeccakKAT-3.zip, Len = 0).
    #[test]
    fn keccak_of_the_empty_message() {
        let hex = |bytes: &[u8]| -> alloc::string::String {
            bytes.iter().map(|b| alloc::format!("{b:02X}")).collect()
        };
        assert_eq!(
            hex(&Keccak224::digest(b"")),
            "F71837502BA8E10837BDD8D365ADB85591895602FC552B48B7390ABD"
        );
        assert_eq!(
            hex(&Keccak256::digest(b"")),
            "C5D2460186F7233C927E7DB2DCC703C0E500B653CA82273B7BFAD8045D85A470"
        );
    }

    /// Every message length up to two blocks and a byte, and output read in
    /// pieces of 1, 7, 8, 9, and 13 bytes across three blocks, against the
    /// reference padded with `suffix`.
    fn check_shake<X: Xof>(rate: usize, suffix: u8) {
        let message = message(2 * rate + 1);
        let mut xof = X::default();
        for len in 0..=message.len() {
            let expected = reference(rate, suffix, &message[..len], 3 * rate + 5);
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
        check_shake::<Shake128>(168, SHAKE_SUFFIX);
        check_shake::<Shake256>(136, SHAKE_SUFFIX);
    }

    #[test]
    fn keccak_kmac_matches_the_sponge_with_cshake_padding_at_every_length() {
        check_shake::<KeccakKmac128>(168, CSHAKE_SUFFIX);
        check_shake::<KeccakKmac256>(136, CSHAKE_SUFFIX);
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
}
