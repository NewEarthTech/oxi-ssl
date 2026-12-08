//! cSHAKE128 and cSHAKE256 (NIST SP 800-185 section 3), and the encodings
//! cSHAKE and KMAC share (section 2.3).
//!
//! `cSHAKE(X, L, N, S)` is SHAKE when the function name `N` and the
//! customization string `S` are both empty. Otherwise it is
//! `KECCAK[c](bytepad(encode_string(N) || encode_string(S), rate) || X ||
//! 00, L)`: the prefix fills whole blocks, and the domain bits are `00`
//! where SHAKE's are `1111`. The prefix is absorbed once, when the function
//! is made, and every message starts from a copy of that midstate.
//!
//! The same sponge with no prefix, `KECCAK[c](X || 00, L)`, is what OpenSSL
//! names CSHAKE-KECCAK-128 and -256 (and KECCAK-KMAC-128 and -256):
//! [`KeccakKmac128`](crate::KeccakKmac128) and
//! [`KeccakKmac256`](crate::KeccakKmac256).

use crate::keccak::Sponge;
use crate::sha3::SHAKE_SUFFIX;
use crate::{Error, Xof, XofReader};

/// cSHAKE's domain bits `00` and the first bit of pad10*1 (SP 800-185
/// section 3.3).
pub(crate) const CSHAKE_SUFFIX: u8 = 0x04;

/// The function names cSHAKE takes: none, and the three functions SP 800-185
/// defines over it. NIST reserves the name for its own functions, and
/// OpenSSL's CSHAKE takes these four.
pub const FUNCTION_NAMES: [&[u8]; 4] = [b"", b"KMAC", b"TupleHash", b"ParallelHash"];

/// The longest customization string OpenSSL's CSHAKE takes, in bytes.
pub const MAX_CUSTOMIZATION_LEN: usize = 512;

/// left_encode(x) of SP 800-185 section 2.3.1: the byte count of `x` in
/// one byte, then `x` big-endian in as few bytes as hold it, at least one.
pub(crate) fn left_encode(x: u128, buf: &mut [u8; 17]) -> &[u8] {
    let len = (16 - x.leading_zeros() as usize / 8).max(1);
    buf[0] = len as u8;
    buf[1..=len].copy_from_slice(&x.to_be_bytes()[16 - len..]);
    &buf[..=len]
}

/// Absorbs `bytepad(encode_string(a) || encode_string(b), RATE)` (SP 800-185
/// sections 2.3.2 and 2.3.3), or of `a` alone when `b` is `None`: the
/// strings go into the sponge as they are, with no buffer in between.
pub(crate) fn absorb_bytepad<const RATE: usize>(
    sponge: &mut Sponge<RATE>,
    a: &[u8],
    b: Option<&[u8]>,
) {
    let mut buf = [0u8; 17];
    let rate = left_encode(RATE as u128, &mut buf);
    sponge.absorb(rate);
    let mut absorbed = rate.len();
    for string in core::iter::once(a).chain(b) {
        let encoded = left_encode(8 * string.len() as u128, &mut buf);
        sponge.absorb(encoded);
        sponge.absorb(string);
        absorbed += encoded.len() + string.len();
    }
    let zeros = [0u8; 168];
    let mut padding = (RATE - absorbed % RATE) % RATE;
    while padding > 0 {
        let take = padding.min(zeros.len());
        sponge.absorb(&zeros[..take]);
        padding -= take;
    }
}

/// cSHAKE over the sponge of rate `RATE`: `start` has absorbed the prefix,
/// if there is one, and every message runs in `running` from a copy of it.
struct Cshake<const RATE: usize> {
    start: Sponge<RATE>,
    running: Sponge<RATE>,
    /// SHAKE's padding when `N` and `S` are empty, cSHAKE's otherwise.
    suffix: u8,
}

impl<const RATE: usize> Cshake<RATE> {
    fn new(function_name: &[u8], customization: &[u8]) -> Result<Self, Error> {
        if !FUNCTION_NAMES.contains(&function_name) || customization.len() > MAX_CUSTOMIZATION_LEN {
            return Err(Error::InvalidParameter);
        }
        let mut start = Sponge::new();
        let suffix = if function_name.is_empty() && customization.is_empty() {
            SHAKE_SUFFIX
        } else {
            absorb_bytepad(&mut start, function_name, Some(customization));
            CSHAKE_SUFFIX
        };
        let running = start.clone();
        Ok(Self {
            start,
            running,
            suffix,
        })
    }

    fn reader(&mut self) -> Reader<'_, RATE> {
        self.running.pad(self.suffix);
        Reader {
            running: &mut self.running,
            start: &self.start,
        }
    }
}

impl<const RATE: usize> Clone for Cshake<RATE> {
    fn clone(&self) -> Self {
        Self {
            start: self.start.clone(),
            running: self.running.clone(),
            suffix: self.suffix,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.start.clone_from(&source.start);
        self.running.clone_from(&source.running);
        self.suffix = source.suffix;
    }
}

/// The output stream of a padded cSHAKE. Dropping it starts a new message
/// from the prefix midstate.
struct Reader<'a, const RATE: usize> {
    running: &'a mut Sponge<RATE>,
    start: &'a Sponge<RATE>,
}

impl<const RATE: usize> XofReader for Reader<'_, RATE> {
    fn read(&mut self, out: &mut [u8]) {
        self.running.squeeze(out);
    }
}

impl<const RATE: usize> Drop for Reader<'_, RATE> {
    fn drop(&mut self) {
        self.running.clone_from(self.start);
    }
}

/// Defines a public cSHAKE type over the sponge of rate `$rate`.
macro_rules! cshake {
    ($(#[$doc:meta])* $name:ident, $rate:literal, $bits:literal) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(Cshake<$rate>);

        impl $name {
            /// The output length OpenSSL gives when its `xoflen` parameter
            /// is not set, in bytes: twice the security strength.
            pub const DEFAULT_OUTPUT_LEN: usize = $bits / 4;

            #[doc = concat!("cSHAKE", $bits, " with the function name `function_name` and the")]
            /// customization string `customization`. With both empty it is
            /// SHAKE.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidParameter`] unless `function_name` is one of
            /// [`FUNCTION_NAMES`] and `customization` is at most
            /// [`MAX_CUSTOMIZATION_LEN`] bytes.
            pub fn new(function_name: &[u8], customization: &[u8]) -> Result<Self, Error> {
                Cshake::new(function_name, customization).map(Self)
            }
        }

        #[doc = concat!("cSHAKE", $bits, " with no function name or customization string,")]
        #[doc = concat!("which is SHAKE", $bits, ".")]
        impl Default for $name {
            fn default() -> Self {
                Self(Cshake {
                    start: Sponge::new(),
                    running: Sponge::new(),
                    suffix: SHAKE_SUFFIX,
                })
            }
        }

        /// Dropping the reader starts a new message under the same function
        /// name and customization string.
        impl Xof for $name {
            fn update(&mut self, data: &[u8]) {
                self.0.running.absorb(data);
            }

            fn reader(&mut self) -> impl XofReader {
                self.0.reader()
            }
        }
    };
}

cshake!(
    /// cSHAKE128, which OpenSSL names CSHAKE-128 and CSHAKE128: a rate of
    /// 168 bytes.
    CShake128,
    168,
    128
);
cshake!(
    /// cSHAKE256, which OpenSSL names CSHAKE-256 and CSHAKE256: a rate of
    /// 136 bytes.
    CShake256,
    136,
    256
);

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::{CShake128, CShake256, MAX_CUSTOMIZATION_LEN, left_encode};
    use crate::{Error, KeccakKmac128, Shake128, Shake256, Xof, XofReader};

    fn read<X: Xof>(xof: &mut X, message: &[u8], len: usize) -> Vec<u8> {
        xof.update(message);
        let mut out = vec![0u8; len];
        xof.reader().read(&mut out);
        out
    }

    #[test]
    fn left_encode_follows_sp_800_185() {
        let mut buf = [0u8; 17];
        assert_eq!(left_encode(0, &mut buf), [1, 0]);
        assert_eq!(left_encode(168, &mut buf), [1, 168]);
        assert_eq!(left_encode(256, &mut buf), [2, 1, 0]);
        assert_eq!(left_encode(u128::MAX, &mut buf)[..2], [16, 255]);
    }

    #[test]
    fn with_no_name_or_customization_it_is_shake() {
        for len in [0, 1, 167, 168, 169, 400] {
            let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
            assert_eq!(
                read(&mut CShake128::default(), &message, 200),
                read(&mut Shake128::default(), &message, 200),
                "{len}"
            );
            assert_eq!(
                read(&mut CShake256::new(b"", b"").expect("valid"), &message, 200),
                read(&mut Shake256::default(), &message, 200),
                "{len}"
            );
        }
    }

    /// cSHAKE with a name or customization is CSHAKE-KECCAK over the
    /// bytepad prefix (SP 800-185 section 3.3).
    #[test]
    fn with_a_customization_it_is_keccak_kmac_over_the_prefix() {
        let mut prefixed = KeccakKmac128::default();
        let mut prefix = vec![0u8; 168];
        let mut buf = [0u8; 17];
        let mut written = Vec::new();
        written.extend_from_slice(left_encode(168, &mut buf));
        written.extend_from_slice(left_encode(8 * 9, &mut buf));
        written.extend_from_slice(b"TupleHash");
        written.extend_from_slice(left_encode(8 * 15, &mut buf));
        written.extend_from_slice(b"Email Signature");
        prefix[..written.len()].copy_from_slice(&written);
        prefixed.update(&prefix);
        let expected = read(&mut prefixed, b"abc", 64);
        let mut cshake = CShake128::new(b"TupleHash", b"Email Signature").expect("valid");
        assert_eq!(read(&mut cshake, b"abc", 64), expected);
        // A second message starts again from the prefix.
        assert_eq!(read(&mut cshake, b"abc", 64), expected);
    }

    #[test]
    fn names_and_customizations_out_of_range_are_refused() {
        let long = vec![b'x'; MAX_CUSTOMIZATION_LEN + 1];
        assert!(CShake128::new(b"Custom", b"").is_err());
        assert!(matches!(
            CShake256::new(b"KMAC", &long),
            Err(Error::InvalidParameter)
        ));
        assert!(CShake256::new(b"KMAC", &long[1..]).is_ok());
        assert!(CShake128::new(b"ParallelHash", b"").is_ok());
    }

    #[test]
    fn reads_continue_one_stream_and_a_clone_runs_alike() {
        let mut cshake = CShake256::new(b"KMAC", b"s").expect("valid");
        cshake.update(b"message");
        let mut copy = cshake.clone();
        let mut whole = [0u8; 300];
        copy.reader().read(&mut whole);
        let mut reader = cshake.reader();
        let mut head = [0u8; 137];
        let mut tail = [0u8; 163];
        reader.read(&mut head);
        reader.read(&mut tail);
        assert_eq!([&head[..], &tail[..]].concat(), whole);
    }
}
