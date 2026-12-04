//! Choosing a digest at run time, by name, as the CLI and the algorithm
//! registry do.

use alloc::vec;
use alloc::vec::Vec;

use crate::{
    Digest, Sha1, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha224, Sha256, Sha384, Sha512,
    Sha512_224, Sha512_256, Shake128, Shake256, Xof, XofReader,
};

/// An error from this crate.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// An extendable output was asked of a fixed-length hash function.
    NotXof,
    /// A fixed-length digest was asked of an extendable-output function, or
    /// HMAC, and so HKDF and PBKDF2, was asked to run over one.
    NotFixedLength,
    /// More output was asked for than the function gives: over 255 hash
    /// lengths for HKDF, over 2^32 − 1 for PBKDF2, or, from
    /// [`Hasher::finalize_xof`], over 2^31 − 1 bytes or more than memory
    /// holds.
    OutputTooLong,
    /// PBKDF2 was asked for zero iterations.
    ZeroIterations,
    /// A buffer for a fixed-length digest or key is not the hash's output
    /// length.
    WrongOutputLength,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotXof => f.write_str("the algorithm is not an extendable-output function"),
            Self::NotFixedLength => f.write_str(
                "the algorithm is an extendable-output function, not a fixed-length hash function",
            ),
            Self::OutputTooLong => f.write_str("the requested output is longer than allowed"),
            Self::ZeroIterations => f.write_str("PBKDF2 needs at least one iteration"),
            Self::WrongOutputLength => {
                f.write_str("the output buffer is not the hash function's output length")
            }
        }
    }
}

impl core::error::Error for Error {}

/// A hash function this crate implements.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// SHA-1.
    Sha1,
    /// SHA-224.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
    /// SHA-512/224.
    Sha512_224,
    /// SHA-512/256.
    Sha512_256,
    /// SHA3-224.
    Sha3_224,
    /// SHA3-256.
    Sha3_256,
    /// SHA3-384.
    Sha3_384,
    /// SHA3-512.
    Sha3_512,
    /// SHAKE128.
    Shake128,
    /// SHAKE256.
    Shake256,
}

/// What the oracle calls an algorithm and how long its blocks and output are.
struct Spec {
    /// The name `openssl dgst` prints.
    name: &'static str,
    /// Every other name `openssl dgst -<name>` and `openssl mac -digest
    /// <name>` accept on OpenSSL 3.5 and 4.1.
    aliases: &'static [&'static str],
    output_len: usize,
    block_len: usize,
    xof: bool,
}

impl Algorithm {
    /// Every algorithm, in declaration order.
    pub const ALL: &'static [Algorithm] = &[
        Self::Sha1,
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha512_224,
        Self::Sha512_256,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
    ];

    const fn spec(self) -> Spec {
        const fn fixed<D: Digest>(name: &'static str, aliases: &'static [&'static str]) -> Spec {
            Spec {
                name,
                aliases,
                output_len: D::OUTPUT_LEN,
                block_len: D::BLOCK_LEN,
                xof: false,
            }
        }
        match self {
            Self::Sha1 => fixed::<Sha1>("SHA1", &["SHA-1", "SSL3-SHA1", "1.3.14.3.2.26"]),
            Self::Sha224 => {
                fixed::<Sha224>("SHA2-224", &["SHA-224", "SHA224", "2.16.840.1.101.3.4.2.4"])
            }
            Self::Sha256 => {
                fixed::<Sha256>("SHA2-256", &["SHA-256", "SHA256", "2.16.840.1.101.3.4.2.1"])
            }
            Self::Sha384 => {
                fixed::<Sha384>("SHA2-384", &["SHA-384", "SHA384", "2.16.840.1.101.3.4.2.2"])
            }
            Self::Sha512 => {
                fixed::<Sha512>("SHA2-512", &["SHA-512", "SHA512", "2.16.840.1.101.3.4.2.3"])
            }
            Self::Sha512_224 => fixed::<Sha512_224>(
                "SHA2-512/224",
                &["SHA-512/224", "SHA512-224", "2.16.840.1.101.3.4.2.5"],
            ),
            Self::Sha512_256 => fixed::<Sha512_256>(
                "SHA2-512/256",
                &["SHA-512/256", "SHA512-256", "2.16.840.1.101.3.4.2.6"],
            ),
            Self::Sha3_224 => fixed::<Sha3_224>("SHA3-224", &["2.16.840.1.101.3.4.2.7"]),
            Self::Sha3_256 => fixed::<Sha3_256>("SHA3-256", &["2.16.840.1.101.3.4.2.8"]),
            Self::Sha3_384 => fixed::<Sha3_384>("SHA3-384", &["2.16.840.1.101.3.4.2.9"]),
            Self::Sha3_512 => fixed::<Sha3_512>("SHA3-512", &["2.16.840.1.101.3.4.2.10"]),
            // OpenSSL 3.4 dropped SHAKE's default output length, so `openssl
            // dgst` needs -xoflen. The length here is twice the security
            // strength, the minimum the openssl-dgst man page recommends.
            Self::Shake128 => Spec {
                name: "SHAKE-128",
                aliases: &["SHAKE128", "2.16.840.1.101.3.4.2.11"],
                output_len: 32,
                block_len: 168,
                xof: true,
            },
            Self::Shake256 => Spec {
                name: "SHAKE-256",
                aliases: &["SHAKE256", "2.16.840.1.101.3.4.2.12"],
                output_len: 64,
                block_len: 136,
                xof: true,
            },
        }
    }

    /// The name `openssl dgst` prints for it, such as "SHA2-256".
    pub fn name(self) -> &'static str {
        self.spec().name
    }

    /// The algorithm `name` refers to, ignoring ASCII case: its [`name`],
    /// another spelling OpenSSL accepts such as "SHA256" or "SHA-256", or its
    /// object identifier in dotted form.
    ///
    /// [`name`]: Algorithm::name
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|algorithm| {
            let spec = algorithm.spec();
            core::iter::once(&spec.name)
                .chain(spec.aliases)
                .any(|known| known.eq_ignore_ascii_case(name))
        })
    }

    /// The output length in bytes. For SHAKE128 and SHAKE256, which have no
    /// fixed length, it is 32 and 64 bytes: twice the security strength.
    pub fn output_len(self) -> usize {
        self.spec().output_len
    }

    /// The input block length in bytes, the rate for SHA-3 and SHAKE.
    pub fn block_len(self) -> usize {
        self.spec().block_len
    }

    /// Whether it is an extendable-output function.
    pub fn is_xof(self) -> bool {
        self.spec().xof
    }
}

/// The most bytes [`Hasher::finalize_xof`] gives, 2^31 − 1: the largest
/// `-xoflen` both oracles accept.
const MAX_XOF_LEN: usize = (1 << 31) - 1;

/// `out` as `D`'s output array.
pub(crate) fn output_mut<D: Digest>(out: &mut [u8]) -> Result<&mut D::Output, Error>
where
    for<'a> &'a mut D::Output: TryFrom<&'a mut [u8]>,
{
    out.try_into().map_err(|_| Error::WrongOutputLength)
}

/// A hash state of any [`Algorithm`], chosen at run time.
///
/// Like the states it wraps, it finishes in place:
/// [`finalize_into`](Hasher::finalize_into) and
/// [`finalize_xof_into`](Hasher::finalize_xof_into) write into the caller's
/// buffer and leave a fresh state for a new message.
///
/// # Examples
///
/// ```
/// use oxi_ssl_hash::{Algorithm, Hasher};
///
/// let algorithm = Algorithm::from_name("sha256").ok_or("unknown digest")?;
/// let mut hasher = Hasher::new(algorithm);
/// hasher.update(b"abc");
/// let mut digest = vec![0u8; algorithm.output_len()];
/// hasher.finalize_into(&mut digest)?;
/// assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Hasher {
    state: State,
}

enum State {
    Sha1(Sha1),
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha512_224(Sha512_224),
    Sha512_256(Sha512_256),
    Sha3_224(Sha3_224),
    Sha3_256(Sha3_256),
    Sha3_384(Sha3_384),
    Sha3_512(Sha3_512),
    Shake128(Shake128),
    Shake256(Shake256),
}

impl Hasher {
    /// A fresh state for `algorithm`.
    pub fn new(algorithm: Algorithm) -> Self {
        let state = match algorithm {
            Algorithm::Sha1 => State::Sha1(Sha1::default()),
            Algorithm::Sha224 => State::Sha224(Sha224::default()),
            Algorithm::Sha256 => State::Sha256(Sha256::default()),
            Algorithm::Sha384 => State::Sha384(Sha384::default()),
            Algorithm::Sha512 => State::Sha512(Sha512::default()),
            Algorithm::Sha512_224 => State::Sha512_224(Sha512_224::default()),
            Algorithm::Sha512_256 => State::Sha512_256(Sha512_256::default()),
            Algorithm::Sha3_224 => State::Sha3_224(Sha3_224::default()),
            Algorithm::Sha3_256 => State::Sha3_256(Sha3_256::default()),
            Algorithm::Sha3_384 => State::Sha3_384(Sha3_384::default()),
            Algorithm::Sha3_512 => State::Sha3_512(Sha3_512::default()),
            Algorithm::Shake128 => State::Shake128(Shake128::default()),
            Algorithm::Shake256 => State::Shake256(Shake256::default()),
        };
        Self { state }
    }

    /// The algorithm this state computes.
    pub fn algorithm(&self) -> Algorithm {
        match self.state {
            State::Sha1(_) => Algorithm::Sha1,
            State::Sha224(_) => Algorithm::Sha224,
            State::Sha256(_) => Algorithm::Sha256,
            State::Sha384(_) => Algorithm::Sha384,
            State::Sha512(_) => Algorithm::Sha512,
            State::Sha512_224(_) => Algorithm::Sha512_224,
            State::Sha512_256(_) => Algorithm::Sha512_256,
            State::Sha3_224(_) => Algorithm::Sha3_224,
            State::Sha3_256(_) => Algorithm::Sha3_256,
            State::Sha3_384(_) => Algorithm::Sha3_384,
            State::Sha3_512(_) => Algorithm::Sha3_512,
            State::Shake128(_) => Algorithm::Shake128,
            State::Shake256(_) => Algorithm::Shake256,
        }
    }

    /// Feeds message bytes.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.state {
            State::Sha1(state) => state.update(data),
            State::Sha224(state) => state.update(data),
            State::Sha256(state) => state.update(data),
            State::Sha384(state) => state.update(data),
            State::Sha512(state) => state.update(data),
            State::Sha512_224(state) => state.update(data),
            State::Sha512_256(state) => state.update(data),
            State::Sha3_224(state) => state.update(data),
            State::Sha3_256(state) => state.update(data),
            State::Sha3_384(state) => state.update(data),
            State::Sha3_512(state) => state.update(data),
            State::Shake128(state) => state.update(data),
            State::Shake256(state) => state.update(data),
        }
    }

    /// Writes the digest into `out`, which must be [`Algorithm::output_len`]
    /// bytes long, and resets the state for a new message.
    ///
    /// # Errors
    ///
    /// [`Error::NotFixedLength`] for SHAKE128 and SHAKE256, which have no
    /// fixed length, and [`Error::WrongOutputLength`] if `out` is not the
    /// digest's length. The state and `out` are then unchanged.
    pub fn finalize_into(&mut self, out: &mut [u8]) -> Result<(), Error> {
        fn fixed<D: Digest>(state: &mut D, out: &mut [u8]) -> Result<(), Error>
        where
            for<'a> &'a mut D::Output: TryFrom<&'a mut [u8]>,
        {
            state.finalize_into(output_mut::<D>(out)?);
            Ok(())
        }
        match &mut self.state {
            State::Sha1(state) => fixed(state, out),
            State::Sha224(state) => fixed(state, out),
            State::Sha256(state) => fixed(state, out),
            State::Sha384(state) => fixed(state, out),
            State::Sha512(state) => fixed(state, out),
            State::Sha512_224(state) => fixed(state, out),
            State::Sha512_256(state) => fixed(state, out),
            State::Sha3_224(state) => fixed(state, out),
            State::Sha3_256(state) => fixed(state, out),
            State::Sha3_384(state) => fixed(state, out),
            State::Sha3_512(state) => fixed(state, out),
            State::Shake128(_) | State::Shake256(_) => Err(Error::NotFixedLength),
        }
    }

    /// Fills `out` with output from an extendable-output function, and
    /// resets the state for a new message.
    ///
    /// # Errors
    ///
    /// [`Error::NotXof`] when the algorithm has a fixed output length. The
    /// state and `out` are then unchanged.
    pub fn finalize_xof_into(&mut self, out: &mut [u8]) -> Result<(), Error> {
        match &mut self.state {
            State::Shake128(state) => state.reader().read(out),
            State::Shake256(state) => state.reader().read(out),
            _ => return Err(Error::NotXof),
        }
        Ok(())
    }

    /// The digest, [`Algorithm::output_len`] bytes long, and for SHAKE128
    /// and SHAKE256 that many bytes of output.
    ///
    /// This moves the state into the call, which leaves a copy of it on the
    /// caller's stack, and it gives an extendable-output function a length
    /// it has no claim to. It is kept only for the callers not yet moved to
    /// [`finalize_into`](Hasher::finalize_into), which refuses SHAKE.
    pub fn finalize(self) -> Vec<u8> {
        let mut hasher = self;
        let mut out = vec![0; hasher.algorithm().output_len()];
        if hasher.finalize_into(&mut out).is_err() {
            // Only SHAKE has no fixed length, and it reads any length.
            let _ = hasher.finalize_xof_into(&mut out);
        }
        out
    }

    /// `len` bytes of output from an extendable-output function, which may
    /// be zero.
    ///
    /// This moves the state into the call, which leaves a copy of it on the
    /// caller's stack. It is kept only for the callers not yet moved to
    /// [`finalize_xof_into`](Hasher::finalize_xof_into).
    ///
    /// # Errors
    ///
    /// [`Error::NotXof`] when the algorithm has a fixed output length, and
    /// [`Error::OutputTooLong`] when `len` is over 2^31 − 1, the most either
    /// oracle's `-xoflen` takes, or more than memory holds.
    pub fn finalize_xof(self, len: usize) -> Result<Vec<u8>, Error> {
        let mut hasher = self;
        if !hasher.algorithm().is_xof() {
            return Err(Error::NotXof);
        }
        if len > MAX_XOF_LEN {
            return Err(Error::OutputTooLong);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|_| Error::OutputTooLong)?;
        out.resize(len, 0);
        hasher.finalize_xof_into(&mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, Error, Hasher};

    fn hex(bytes: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut out = alloc::string::String::new();
        for byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// Two blocks and a few bytes of deterministic, irregular input.
    fn message(len: usize) -> alloc::vec::Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(167).wrapping_add(i >> 3) & 0xff) as u8)
            .collect()
    }

    #[test]
    fn empty_input_gives_the_published_digest() {
        // FIPS 180-4 and FIPS 202 example values, checked against `openssl
        // dgst` 3.5.10 and 4.1.1 (SHAKE with -xoflen 32 and 64).
        let expected = [
            (Algorithm::Sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (
                Algorithm::Sha224,
                "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
            ),
            (
                Algorithm::Sha256,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                Algorithm::Sha384,
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            ),
            (
                Algorithm::Sha512,
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
            ),
            (
                Algorithm::Sha512_224,
                "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
            ),
            (
                Algorithm::Sha512_256,
                "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
            ),
            (
                Algorithm::Sha3_224,
                "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
            ),
            (
                Algorithm::Sha3_256,
                "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            ),
            (
                Algorithm::Sha3_384,
                "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
            ),
            (
                Algorithm::Sha3_512,
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
            ),
            (
                Algorithm::Shake128,
                "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            ),
            (
                Algorithm::Shake256,
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
            ),
        ];
        let actual: alloc::vec::Vec<_> = expected
            .iter()
            .map(|&(algorithm, _)| (algorithm, hex(&Hasher::new(algorithm).finalize())))
            .collect();
        let expected: alloc::vec::Vec<_> = expected
            .iter()
            .map(|&(algorithm, digest)| (algorithm, alloc::string::String::from(digest)))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn updates_split_at_every_offset_of_a_two_block_message_match_one_update() {
        for &algorithm in Algorithm::ALL {
            let message = message(2 * algorithm.block_len() + 3);
            let mut whole = Hasher::new(algorithm);
            whole.update(&message);
            let expected = whole.finalize();
            for split in 0..=message.len() {
                let (head, tail) = message.split_at(split);
                let mut hasher = Hasher::new(algorithm);
                hasher.update(head);
                hasher.update(tail);
                assert_eq!(
                    hasher.finalize(),
                    expected,
                    "{algorithm:?} split at {split}"
                );
            }
        }
    }

    #[test]
    fn byte_at_a_time_updates_match_one_update() {
        for &algorithm in Algorithm::ALL {
            let message = message(2 * algorithm.block_len() + 3);
            let mut whole = Hasher::new(algorithm);
            whole.update(&message);
            let mut bytewise = Hasher::new(algorithm);
            for byte in &message {
                bytewise.update(core::slice::from_ref(byte));
            }
            assert_eq!(bytewise.finalize(), whole.finalize(), "{algorithm:?}");
        }
    }

    #[test]
    fn finalize_returns_output_len_bytes() {
        for &algorithm in Algorithm::ALL {
            let digest = Hasher::new(algorithm).finalize();
            assert_eq!(digest.len(), algorithm.output_len(), "{algorithm:?}");
        }
    }

    #[test]
    fn finalize_xof_of_a_fixed_length_hash_is_not_xof() {
        let result = Hasher::new(Algorithm::Sha256).finalize_xof(10);
        assert_eq!(result, Err(Error::NotXof));
        let mut hasher = Hasher::new(Algorithm::Sha256);
        let mut out = [7u8; 32];
        assert_eq!(hasher.finalize_xof_into(&mut out), Err(Error::NotXof));
        assert_eq!(out, [7; 32]);
    }

    #[test]
    fn finalize_xof_refuses_lengths_over_two_to_the_31_without_allocating() {
        for len in [usize::MAX, 1 << 63, (1 << 31) + 1, 1 << 31] {
            for algorithm in [Algorithm::Shake128, Algorithm::Shake256] {
                let result = Hasher::new(algorithm).finalize_xof(len);
                assert_eq!(result, Err(Error::OutputTooLong), "{algorithm:?}, {len}");
            }
        }
    }

    #[test]
    fn finalize_xof_of_zero_bytes_is_empty() {
        for algorithm in [Algorithm::Shake128, Algorithm::Shake256] {
            assert_eq!(Hasher::new(algorithm).finalize_xof(0), Ok(alloc::vec![]));
        }
    }

    #[test]
    fn finalize_into_refuses_shake_and_leaves_the_state() {
        for algorithm in [Algorithm::Shake128, Algorithm::Shake256] {
            let mut hasher = Hasher::new(algorithm);
            hasher.update(b"abc");
            let mut out = alloc::vec![7u8; algorithm.output_len()];
            assert_eq!(hasher.finalize_into(&mut out), Err(Error::NotFixedLength));
            assert!(out.iter().all(|&b| b == 7));
            let mut expected = Hasher::new(algorithm);
            expected.update(b"abc");
            assert_eq!(hasher.finalize(), expected.finalize(), "{algorithm:?}");
        }
    }

    #[test]
    fn finalize_into_refuses_a_buffer_of_the_wrong_length_and_leaves_the_state() {
        for &algorithm in Algorithm::ALL.iter().filter(|a| !a.is_xof()) {
            let len = algorithm.output_len();
            let mut hasher = Hasher::new(algorithm);
            hasher.update(b"abc");
            for wrong in [0, len - 1, len + 1] {
                let mut out = alloc::vec![7u8; wrong];
                assert_eq!(
                    hasher.finalize_into(&mut out),
                    Err(Error::WrongOutputLength),
                    "{algorithm:?}, {wrong} bytes"
                );
                assert!(out.iter().all(|&b| b == 7));
            }
            let mut expected = Hasher::new(algorithm);
            expected.update(b"abc");
            assert_eq!(hasher.finalize(), expected.finalize(), "{algorithm:?}");
        }
    }

    #[test]
    fn finalize_into_resets_the_state_for_a_new_message() {
        for &algorithm in Algorithm::ALL {
            let mut hasher = Hasher::new(algorithm);
            let mut first = alloc::vec![0u8; algorithm.output_len()];
            let mut second = first.clone();
            hasher.update(b"an earlier message");
            let finish = |hasher: &mut Hasher, out: &mut [u8]| {
                if algorithm.is_xof() {
                    hasher.finalize_xof_into(out)
                } else {
                    hasher.finalize_into(out)
                }
            };
            assert_eq!(finish(&mut hasher, &mut first), Ok(()));
            hasher.update(b"abc");
            assert_eq!(finish(&mut hasher, &mut second), Ok(()));
            let mut expected = Hasher::new(algorithm);
            expected.update(b"abc");
            assert_eq!(second, expected.finalize(), "{algorithm:?}");
        }
    }

    #[test]
    fn finalize_xof_extends_the_default_output() {
        let default = Hasher::new(Algorithm::Shake256).finalize();
        let long = Hasher::new(Algorithm::Shake256).finalize_xof(200);
        assert_eq!(long.map(|out| out[..64].to_vec()), Ok(default));
    }

    #[test]
    fn hasher_reports_its_algorithm() {
        for &algorithm in Algorithm::ALL {
            assert_eq!(Hasher::new(algorithm).algorithm(), algorithm);
        }
    }

    #[test]
    fn from_name_accepts_every_spelling_in_any_case() {
        for &algorithm in Algorithm::ALL {
            let spec = algorithm.spec();
            for name in core::iter::once(&spec.name).chain(spec.aliases) {
                let lower = name.to_ascii_lowercase();
                let upper = name.to_ascii_uppercase();
                assert_eq!(Algorithm::from_name(name), Some(algorithm), "{name}");
                assert_eq!(Algorithm::from_name(&lower), Some(algorithm), "{lower}");
                assert_eq!(Algorithm::from_name(&upper), Some(algorithm), "{upper}");
            }
        }
    }

    #[test]
    fn from_name_rejects_names_openssl_4_rejects() {
        for name in [
            "RSA-SHA256",
            "sha256WithRSAEncryption",
            "SHA512/224",
            "sha2_256",
            "",
        ] {
            assert_eq!(Algorithm::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn name_is_what_openssl_dgst_prints() {
        let names: alloc::vec::Vec<_> = Algorithm::ALL.iter().map(|a| a.name()).collect();
        assert_eq!(
            names,
            [
                "SHA1",
                "SHA2-224",
                "SHA2-256",
                "SHA2-384",
                "SHA2-512",
                "SHA2-512/224",
                "SHA2-512/256",
                "SHA3-224",
                "SHA3-256",
                "SHA3-384",
                "SHA3-512",
                "SHAKE-128",
                "SHAKE-256"
            ]
        );
    }

    #[test]
    fn not_xof_error_explains_itself() {
        assert_eq!(
            alloc::string::ToString::to_string(&Error::NotXof),
            "the algorithm is not an extendable-output function"
        );
    }
}
