//! SipHash (Aumasson and Bernstein, "SipHash: a fast short-input PRF",
//! 2012), with OpenSSL's 128-bit output and settable round counts.
//!
//! SipHash-c-d keys four 64-bit words from a 16-byte key, absorbs each
//! 8-byte little-endian word `m` with `v3 ^= m`, c SipRounds, `v0 ^= m`,
//! ends with a word holding the remaining bytes and the length modulo 256
//! in its top byte, and finishes with `v2 ^= 0xff` and d SipRounds. The
//! 128-bit output, OpenSSL's default, sets `v1 ^= 0xee` when keyed, uses
//! `v2 ^= 0xee`, and appends a second word after `v1 ^= 0xdd` and d more
//! rounds, as the designers' reference code does.
//!
//! The keyed words and the running state live on the heap and wipe
//! themselves, and every operation runs under a stack wipe.

use alloc::boxed::Box;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::stack::wiping_stack;

/// The stack a SipHash operation may use below its caller, in 64-bit words: at
/// least one and a half times the 200 bytes an operation writes below its wipe
/// in the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). The residue test
/// (`docs/research/residue.md`) finds no copy of the key or of the state after
/// any message word; with this wipe emptied it finds none either, so it does
/// not show the wipe at work.
const STACK_WORDS: usize = 64;

/// The key-independent constants: "somepseudorandomlygeneratedbytes".
const INIT: [u64; 4] = [
    0x736f6d6570736575,
    0x646f72616e646f6d,
    0x6c7967656e657261,
    0x7465646279746573,
];

/// The secrets of a [`SipHash`], on the heap: the keyed words every message
/// starts from, the running words, and the bytes of an unfinished word.
struct States {
    start: Zeroizing<[u64; 4]>,
    v: Zeroizing<[u64; 4]>,
    pending: Zeroizing<[u8; 8]>,
}

/// SipHash with OpenSSL's parameters: OpenSSL's SIPHASH MAC.
///
/// [`new`](SipHash::new) keys it where it lives, on the heap;
/// [`finalize_into`](SipHash::finalize_into) leaves it keyed for the next
/// message.
pub struct SipHash {
    states: Box<States>,
    /// How many bytes of `pending` hold input, and the message length
    /// modulo 2^64: public, so they live beside the secrets, not with them.
    pending_len: usize,
    len: u64,
    output_len: usize,
    c_rounds: u32,
    d_rounds: u32,
}

impl SipHash {
    /// The key length, in bytes.
    pub const KEY_LEN: usize = 16;
    /// The output length OpenSSL gives by default, in bytes.
    pub const DEFAULT_OUTPUT_LEN: usize = 16;
    /// The SipRounds per message word OpenSSL runs by default.
    pub const DEFAULT_C_ROUNDS: u32 = 2;
    /// The finalization SipRounds OpenSSL runs by default.
    pub const DEFAULT_D_ROUNDS: u32 = 4;

    /// SipHash-`c_rounds`-`d_rounds` under `key` with an `output_len`-byte
    /// output, 8 or 16. As OpenSSL's `size`, `c-rounds`, and `d-rounds`
    /// parameters do, 0 picks the default: 16 bytes and SipHash-2-4.
    ///
    /// A round count is a work factor the caller sets: each message word
    /// costs `c_rounds` SipRounds. OpenSSL takes up to 2^32 − 1.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKeyLength`] unless `key` is 16 bytes, and
    /// [`Error::InvalidOutputLength`] unless `output_len` is 0, 8, or 16.
    pub fn new(key: &[u8], output_len: usize, c_rounds: u32, d_rounds: u32) -> Result<Self, Error> {
        let key: &[u8; 16] = key.try_into().map_err(|_| Error::InvalidKeyLength)?;
        let output_len = match output_len {
            0 => Self::DEFAULT_OUTPUT_LEN,
            8 | 16 => output_len,
            _ => return Err(Error::InvalidOutputLength),
        };
        let nonzero_or = |rounds: u32, default: u32| if rounds == 0 { default } else { rounds };
        let mut mac = Self {
            states: Box::new(States {
                start: Zeroizing::new([0; 4]),
                v: Zeroizing::new([0; 4]),
                pending: Zeroizing::new([0; 8]),
            }),
            pending_len: 0,
            len: 0,
            output_len,
            c_rounds: nonzero_or(c_rounds, Self::DEFAULT_C_ROUNDS),
            d_rounds: nonzero_or(d_rounds, Self::DEFAULT_D_ROUNDS),
        };
        wiping_stack::<STACK_WORDS, _>(|| mac.set_key(key));
        Ok(mac)
    }

    fn set_key(&mut self, key: &[u8; 16]) {
        let states = &mut *self.states;
        let (k0, k1) = key.split_at(8);
        for (i, word) in states.start.iter_mut().enumerate() {
            let half = if i % 2 == 0 { k0 } else { k1 };
            let mut bytes = Zeroizing::new([0u8; 8]);
            bytes.copy_from_slice(half);
            *word = INIT[i] ^ u64::from_le_bytes(*bytes);
        }
        if self.output_len == 16 {
            states.start[1] ^= 0xee;
        }
        self.restart();
    }

    /// Starts a new message from the keyed words.
    fn restart(&mut self) {
        let states = &mut *self.states;
        *states.v = *states.start;
        states.pending.zeroize();
        self.pending_len = 0;
        self.len = 0;
    }

    /// The output length in bytes.
    pub fn output_len(&self) -> usize {
        self.output_len
    }

    /// Feeds message bytes.
    pub fn update(&mut self, data: &[u8]) {
        wiping_stack::<STACK_WORDS, _>(|| self.absorb(data));
    }

    /// The body of [`update`](Self::update), kept out of line so the
    /// constant-time scan (scripts/ct-scans/siphash.scan) sees `self` as
    /// a parameter.
    #[inline(never)]
    fn absorb(&mut self, mut data: &[u8]) {
        let c_rounds = self.c_rounds;
        let states = &mut *self.states;
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.pending_len > 0 {
            let take = (8 - self.pending_len).min(data.len());
            states.pending[self.pending_len..self.pending_len + take]
                .copy_from_slice(&data[..take]);
            self.pending_len += take;
            data = &data[take..];
            if self.pending_len < 8 {
                return;
            }
            compress(&mut states.v, u64::from_le_bytes(*states.pending), c_rounds);
            states.pending.zeroize();
            self.pending_len = 0;
        }
        let (words, rest) = data.as_chunks::<8>();
        for word in words {
            compress(&mut states.v, u64::from_le_bytes(*word), c_rounds);
        }
        states.pending[..rest.len()].copy_from_slice(rest);
        self.pending_len = rest.len();
    }

    /// Writes the output into `out`, which must be
    /// [`output_len`](Self::output_len) bytes long, and starts a new message
    /// under the same key.
    ///
    /// # Errors
    ///
    /// [`Error::WrongOutputLength`] if `out` is not the output length; the
    /// MAC and `out` are then unchanged.
    pub fn finalize_into(&mut self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != self.output_len {
            return Err(Error::WrongOutputLength);
        }
        wiping_stack::<STACK_WORDS, _>(|| self.finish(out));
        Ok(())
    }

    /// Whether `tag` equals the output, compared in constant time, and
    /// starts a new message under the same key. A tag of another length
    /// never verifies.
    pub fn verify(&mut self, tag: &[u8]) -> bool {
        wiping_stack::<STACK_WORDS, _>(|| {
            let mut computed = Zeroizing::new([0u8; 16]);
            let computed = &mut computed[..self.output_len];
            self.finish(computed);
            computed.ct_eq(tag).into()
        })
    }

    /// The body of [`finalize_into`](Self::finalize_into) and
    /// [`verify`](Self::verify), out of line for the constant-time scan.
    #[inline(never)]
    fn finish(&mut self, out: &mut [u8]) {
        let (c_rounds, d_rounds) = (self.c_rounds, self.d_rounds);
        let states = &mut *self.states;
        let mut last = Zeroizing::new([0u8; 8]);
        last[..self.pending_len].copy_from_slice(&states.pending[..self.pending_len]);
        last[7] = self.len as u8;
        compress(&mut states.v, u64::from_le_bytes(*last), c_rounds);
        let wide = out.len() == 16;
        states.v[2] ^= if wide { 0xee } else { 0xff };
        rounds(&mut states.v, d_rounds);
        let [v0, v1, v2, v3] = *states.v;
        out[..8].copy_from_slice(&(v0 ^ v1 ^ v2 ^ v3).to_le_bytes());
        if wide {
            states.v[1] ^= 0xdd;
            rounds(&mut states.v, d_rounds);
            let [v0, v1, v2, v3] = *states.v;
            out[8..].copy_from_slice(&(v0 ^ v1 ^ v2 ^ v3).to_le_bytes());
        }
        self.restart();
    }
}

/// Absorbs one message word: `v3 ^= m`, `c_rounds` SipRounds, `v0 ^= m`.
fn compress(v: &mut [u64; 4], m: u64, c_rounds: u32) {
    v[3] ^= m;
    rounds(v, c_rounds);
    v[0] ^= m;
}

/// `count` SipRounds (section 2 of the paper).
fn rounds(v: &mut [u64; 4], count: u32) {
    for _ in 0..count {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::SipHash;
    use crate::Error;

    fn tag(key: &[u8], message: &[u8], output_len: usize, c: u32, d: u32) -> Vec<u8> {
        let mut mac = SipHash::new(key, output_len, c, d).expect("valid");
        mac.update(message);
        let mut out = alloc::vec![0u8; mac.output_len()];
        mac.finalize_into(&mut out).expect("right length");
        out
    }

    /// The paper's appendix A: SipHash-2-4 of the 15 bytes 00 to 0e under
    /// the key 00 to 0f is 0xa129ca6149be45e5.
    #[test]
    fn the_papers_example() {
        let key: Vec<u8> = (0..16).collect();
        let message: Vec<u8> = (0..15).collect();
        assert_eq!(
            tag(&key, &message, 8, 2, 4),
            0xa129_ca61_49be_45e5_u64.to_le_bytes()
        );
    }

    #[test]
    fn split_updates_match_one_update() {
        let key: Vec<u8> = (0..16).collect();
        let message: Vec<u8> = (0..40u32).map(|i| (i * 7) as u8).collect();
        for output_len in [8, 16] {
            let whole = tag(&key, &message, output_len, 2, 4);
            for split in 0..=message.len() {
                let mut mac = SipHash::new(&key, output_len, 2, 4).expect("valid");
                mac.update(&message[..split]);
                mac.update(&message[split..]);
                let mut out = alloc::vec![0u8; output_len];
                mac.finalize_into(&mut out).expect("right length");
                assert_eq!(out, whole, "{output_len} bytes, split at {split}");
            }
        }
    }

    #[test]
    fn zero_picks_openssls_defaults() {
        let key = [9u8; 16];
        assert_eq!(tag(&key, b"m", 0, 0, 0), tag(&key, b"m", 16, 2, 4));
        assert_ne!(tag(&key, b"m", 16, 1, 3), tag(&key, b"m", 16, 2, 4));
        assert_ne!(tag(&key, b"m", 16, 2, 3), tag(&key, b"m", 16, 2, 4));
    }

    #[test]
    fn keys_and_lengths_openssl_refuses_are_refused() {
        assert!(matches!(
            SipHash::new(&[0; 15], 16, 2, 4),
            Err(Error::InvalidKeyLength)
        ));
        assert!(matches!(
            SipHash::new(&[0; 17], 16, 2, 4),
            Err(Error::InvalidKeyLength)
        ));
        for len in [1, 4, 7, 9, 12, 15, 17, 32] {
            assert!(
                matches!(
                    SipHash::new(&[0; 16], len, 2, 4),
                    Err(Error::InvalidOutputLength)
                ),
                "{len}"
            );
        }
    }

    #[test]
    fn verify_restarts_and_compares_every_byte() {
        let mut mac = SipHash::new(&[3; 16], 16, 2, 4).expect("valid");
        mac.update(b"message");
        let mut tag = [0u8; 16];
        mac.finalize_into(&mut tag).expect("16 bytes");
        for position in 0..16 {
            let mut wrong = tag;
            wrong[position] ^= 0x80;
            mac.update(b"message");
            assert!(!mac.verify(&wrong), "byte {position}");
        }
        mac.update(b"message");
        assert!(mac.verify(&tag));
        mac.update(b"message");
        assert!(!mac.verify(&tag[..8]));
    }
}
