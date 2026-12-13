//! KMAC128 and KMAC256 (NIST SP 800-185 section 4), and KMACXOF128 and
//! KMACXOF256, over cSHAKE (section 3).
//!
//! `KMAC(K, X, L, S)` is cSHAKE with the function name "KMAC" and the
//! customization string `S`, over `bytepad(encode_string(K), rate) || X ||
//! right_encode(L)`; the XOF form ends with `right_encode(0)` instead. Both
//! prefix blocks fill whole blocks of the rate, so the sponge after them is
//! the keyed midstate: the MAC keeps it on the heap and starts every message
//! from a copy of it, as [`Hmac`](crate::Hmac) keeps its two padded-key
//! states. Every operation runs under a stack wipe, which clears the lanes
//! Keccak-f spills.
//!
//! OpenSSL's KMAC-128 and KMAC-256 take a key of 4 to 512 bytes and a
//! customization string of at most 512 bytes; so does this module.

use alloc::boxed::Box;

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::Error;
use crate::cshake::{CSHAKE_SUFFIX, absorb_bytepad};
use crate::keccak::Sponge;
use crate::stack::wiping_stack;

/// The stack a KMAC operation may use below its caller, in 64-bit words: at
/// least one and a half times the 680 bytes an operation writes below its wipe
/// in the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). After KMAC128 and KMAC256,
/// tags, XOF output, and verification included, the residue test
/// (`docs/research/residue.md`) finds no copy of the key or the keyed state;
/// with this wipe emptied it finds the keyed state on the dead stack.
const STACK_WORDS: usize = 160;

/// The shortest key OpenSSL's KMAC takes, in bytes.
pub const MIN_KEY_LEN: usize = 4;
/// The longest key OpenSSL's KMAC takes, in bytes.
pub const MAX_KEY_LEN: usize = 512;
/// The longest customization string OpenSSL's KMAC takes, in bytes.
pub const MAX_CUSTOM_LEN: usize = 512;

/// right_encode(x) of SP 800-185 section 2.3.1: `x` big-endian in as few
/// bytes as hold it, at least one, then the byte count in one byte.
fn right_encode(x: u128, buf: &mut [u8; 17]) -> &[u8] {
    let len = (16 - x.leading_zeros() as usize / 8).max(1);
    buf[..len].copy_from_slice(&x.to_be_bytes()[16 - len..]);
    buf[len] = len as u8;
    &buf[..=len]
}

/// The two sponges of a KMAC: `start` has absorbed the name, the
/// customization string, and the key, and every message runs in `running`
/// from a copy of it.
struct States<const RATE: usize> {
    start: Sponge<RATE>,
    running: Sponge<RATE>,
}

/// KMAC over the sponge of rate `RATE`.
pub(crate) struct Kmac<const RATE: usize> {
    states: Box<States<RATE>>,
}

impl<const RATE: usize> Kmac<RATE> {
    pub(crate) fn new(key: &[u8], custom: &[u8]) -> Result<Self, Error> {
        if !(MIN_KEY_LEN..=MAX_KEY_LEN).contains(&key.len()) {
            return Err(Error::InvalidKeyLength);
        }
        if custom.len() > MAX_CUSTOM_LEN {
            return Err(Error::InvalidParameter);
        }
        let mut mac = Self {
            states: Box::new(States {
                start: Sponge::new(),
                running: Sponge::new(),
            }),
        };
        wiping_stack::<STACK_WORDS, _>(|| {
            let states = &mut *mac.states;
            absorb_bytepad(&mut states.start, b"KMAC", Some(custom));
            absorb_bytepad(&mut states.start, key, None);
            states.running.clone_from(&states.start);
        });
        Ok(mac)
    }

    fn update(&mut self, data: &[u8]) {
        wiping_stack::<STACK_WORDS, _>(|| self.absorb(data));
    }

    /// [`update`](Self::update) without the stack wipe, for callers in this
    /// crate that run under their own.
    pub(crate) fn absorb(&mut self, data: &[u8]) {
        self.states.running.absorb(data);
    }

    /// [`finalize_into`](Self::finalize_into) without the stack wipe.
    pub(crate) fn finish_into(&mut self, out: &mut [u8]) {
        self.end_input(8 * out.len() as u128);
        self.states.running.squeeze(out);
        self.restart();
    }

    /// Appends `right_encode(length_bits)` and pads, so the running sponge
    /// squeezes the output.
    fn end_input(&mut self, length_bits: u128) {
        let mut buf = [0u8; 17];
        self.states
            .running
            .absorb(right_encode(length_bits, &mut buf));
        self.states.running.pad(CSHAKE_SUFFIX);
    }

    /// Starts a new message under the same key.
    fn restart(&mut self) {
        let states = &mut *self.states;
        states.running.clone_from(&states.start);
    }

    fn finalize_into(&mut self, out: &mut [u8]) {
        wiping_stack::<STACK_WORDS, _>(|| self.finish_into(out));
    }

    fn finalize_xof_into(&mut self, out: &mut [u8]) {
        wiping_stack::<STACK_WORDS, _>(|| {
            self.end_input(0);
            self.states.running.squeeze(out);
            self.restart();
        });
    }

    /// Squeezes the tag a chunk at a time into a buffer that wipes itself,
    /// and compares each chunk in constant time.
    fn verify(&mut self, tag: &[u8]) -> bool {
        wiping_stack::<STACK_WORDS, _>(|| {
            self.end_input(8 * tag.len() as u128);
            let mut chunk = Zeroizing::new([0u8; 64]);
            let mut equal = Choice::from(1);
            for expected in tag.chunks(chunk.len()) {
                let computed = &mut chunk[..expected.len()];
                self.states.running.squeeze(computed);
                equal &= computed.ct_eq(expected);
            }
            self.restart();
            equal.into()
        })
    }
}

impl<const RATE: usize> Clone for Kmac<RATE> {
    fn clone(&self) -> Self {
        let mut copy = Self {
            states: Box::new(States {
                start: Sponge::new(),
                running: Sponge::new(),
            }),
        };
        copy.clone_from(self);
        copy
    }

    fn clone_from(&mut self, source: &Self) {
        self.states.start.clone_from(&source.states.start);
        self.states.running.clone_from(&source.states.running);
    }
}

/// Defines a public KMAC type over the sponge of rate `$rate`.
macro_rules! kmac {
    ($(#[$doc:meta])* $name:ident, $rate:literal, $bits:literal) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(Kmac<$rate>);

        impl $name {
            /// The tag length OpenSSL gives when its `size` parameter is not
            /// set, in bytes.
            pub const DEFAULT_OUTPUT_LEN: usize = $bits / 4;

            #[doc = concat!("KMAC", $bits, " under `key` with the customization string `custom`.")]
            /// The key is absorbed where the MAC keeps its state, on the
            /// heap.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidKeyLength`] unless `key` is 4 to 512 bytes,
            /// and [`Error::InvalidParameter`] if `custom` is longer than
            /// 512 bytes.
            pub fn new(key: &[u8], custom: &[u8]) -> Result<Self, Error> {
                Kmac::new(key, custom).map(Self)
            }

            /// Feeds message bytes.
            pub fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }

            #[doc = concat!("Writes KMAC", $bits, " with an output of `out.len()` bytes into `out`,")]
            /// and starts a new message under the same key. The length is
            /// part of the input, so a shorter tag is not a prefix of a
            /// longer one.
            pub fn finalize_into(&mut self, out: &mut [u8]) {
                self.0.finalize_into(out);
            }

            #[doc = concat!("Writes `out.len()` bytes of KMACXOF", $bits, " into `out`, OpenSSL's `xof`")]
            /// mode, and starts a new message under the same key. A
            /// shorter output is a prefix of a longer one.
            pub fn finalize_xof_into(&mut self, out: &mut [u8]) {
                self.0.finalize_xof_into(out);
            }

            /// Whether `tag` equals the tag of its own length, compared in
            /// constant time, and starts a new message under the same key.
            pub fn verify(&mut self, tag: &[u8]) -> bool {
                self.0.verify(tag)
            }
        }
    };
}

kmac!(
    /// KMAC128, which OpenSSL names KMAC-128 and KMAC128: cSHAKE128 with a
    /// rate of 168 bytes.
    Kmac128,
    168,
    128
);
kmac!(
    /// KMAC256, which OpenSSL names KMAC-256 and KMAC256: cSHAKE256 with a
    /// rate of 136 bytes.
    Kmac256,
    136,
    256
);

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{Kmac128, Kmac256, right_encode};
    use crate::cshake::left_encode;
    use crate::{Error, KeccakKmac128, KeccakKmac256, Xof, XofReader};

    fn hex(text: &str) -> Vec<u8> {
        let text: alloc::string::String = text.split_whitespace().collect();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn left_and_right_encode_follow_sp_800_185() {
        let mut buf = [0u8; 17];
        assert_eq!(left_encode(0, &mut buf), [1, 0]);
        assert_eq!(left_encode(168, &mut buf), [1, 168]);
        assert_eq!(left_encode(256, &mut buf), [2, 1, 0]);
        assert_eq!(left_encode(4096, &mut buf), [2, 16, 0]);
        assert_eq!(right_encode(0, &mut buf), [0, 1]);
        assert_eq!(right_encode(256, &mut buf), [1, 0, 2]);
        assert_eq!(left_encode(u128::MAX, &mut buf)[..2], [16, 255]);
    }

    /// The KMAC samples NIST published with SP 800-185 (KMAC_samples.pdf),
    /// the key 0x40 to 0x5f and the data 0x00 to 0x03 or 0x00 to 0xc7.
    #[test]
    fn nist_kmac_samples() {
        let key: Vec<u8> = (0x40..=0x5f).collect();
        let short: Vec<u8> = (0x00..=0x03).collect();
        let long: Vec<u8> = (0x00..=0xc7).collect();
        let tagged = b"My Tagged Application";
        let mut out = [0u8; 32];
        let mut mac = Kmac128::new(&key, b"").expect("valid");
        mac.update(&short);
        mac.finalize_into(&mut out);
        assert_eq!(
            out[..],
            hex("E5780B0D3EA6F7D3A429C5706AA43A00FADBD7D49628839E3187243F456EE14E")
        );
        let mut mac = Kmac128::new(&key, tagged).expect("valid");
        mac.update(&short);
        mac.finalize_into(&mut out);
        assert_eq!(
            out[..],
            hex("3B1FBA963CD8B0B59E8C1A6D71888B7143651AF8BA0A7070C0979E2811324AA5")
        );
        mac.update(&long);
        mac.finalize_into(&mut out);
        assert_eq!(
            out[..],
            hex("1F5B4E6CCA02209E0DCB5CA635B89A15E271ECC760071DFD805FAA38F9729230")
        );
        let mut out = [0u8; 64];
        let mut mac = Kmac256::new(&key, tagged).expect("valid");
        mac.update(&short);
        mac.finalize_into(&mut out);
        assert_eq!(
            out[..],
            hex(
                "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7
                 F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"
            )
        );
        let mut mac = Kmac256::new(&key, b"").expect("valid");
        mac.update(&long);
        mac.finalize_into(&mut out);
        assert_eq!(
            out[..],
            hex(
                "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691
                 589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69"
            )
        );
    }

    /// KMAC128 as SP 800-185 writes it: the whole input of cSHAKE128,
    /// bytepad blocks included, built as one string, padded, and absorbed
    /// a block at a time.
    fn reference_kmac128(key: &[u8], custom: &[u8], message: &[u8], len: usize) -> Vec<u8> {
        fn left(x: usize) -> Vec<u8> {
            let bytes = (x as u64).to_be_bytes();
            let skip = bytes.iter().take_while(|&&b| b == 0).count().min(7);
            let mut out = alloc::vec![(8 - skip) as u8];
            out.extend_from_slice(&bytes[skip..]);
            out
        }
        fn bytepad(mut x: Vec<u8>) -> Vec<u8> {
            let mut out = left(168);
            out.append(&mut x);
            while !out.len().is_multiple_of(168) {
                out.push(0);
            }
            out
        }
        let mut names = left(32);
        names.extend_from_slice(b"KMAC");
        names.extend(left(8 * custom.len()));
        names.extend_from_slice(custom);
        let mut keyed = left(8 * key.len());
        keyed.extend_from_slice(key);
        let mut input = bytepad(names);
        input.extend(bytepad(keyed));
        input.extend_from_slice(message);
        let encoded = (8 * len as u64).to_be_bytes();
        let skip = encoded.iter().take_while(|&&b| b == 0).count().min(7);
        input.extend_from_slice(&encoded[skip..]);
        input.push((8 - skip) as u8);
        input.push(0x04);
        while !input.len().is_multiple_of(168) {
            input.push(0);
        }
        *input.last_mut().expect("a block") |= 0x80;
        let mut state = [0u64; 25];
        for block in input.chunks(168) {
            for (i, &byte) in block.iter().enumerate() {
                state[i / 8] ^= u64::from(byte) << (8 * (i % 8));
            }
            crate::keccak_f1600(&mut state);
        }
        (0..len)
            .map(|i| state[i / 8].to_le_bytes()[i % 8])
            .collect()
    }

    /// The input KMAC hands its sponge (SP 800-185 section 4.3), padding
    /// aside: `bytepad(encode_string("KMAC") || encode_string(S), rate) ||
    /// bytepad(encode_string(K), rate) || X || right_encode(L)`.
    fn kmac_input(key: &[u8], custom: &[u8], message: &[u8], len: usize, rate: usize) -> Vec<u8> {
        let mut buf = [0u8; 17];
        let mut input = Vec::new();
        for strings in [&[&b"KMAC"[..], custom][..], &[key]] {
            let start = input.len();
            input.extend_from_slice(left_encode(rate as u128, &mut buf));
            for string in strings {
                input.extend_from_slice(left_encode(8 * string.len() as u128, &mut buf));
                input.extend_from_slice(string);
            }
            while !(input.len() - start).is_multiple_of(rate) {
                input.push(0);
            }
        }
        input.extend_from_slice(message);
        input.extend_from_slice(right_encode(8 * len as u128, &mut buf));
        input
    }

    /// CSHAKE-KECCAK over KMAC's input gives the NIST samples' tags, as
    /// OpenSSL's KMAC runs over it (the EVP_MD-CSHAKE-KECCAK manual page).
    #[test]
    fn keccak_kmac_over_the_kmac_input_gives_the_nist_samples() {
        let key: Vec<u8> = (0x40..=0x5f).collect();
        let short: Vec<u8> = (0x00..=0x03).collect();
        let mut sponge = KeccakKmac128::default();
        sponge.update(&kmac_input(&key, b"", &short, 32, 168));
        let mut out = [0u8; 32];
        sponge.reader().read(&mut out);
        assert_eq!(
            out[..],
            hex("E5780B0D3EA6F7D3A429C5706AA43A00FADBD7D49628839E3187243F456EE14E")
        );
        let mut sponge = KeccakKmac256::default();
        sponge.update(&kmac_input(&key, b"My Tagged Application", &short, 64, 136));
        let mut out = [0u8; 64];
        sponge.reader().read(&mut out);
        assert_eq!(
            out[..],
            hex(
                "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7
                 F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"
            )
        );
    }

    /// A 163-byte key, or a 157-byte customization string, fills its
    /// bytepad block exactly, which then takes no zero padding.
    #[test]
    fn bytepad_blocks_that_fill_the_rate_exactly() {
        for key_len in [4, 162, 163, 164, 331, 332] {
            for custom_len in [0, 156, 157, 158] {
                let key: Vec<u8> = (0..key_len).map(|i| i as u8).collect();
                let custom = alloc::vec![0x41u8; custom_len];
                let mut mac = Kmac128::new(&key, &custom).expect("valid");
                mac.update(b"message");
                let mut out = [0u8; 40];
                mac.finalize_into(&mut out);
                assert_eq!(
                    out[..],
                    reference_kmac128(&key, &custom, b"message", 40),
                    "{key_len}-byte key, {custom_len}-byte customization"
                );
            }
        }
    }

    #[test]
    fn the_xof_form_ends_with_a_zero_length_and_extends() {
        let mut mac = Kmac128::new(b"key!", b"").expect("valid");
        let mut short = [0u8; 16];
        let mut long = [0u8; 200];
        mac.finalize_xof_into(&mut short);
        mac.finalize_xof_into(&mut long);
        assert_eq!(short[..], long[..16]);
        let mut fixed = [0u8; 16];
        mac.finalize_into(&mut fixed);
        assert_ne!(fixed, short);
    }

    #[test]
    fn keys_and_customizations_outside_openssls_limits_are_refused() {
        assert!(matches!(
            Kmac128::new(&[0; 3], b""),
            Err(Error::InvalidKeyLength)
        ));
        assert!(matches!(
            Kmac256::new(&[0; 513], b""),
            Err(Error::InvalidKeyLength)
        ));
        assert!(matches!(
            Kmac128::new(&[0; 4], &[0; 513]),
            Err(Error::InvalidParameter)
        ));
        assert!(Kmac128::new(&[0; 4], &[0; 512]).is_ok());
        assert!(Kmac256::new(&[0; 512], b"").is_ok());
    }

    #[test]
    fn verify_restarts_and_compares_every_byte() {
        let mut mac = Kmac256::new(b"a key", b"S").expect("valid");
        mac.update(b"message");
        let mut tag = [0u8; 40];
        mac.finalize_into(&mut tag);
        for position in 0..tag.len() {
            let mut wrong = tag;
            wrong[position] ^= 1;
            mac.update(b"message");
            assert!(!mac.verify(&wrong), "byte {position}");
        }
        mac.update(b"message");
        assert!(mac.verify(&tag));
        let mut copy = mac.clone();
        copy.update(b"message");
        assert!(copy.verify(&tag));
    }
}
