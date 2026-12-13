//! AES-CBC with HMAC (RFC 5246 §6.2.3.2), MAC then encrypt or encrypt then
//! MAC (RFC 7366), and the constant-time check of a MAC-then-encrypt
//! record that Lucky Thirteen calls for (AlFardan and Paterson, 2013, §7).
//!
//! A MAC-then-encrypt record decrypts to the content, its MAC, and padding
//! whose length its last byte gives, so where the content ends is secret
//! until the MAC verifies. [`check_mac_then_encrypt`] does the same work
//! whatever that byte says: it reads every byte that could be padding, runs
//! the HMAC's inner hash to every place the content could end and keeps the
//! one that matches with a constant-time select, and gathers the received
//! MAC from every place it could start. Its time depends only on the
//! record's length.

use alloc::boxed::Box;

use oxi_ssl_hash::{Digest, Sha1, Sha256, Sha384};
use oxi_ssl_symm::{Aes, BLOCK_SIZE};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};
use zeroize::{Zeroize, Zeroizing};

use crate::tls12::suite::MacHash;

/// The longest MAC: HMAC-SHA-384's.
pub(crate) const MAX_MAC_LEN: usize = 48;

/// The longest hash block: SHA-384's.
const MAX_BLOCK_LEN: usize = 128;

/// The states of HMAC under one key, in one heap allocation: the inner and
/// outer hashes with the padded key absorbed (FIPS 198-1 §4), and two
/// working states, so a record's MAC moves no keyed state by value.
pub(crate) struct MacStates<D> {
    inner: D,
    outer: D,
    running: D,
    scratch: D,
}

impl<D: Digest> MacStates<D> {
    fn new(key: &[u8]) -> Box<Self> {
        let mut states = Box::new(Self {
            inner: D::default(),
            outer: D::default(),
            running: D::default(),
            scratch: D::default(),
        });
        // Every MAC key here is no longer than its hash's block.
        let mut padded = Zeroizing::new([0u8; MAX_BLOCK_LEN]);
        let block = &mut padded[..D::BLOCK_LEN];
        block[..key.len()].copy_from_slice(key);
        block.iter_mut().for_each(|byte| *byte ^= 0x36);
        states.inner.update(block);
        block.iter_mut().for_each(|byte| *byte ^= 0x36 ^ 0x5c);
        states.outer.update(block);
        states
    }

    /// HMAC over the concatenation of `parts`, into `out`.
    fn mac(&mut self, parts: &[&[u8]], out: &mut [u8]) {
        let mut digest = Zeroizing::new(D::ZEROED_OUTPUT);
        self.running.clone_from(&self.inner);
        for part in parts {
            self.running.update(part);
        }
        self.running.finalize_into(&mut digest);
        self.running.clone_from(&self.outer);
        self.running.update((*digest).as_ref());
        self.running.finalize_into(&mut digest);
        out.copy_from_slice((*digest).as_ref());
    }
}

/// The stack a MAC operation may use, in 64-bit words: the hashes' compression
/// functions leave their working state, a copy of the keyed state among it, in
/// frames below the caller. Four KiB is well past the 912 bytes the depth test
/// measures a record of each CBC suite writing below it
/// (`docs/research/residue.md`, "Stack depth").
const STACK_WORDS: usize = 512;

/// Runs `f`, which computes with a MAC key, in a frame below the caller's,
/// then overwrites [`STACK_WORDS`] words of the stack below the caller
/// with zeros, so no copy of a keyed hash state stays in the dead frames.
fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    let out = run_below(f);
    wipe_stack();
    out
}

#[inline(never)]
fn run_below<T>(f: impl FnOnce() -> T) -> T {
    f()
}

#[inline(never)]
fn wipe_stack() {
    let mut stack = [0u64; STACK_WORDS];
    stack.zeroize();
}

/// An HMAC key of one of the three hashes.
pub(crate) enum MacKey {
    Sha1(Box<MacStates<Sha1>>),
    Sha256(Box<MacStates<Sha256>>),
    Sha384(Box<MacStates<Sha384>>),
}

impl MacKey {
    pub(crate) fn new(hash: MacHash, key: &[u8]) -> Self {
        wiping_stack(|| match hash {
            MacHash::Sha1 => Self::Sha1(MacStates::new(key)),
            MacHash::Sha256 => Self::Sha256(MacStates::new(key)),
            MacHash::Sha384 => Self::Sha384(MacStates::new(key)),
        })
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Sha1(_) => 20,
            Self::Sha256(_) => 32,
            Self::Sha384(_) => 48,
        }
    }

    /// HMAC over the concatenation of `parts`: `out` must be the MAC's
    /// length.
    pub(crate) fn mac(&mut self, parts: &[&[u8]], out: &mut [u8]) {
        wiping_stack(|| self.keyed_mac(parts, out));
    }

    /// [`MacKey::mac`] with this key's hash. It is not inlined, so
    /// `scripts/ct-check.sh` scans it and the instance of
    /// [`MacStates::mac`] it calls as functions of their own, with the
    /// keyed states and every part secret (`scripts/ct-scans/tls-cbc.scan`):
    /// a MAC-then-encrypt record's content and the MAC of every record are.
    #[inline(never)]
    fn keyed_mac(&mut self, parts: &[&[u8]], out: &mut [u8]) {
        match self {
            Self::Sha1(states) => states.mac(parts, out),
            Self::Sha256(states) => states.mac(parts, out),
            Self::Sha384(states) => states.mac(parts, out),
        }
    }

    /// See [`check_mac_then_encrypt`].
    pub(crate) fn check_mac_then_encrypt(
        &mut self,
        header: &mut [u8; 13],
        plain: &[u8],
    ) -> (Choice, usize) {
        wiping_stack(|| self.check_record_mac(header, plain))
    }

    /// The check for this key's hash. It is not inlined, so
    /// `scripts/ct-check.sh` scans it and the instance of the hash it
    /// calls as functions of their own (`scripts/ct-scans/tls-cbc.scan`).
    #[inline(never)]
    fn check_record_mac(&mut self, header: &mut [u8; 13], plain: &[u8]) -> (Choice, usize) {
        match self {
            Self::Sha1(states) => check_mac_then_encrypt(states, header, plain),
            Self::Sha256(states) => check_mac_then_encrypt(states, header, plain),
            Self::Sha384(states) => check_mac_then_encrypt(states, header, plain),
        }
    }
}

/// Checks the decrypted `plain` of a MAC-then-encrypt record: `content ||
/// MAC || padding || padding_length`, each padding byte equal to
/// `padding_length` (RFC 5246 §6.2.3.2). `header` holds the MAC's sequence
/// number, type, and version; this writes the content length into its last
/// two bytes. Returns whether the padding and the MAC are right, and the
/// content's length, which means nothing unless they are.
///
/// `plain` must be at least one byte longer than the MAC; its length is
/// public. Nothing here branches on, indexes by, or stops at a byte of
/// `plain`, the padding length, or the content length: the loops run over
/// every length the content could have, and the selects go through
/// `subtle`. It is not inlined, so `scripts/ct-check.sh` scans it
/// through `MacKey::check_record_mac`
/// (`scripts/ct-scans/tls-cbc.scan`).
#[inline(never)]
pub(crate) fn check_mac_then_encrypt<D: Digest>(
    states: &mut MacStates<D>,
    header: &mut [u8; 13],
    plain: &[u8],
) -> (Choice, usize) {
    let mac_len = D::OUTPUT_LEN;
    let len = plain.len();
    // The longest content, with no padding, and how much padding fits.
    let longest = len - mac_len - 1;
    let most_padding = longest.min(255);
    let shortest = longest - most_padding;

    let padding = u64::from(plain[len - 1]);
    let mut good = !padding.ct_gt(&(most_padding as u64));
    for at in 1..=most_padding {
        let in_padding = !(at as u64).ct_gt(&padding);
        let differs = !u64::from(plain[len - 1 - at]).ct_eq(&padding);
        good &= !(in_padding & differs);
    }
    // A record whose padding is wrong is checked as if it had none.
    let padding = u64::conditional_select(&0, &padding, good);
    let content_len = longest as u64 - padding;
    let length = (content_len as u16).to_be_bytes();
    header[11] = length[0];
    header[12] = length[1];

    // The inner hash of every content length from the shortest to the
    // longest, keeping the one of `content_len`.
    let mut inner = Zeroizing::new(D::ZEROED_OUTPUT);
    let mut candidate = Zeroizing::new(D::ZEROED_OUTPUT);
    states.running.clone_from(&states.inner);
    states.running.update(&header[..]);
    states.running.update(&plain[..shortest]);
    for end in shortest..=longest {
        states.scratch.clone_from(&states.running);
        states.scratch.finalize_into(&mut candidate);
        let hit = (end as u64).ct_eq(&content_len);
        for (kept, byte) in (*inner).as_mut().iter_mut().zip((*candidate).as_ref()) {
            kept.conditional_assign(byte, hit);
        }
        if end < longest {
            states.running.update(&plain[end..end + 1]);
        }
    }
    let mut computed = Zeroizing::new(D::ZEROED_OUTPUT);
    states.scratch.clone_from(&states.outer);
    states.scratch.update((*inner).as_ref());
    states.scratch.finalize_into(&mut computed);

    // The received MAC, from wherever the content ends.
    let mut received = Zeroizing::new([0u8; MAX_MAC_LEN]);
    for end in shortest..=longest {
        let hit = (end as u64).ct_eq(&content_len);
        for (kept, byte) in received.iter_mut().zip(&plain[end..end + mac_len]) {
            kept.conditional_assign(byte, hit);
        }
    }
    good &= (*computed).as_ref().ct_eq(&received[..mac_len]);
    (good, content_len as usize)
}

/// Checks the padding of an encrypt-then-MAC record's plaintext, whose MAC
/// has verified: returns whether it is right and the content's length.
/// The plaintext is secret and its length public; nothing here branches
/// on or indexes by a byte of it. It is not inlined, so
/// `scripts/ct-check.sh` scans it (`scripts/ct-scans/tls-cbc.scan`).
#[inline(never)]
pub(crate) fn check_padding(plain: &[u8]) -> (Choice, usize) {
    let len = plain.len();
    let longest = len - 1;
    let most_padding = longest.min(255);
    let padding = u64::from(plain[len - 1]);
    let mut good = !padding.ct_gt(&(most_padding as u64));
    for at in 1..=most_padding {
        let in_padding = !(at as u64).ct_gt(&padding);
        let differs = !u64::from(plain[len - 1 - at]).ct_eq(&padding);
        good &= !(in_padding & differs);
    }
    let padding = u64::conditional_select(&0, &padding, good);
    (good, (longest as u64 - padding) as usize)
}

/// CBC encryption of `blocks` in place under `iv` (NIST SP 800-38A §6.2).
pub(crate) fn encrypt(cipher: &Aes, iv: &[u8; BLOCK_SIZE], data: &mut [u8]) {
    let mut previous = *iv;
    for block in data.as_chunks_mut::<BLOCK_SIZE>().0 {
        for (byte, chain) in block.iter_mut().zip(previous) {
            *byte ^= chain;
        }
        cipher.encrypt_block(block);
        previous = *block;
    }
}

/// CBC decryption of `data` in place under `iv`. The ciphertext is public,
/// so a copy of it chains the blocks.
pub(crate) fn decrypt(cipher: &Aes, iv: &[u8; BLOCK_SIZE], data: &mut [u8]) {
    let ciphertext = data.to_vec();
    let blocks = data.as_chunks_mut::<BLOCK_SIZE>().0;
    cipher.decrypt_blocks(blocks);
    let chains = core::iter::once(&iv[..]).chain(ciphertext.chunks(BLOCK_SIZE));
    for (block, chain) in blocks.iter_mut().zip(chains) {
        for (byte, previous) in block.iter_mut().zip(chain) {
            *byte ^= previous;
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use oxi_ssl_hash::{Hmac, Sha1, Sha256, Sha384};
    use oxi_ssl_symm::Aes;

    use super::{MacKey, check_padding, decrypt, encrypt};
    use crate::tls12::suite::MacHash;

    /// `content || MAC || padding`, as an honest sender builds it, with
    /// `padding` + 1 bytes of padding.
    fn record_plain(key: &[u8], hash: MacHash, content: &[u8], padding: u8) -> Vec<u8> {
        let mut header = [0u8; 13];
        header[..8].copy_from_slice(&7u64.to_be_bytes());
        header[8..11].copy_from_slice(&[23, 3, 3]);
        header[11..].copy_from_slice(&(content.len() as u16).to_be_bytes());
        let mut mac = MacKey::new(hash, key);
        let mut tag = alloc::vec![0u8; mac.len()];
        mac.mac(&[&header, content], &mut tag);
        let mut plain = content.to_vec();
        plain.extend_from_slice(&tag);
        plain.extend(core::iter::repeat_n(padding, usize::from(padding) + 1));
        plain
    }

    fn check(key: &[u8], hash: MacHash, plain: &[u8]) -> Option<usize> {
        let mut header = [0u8; 13];
        header[..8].copy_from_slice(&7u64.to_be_bytes());
        header[8..11].copy_from_slice(&[23, 3, 3]);
        let (good, len) = MacKey::new(hash, key).check_mac_then_encrypt(&mut header, plain);
        bool::from(good).then_some(len)
    }

    #[test]
    fn the_mac_is_hmac() {
        let key = [0x0b; 32];
        let mut ours = [0u8; 32];
        MacKey::new(MacHash::Sha256, &key).mac(&[b"Hi ", b"There"], &mut ours);
        let mut theirs = Hmac::<Sha256>::default();
        theirs.set_key(&key);
        theirs.update(b"Hi There");
        assert!(theirs.verify(&ours));
        let mut ours = [0u8; 20];
        MacKey::new(MacHash::Sha1, &[1; 20]).mac(&[b"x"], &mut ours);
        let mut theirs = Hmac::<Sha1>::default();
        theirs.set_key(&[1; 20]);
        theirs.update(b"x");
        assert!(theirs.verify(&ours));
        let mut ours = [0u8; 48];
        MacKey::new(MacHash::Sha384, &[2; 48]).mac(&[b"y"], &mut ours);
        let mut theirs = Hmac::<Sha384>::default();
        theirs.set_key(&[2; 48]);
        theirs.update(b"y");
        assert!(theirs.verify(&ours));
    }

    #[test]
    fn every_padding_length_and_content_length_checks() {
        for hash in [MacHash::Sha1, MacHash::Sha256, MacHash::Sha384] {
            let key = [0x42u8; 48];
            let key = &key[..hash.len()];
            for content_len in [0usize, 1, 15, 16, 100, 300] {
                let content: Vec<u8> = (0..content_len).map(|i| i as u8).collect();
                for padding in [0u8, 1, 2, 15, 16, 200, 255] {
                    let plain = record_plain(key, hash, &content, padding);
                    assert_eq!(
                        check(key, hash, &plain),
                        Some(content_len),
                        "{hash:?} {content_len} {padding}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_wrong_padding_byte_a_wrong_mac_or_a_padding_length_too_long_fails() {
        let key = [0x42u8; 32];
        let content = [7u8; 40];
        for padding in [0u8, 3, 31, 255] {
            let plain = record_plain(&key, MacHash::Sha256, &content, padding);
            for at in 0..plain.len() {
                let mut changed = plain.clone();
                changed[at] ^= 1;
                assert_eq!(
                    check(&key, MacHash::Sha256, &changed),
                    None,
                    "padding {padding}, byte {at}"
                );
            }
        }
        // A padding length that leaves no room for the MAC.
        let mut plain = alloc::vec![0x20u8; 48];
        plain[47] = 20;
        assert_eq!(check(&key, MacHash::Sha256, &plain), None);
        let mut plain = alloc::vec![255u8; 48];
        plain[47] = 255;
        assert_eq!(check(&key, MacHash::Sha256, &plain), None);
    }

    #[test]
    fn padding_alone_is_checked_for_encrypt_then_mac() {
        let mut plain = alloc::vec![9u8; 13];
        plain.extend([2, 2, 2]);
        let (good, len) = check_padding(&plain);
        assert!(bool::from(good));
        assert_eq!(len, 13);
        plain[13] = 3;
        assert!(!bool::from(check_padding(&plain).0));
        let all = [15u8; 16];
        assert_eq!(check_padding(&all).1, 0);
        assert!(!bool::from(check_padding(&[16u8; 16]).0));
    }

    #[test]
    fn cbc_round_trips_and_matches_sp_800_38a() {
        // NIST SP 800-38A F.2.1, CBC-AES128.Encrypt, first two blocks.
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = core::array::from_fn(|i| i as u8);
        let mut data = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        let plain = data;
        let aes = Aes::new(&key).expect("key");
        encrypt(&aes, &iv, &mut data);
        assert_eq!(
            data[..],
            [
                0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9,
                0x19, 0x7d, 0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a,
                0x91, 0x76, 0x78, 0xb2
            ]
        );
        decrypt(&aes, &iv, &mut data);
        assert_eq!(data, plain);
    }
}
