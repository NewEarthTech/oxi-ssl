//! CMAC (NIST SP 800-38B, RFC 4493), the MAC that SIV builds on, over
//! 16-byte block ciphers ([`Cmac`]) and 8-byte ones ([`Cmac64`]).

use alloc::boxed::Box;

use zeroize::Zeroize;

use crate::doubling::{double_be, double_be_64};
use crate::stack::wiping_stack;
use crate::{BLOCK_SIZE, BlockCipher};

/// The stack a CMAC call may use, in 64-bit words: at least one and a half
/// times the 520 bytes a call writes below its wipe in the deepest of the three
/// x86-64 builds the depth test measures (`docs/research/residue.md`, "Stack
/// depth").
pub(crate) const STACK_WORDS: usize = 155;

/// The subkeys K1 and K2 of a CMAC key (SP 800-38B §6.1), for `N`-byte
/// blocks. Zeroized on drop.
pub(crate) struct Subkeys<const N: usize = BLOCK_SIZE> {
    k1: [u8; N],
    k2: [u8; N],
}

impl<const N: usize> Subkeys<N> {
    fn zeroed() -> Box<Self> {
        Box::new(Self {
            k1: [0; N],
            k2: [0; N],
        })
    }
}

impl Subkeys {
    /// Derive the subkeys of `cipher` in a zeroed heap allocation: L =
    /// CIPH_K(0^128), K1 = dbl(L), K2 = dbl(K1), each computed in place.
    pub(crate) fn derive(cipher: &dyn BlockCipher) -> Box<Self> {
        let mut keys = Self::zeroed();
        derive_subkeys(cipher, &mut keys);
        keys
    }
}

impl Subkeys<8> {
    /// The subkeys of a 64-bit block cipher, with SP 800-38B's R64.
    fn derive_64(cipher: &dyn BlockCipher<8>) -> Box<Self> {
        let mut keys = Self::zeroed();
        derive_subkeys_64(cipher, &mut keys);
        keys
    }
}

impl<const N: usize> Drop for Subkeys<N> {
    fn drop(&mut self) {
        self.k1.zeroize();
        self.k2.zeroize();
    }
}

#[inline(never)]
fn derive_subkeys(cipher: &dyn BlockCipher, keys: &mut Subkeys) {
    subkeys(cipher, keys, double_be);
}

#[inline(never)]
fn derive_subkeys_64(cipher: &dyn BlockCipher<8>, keys: &mut Subkeys<8>) {
    subkeys(cipher, keys, double_be_64);
}

#[inline(always)]
fn subkeys<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    keys: &mut Subkeys<N>,
    double: fn(&mut [u8; N]),
) {
    cipher.encrypt_blocks(core::slice::from_mut(&mut keys.k1));
    double(&mut keys.k1);
    keys.k2 = keys.k1;
    double(&mut keys.k2);
}

/// The running state of one message: the chaining value and the last block
/// seen, held back until it is known whether it is the last. Zeroized on
/// drop.
pub(crate) struct Running<const N: usize = BLOCK_SIZE> {
    chain: [u8; N],
    pending: [u8; N],
}

impl<const N: usize> Running<N> {
    pub(crate) const fn new() -> Self {
        Self {
            chain: [0; N],
            pending: [0; N],
        }
    }
}

impl<const N: usize> Drop for Running<N> {
    fn drop(&mut self) {
        self.chain.zeroize();
        self.pending.zeroize();
    }
}

/// Absorb `data` into `running`, whose pending block holds `pending_len`
/// bytes; returns the new count. A full pending block is absorbed only once
/// more data follows it, since the last block is finished differently.
#[inline(never)]
pub(crate) fn mac_update(
    cipher: &dyn BlockCipher,
    running: &mut Running,
    pending_len: usize,
    data: &[u8],
) -> usize {
    update(cipher, running, pending_len, data)
}

/// [`mac_update`] for 64-bit blocks.
#[inline(never)]
fn mac_update_64(
    cipher: &dyn BlockCipher<8>,
    running: &mut Running<8>,
    pending_len: usize,
    data: &[u8],
) -> usize {
    update(cipher, running, pending_len, data)
}

#[inline(always)]
fn update<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    running: &mut Running<N>,
    pending_len: usize,
    data: &[u8],
) -> usize {
    let take = (N - pending_len).min(data.len());
    running.pending[pending_len..pending_len + take].copy_from_slice(&data[..take]);
    let rest = &data[take..];
    if rest.is_empty() {
        return pending_len + take;
    }
    absorb(cipher, &mut running.chain, &running.pending);
    // Absorb every block but the last 1 to N bytes, which stay pending.
    let keep = (rest.len() - 1) % N + 1;
    let (blocks, last) = rest.split_at(rest.len() - keep);
    for block in blocks.as_chunks::<N>().0 {
        absorb(cipher, &mut running.chain, block);
    }
    running.pending[..keep].copy_from_slice(last);
    keep
}

/// The last step of CMAC (SP 800-38B §6.2 steps 3 to 6): XOR the pending
/// block with K1 if it is whole, or pad it with 10* and XOR K2, absorb it,
/// and write the tag to `tag`. Leaves `running` ready for a new message.
#[inline(never)]
pub(crate) fn mac_finish(
    cipher: &dyn BlockCipher,
    keys: &Subkeys,
    running: &mut Running,
    pending_len: usize,
    tag: &mut [u8; BLOCK_SIZE],
) {
    finish(cipher, keys, running, pending_len, tag);
}

/// [`mac_finish`] for 64-bit blocks.
#[inline(never)]
fn mac_finish_64(
    cipher: &dyn BlockCipher<8>,
    keys: &Subkeys<8>,
    running: &mut Running<8>,
    pending_len: usize,
    tag: &mut [u8; 8],
) {
    finish(cipher, keys, running, pending_len, tag);
}

#[inline(always)]
fn finish<const N: usize>(
    cipher: &dyn BlockCipher<N>,
    keys: &Subkeys<N>,
    running: &mut Running<N>,
    pending_len: usize,
    tag: &mut [u8; N],
) {
    let mut last = [0u8; N];
    last[..pending_len].copy_from_slice(&running.pending[..pending_len]);
    let subkey = if pending_len == N {
        &keys.k1
    } else {
        last[pending_len] = 0x80;
        &keys.k2
    };
    xor(&mut last, subkey);
    absorb(cipher, &mut running.chain, &last);
    tag.copy_from_slice(&running.chain);
    running.chain.zeroize();
    running.pending.zeroize();
    last.zeroize();
}

/// The CMAC of `data` alone, written to `tag`.
pub(crate) fn mac_once(
    cipher: &dyn BlockCipher,
    keys: &Subkeys,
    data: &[u8],
    tag: &mut [u8; BLOCK_SIZE],
) {
    let mut running = Running::new();
    let pending_len = mac_update(cipher, &mut running, 0, data);
    mac_finish(cipher, keys, &mut running, pending_len, tag);
}

/// C ⊕= block, then C = CIPH_K(C).
#[inline(always)]
fn absorb<const N: usize>(cipher: &dyn BlockCipher<N>, chain: &mut [u8; N], block: &[u8; N]) {
    xor(chain, block);
    cipher.encrypt_blocks(core::slice::from_mut(chain));
}

pub(crate) fn xor<const N: usize>(block: &mut [u8; N], with: &[u8; N]) {
    for (byte, other) in block.iter_mut().zip(with) {
        *byte ^= other;
    }
}

/// CMAC over a block cipher (NIST SP 800-38B), fed in pieces of any length.
///
/// The subkeys K1 and K2, the chaining value, and the held-back last block
/// live in heap allocations, zeroized on drop, so moving the value copies
/// pointers. Every call runs under a stack wipe. A tag is truncated by
/// taking its first bytes.
///
/// ```
/// use oxi_ssl_symm::{Aes128, Cmac};
///
/// // RFC 4493 §4, example 2.
/// let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c];
/// let mut cmac = Cmac::new(Aes128::new(&key));
/// cmac.update(&[0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96]);
/// cmac.update(&[0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a]);
/// let mut tag = [0; 16];
/// cmac.finalize_into(&mut tag);
/// assert_eq!(tag[..4], [0x07, 0x0a, 0x16, 0xb4]);
/// ```
pub struct Cmac<C> {
    cipher: C,
    keys: Box<Subkeys>,
    running: Box<Running>,
    pending_len: usize,
}

impl<C: BlockCipher> Cmac<C> {
    /// Start CMAC under `cipher`, deriving its subkeys.
    pub fn new(cipher: C) -> Self {
        let keys = wiping_stack::<STACK_WORDS, _>(|| Subkeys::derive(&cipher));
        Self {
            cipher,
            keys,
            running: Box::new(Running::new()),
            pending_len: 0,
        }
    }

    /// Absorb `data`.
    pub fn update(&mut self, data: &[u8]) {
        let Self {
            cipher,
            running,
            pending_len,
            ..
        } = self;
        let len = *pending_len;
        *pending_len = wiping_stack::<STACK_WORDS, _>(|| mac_update(cipher, running, len, data));
    }

    /// Write the tag of everything absorbed to `tag`, and start again from
    /// an empty message under the same key.
    pub fn finalize_into(&mut self, tag: &mut [u8; BLOCK_SIZE]) {
        let Self {
            cipher,
            keys,
            running,
            pending_len,
        } = self;
        let len = *pending_len;
        wiping_stack::<STACK_WORDS, _>(|| mac_finish(cipher, keys, running, len, tag));
        *pending_len = 0;
    }
}

impl<C> core::fmt::Debug for Cmac<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cmac").finish_non_exhaustive()
    }
}

/// CMAC over a 64-bit block cipher (NIST SP 800-38B), Triple DES
/// ([`DesEde3`](crate::DesEde3), [`DesEde`](crate::DesEde)), with the
/// subkey constant R64 = 0x1b and an 8-byte tag. It works as [`Cmac`] does.
///
/// ```
/// use oxi_ssl_symm::{Cmac64, DesEde3};
///
/// // As `openssl mac -cipher DES-EDE3-CBC CMAC` computes it.
/// let key = [
///     0x8a, 0xa8, 0x3b, 0xf8, 0xcb, 0xda, 0x10, 0x62, 0x0b, 0xc1, 0xbf, 0x19, 0xfb, 0xb6, 0xcd, 0x58,
///     0xbc, 0x31, 0x3d, 0x4a, 0x37, 0x1c, 0xa8, 0xb5,
/// ];
/// let mut cmac = Cmac64::new(DesEde3::new(&key));
/// cmac.update(&[0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96]);
/// cmac.update(&[0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a]);
/// let mut tag = [0; 8];
/// cmac.finalize_into(&mut tag);
/// assert_eq!(tag, [0x28, 0x6d, 0x39, 0x46, 0x73, 0x44, 0x81, 0x97]);
/// ```
pub struct Cmac64<C> {
    cipher: C,
    keys: Box<Subkeys<8>>,
    running: Box<Running<8>>,
    pending_len: usize,
}

impl<C: BlockCipher<8>> Cmac64<C> {
    /// Start CMAC under `cipher`, deriving its subkeys.
    pub fn new(cipher: C) -> Self {
        let keys = wiping_stack::<STACK_WORDS, _>(|| Subkeys::derive_64(&cipher));
        Self {
            cipher,
            keys,
            running: Box::new(Running::new()),
            pending_len: 0,
        }
    }

    /// Absorb `data`.
    pub fn update(&mut self, data: &[u8]) {
        let Self {
            cipher,
            running,
            pending_len,
            ..
        } = self;
        let len = *pending_len;
        *pending_len = wiping_stack::<STACK_WORDS, _>(|| mac_update_64(cipher, running, len, data));
    }

    /// Write the tag of everything absorbed to `tag`, and start again from
    /// an empty message under the same key.
    pub fn finalize_into(&mut self, tag: &mut [u8; 8]) {
        let Self {
            cipher,
            keys,
            running,
            pending_len,
        } = self;
        let len = *pending_len;
        wiping_stack::<STACK_WORDS, _>(|| mac_finish_64(cipher, keys, running, len, tag));
        *pending_len = 0;
    }
}

impl<C> core::fmt::Debug for Cmac64<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cmac64").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{Cmac, Cmac64};
    use crate::testing::TestRng;
    use crate::{Aes128, BLOCK_SIZE, DesEde3};

    fn tag(cmac: &mut Cmac<&Aes128>) -> [u8; BLOCK_SIZE] {
        let mut tag = [0; BLOCK_SIZE];
        cmac.finalize_into(&mut tag);
        tag
    }

    /// CMAC as SP 800-38B §6.2 defines it, on the whole message.
    fn reference(cipher: &Aes128, message: &[u8]) -> [u8; BLOCK_SIZE] {
        let mut l = [0u8; 16];
        cipher.encrypt_block(&mut l);
        let double = |b: [u8; 16]| {
            let v = u128::from_be_bytes(b);
            ((v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes()
        };
        let k1 = double(l);
        let k2 = double(k1);
        let blocks = message.len().div_ceil(16).max(1);
        let complete = !message.is_empty() && message.len().is_multiple_of(16);
        let mut last = [0u8; 16];
        let tail = &message[16 * (blocks - 1)..];
        last[..tail.len()].copy_from_slice(tail);
        if !complete {
            last[tail.len()] = 0x80;
        }
        let subkey = if complete { k1 } else { k2 };
        let mut chain = [0u8; 16];
        for block in message[..16 * (blocks - 1)].chunks(16) {
            for (c, m) in chain.iter_mut().zip(block) {
                *c ^= m;
            }
            cipher.encrypt_block(&mut chain);
        }
        for ((c, m), k) in chain.iter_mut().zip(last).zip(subkey) {
            *c ^= m ^ k;
        }
        cipher.encrypt_block(&mut chain);
        chain
    }

    #[test]
    fn every_length_and_split_matches_the_definition() {
        let mut rng = TestRng(60);
        let cipher = Aes128::new(&[5; 16]);
        let mut cmac = Cmac::new(&cipher);
        for len in 0..70 {
            let message = rng.bytes(len);
            let expected = reference(&cipher, &message);
            for split in [0, 1, 15, 16, 17, 32, len] {
                let split = split.min(len);
                cmac.update(&message[..split]);
                cmac.update(&message[split..]);
                assert_eq!(tag(&mut cmac), expected, "{len} bytes, split at {split}");
            }
            for byte in &message {
                cmac.update(core::slice::from_ref(byte));
            }
            assert_eq!(tag(&mut cmac), expected, "{len} bytes, a byte at a time");
        }
    }

    #[test]
    fn moving_a_cmac_copies_pointers() {
        assert_eq!(size_of::<Cmac<Aes128>>(), 4 * size_of::<usize>());
    }

    /// CMAC as SP 800-38B §6.2 defines it for 64-bit blocks, with R64.
    fn reference_64(cipher: &DesEde3, message: &[u8]) -> [u8; 8] {
        let mut l = [0u8; 8];
        cipher.encrypt_block(&mut l);
        let double = |b: [u8; 8]| {
            let v = u64::from_be_bytes(b);
            ((v << 1) ^ if v >> 63 == 1 { 0x1b } else { 0 }).to_be_bytes()
        };
        let k1 = double(l);
        let k2 = double(k1);
        let blocks = message.len().div_ceil(8).max(1);
        let complete = !message.is_empty() && message.len().is_multiple_of(8);
        let mut last = [0u8; 8];
        let tail = &message[8 * (blocks - 1)..];
        last[..tail.len()].copy_from_slice(tail);
        if !complete {
            last[tail.len()] = 0x80;
        }
        let subkey = if complete { k1 } else { k2 };
        let mut chain = [0u8; 8];
        for block in message[..8 * (blocks - 1)].chunks(8) {
            for (c, m) in chain.iter_mut().zip(block) {
                *c ^= m;
            }
            cipher.encrypt_block(&mut chain);
        }
        for ((c, m), k) in chain.iter_mut().zip(last).zip(subkey) {
            *c ^= m ^ k;
        }
        cipher.encrypt_block(&mut chain);
        chain
    }

    #[test]
    fn cmac64_matches_the_definition_at_every_length_and_split() {
        let mut rng = TestRng(61);
        let cipher = DesEde3::new(&[7; 24]);
        let mut cmac = Cmac64::new(&cipher);
        let mut tag = [0u8; 8];
        for len in 0..40 {
            let message = rng.bytes(len);
            let expected = reference_64(&cipher, &message);
            for split in [0, 1, 7, 8, 9, 16, len] {
                let split = split.min(len);
                cmac.update(&message[..split]);
                cmac.update(&message[split..]);
                cmac.finalize_into(&mut tag);
                assert_eq!(tag, expected, "{len} bytes, split at {split}");
            }
        }
    }
}
