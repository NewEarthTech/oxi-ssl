//! Keccak-p[1600, 24] and the sponge construction (FIPS 202 sections 3 and 4).
//!
//! The state is 25 lanes of 64 bits. Lane `(x, y)` is `state[x + 5 * y]`, and
//! bit `z` of a lane is bit `z` of the `u64`, so the byte string the sponge
//! reads and writes maps to the lanes in little-endian order (FIPS 202
//! section 3.1.2 and appendix B.1).

use zeroize::Zeroize;

const ROUNDS: usize = 24;

/// rc(t) from FIPS 202 Algorithm 5: one output bit of an 8-bit LFSR.
const fn rc(t: usize) -> u64 {
    if t.is_multiple_of(255) {
        return 1;
    }
    // Bit i of `r` holds R[i] of the algorithm.
    let mut r: u16 = 1;
    let mut i = 1;
    while i <= t % 255 {
        r <<= 1;
        let r8 = (r >> 8) & 1;
        r ^= r8 | (r8 << 4) | (r8 << 5) | (r8 << 6);
        r &= 0xff;
        i += 1;
    }
    (r & 1) as u64
}

/// The lane each round of iota adds to lane (0, 0) (FIPS 202 Algorithm 6).
const ROUND_CONSTANTS: [u64; ROUNDS] = {
    let mut constants = [0u64; ROUNDS];
    let mut round = 0;
    while round < ROUNDS {
        let mut j = 0;
        while j <= 6 {
            constants[round] |= rc(j + 7 * round) << ((1 << j) - 1);
            j += 1;
        }
        round += 1;
    }
    constants
};

/// The rotation rho applies to each lane (FIPS 202 Algorithm 2), by lane index.
const RHO_OFFSETS: [u32; 25] = {
    let mut offsets = [0u32; 25];
    let (mut x, mut y) = (1, 0);
    let mut t = 0;
    while t < 24 {
        offsets[x + 5 * y] = (((t + 1) * (t + 2) / 2) % 64) as u32;
        let next_y = (2 * x + 3 * y) % 5;
        x = y;
        y = next_y;
        t += 1;
    }
    offsets
};

/// Where pi moves each lane, by source lane index (FIPS 202 Algorithm 3).
///
/// Pi sets `A'[x, y] = A[(x + 3y) mod 5, x]`, so the lane at `(x, y)` lands
/// at `(y, (2x + 3y) mod 5)`.
const PI_DESTINATIONS: [usize; 25] = {
    let mut destinations = [0usize; 25];
    let mut x = 0;
    while x < 5 {
        let mut y = 0;
        while y < 5 {
            destinations[x + 5 * y] = y + 5 * ((2 * x + 3 * y) % 5);
            y += 1;
        }
        x += 1;
    }
    destinations
};

/// Keccak-f\[1600\], the permutation under SHA-3 and SHAKE: the 24 rounds of
/// Keccak-p\[1600, 24\] (FIPS 202 section 3.4).
///
/// Lane `(x, y)` of the state is `state[x + 5 * y]`. The sponge maps its
/// byte string onto the lanes in little-endian order, so byte `i` of the
/// rate is byte `i % 8` of `state[i / 8]`.
///
/// # Examples
///
/// SHAKE128 over the empty message is one permutation of the padded empty
/// block, so its first eight output bytes are the permuted lane (0, 0).
///
/// ```
/// use oxi_ssl_hash::keccak_f1600;
///
/// let mut state = [0u64; 25];
/// state[0] = 0x1f;
/// state[20] = 0x80 << 56;
/// keccak_f1600(&mut state);
/// assert_eq!(
///     state[0].to_le_bytes(),
///     [0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d]
/// );
/// ```
pub fn keccak_f1600(state: &mut [u64; 25]) {
    for round_constant in ROUND_CONSTANTS {
        theta(state);
        rho_pi_chi(state);
        state[0] ^= round_constant;
    }
}

fn theta(state: &mut [u64; 25]) {
    let mut columns = [0u64; 5];
    for (index, lane) in state.iter().enumerate() {
        columns[index % 5] ^= lane;
    }
    for (index, lane) in state.iter_mut().enumerate() {
        let x = index % 5;
        *lane ^= columns[(x + 4) % 5] ^ columns[(x + 1) % 5].rotate_left(1);
    }
}

fn rho_pi_chi(state: &mut [u64; 25]) {
    let mut moved = [0u64; 25];
    for (index, lane) in state.iter().enumerate() {
        moved[PI_DESTINATIONS[index]] = lane.rotate_left(RHO_OFFSETS[index]);
    }
    for (index, lane) in state.iter_mut().enumerate() {
        let row = index - index % 5;
        let x = index % 5;
        *lane = moved[index] ^ (!moved[row + (x + 1) % 5] & moved[row + (x + 2) % 5]);
    }
}

/// A Keccak[c] sponge with a rate of `RATE` bytes (FIPS 202 section 4).
///
/// It absorbs until [`Sponge::pad`] runs, then squeezes. `offset` is the
/// byte position within the rate where the next byte is absorbed or
/// squeezed, so it is always at most `RATE`.
#[derive(Clone)]
pub(crate) struct Sponge<const RATE: usize> {
    state: [u64; 25],
    offset: usize,
}

impl<const RATE: usize> Sponge<RATE> {
    pub(crate) const fn new() -> Self {
        Self {
            state: [0; 25],
            offset: 0,
        }
    }

    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.offset == 0 {
                let (blocks, rest) = data.as_chunks::<RATE>();
                for block in blocks {
                    self.absorb_block(block);
                }
                data = rest;
            }
            let take = data.len().min(RATE - self.offset);
            for &byte in &data[..take] {
                self.xor_byte(self.offset, byte);
                self.offset += 1;
            }
            data = &data[take..];
            if self.offset == RATE {
                keccak_f1600(&mut self.state);
                self.offset = 0;
            }
        }
    }

    fn absorb_block(&mut self, block: &[u8; RATE]) {
        let (words, _) = block.as_chunks::<8>();
        for (lane, word) in self.state.iter_mut().zip(words) {
            *lane ^= u64::from_le_bytes(*word);
        }
        keccak_f1600(&mut self.state);
    }

    fn xor_byte(&mut self, position: usize, byte: u8) {
        self.state[position / 8] ^= u64::from(byte) << (8 * (position % 8));
    }

    /// Ends absorbing: appends the domain-separation bits and pad10*1, then
    /// permutes so squeezing starts at the first byte of the rate.
    ///
    /// `suffix` holds the domain bits followed by the first padding bit,
    /// least significant bit first: `0x06` for SHA-3 (`01` then `1`) and
    /// `0x1f` for SHAKE (`1111` then `1`). The last padding bit is the top
    /// bit of the rate's last byte.
    pub(crate) fn pad(&mut self, suffix: u8) {
        self.xor_byte(self.offset, suffix);
        self.xor_byte(RATE - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.offset = 0;
    }

    /// Writes the next `out.len()` bytes of output. Call only after
    /// [`Sponge::pad`].
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        for byte in out {
            if self.offset == RATE {
                keccak_f1600(&mut self.state);
                self.offset = 0;
            }
            *byte = self.state[self.offset / 8].to_le_bytes()[self.offset % 8];
            self.offset += 1;
        }
    }
}

impl<const RATE: usize> Drop for Sponge<RATE> {
    fn drop(&mut self) {
        self.state.zeroize();
        self.offset.zeroize();
    }
}
