//! Keccak-p[1600, 24] and the sponge construction (FIPS 202 sections 3 and 4).
//!
//! The state is 25 lanes of 64 bits. Lane `(x, y)` is `state[x + 5 * y]`, and
//! bit `z` of a lane is bit `z` of the `u64`, so the byte string the sponge
//! reads and writes maps to the lanes in little-endian order (FIPS 202
//! section 3.1.2 and appendix B.1).

use zeroize::{Zeroize, Zeroizing};

use crate::XofReader;
use crate::counter::public_counter;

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

/// The 24 lanes other than (0, 0), in the order FIPS 202 Algorithm 2 visits
/// them: from (1, 0), each step goes from (x, y) to (y, (2x + 3y) mod 5).
///
/// Pi (Algorithm 3) sets `A'[x, y] = A[(x + 3y) mod 5, x]`, which moves the
/// lane at (x, y) to (y, (2x + 3y) mod 5): the next lane of this walk. So rho
/// and pi together rotate each lane and pass it one step along the walk.
const RHO_PI_WALK: [usize; 24] = {
    let mut walk = [0usize; 24];
    let (mut x, mut y) = (1, 0);
    let mut t = 0;
    while t < 24 {
        walk[t] = x + 5 * y;
        let next_y = (2 * x + 3 * y) % 5;
        x = y;
        y = next_y;
        t += 1;
    }
    walk
};

/// The rotation rho applies to step `t` of [`RHO_PI_WALK`]: (t + 1)(t + 2) / 2
/// mod 64 (FIPS 202 Algorithm 2).
const RHO_OFFSETS: [u32; 24] = {
    let mut offsets = [0u32; 24];
    let mut t = 0;
    while t < 24 {
        offsets[t] = (((t + 1) * (t + 2) / 2) % 64) as u32;
        t += 1;
    }
    offsets
};

/// Keccak-f\[1600\], the permutation under SHA-3 and SHAKE: the 24 rounds of
/// Keccak-p\[1600, 24\] (FIPS 202 section 3.4).
///
/// Lane `(x, y)` of the state is `state[x + 5 * y]`. The sponge maps its
/// byte string onto the lanes in little-endian order, so byte `i` of the
/// rate is byte `i % 8` of `state[i / 8]`.
///
/// It runs two rounds a loop turn on a copy of the state, with the lanes in
/// [`COMPLEMENTED`] held complemented, which saves chi most of its NOTs.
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
#[inline(never)]
pub fn keccak_f1600(state: &mut [u64; 25]) {
    let mut a = *state;
    for lane in COMPLEMENTED {
        a[lane] = !a[lane];
    }
    for constants in ROUND_CONSTANTS.as_chunks::<2>().0 {
        for &round_constant in constants {
            round(&mut a, round_constant);
        }
    }
    for lane in COMPLEMENTED {
        a[lane] = !a[lane];
    }
    *state = a;
}

/// The lanes [`keccak_f1600`] holds complemented while it runs: the lane
/// complementing transform of Bertoni, Daemen, Peeters and Van Assche
/// ("Keccak implementation overview", version 3.2, section 2.2), here
/// (1, 0), (2, 0), (3, 1), (2, 2), (2, 3) and (0, 4).
///
/// Theta passes a lane's complement through, and since four columns of
/// this set hold an odd number of its lanes, the D of columns 0 and 3 comes
/// out complemented and theta flips every lane of those two columns too.
/// Rho rotates a complement with its lane and pi moves it. Chi's
/// `a ^ (!b & c)` then takes the form `a ^ (b & c)`, `a ^ (b | c)`, or one
/// with a NOT on an input, as the complements of `b` and `c` decide, and
/// each form leaves its result complemented or not; with this set every
/// round ends with the same six lanes complemented, at five NOTs a round
/// where the plain form spends one on each of chi's 25 lanes on x86-64
/// without ANDN (`tests::complementing_survives_a_round`).
const COMPLEMENTED: [usize; 6] = [1, 2, 8, 12, 17, 20];

/// Where pi moves the lane at each position: (x, y) to (y, 2x + 3y).
const PI_TARGET: [usize; 25] = {
    let mut target = [0usize; 25];
    let mut index = 0;
    while index < 25 {
        let (x, y) = (index % 5, index / 5);
        target[index] = y + 5 * ((2 * x + 3 * y) % 5);
        index += 1;
    }
    target
};

/// The rotation rho applies to the lane at each position, from the walk of
/// [`RHO_PI_WALK`]; lane (0, 0) is not rotated.
const RHO: [u32; 25] = {
    let mut rho = [0u32; 25];
    let mut t = 0;
    while t < 24 {
        rho[RHO_PI_WALK[t]] = RHO_OFFSETS[t];
        t += 1;
    }
    rho
};

/// One round, Rnd (FIPS 202 section 3.3), on a state whose lanes in
/// [`COMPLEMENTED`] are complemented, leaving them so.
#[inline(always)]
fn round(a: &mut [u64; 25], round_constant: u64) {
    // Theta (Algorithm 1).
    let c: [u64; 5] = core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    let d: [u64; 5] = core::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
    // Rho and pi (Algorithms 2 and 3) into b, written out lane by lane so
    // that each target and rotation is a constant.
    let mut b = [0u64; 25];
    macro_rules! rho_pi {
        ($($index:literal)*) => {$(
            b[PI_TARGET[$index]] = (a[$index] ^ d[$index % 5]).rotate_left(RHO[$index]);
        )*};
    }
    rho_pi!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24);
    // Chi (Algorithm 4), row by row: lanes 0, 2, 3, 5, 7, 10, 12, 16, 18,
    // 19, 20 and 23 of b are complemented here, and each output's form puts
    // it back complemented exactly in the lanes of COMPLEMENTED.
    let n2 = !b[2];
    a[0] = b[0] ^ (b[1] | b[2]);
    a[1] = b[1] ^ (n2 | b[3]);
    a[2] = b[2] ^ (b[3] & b[4]);
    a[3] = b[3] ^ (b[4] | b[0]);
    a[4] = b[4] ^ (b[0] & b[1]);
    let n9 = !b[9];
    a[5] = b[5] ^ (b[6] | b[7]);
    a[6] = b[6] ^ (b[7] & b[8]);
    a[7] = b[7] ^ (b[8] | n9);
    a[8] = b[8] ^ (b[9] | b[5]);
    a[9] = b[9] ^ (b[5] & b[6]);
    let n13 = !b[13];
    a[10] = b[10] ^ (b[11] | b[12]);
    a[11] = b[11] ^ (b[12] & b[13]);
    a[12] = b[12] ^ (n13 & b[14]);
    a[13] = n13 ^ (b[14] | b[10]);
    a[14] = b[14] ^ (b[10] & b[11]);
    let n18 = !b[18];
    a[15] = b[15] ^ (b[16] & b[17]);
    a[16] = b[16] ^ (b[17] | b[18]);
    a[17] = b[17] ^ (n18 | b[19]);
    a[18] = n18 ^ (b[19] & b[15]);
    a[19] = b[19] ^ (b[15] | b[16]);
    let n21 = !b[21];
    a[20] = b[20] ^ (n21 & b[22]);
    a[21] = n21 ^ (b[22] | b[23]);
    a[22] = b[22] ^ (b[23] & b[24]);
    a[23] = b[23] ^ (b[24] | b[20]);
    a[24] = b[24] ^ (b[20] & b[21]);
    // Iota (Algorithm 6).
    a[0] ^= round_constant;
}

/// A Keccak[c] sponge with a rate of `RATE` bytes (FIPS 202 section 4).
///
/// It absorbs until [`Sponge::pad`] runs, then squeezes. `offset` is the
/// byte position within the rate where the next byte is absorbed or
/// squeezed, so it is always at most `RATE`, and below it while absorbing.
/// The state is wiped when the sponge is reset or dropped.
pub(crate) struct Sponge<const RATE: usize> {
    state: Zeroizing<[u64; 25]>,
    offset: usize,
}

impl<const RATE: usize> Clone for Sponge<RATE> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            offset: self.offset,
        }
    }

    /// Copies `source` into this sponge's own storage, with no temporary.
    fn clone_from(&mut self, source: &Self) {
        *self.state = *source.state;
        self.offset = source.offset;
    }
}

impl<const RATE: usize> Sponge<RATE> {
    pub(crate) fn new() -> Self {
        Self {
            state: Zeroizing::new([0; 25]),
            offset: 0,
        }
    }

    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        let offset = public_counter(&self.offset);
        if offset > 0 {
            let (head, rest) = data.split_at(data.len().min(RATE - offset));
            let offset = self.xor_in(offset, head);
            data = rest;
            if offset < RATE {
                self.offset = offset;
                return;
            }
            self.permute();
        }
        let (blocks, rest) = data.as_chunks::<RATE>();
        for block in blocks {
            self.xor_in(0, block);
            self.permute();
        }
        self.offset = self.xor_in(0, rest);
    }

    /// XORs `bytes` into the rate at `offset` a lane at a time, and returns
    /// the offset past them. They must fit: `offset + bytes.len() <= RATE`.
    fn xor_in(&mut self, offset: usize, bytes: &[u8]) -> usize {
        let start = offset % 8;
        let mut lane = offset / 8;
        let (head, rest) = bytes.split_at(bytes.len().min((8 - start) % 8));
        if !head.is_empty() {
            self.state[lane] ^= little_endian(head) << (8 * start);
            lane += 1;
        }
        let (words, tail) = rest.as_chunks::<8>();
        for (state, word) in self.state[lane..].iter_mut().zip(words) {
            *state ^= u64::from_le_bytes(*word);
        }
        lane += words.len();
        if !tail.is_empty() {
            self.state[lane] ^= little_endian(tail);
        }
        offset + bytes.len()
    }

    /// Copies the rate from `offset` into `out` a lane at a time, and returns
    /// the offset past it. It must fit: `offset + out.len() <= RATE`.
    fn copy_out(&self, offset: usize, out: &mut [u8]) -> usize {
        let len = out.len();
        let start = offset % 8;
        let mut lane = offset / 8;
        let (head, rest) = out.split_at_mut(len.min((8 - start) % 8));
        if !head.is_empty() {
            head.copy_from_slice(&self.state[lane].to_le_bytes()[start..start + head.len()]);
            lane += 1;
        }
        let (words, tail) = rest.as_chunks_mut::<8>();
        for (word, state) in words.iter_mut().zip(&self.state[lane..]) {
            *word = state.to_le_bytes();
        }
        lane += words.len();
        if !tail.is_empty() {
            tail.copy_from_slice(&self.state[lane].to_le_bytes()[..tail.len()]);
        }
        offset + len
    }

    fn permute(&mut self) {
        keccak_f1600(&mut self.state);
        self.offset = 0;
    }

    /// Ends absorbing: appends the domain-separation bits and pad10*1, then
    /// permutes so squeezing starts at the first byte of the rate.
    ///
    /// `suffix` holds the domain bits followed by the first padding bit,
    /// least significant bit first: `0x06` for SHA-3 (`01` then `1`) and
    /// `0x1f` for SHAKE (`1111` then `1`). The last padding bit is the top
    /// bit of the rate's last byte.
    pub(crate) fn pad(&mut self, suffix: u8) {
        let offset = public_counter(&self.offset);
        self.state[offset / 8] ^= u64::from(suffix) << (8 * (offset % 8));
        self.state[(RATE - 1) / 8] ^= 0x80 << (8 * ((RATE - 1) % 8));
        self.permute();
    }

    /// Writes the next `out.len()` bytes of output. Call only after
    /// [`Sponge::pad`].
    pub(crate) fn squeeze(&mut self, mut out: &mut [u8]) {
        let mut offset = public_counter(&self.offset);
        while !out.is_empty() {
            if offset == RATE {
                keccak_f1600(&mut self.state);
                offset = 0;
            }
            let (head, rest) = out.split_at_mut(out.len().min(RATE - offset));
            offset = self.copy_out(offset, head);
            out = rest;
        }
        self.offset = offset;
    }

    /// Pads and returns a reader that squeezes this sponge in place.
    pub(crate) fn reader(&mut self, suffix: u8) -> Reader<'_, RATE> {
        self.pad(suffix);
        Reader(self)
    }

    /// Wipes the state and starts a new message.
    pub(crate) fn reset(&mut self) {
        self.state.as_mut_slice().zeroize();
        self.offset = 0;
    }
}

/// The little-endian value of up to eight bytes, built in a register.
fn little_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |lane, &byte| (lane << 8) | u64::from(byte))
}

/// The output stream of a padded sponge, squeezed where the sponge lives.
/// Dropping it wipes the sponge and resets it for a new message.
pub(crate) struct Reader<'a, const RATE: usize>(&'a mut Sponge<RATE>);

impl<const RATE: usize> XofReader for Reader<'_, RATE> {
    fn read(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}

impl<const RATE: usize> Drop for Reader<'_, RATE> {
    fn drop(&mut self) {
        self.0.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        COMPLEMENTED, PI_TARGET, RHO_OFFSETS, RHO_PI_WALK, ROUND_CONSTANTS, keccak_f1600, round,
    };

    /// Theta (FIPS 202 Algorithm 1): XORs each lane with the parities of the two
    /// neighbouring columns.
    fn theta(state: &mut [u64; 25]) {
        let parity: [u64; 5] = core::array::from_fn(|x| {
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
        });
        for x in 0..5 {
            let d = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
    }

    /// Rho and pi (FIPS 202 Algorithms 2 and 3) in one pass along [`RHO_PI_WALK`].
    fn rho_pi(state: &mut [u64; 25]) {
        let mut carried = state[RHO_PI_WALK[0]];
        for (t, offset) in RHO_OFFSETS.into_iter().enumerate() {
            let next = RHO_PI_WALK[(t + 1) % 24];
            let displaced = state[next];
            state[next] = carried.rotate_left(offset);
            carried = displaced;
        }
    }

    /// Chi (FIPS 202 Algorithm 4), row by row.
    fn chi(state: &mut [u64; 25]) {
        for y in 0..5 {
            let row: [u64; 5] = core::array::from_fn(|x| state[x + 5 * y]);
            for x in 0..5 {
                state[x + 5 * y] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
    }

    /// Keccak-f\[1600\] as FIPS 202 sections 3.2 and 3.3 write it, one step
    /// mapping after another on the state as it is.
    fn plain(state: &mut [u64; 25]) {
        for round_constant in ROUND_CONSTANTS {
            theta(state);
            rho_pi(state);
            chi(state);
            state[0] ^= round_constant;
        }
    }

    fn pseudorandom_states() -> impl Iterator<Item = [u64; 25]> {
        let mut seed = 0x0123_4567_89ab_cdef_u64;
        (0..64).map(move |_| {
            core::array::from_fn(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            })
        })
    }

    #[test]
    fn the_permutation_matches_the_step_mappings_written_out() {
        for (index, start) in [[0; 25], [u64::MAX; 25]]
            .into_iter()
            .chain(pseudorandom_states())
            .enumerate()
        {
            let mut expected = start;
            plain(&mut expected);
            let mut got = start;
            keccak_f1600(&mut got);
            assert_eq!(got, expected, "state {index}");
        }
    }

    /// One round on a state with the lanes of COMPLEMENTED complemented
    /// gives the plain round's result with the same lanes complemented.
    #[test]
    fn complementing_survives_a_round() {
        for start in pseudorandom_states().take(8) {
            for &round_constant in &ROUND_CONSTANTS[..2] {
                let mut expected = start;
                theta(&mut expected);
                rho_pi(&mut expected);
                chi(&mut expected);
                expected[0] ^= round_constant;
                let mut got = start;
                for lane in COMPLEMENTED {
                    got[lane] = !got[lane];
                }
                round(&mut got, round_constant);
                for lane in COMPLEMENTED {
                    got[lane] = !got[lane];
                }
                assert_eq!(got, expected);
            }
        }
    }

    #[test]
    fn pi_moves_each_lane_one_step_along_the_rho_walk() {
        for t in 0..24 {
            assert_eq!(PI_TARGET[RHO_PI_WALK[t]], RHO_PI_WALK[(t + 1) % 24]);
        }
        assert_eq!(PI_TARGET[0], 0);
        assert_eq!(RHO_OFFSETS[0], 1);
    }
}
