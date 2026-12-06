//! The bitsliced AES round functions: four blocks per pass in eight `u64`s.
//!
//! # Layout
//!
//! A [`State`] holds four AES states. Word `i` holds bit `i` of every byte,
//! and the byte in row `r`, column `c` of block `b` (FIPS 197 §3.4: input byte
//! `r + 4c`) sits at bit `16r + 4c + b` of that word. Each row fills one
//! 16-bit quarter of a word, so:
//!
//! - SubBytes is a Boolean circuit evaluated once on the eight words, which
//!   applies the S-box to all 64 bytes at once.
//! - ShiftRows rotates each 16-bit quarter by a multiple of 4 bits.
//! - MixColumns reads the next row of the same column by rotating the whole
//!   word by 16 bits.
//!
//! # Constant time
//!
//! Every function here is a fixed sequence of XOR, AND, NOT, shifts by
//! constant amounts, and loads and stores at indices that depend only on loop
//! counters. No table lookup, branch, or loop bound depends on the key or the
//! data.
//!
//! # S-box circuits
//!
//! [`sub_bytes`] evaluates the 113-gate circuit for the AES S-box (32 AND,
//! 81 XOR and XNOR, depth 27) published by Joan Boyar and René Peralta, in the
//! version improved by Çağdaş Çalık, from "A small depth-16 circuit for the
//! AES S-box" (Boyar and Peralta, SEC 2012) and the straight-line program
//! `SLP_AES_113.txt` on Peralta's circuit minimization page
//! (<https://www.cs.yale.edu/homes/peralta/CircuitStuff/CMT.html>).
//! [`inv_sub_bytes`] evaluates the 121-gate circuit for the inverse S-box
//! (`Sinv.txt`, same page). In both, input `U0` and output `S0` are the most
//! significant bit of the byte. Unit tests check both circuits against the
//! S-box computed from its definition in FIPS 197 §5.1.1 for all 256 inputs.
//!
//! The representation follows the bitslicing idea of Käsper and Schwabe
//! ("Faster and timing-attack resistant AES-GCM", CHES 2009) and the packing
//! by bit-matrix transposition with SWAPMOVE described by Adomnicai and Peyrin
//! ("Fixslicing AES-like ciphers", TCHES 2021), without their fixsliced round
//! structure: every round here applies ShiftRows directly.

use zeroize::Zeroize;

/// Four AES states in bitsliced form (see the module docs for the layout).
pub(crate) type State = [u64; 8];

/// Number of blocks a [`State`] holds.
pub(super) const LANES: usize = 4;

/// Pack four blocks into `q`, overwriting it in place.
pub(super) fn pack(blocks: &[[u8; 16]; LANES], q: &mut State) {
    for (j, word) in q.iter_mut().enumerate() {
        let block = &blocks[j % LANES];
        let mut bytes = [0u8; 8];
        for (m, byte) in bytes.iter_mut().enumerate() {
            *byte = block[byte_index(j, m)];
        }
        *word = u64::from_le_bytes(bytes);
        bytes.zeroize();
    }
    transpose(q);
}

/// Unpack a [`State`] into four blocks. Leaves `q` transposed back to bytes.
pub(super) fn unpack(q: &mut State, blocks: &mut [[u8; 16]; LANES]) {
    transpose(q);
    for (j, word) in q.iter().enumerate() {
        let block = &mut blocks[j % LANES];
        for (m, byte) in word.to_le_bytes().into_iter().enumerate() {
            block[byte_index(j, m)] = byte;
        }
    }
}

/// The byte of block `j % 4` that [`pack`] puts at byte `m` of word `j`
/// before the transpose, so that the transpose moves its bit `i` to bit
/// `8m + j = 16r + 4c + b` of word `i`.
const fn byte_index(j: usize, m: usize) -> usize {
    let row = m / 2;
    let column = 2 * (m % 2) + j / 4;
    row + 4 * column
}

/// Swap the bits of `q[a]` at `mask << shift` with the bits of `q[b]` at `mask`.
fn swap_move(q: &mut State, a: usize, b: usize, mask: u64, shift: u32) {
    let t = ((q[a] >> shift) ^ q[b]) & mask;
    q[b] ^= t;
    q[a] ^= t << shift;
}

/// Transpose each 8x8 bit matrix formed by byte `m` of the eight words, so
/// that bit `i` of byte `m` of word `j` trades places with bit `j` of byte `m`
/// of word `i`. The transpose is its own inverse.
pub(crate) fn transpose(q: &mut State) {
    for (a, b) in [(0, 1), (2, 3), (4, 5), (6, 7)] {
        swap_move(q, a, b, 0x5555_5555_5555_5555, 1);
    }
    for (a, b) in [(0, 2), (1, 3), (4, 6), (5, 7)] {
        swap_move(q, a, b, 0x3333_3333_3333_3333, 2);
    }
    for (a, b) in [(0, 4), (1, 5), (2, 6), (3, 7)] {
        swap_move(q, a, b, 0x0f0f_0f0f_0f0f_0f0f, 4);
    }
}

/// Encrypt the four blocks in `q` under `round_keys`, the bitsliced round
/// keys of FIPS 197 §5.1 (`N` = Nr + 1).
pub(super) fn encrypt<const N: usize>(round_keys: &[State; N], q: &mut State) {
    add_round_key(q, &round_keys[0]);
    for key in &round_keys[1..N - 1] {
        sub_bytes(q);
        shift_rows(q);
        mix_columns(q);
        add_round_key(q, key);
    }
    sub_bytes(q);
    shift_rows(q);
    add_round_key(q, &round_keys[N - 1]);
}

/// Decrypt the four blocks in `q` with the inverse cipher of FIPS 197 §5.3.
pub(super) fn decrypt<const N: usize>(round_keys: &[State; N], q: &mut State) {
    add_round_key(q, &round_keys[N - 1]);
    for key in round_keys[1..N - 1].iter().rev() {
        inv_shift_rows(q);
        inv_sub_bytes(q);
        add_round_key(q, key);
        inv_mix_columns(q);
    }
    inv_shift_rows(q);
    inv_sub_bytes(q);
    add_round_key(q, &round_keys[0]);
}

fn add_round_key(q: &mut State, key: &State) {
    for (word, key_word) in q.iter_mut().zip(key) {
        *word ^= key_word;
    }
}

/// ShiftRows: row `r` moves `r` columns left, a right rotation of its 16-bit
/// quarter by `4r` bits.
fn shift_rows(q: &mut State) {
    for word in q.iter_mut() {
        let x = *word;
        *word = (x & 0x0000_0000_0000_ffff)
            | ((x & 0x0000_0000_fff0_0000) >> 4)
            | ((x & 0x0000_0000_000f_0000) << 12)
            | ((x & 0x0000_ff00_0000_0000) >> 8)
            | ((x & 0x0000_00ff_0000_0000) << 8)
            | ((x & 0xf000_0000_0000_0000) >> 12)
            | ((x & 0x0fff_0000_0000_0000) << 4);
    }
}

/// InvShiftRows: row `r` moves `r` columns right.
fn inv_shift_rows(q: &mut State) {
    for word in q.iter_mut() {
        let x = *word;
        *word = (x & 0x0000_0000_0000_ffff)
            | ((x & 0x0000_0000_0fff_0000) << 4)
            | ((x & 0x0000_0000_f000_0000) >> 12)
            | ((x & 0x0000_ff00_0000_0000) >> 8)
            | ((x & 0x0000_00ff_0000_0000) << 8)
            | ((x & 0xfff0_0000_0000_0000) >> 4)
            | ((x & 0x000f_0000_0000_0000) << 12);
    }
}

/// Multiply every byte by `x` in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1`
/// (FIPS 197 §4.2.1).
fn xtime(a: &State) -> State {
    [
        a[7],
        a[0] ^ a[7],
        a[1],
        a[2] ^ a[7],
        a[3] ^ a[7],
        a[4],
        a[5],
        a[6],
    ]
}

/// Move row `r + rows` (mod 4) of every column into row `r`.
fn rotate_rows(a: &State, rows: u32) -> State {
    a.map(|word| word.rotate_right(16 * rows))
}

fn xor(a: &State, b: &State) -> State {
    core::array::from_fn(|i| a[i] ^ b[i])
}

/// MixColumns: `s'[r] = 2 s[r] + 3 s[r+1] + s[r+2] + s[r+3]`, computed as
/// `2 t[r] + s[r+1] + t[r+2]` with `t[r] = s[r] + s[r+1]`.
fn mix_columns(q: &mut State) {
    let next = rotate_rows(q, 1);
    let t = xor(q, &next);
    *q = xor(&xor(&xtime(&t), &next), &rotate_rows(&t, 2));
}

/// InvMixColumns. The inverse polynomial `{0b}x^3 + {0d}x^2 + {09}x + {0e}`
/// equals the MixColumns polynomial times `{04}x^2 + {05}` modulo `x^4 + 1`,
/// so InvMixColumns is `u[r] = s[r] + 4 (s[r] + s[r+2])` followed by
/// MixColumns.
fn inv_mix_columns(q: &mut State) {
    let t = xor(q, &rotate_rows(q, 2));
    *q = xor(q, &xtime(&xtime(&t)));
    mix_columns(q);
}

/// SubBytes on all 64 bytes: the Boyar–Peralta forward S-box circuit.
pub(crate) fn sub_bytes(q: &mut State) {
    let [u7, u6, u5, u4, u3, u2, u1, u0] = *q;

    let y14 = u3 ^ u5;
    let y13 = u0 ^ u6;
    let y9 = u0 ^ u3;
    let y8 = u0 ^ u5;
    let t0 = u1 ^ u2;
    let y1 = t0 ^ u7;
    let y4 = y1 ^ u3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ u0;
    let y5 = y1 ^ u6;
    let y3 = y5 ^ y8;
    let t1 = u4 ^ y12;
    let y15 = t1 ^ u5;
    let y20 = t1 ^ u1;
    let y6 = y15 ^ u7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = u7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = u0 ^ y16;

    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & u7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ y20;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ t14;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;
    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;
    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;

    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & u7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    let tc1 = z15 ^ z16;
    let tc2 = z10 ^ tc1;
    let tc3 = z9 ^ tc2;
    let tc4 = z0 ^ z2;
    let tc5 = z1 ^ z0;
    let tc6 = z3 ^ z4;
    let tc7 = z12 ^ tc4;
    let tc8 = z7 ^ tc6;
    let tc9 = z8 ^ tc7;
    let tc10 = tc8 ^ tc9;
    let tc11 = tc6 ^ tc5;
    let tc12 = z3 ^ z5;
    let tc13 = z13 ^ tc1;
    let tc14 = tc4 ^ tc12;
    let s3 = tc3 ^ tc11;
    let tc16 = z6 ^ tc8;
    let tc17 = z14 ^ tc10;
    let tc18 = tc13 ^ tc14;
    let s7 = !(z12 ^ tc18);
    let tc20 = z15 ^ tc16;
    let tc21 = tc2 ^ z11;
    let s0 = tc3 ^ tc16;
    let s6 = !(tc10 ^ tc18);
    let s4 = tc14 ^ s3;
    let s1 = !(s3 ^ tc16);
    let tc26 = tc17 ^ tc20;
    let s2 = !(tc26 ^ z17);
    let s5 = tc21 ^ tc17;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

/// InvSubBytes on all 64 bytes: the Boyar–Peralta inverse S-box circuit.
pub(crate) fn inv_sub_bytes(q: &mut State) {
    let [u7, u6, u5, u4, u3, u2, u1, u0] = *q;

    let y0 = u0 ^ u3;
    let y2 = !(u1 ^ u3);
    let y4 = u0 ^ y2;
    let rtl0 = u6 ^ u7;
    let y1 = y2 ^ rtl0;
    let y7 = !(u2 ^ y1);
    let rtl1 = u3 ^ u4;
    let y6 = !(u7 ^ rtl1);
    let y3 = y1 ^ rtl1;
    let rtl2 = !(u0 ^ u2);
    let y5 = u5 ^ rtl2;
    let sa1 = y0 ^ y2;
    let sa0 = y1 ^ y3;
    let sb1 = y4 ^ y6;
    let sb0 = y5 ^ y7;
    let ah = y0 ^ y1;
    let al = y2 ^ y3;
    let aa = sa0 ^ sa1;
    let bh = y4 ^ y5;
    let bl = y6 ^ y7;
    let bb = sb0 ^ sb1;
    let ab20 = sa0 ^ sb0;
    let ab22 = al ^ bl;
    let ab23 = y3 ^ y7;
    let ab21 = sa1 ^ sb1;

    let abcd1 = ah & bh;
    let rr1 = y0 & y4;
    let ph11 = ab20 ^ abcd1;
    let t01 = y1 & y5;
    let ph01 = t01 ^ abcd1;
    let abcd2 = al & bl;
    let r1 = y2 & y6;
    let pl11 = ab22 ^ abcd2;
    let r2 = y3 & y7;
    let pl01 = r2 ^ abcd2;
    let r3 = sa0 & sb0;
    let vr1 = aa & bb;
    let pr1 = vr1 ^ r3;
    let wr1 = sa1 & sb1;
    let qr1 = wr1 ^ r3;
    let ab0 = ph11 ^ rr1;
    let ab1 = ph01 ^ ab21;
    let ab2 = pl11 ^ r1;
    let ab3 = pl01 ^ qr1;
    let cp1 = ab0 ^ pr1;
    let cp2 = ab1 ^ qr1;
    let cp3 = ab2 ^ pr1;
    let cp4 = ab3 ^ ab23;

    let tinv1 = cp3 ^ cp4;
    let tinv2 = cp3 & cp1;
    let tinv3 = cp2 ^ tinv2;
    let tinv4 = cp1 ^ cp2;
    let tinv5 = cp4 ^ tinv2;
    let tinv6 = tinv5 & tinv4;
    let tinv7 = tinv3 & tinv1;
    let d2 = cp4 ^ tinv7;
    let d0 = cp2 ^ tinv6;
    let tinv8 = cp1 & cp4;
    let tinv9 = tinv4 & tinv8;
    let tinv10 = tinv4 ^ tinv2;
    let d1 = tinv9 ^ tinv10;
    let tinv11 = cp2 & cp3;
    let tinv12 = tinv1 & tinv11;
    let tinv13 = tinv1 ^ tinv2;
    let d3 = tinv12 ^ tinv13;
    let sd1 = d1 ^ d3;
    let sd0 = d0 ^ d2;
    let dl = d0 ^ d1;
    let dh = d2 ^ d3;
    let dd = sd0 ^ sd1;

    let abcd3 = dh & bh;
    let rr2 = d3 & y4;
    let t02 = d2 & y5;
    let abcd4 = dl & bl;
    let r4 = d1 & y6;
    let r5 = d0 & y7;
    let r6 = sd0 & sb0;
    let vr2 = dd & bb;
    let wr2 = sd1 & sb1;
    let abcd5 = dh & ah;
    let r7 = d3 & y0;
    let r8 = d2 & y1;
    let abcd6 = dl & al;
    let r9 = d1 & y2;
    let r10 = d0 & y3;
    let r11 = sd0 & sa0;
    let vr3 = dd & aa;
    let wr3 = sd1 & sa1;
    let ph12 = rr2 ^ abcd3;
    let ph02 = t02 ^ abcd3;
    let pl12 = r4 ^ abcd4;
    let pl02 = r5 ^ abcd4;
    let pr2 = vr2 ^ r6;
    let qr2 = wr2 ^ r6;
    let p0 = ph12 ^ pr2;
    let p1 = ph02 ^ qr2;
    let p2 = pl12 ^ pr2;
    let p3 = pl02 ^ qr2;
    let ph13 = r7 ^ abcd5;
    let ph03 = r8 ^ abcd5;
    let pl13 = r9 ^ abcd6;
    let pl03 = r10 ^ abcd6;
    let pr3 = vr3 ^ r11;
    let qr3 = wr3 ^ r11;
    let p4 = ph13 ^ pr3;
    let s7 = ph03 ^ qr3;
    let p6 = pl13 ^ pr3;
    let p7 = pl03 ^ qr3;

    let s3 = p1 ^ p6;
    let s6 = p2 ^ p6;
    let s0 = p3 ^ p6;
    let x11 = p0 ^ p2;
    let s5 = s0 ^ x11;
    let x13 = p4 ^ p7;
    let x14 = x11 ^ x13;
    let s1 = s3 ^ x14;
    let x16 = p1 ^ s7;
    let s2 = x14 ^ x16;
    let x18 = p0 ^ p4;
    let x19 = s5 ^ x16;
    let s4 = x18 ^ x19;

    *q = [s7, s6, s5, s4, s3, s2, s1, s0];
}

/// Apply an affine map over GF(2) to every byte: bit `i` of each output byte
/// is the parity of `rows[i]` AND the input byte, then XOR `constant`.
/// Camellia's and ARIA's S-boxes are [`sub_bytes`] or [`inv_sub_bytes`]
/// between such maps. `rows` and `constant` are public constants, so the
/// bit tests compile away.
#[inline(always)]
pub(crate) fn affine(q: &State, rows: &[u8; 8], constant: u8) -> State {
    core::array::from_fn(|i| {
        let mut plane = 0;
        for (j, word) in q.iter().enumerate() {
            if (rows[i] >> j) & 1 == 1 {
                plane ^= word;
            }
        }
        if (constant >> i) & 1 == 1 {
            !plane
        } else {
            plane
        }
    })
}

/// The byte an affine map from [`affine`] takes `x` to, for constants.
pub(crate) const fn affine_byte(rows: &[u8; 8], constant: u8, x: u8) -> u8 {
    let mut out = 0;
    let mut i = 0;
    while i < 8 {
        out |= (((rows[i] & x).count_ones() & 1) as u8) << i;
        i += 1;
    }
    out ^ constant
}

#[cfg(test)]
mod tests {
    use super::{LANES, State, inv_sub_bytes, pack, sub_bytes, unpack};

    /// Multiply in GF(2^8) modulo the AES polynomial, bit by bit. Test-only:
    /// it branches on its inputs.
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0;
        while b != 0 {
            if b & 1 == 1 {
                product ^= a;
            }
            let carry = a & 0x80 != 0;
            a <<= 1;
            if carry {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        product
    }

    /// The S-box from its definition (FIPS 197 §5.1.1): the multiplicative
    /// inverse (`a^254`, with 0 mapped to 0), then the affine transformation.
    fn sbox_by_definition(x: u8) -> u8 {
        let mut inverse = 1u8;
        for _ in 0..254 {
            inverse = gf_mul(inverse, x);
        }
        let b = if x == 0 { 0 } else { inverse };
        b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
    }

    /// Apply `circuit` to all 256 byte values, 64 at a time.
    fn table(circuit: fn(&mut State)) -> [u8; 256] {
        let mut out = [0u8; 256];
        for (chunk_index, chunk) in out
            .as_chunks_mut::<{ 16 * LANES }>()
            .0
            .iter_mut()
            .enumerate()
        {
            let mut blocks = [[0u8; 16]; LANES];
            for (index, byte) in blocks.as_flattened_mut().iter_mut().enumerate() {
                *byte = byte_value(chunk_index * 64 + index);
            }
            let mut q = [0; 8];
            pack(&blocks, &mut q);
            circuit(&mut q);
            unpack(&mut q, &mut blocks);
            chunk.copy_from_slice(blocks.as_flattened());
        }
        out
    }

    /// The byte `index` names, for indices below 256.
    fn byte_value(index: usize) -> u8 {
        u8::try_from(index).unwrap_or(u8::MAX)
    }

    #[test]
    fn sub_bytes_matches_the_sbox_definition_for_every_byte() {
        let expected: [u8; 256] = core::array::from_fn(|x| sbox_by_definition(byte_value(x)));
        assert_eq!(table(sub_bytes), expected);
    }

    #[test]
    fn inv_sub_bytes_inverts_the_sbox_definition_for_every_byte() {
        let inverse = table(inv_sub_bytes);
        let round_trip: [u8; 256] =
            core::array::from_fn(|x| inverse[usize::from(sbox_by_definition(byte_value(x)))]);
        assert_eq!(round_trip, core::array::from_fn(byte_value));
    }

    #[test]
    fn sbox_definition_matches_fips_197_example() {
        // FIPS 197 §5.1.1: S-box({53}) = {ed}.
        assert_eq!(sbox_by_definition(0x53), 0xed);
    }

    #[test]
    fn unpack_inverts_pack() {
        let mut blocks = [[0u8; 16]; LANES];
        for (index, byte) in blocks.as_flattened_mut().iter_mut().enumerate() {
            *byte = byte_value((index * 7 + 3) % 256);
        }
        let mut q = [0; 8];
        pack(&blocks, &mut q);
        let mut out = [[0u8; 16]; LANES];
        unpack(&mut q, &mut out);
        assert_eq!(out, blocks);
    }
}
