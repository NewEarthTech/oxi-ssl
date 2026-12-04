//! The X25519 function on the Montgomery curve v^2 = u^3 + 486662 u^2 + u
//! (RFC 7748, section 5).

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use super::field::Fe;

/// (486662 - 2) / 4.
const A24: u32 = 121_665;

/// Multiplies the point with u-coordinate `u` by the clamped `scalar` and
/// returns the u-coordinate of the result, with the Montgomery ladder.
pub(crate) fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = Fe::from_bytes(u);
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = Choice::from(0);
    for t in (0..255).rev() {
        let bit = Choice::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= bit;
        Fe::conditional_swap(&mut x2, &mut x3, swap);
        Fe::conditional_swap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = x2.add(&z2);
        let aa = a.square();
        let b = x2.sub(&z2);
        let bb = b.square();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).square();
        z3 = x1.mul(&da.sub(&cb).square());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&e.mul_small(A24)));
    }
    Fe::conditional_swap(&mut x2, &mut x3, swap);
    Fe::conditional_swap(&mut z2, &mut z3, swap);

    let out = x2.mul(&z2.invert()).to_bytes();
    k.zeroize();
    for fe in [&mut x2, &mut z2, &mut x3, &mut z3] {
        fe.zeroize();
    }
    out
}
