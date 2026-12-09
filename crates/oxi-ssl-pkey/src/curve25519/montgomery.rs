//! The X25519 function on the Montgomery curve v^2 = u^3 + 486662 u^2 + u
//! (RFC 7748, section 5).

use subtle::Choice;
use zeroize::Zeroize;

use super::edwards;
use super::field::{Fe, Loose};
use super::scalar::Scalar;

/// (486662 - 2) / 4.
const A24: u32 = 121_665;

/// Multiplies the point with u-coordinate `u` by the clamped `scalar` with
/// the Montgomery ladder, and writes the u-coordinate of the result to
/// `out`. Every working value lives in one [`Ladder`], zeroized when the
/// ladder ends, the result goes straight to `out`, and the stack the ladder
/// used is zeroed.
pub(crate) fn x25519(scalar: &[u8; 32], u: &[u8; 32], out: &mut [u8; 32]) {
    super::wiping_stack(|| ladder(scalar, u, out));
}

/// Writes X25519(`scalar`, 9), the public key, to `out`. The base point
/// u = 9 is the image of the edwards25519 base point B (RFC 7748, section
/// 4.1), and B has prime order L, so the result is the u-coordinate of
/// [k mod L] B for the clamped k, which the constant-time fixed-base
/// multiplication on edwards25519 computes faster than the ladder. The
/// clamped bytes are zeroized, the reduced scalar zeroizes on drop, and the
/// stack the multiplication used is zeroed.
pub(crate) fn x25519_base(scalar: &[u8; 32], out: &mut [u8; 32]) {
    super::wiping_stack(|| {
        let mut clamped = *scalar;
        clamp(&mut clamped);
        let mut k = Scalar::ZERO;
        k.assign_bytes_mod_order(&clamped);
        clamped.zeroize();
        edwards::write_base_montgomery_u(&k, out);
    });
}

/// Clears the three low bits and the top bit and sets bit 254, as
/// RFC 7748, section 5, decodes a scalar.
fn clamp(k: &mut [u8; 32]) {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

fn ladder(scalar: &[u8; 32], u: &[u8; 32], out: &mut [u8; 32]) {
    let mut s = Ladder {
        k: *scalar,
        x1: Fe::from_bytes(u),
        x2: Fe::ONE,
        z2: Fe::ZERO,
        x3: Fe::from_bytes(u),
        z3: Fe::ONE,
        a: Loose::ZERO,
        aa: Fe::ZERO,
        b: Loose::ZERO,
        bb: Fe::ZERO,
        e: Loose::ZERO,
        c: Loose::ZERO,
        d: Loose::ZERO,
        da: Fe::ZERO,
        cb: Fe::ZERO,
        t: Loose::ZERO,
    };
    clamp(&mut s.k);

    // One `Choice` per step, made from the XOR of two bits: each `Choice`
    // costs a call to `subtle`'s optimization barrier.
    let mut swap = 0u8;
    for t in (0..255).rev() {
        let bit = (s.k[t / 8] >> (t % 8)) & 1;
        let choice = Choice::from(swap ^ bit);
        Fe::conditional_swap(&mut s.x2, &mut s.x3, choice);
        Fe::conditional_swap(&mut s.z2, &mut s.z3, choice);
        swap = bit;
        s.step();
    }
    let choice = Choice::from(swap);
    Fe::conditional_swap(&mut s.x2, &mut s.x3, choice);
    Fe::conditional_swap(&mut s.z2, &mut s.z3, choice);

    s.z2 = s.z2.invert();
    s.x2 = s.x2.mul(&s.z2);
    s.x2.write_bytes(out);
}

/// The state of the ladder, all of it secret: the clamped scalar, the input
/// u-coordinate, the two points (x2 : z2) and (x3 : z3), and the
/// temporaries of one step, named as in RFC 7748, with `t` for the three
/// sums RFC 7748 does not name. Each sum and difference is [`Loose`], since
/// its one use is as a factor. Zeroized on drop.
struct Ladder {
    k: [u8; 32],
    x1: Fe,
    x2: Fe,
    z2: Fe,
    x3: Fe,
    z3: Fe,
    a: Loose,
    aa: Fe,
    b: Loose,
    bb: Fe,
    e: Loose,
    c: Loose,
    d: Loose,
    da: Fe,
    cb: Fe,
    t: Loose,
}

impl Ladder {
    /// One differential addition and doubling, writing every intermediate
    /// value into the state.
    fn step(&mut self) {
        self.a = self.x2.add_loose(&self.z2);
        self.aa = self.a.square();
        self.b = self.x2.sub_loose(&self.z2);
        self.bb = self.b.square();
        self.e = self.aa.sub_loose(&self.bb);
        self.c = self.x3.add_loose(&self.z3);
        self.d = self.x3.sub_loose(&self.z3);
        self.da = self.d.mul(&self.a);
        self.cb = self.c.mul(&self.b);
        // x3 = (DA + CB)^2 and z3 = x1 (DA - CB)^2.
        self.t = self.da.add_loose(&self.cb);
        self.x3 = self.t.square();
        self.t = self.da.sub_loose(&self.cb);
        self.z3 = self.t.square();
        self.z3 = self.x1.mul(&self.z3);
        // x2 = AA BB and z2 = E (AA + a24 E).
        self.x2 = self.aa.mul(&self.bb);
        self.z2 = self.e.mul_small(A24);
        self.t = self.z2.add_loose(&self.aa);
        self.z2 = self.e.mul(&self.t);
    }
}

impl Drop for Ladder {
    fn drop(&mut self) {
        self.k.zeroize();
        for fe in [
            &mut self.x1,
            &mut self.x2,
            &mut self.z2,
            &mut self.x3,
            &mut self.z3,
            &mut self.aa,
            &mut self.bb,
            &mut self.da,
            &mut self.cb,
        ] {
            fe.zeroize();
        }
        for loose in [
            &mut self.a,
            &mut self.b,
            &mut self.e,
            &mut self.c,
            &mut self.d,
            &mut self.t,
        ] {
            loose.zeroize();
        }
    }
}
