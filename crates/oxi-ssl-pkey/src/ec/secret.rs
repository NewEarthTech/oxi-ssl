//! Secret scalars (private keys `d`, ECDSA nonces `k`, and the values
//! signing derives from them), and the stack wipe that follows every
//! operation on them.

use subtle::{Choice, ConditionallySelectable};
use zeroize::Zeroize;

use super::Curve;
use super::curves::{Params, Scalar};
use super::residue::Modulus;
use crate::reveal::reveal;

/// Runs `f`, which computes with secrets, then zeroes the stack it used
/// (`crate::stack::wiping_stack`): 8192, 9856, and 13,312 bytes for P-256,
/// P-384, and P-521. Each covers one and a quarter times the static bound on
/// thumbv7em (6348, 7836, and 9468 bytes, from `scripts/stack-bound.py`;
/// deterministic signing is the deepest) and at least one and a half times
/// the deepest the curve's operations write below the wipe on x86-64: 3,392,
/// 4,808, and 7,192 bytes, for ECDH, in the deepest of the three builds the
/// depth test measures (`docs/research/residue.md`, "Stack depth"). The wipe writes all of its region, so it is
/// also most of the free stack a caller needs (the module documentation,
/// "Stack").
pub(crate) fn wiping_stack<T>(curve: Curve, f: impl FnOnce() -> T) -> T {
    match curve {
        Curve::P256 => crate::stack::wiping_stack::<1024, T>(f),
        Curve::P384 => crate::stack::wiping_stack::<1232, T>(f),
        Curve::P521 => crate::stack::wiping_stack::<1664, T>(f),
    }
}

/// A scalar that must stay secret. It is neither `Copy` nor `Clone`, its
/// constructors parse straight into its own storage, and it zeroizes on drop,
/// as does every `SecretScalar` its arithmetic returns.
pub(crate) struct SecretScalar<C: Params<N>, const N: usize>(Scalar<C, N>);

impl<C: Params<N>, const N: usize> SecretScalar<C, N> {
    pub(crate) const ZERO: Self = Self(Scalar::<C, N>::ZERO);

    /// Parses a big-endian value of exactly the order's length, or None
    /// when the length is wrong or the value is outside `[1, n - 1]`.
    #[cfg(test)]
    pub(crate) fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        let mut secret = Self::ZERO;
        secret.assign_be_bytes(bytes).then_some(secret)
    }

    /// Parses a big-endian value of exactly the order's length into `self`,
    /// and says whether the length was right and the value is in
    /// `[1, n - 1]`, which the caller reports ([`reveal`]). Kept out of line
    /// so that the constant-time scan (`scripts/ct-scans/ec.scan`) can start
    /// at it with `bytes` secret for every curve.
    #[inline(never)]
    pub(crate) fn assign_be_bytes(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() != C::CURVE.order_len() {
            return false;
        }
        let below = self.0.assign_be_bytes(bytes);
        reveal(below & !self.0.is_zero())
    }

    /// Sets `self` to `c + 1` for the big-endian candidate `c`, random bytes
    /// at the order's length with the bits above the order's bit length
    /// cleared here, and says whether `c <= n - 2`: the last steps of
    /// FIPS 186-5's rejection sampling (appendices A.2.2 and A.3.2), whose
    /// rejections show ([`reveal`]). Kept
    /// out of line so that the constant-time scan
    /// (`scripts/ct-scans/ec.scan`) can start at it with `c` secret.
    #[inline(never)]
    pub(crate) fn assign_candidate(&mut self, c: &mut [u8]) -> bool {
        let excess_bits = 8 * C::CURVE.order_len() - <C::Order as Modulus<N>>::BITS;
        if let Some(top) = c.first_mut() {
            *top &= 0xff >> excess_bits;
        }
        let below = self.0.assign_be_bytes(c);
        self.0 = self.0.add(&Scalar::<C, N>::ONE);
        !reveal(!(below & !self.0.is_zero()))
    }

    pub(crate) fn invert(&self) -> Self {
        Self(self.0.invert())
    }

    /// `min(self, n - self)`, and whether it is `n - self`: whether `self`
    /// is above `(n - 1) / 2`. Constant time.
    pub(crate) fn fold_half(&self) -> (Self, Choice) {
        let above = self.0.is_above_half();
        let mut negated = self.0.neg();
        let folded = Self(Scalar::<C, N>::conditional_select(&self.0, &negated, above));
        negated.zeroize();
        (folded, above)
    }

    pub(crate) fn mul(&self, rhs: &Scalar<C, N>) -> Self {
        Self(self.0.mul(rhs))
    }

    pub(crate) fn add(&self, rhs: &Scalar<C, N>) -> Self {
        Self(self.0.add(rhs))
    }

    /// The value itself, for a result the caller publishes, such as ECDSA's
    /// `s`.
    pub(crate) fn expose(&self) -> &Scalar<C, N> {
        &self.0
    }

    pub(crate) fn write_be_bytes(&self, out: &mut [u8]) {
        self.0.write_be_bytes(out);
    }
}

impl<C: Params<N>, const N: usize> Zeroize for SecretScalar<C, N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<C: Params<N>, const N: usize> Drop for SecretScalar<C, N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroize;

    use super::super::curves::P521;
    use super::SecretScalar;

    #[test]
    fn zeroize_leaves_zero() {
        let mut secret = SecretScalar::<P521, 9>::from_be_bytes(&[0x01; 66]).unwrap();
        secret.zeroize();
        let mut bytes = [0xff; 66];
        secret.write_be_bytes(&mut bytes);
        assert_eq!(bytes, [0; 66]);
    }
}
