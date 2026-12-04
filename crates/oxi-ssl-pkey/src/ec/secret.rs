//! Secret scalars (private keys `d`, ECDSA nonces `k`, and the values
//! signing derives from them), and the stack wipe that follows every
//! operation on them.

use zeroize::Zeroize;

use super::Curve;
use super::curves::{Params, Scalar};

/// Runs `f`, which computes with secrets, in a stack frame below the
/// caller's, then overwrites the stack below the caller with zeros.
///
/// Wiping named values cannot reach the copies the compiler makes of them:
/// register spills, moved-from slots, and the temporaries of the field
/// arithmetic. They all sit in the frames `f` used, which are dead when it
/// returns, so one wipe of that region clears them. Each curve's wipe is
/// about one and a half times the deepest stack its operations use in a
/// release build on x86-64 (6.5, 7, and 12.5 KiB). A debug build uses more
/// stack, so there the wipe is partial.
pub(crate) fn wiping_stack<T>(curve: Curve, f: impl FnOnce() -> T) -> T {
    let out = run_below(f);
    match curve {
        Curve::P256 => wipe_stack::<1024>(),
        Curve::P384 => wipe_stack::<1536>(),
        Curve::P521 => wipe_stack::<2304>(),
    }
    out
}

#[inline(never)]
fn run_below<T>(f: impl FnOnce() -> T) -> T {
    f()
}

#[inline(never)]
fn wipe_stack<const WORDS: usize>() {
    let mut stack = [0u64; WORDS];
    stack.zeroize();
}

/// A scalar that must stay secret. It is neither `Copy` nor `Clone`, its
/// constructors parse straight into its own storage, and it zeroizes on drop,
/// as does every `SecretScalar` its arithmetic returns.
pub(crate) struct SecretScalar<C: Params<N>, const N: usize>(Scalar<C, N>);

impl<C: Params<N>, const N: usize> SecretScalar<C, N> {
    pub(crate) const ZERO: Self = Self(Scalar::<C, N>::ZERO);

    /// Parses a big-endian value of exactly the order's length, or None
    /// when the length is wrong or the value is outside `[1, n - 1]`.
    pub(crate) fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        let mut secret = Self::ZERO;
        secret.assign_be_bytes(bytes).then_some(secret)
    }

    /// Parses a big-endian value of exactly the order's length into `self`,
    /// and says whether the length was right and the value is in
    /// `[1, n - 1]`.
    pub(crate) fn assign_be_bytes(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() != C::CURVE.order_len() {
            return false;
        }
        let below = self.0.assign_be_bytes(bytes);
        bool::from(below & !self.0.is_zero())
    }

    /// Sets `self` to `c + 1` for a big-endian candidate `c`, and says
    /// whether `c <= n - 2`: the last step of FIPS 186-5's rejection sampling
    /// (appendices A.2.2 and A.3.2).
    pub(crate) fn assign_candidate(&mut self, c: &[u8]) -> bool {
        let below = self.0.assign_be_bytes(c);
        self.0 = self.0.add(&Scalar::<C, N>::ONE);
        bool::from(below & !self.0.is_zero())
    }

    pub(crate) fn invert(&self) -> Self {
        Self(self.0.invert())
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
