//! Arithmetic over the field of integers modulo 2^255 - 19 and on curve25519 and edwards25519 (RFC 7748, RFC 8032).

pub(crate) mod edwards;
mod field;
pub(crate) mod montgomery;
pub(crate) mod scalar;

use zeroize::Zeroize;

/// The stack an X25519 or Ed25519 operation may use, in 64-bit words:
/// one and a half times the deepest a release build on x86-64 reaches
/// (6 KiB, for signing).
const STACK_WORDS: usize = 1152;

/// Runs `f`, which computes with secrets, in a stack frame below the
/// caller's, then overwrites the stack below the caller with zeros.
///
/// Wiping named values cannot reach the copies the compiler makes of them:
/// register spills, moved-from slots, and the copy of a hash state that a
/// by-value `finalize` leaves, which holds the seed or the nonce prefix the
/// hash absorbed. They all sit in the frames `f` used, which are dead when
/// it returns, so one wipe of that region clears them. A debug build uses
/// more stack, so there the wipe is partial.
pub(crate) fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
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
