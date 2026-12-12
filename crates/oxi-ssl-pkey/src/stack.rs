//! The stack wipe that follows every operation on a secret key.

use zeroize::Zeroize;

/// Runs `f`, which computes with secrets, in a stack frame below the
/// caller's, then overwrites `WORDS` 64-bit words of the stack below the
/// caller with zeros.
///
/// Wiping named values cannot reach the copies the compiler makes of them:
/// register spills, moved-from slots, and the temporaries of the field
/// arithmetic. They all sit in the frames `f` used, which are dead when it
/// returns, so one wipe of that region clears them. Each caller sizes `WORDS`
/// at about one and a half times the deepest stack its operations use on
/// x86-64, measured by painting the stack.
///
/// An unoptimized build keeps every temporary in its own slot and goes
/// several times deeper. RSA, DH, and ML-DSA measure a build with debug
/// assertions too and wipe that much there, under `cfg(debug_assertions)`.
/// The residue test (`docs/research/residue.md`) finds no RSA or DH secret
/// in the release build or in the build with debug assertions `cargo test`
/// makes; with this wipe emptied it finds RSA's on the dead stack in both
/// builds and DH's in the release build. X25519, X448, Ed25519, Ed448, the
/// NIST P-curves, and SLH-DSA size for a release build only, so in a debug
/// build their wipe is partial.
pub(crate) fn wiping_stack<const WORDS: usize, T>(f: impl FnOnce() -> T) -> T {
    let out = run_below(f);
    wipe_stack::<WORDS>();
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
