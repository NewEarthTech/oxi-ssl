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
/// at least one and a half times the deepest its operations write below the
/// wipe on x86-64, which the depth test measures with the wipe emptied in a
/// release build, in the build with debug assertions `cargo test` makes, and
/// in the x86-64-v3 build; with the wipes in place it checks that no
/// operation writes below its wipe in any of them (`docs/research/residue.md`,
/// "Stack depth").
///
/// An unoptimized build keeps every temporary in its own slot and goes
/// deeper. RSA, DH, and ML-DSA wipe more under `cfg(debug_assertions)`, RSA
/// and DH by a static bound over the unoptimized call graph; the other
/// families take one size. No unoptimized build is measured, so there the
/// wipe may be partial. The residue test (`docs/research/residue.md`) finds
/// no RSA or DH secret in the release build or in `cargo test`'s build; with
/// this wipe emptied it finds RSA's on the dead stack in both builds and DH's
/// in the release build.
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
