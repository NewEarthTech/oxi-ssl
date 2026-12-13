//! The stack wipe that follows every operation on a secret key.

use zeroize::Zeroize;

/// The stack the key derivation functions added with the MD5, RIPEMD-160,
/// BLAKE2, and Keccak digests may use below their caller, in 64-bit words: one
/// and a half times the 1,944 bytes the deepest of them, the TLS 1.3 KDF,
/// writes over any digest below its wipe in the deepest of the three x86-64
/// builds the depth test measures (`docs/research/residue.md`, "Stack depth").
/// The residue test (`docs/research/residue.md`) runs PBKDF2, HKDF, SSKDF,
/// X9.63, the TLS PRF, KBKDF, SSHKDF, and HMAC-DRBG-KDF over MD5, RIPEMD-160,
/// BLAKE2b-512, BLAKE2s-256, and SHA3-256 and finds no copy of a secret after
/// them.
pub(crate) const KDF_STACK_WORDS: usize = 365;

/// Runs `f`, which computes with secrets, in a stack frame below the
/// caller's, then overwrites `WORDS` 64-bit words of the stack below the
/// caller with zeros.
///
/// Wiping named values cannot reach the copies the compiler makes of them:
/// register spills, moved-from slots, and the temporaries of the field
/// arithmetic. They all sit in the frames `f` used, which are dead when it
/// returns, so one wipe of that region clears them. Each caller sizes `WORDS`
/// at about one and a half times the deepest stack its operations use in a
/// release build on x86-64. A debug build uses more stack, so there the wipe
/// is partial.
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
