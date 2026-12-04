//! Arithmetic over the field of integers modulo 2^448 - 2^224 - 1 and on curve448 and edwards448 (RFC 7748, RFC 8032).

pub(crate) mod edwards;
mod field;
pub(crate) mod montgomery;
pub(crate) mod scalar;

/// The stack an X448 or Ed448 operation may use, in 64-bit words:
/// one and a half times the deepest a release build on x86-64 reaches
/// (8 KiB, for signing).
const STACK_WORDS: usize = 1536;

/// Runs `f`, which computes with secrets, then zeroes the stack it used
/// (`crate::stack::wiping_stack`).
pub(crate) fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    crate::stack::wiping_stack::<STACK_WORDS, T>(f)
}
