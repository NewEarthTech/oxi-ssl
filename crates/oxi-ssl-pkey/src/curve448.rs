//! Arithmetic over the field of integers modulo 2^448 - 2^224 - 1 and on curve448 and edwards448 (RFC 7748, RFC 8032).

pub(crate) mod edwards;
mod field;
pub(crate) mod montgomery;
pub(crate) mod scalar;

/// The stack an X448 or Ed448 operation may use, in 64-bit words: at least one
/// and a half times the 7,544 bytes an operation writes below its wipe in the
/// deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). Building a signing key from its
/// seed is the deepest.
const STACK_WORDS: usize = 1536;

/// Runs `f`, which computes with secrets, then zeroes the stack it used
/// (`crate::stack::wiping_stack`).
pub(crate) fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    crate::stack::wiping_stack::<STACK_WORDS, T>(f)
}
