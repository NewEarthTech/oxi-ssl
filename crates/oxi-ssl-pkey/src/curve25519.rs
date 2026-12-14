//! Arithmetic over the field of integers modulo 2^255 - 19 and on curve25519 and edwards25519 (RFC 7748, RFC 8032).

mod base_table;
pub(crate) mod edwards;
mod field;
pub(crate) mod montgomery;
pub(crate) mod scalar;

/// The stack an X25519 or Ed25519 operation may use, in 64-bit words: at least
/// one and a half times the 3,224 bytes an operation writes below its wipe in
/// the deepest of the three x86-64 builds the depth test measures
/// (`docs/research/residue.md`, "Stack depth"). Signing is the deepest.
const STACK_WORDS: usize = 1152;

/// Runs `f`, which computes with secrets, then zeroes the stack it used
/// (`crate::stack::wiping_stack`).
pub(crate) fn wiping_stack<T>(f: impl FnOnce() -> T) -> T {
    crate::stack::wiping_stack::<STACK_WORDS, T>(f)
}
