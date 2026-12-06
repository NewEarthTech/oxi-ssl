//! Code outside the crate that the constant-time scanner's self-test scans,
//! `oxi-ssl-ct-probes`: an inline function and generic functions, which the
//! probes compile into their own crate, as a crate's code reaches another's,
//! and a plain function the probes call here.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::hint::black_box;

/// A branch on its argument, always inlined into the caller.
#[inline(always)]
pub fn branch_inline(x: u8) -> u8 {
    if x == 0xa5 { black_box(2) } else { 0 }
}

/// A branch on its argument, compiled out of line into the crate that calls
/// it.
#[inline(never)]
pub fn branch_outline<T: Into<u8>>(x: T) -> u8 {
    if x.into() == 0xc3 { black_box(3) } else { 0 }
}

/// Passes its argument on to [`branch_outline`], out of line.
#[inline(never)]
pub fn forward<T: Into<u8>>(x: T) -> u8 {
    black_box(branch_outline(x.into() ^ 1))
}

/// Mixes `x` into a value without a branch on it; branches only on `n`.
#[inline(never)]
pub fn mix<T: Into<u8>>(x: T, n: usize) -> u8 {
    let x = x.into();
    if n > 3 { black_box(x ^ 0x11) } else { x }
}

/// Returns its argument, from this crate.
#[inline(never)]
pub fn echo(x: u8) -> u8 {
    black_box(x)
}
