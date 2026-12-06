//! Code outside the crate that the constant-time scanner's self-test scans,
//! `oxi-ssl-ct-probes`: an inline function and generic functions, which the
//! probes compile into their own crate, as a crate's code reaches another's,
//! and plain functions the probes call here, which the scanner reads in this
//! crate's own IR.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::boxed::Box;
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

/// Bytes on the heap.
pub struct Boxed(pub Box<[u8]>);

/// Swaps the bytes of `a` and `b` where `choice` is 1, without a branch on
/// it; the two buffers stay where they are.
#[inline(never)]
pub fn swap_bytes(a: &mut Boxed, b: &mut Boxed, choice: u8) {
    let mask = black_box(0u8.wrapping_sub(choice & 1));
    for (x, y) in a.0.iter_mut().zip(b.0.iter_mut()) {
        let t = (*x ^ *y) & mask;
        *x ^= t;
        *y ^= t;
    }
}

/// Writes the first byte of `s` where `out` points.
#[inline(never)]
pub fn store_first(out: &mut u8, s: &[u8; 32]) {
    *out = s[0];
}

/// Writes where `out` points the first byte of a buffer of `n` threes it
/// allocates.
#[inline(never)]
pub fn heap_byte(out: &mut u8, n: usize) {
    let buffer = alloc::vec![3u8; n.max(1)];
    *out = black_box(&buffer).first().copied().unwrap_or(0);
}
