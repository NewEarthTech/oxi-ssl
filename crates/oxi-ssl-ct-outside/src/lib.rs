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

/// Review probe: a view holding a pointer to secret bytes.
pub struct KeyRef<'a> {
    /// The key.
    pub key: &'a [u8; 32],
}

/// Review probe: returns a copy of the key the view points to, in memory.
#[inline(never)]
pub fn copy_key(r: &KeyRef<'_>) -> [u8; 32] {
    *r.key
}

/// Review probe: returns a copy of the first 32 heap bytes, in memory.
#[inline(never)]
pub fn copy_boxed(b: &Boxed) -> [u8; 32] {
    let mut o = [0u8; 32];
    for (x, y) in o.iter_mut().zip(b.0.iter()) {
        *x = *y;
    }
    o
}

/// Review probe: a generic value whose Drop impl branches on it.
pub struct Leaky<T: Copy + Into<u8>>(pub T);

impl<T: Copy + Into<u8>> Drop for Leaky<T> {
    fn drop(&mut self) {
        if self.0.into() == 0x42 {
            black_box(7u8);
        }
    }
}

/// Review probe: stores `v` in the atomic `p` points to.
#[inline(never)]
pub fn put_far(p: &&core::sync::atomic::AtomicU8, v: u8) {
    p.store(v, core::sync::atomic::Ordering::Relaxed);
}

/// The first byte of the key `r` points to.
#[inline(never)]
pub fn key_byte(r: &KeyRef<'_>) -> u8 {
    r.key[0]
}

/// Writes the first byte of `s` into one of the buffers `ps` points to,
/// picked by `n`.
#[inline(never)]
pub fn fill_picked(ps: &mut [&mut [u8; 8]; 2], n: usize, s: &[u8; 32]) {
    ps[n % 2][0] = s[0];
}

/// A buffer's address kept on the heap, with a byte to write into it.
pub struct Kept<'a>(pub Box<(&'a mut [u8; 8], u8)>);

/// Keeps `b` on the heap, with the first byte of `s` to write into it.
#[inline(never)]
pub fn keep_for<'a>(b: &'a mut [u8; 8], s: &[u8; 32]) -> Kept<'a> {
    Kept(Box::new((b, s[0])))
}

/// Writes the byte `kept` holds into the buffer it holds.
#[inline(never)]
pub fn write_kept(kept: Kept<'_>) {
    let (b, v) = *kept.0;
    b[0] = v;
}

/// Writes the first byte of `s` into the buffer two pointers away from `p`.
#[inline(never)]
pub fn fill_far(p: &mut &mut &mut [u8; 8], s: &[u8; 32]) {
    p[0] = s[0];
}

/// A buffer's address kept on the heap.
pub struct Held<'a>(pub Box<&'a mut [u8; 8]>);

/// Keeps `b` on the heap.
#[inline(never)]
pub fn keep(b: &mut [u8; 8]) -> Held<'_> {
    Held(Box::new(b))
}

/// Writes the first byte of `s` into the buffer `kept` holds.
#[inline(never)]
pub fn fill_kept(kept: Held<'_>, s: &[u8; 32]) {
    let b = *kept.0;
    b[0] = s[0];
}

/// A cursor over a buffer, larger than two words, so that it is returned
/// in memory.
pub struct Cursor<'a> {
    /// The buffer.
    pub buf: &'a mut [u8; 8],
    /// Where the next byte goes.
    pub at: usize,
    /// Bytes written.
    pub written: usize,
}

/// A cursor at the start of `buf`.
#[inline(never)]
pub fn cursor(buf: &mut [u8; 8]) -> Cursor<'_> {
    Cursor {
        buf,
        at: 0,
        written: 0,
    }
}

/// Writes the first byte of `s` where `c` is.
#[inline(never)]
pub fn put_at(c: &mut Cursor<'_>, s: &[u8; 32]) {
    c.buf[c.at % 8] = s[0];
    c.at += 1;
    c.written += 1;
}

/// The first byte of the copy that [`oxi_ssl_ct_farther::copy_far`]
/// returns in memory of the bytes `key` points to.
#[inline(never)]
pub fn first_far(key: &&[u8; 32]) -> u8 {
    oxi_ssl_ct_farther::copy_far(key)[0]
}

/// [`oxi_ssl_ct_farther::tripled`] of `x`, which compiles that generic
/// function into this crate for a `u8`.
#[inline(never)]
pub fn tripled_here(x: u8) -> u8 {
    oxi_ssl_ct_farther::tripled(x)
}
