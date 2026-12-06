//! A file of the probe crate outside the self-test's scan scope, which is
//! `src/lib.rs`: its code is this file's, which the scans whose scope holds
//! it cover.

use core::hint::black_box;

/// A branch on its argument, kept out of line.
#[inline(never)]
pub fn branch_here(x: u8) -> u8 {
    if x == 0x96 { black_box(4) } else { 0 }
}
