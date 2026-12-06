//! Code two crates away from the constant-time scanner's self-test probes,
//! `oxi-ssl-ct-probes`: `oxi-ssl-ct-outside` calls it, and the scanner reads
//! it in this crate's own IR when it reads that crate's.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// A copy of the bytes the pointer `key` points to points to, returned in
/// memory.
#[inline(never)]
pub fn copy_far(key: &&[u8; 32]) -> [u8; 32] {
    **key
}
