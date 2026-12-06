//! Probes for the constant-time scanner, `scripts/ct-taint.py`.
//!
//! Each probe is a small function that handles a secret. The self-test,
//! `scripts/ct-selftest.py`, roots each one on its own and scans this crate's
//! optimized LLVM IR for riscv64 and x86_64. Most probes do one thing the
//! scanner must report, a branch, select, memory index, division, or
//! variable-time call on a secret, each reached along one of the paths a
//! secret can take: a parameter, a pointer, a stack slot, a static, a callee,
//! or code outside the scanned file. The rest are constant-time and must stay
//! clean.
//!
//! The line `ct-selftest: PARAMS [OPTION VALUE]... => CLAUSE; CLAUSE...` in
//! each probe's documentation is its expectation. PARAMS are the probe's
//! secret parameters, named as the scanner names them; each OPTION, such as
//! `--declassify`, goes to the scanner with its VALUE. A CLAUSE may start with
//! `plain` or `strict`, for a scan without or with `--strict-calls`, and with
//! `riscv64` or `x86_64`; the rest of it is `clean` (no finding), `lists
//! NAME` (a call to NAME is listed among the calls given a secret), `no
//! TEXT` (no finding holds TEXT), or text that one finding must hold. Every
//! clause whose qualifiers match a run must hold.
//!
//! The scan's scope is this file. Code inlined or compiled here from the
//! standard library, a dependency (`subtle`) or another crate
//! (`oxi-ssl-ct-outside`) counts as the code of the scoped line that runs it;
//! [`neighbor`], another file of this crate, is left to the scans whose scope
//! holds it. Nothing uses this crate: it exists to be scanned.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod neighbor;

use alloc::boxed::Box;

use core::hint::black_box;
use core::sync::atomic::{AtomicU8, Ordering};
use subtle::{ConditionallySelectable, ConstantTimeEq, CtOption};

static SBOX: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).wrapping_mul(167).wrapping_add(13);
        i += 1;
    }
    t
};

/// A branch on a byte read through a pointer that the secret parameter
/// points to.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pa_ptr(s: &&[u8; 32]) -> u8 {
    if s[3] == 0x5a { black_box(1) } else { 0 }
}

/// A table lookup at a secret index, in a slice.
///
/// ct-selftest: s => load from a secret address
#[inline(never)]
pub fn pb_slice(s: &[u8; 32], t: &[u8; 256]) -> u8 {
    t[s[0] as usize]
}

/// A lookup at a secret index, in a stack array.
///
/// ct-selftest: s => load from a secret address
#[inline(never)]
pub fn pb_array(s: &[u8; 32]) -> u8 {
    let a: [u8; 16] = core::array::from_fn(|i| black_box(i as u8));
    a[(s[0] & 15) as usize]
}

/// A lookup at a secret index, in a static table.
///
/// ct-selftest: s => load from a secret address
#[inline(never)]
pub fn pb_table(s: &[u8; 32]) -> u8 {
    SBOX[s[0] as usize]
}

/// A store at a secret index.
///
/// ct-selftest: s => store to a secret address
#[inline(never)]
pub fn pb_store(s: &[u8; 32], out: &mut [u8; 32]) {
    out[(s[0] & 31) as usize] = 1;
}

/// An if-else choice on a secret bit.
///
/// ct-selftest: s => select on a secret condition
#[inline(never)]
pub fn pc_select(s: &[u8; 32], a: u64, b: u64) -> u64 {
    if s[0] & 1 == 1 { a } else { b }
}

/// A mask made from a secret bit, which the compiler turns into a select.
///
/// ct-selftest: s => select on a secret condition
#[inline(never)]
pub fn pc_mask(s: &[u8; 32], a: u64, b: u64) -> u64 {
    let m = 0u64.wrapping_sub((s[0] & 1) as u64);
    (a & m) | (b & !m)
}

/// A mask made from a secret comparison, which the compiler turns into a
/// select.
///
/// ct-selftest: s => select on a secret condition
#[inline(never)]
pub fn pc_cmpmask(s: &[u8; 32], a: u64, b: u64) -> u64 {
    let m = 0u64.wrapping_sub((s[0] < s[1]) as u64);
    (a & m) | (b & !m)
}

/// A choice through `subtle`, which hides the bit from the compiler.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pc_subtle(s: &[u8; 32], a: u64, b: u64) -> u64 {
    u64::conditional_select(&a, &b, s[0].ct_eq(&s[1]))
}

/// A match on secret bits.
///
/// ct-selftest: s => switch on a secret condition
#[inline(never)]
pub fn pd_switch(s: &[u8; 32]) -> u8 {
    match s[0] & 7 {
        0 => black_box(11),
        1 => black_box(23),
        2 => black_box(5),
        3 => black_box(99),
        5 => black_box(1),
        _ => 0,
    }
}

/// A copy of a secret length.
///
/// ct-selftest: s => memcpy with a secret address or length
#[inline(never)]
pub fn pe_memcpy(s: &[u8; 32], out: &mut [u8; 32]) {
    let n = (s[0] & 31) as usize;
    out[..n].copy_from_slice(&s[..n]);
}

/// A fill of a secret length.
///
/// ct-selftest: s => memset with a secret address or length
#[inline(never)]
pub fn pe_memset(s: &[u8; 32], out: &mut [u8; 32]) {
    let n = (s[0] & 31) as usize;
    out[..n].fill(0);
}

/// A remainder by a secret.
///
/// ct-selftest: s => division by or of a secret
#[inline(never)]
pub fn pe_rem(s: &[u8; 32], n: u32) -> u32 {
    n % (u32::from(s[0]) | 1)
}

/// The larger of two secrets, which targets without a max instruction
/// compute with a branch.
///
/// ct-selftest: s => llvm.umax of a secret
#[inline(never)]
pub fn pe_max(s: &[u8; 32]) -> u8 {
    s[0].max(s[1])
}

/// The absolute value of a secret.
///
/// ct-selftest: s => llvm.abs of a secret
#[inline(never)]
pub fn pe_abs(s: &[u8; 32]) -> u8 {
    (s[0] as i8).wrapping_abs() as u8
}

/// The leading zeros of a secret.
///
/// ct-selftest: s => llvm.ctlz of a secret
#[inline(never)]
pub fn pe_ctlz(s: &[u8; 32]) -> u32 {
    u32::from(s[0]).leading_zeros()
}

/// The trailing zeros of a secret.
///
/// ct-selftest: s => llvm.cttz of a secret
#[inline(never)]
pub fn pe_cttz(s: &[u8; 32]) -> u32 {
    u32::from(s[0]).trailing_zeros()
}

/// The largest of 32 secrets, which the compiler computes with a vector
/// reduction where the target has vectors.
///
/// ct-selftest: s => riscv64 llvm.umax of a secret; x86_64 llvm.vector.reduce.umax of a secret
#[inline(never)]
pub fn pe_reduce(s: &[u8; 32]) -> u8 {
    s.iter().copied().fold(0, u8::max)
}

/// UTF-8 validation of a secret, whose time depends on the bytes.
///
/// ct-selftest: s => call to core::str::converts::from_utf8
#[inline(never)]
pub fn pf_utf8(s: &[u8; 32]) -> usize {
    black_box(core::str::from_utf8(s).is_ok()) as usize
}

/// Sorting secrets, whose branches are in the standard library's code,
/// kept out of line.
///
/// ct-selftest: s => call to core::slice::sort
#[inline(never)]
pub fn pf_sort(s: &[u8; 32]) -> u8 {
    let mut v = [0u32; 32];
    for (d, x) in v.iter_mut().zip(s) {
        *d = *x as u32;
    }
    v.sort_unstable();
    black_box(v[0] as u8)
}

/// A writer into a fixed buffer, for [`pf_fmt`].
pub struct Sink<'a>(&'a mut [u8; 8], usize);

impl core::fmt::Write for Sink<'_> {
    fn write_str(&mut self, t: &str) -> core::fmt::Result {
        for b in t.bytes() {
            if self.1 < 8 {
                self.0[self.1] = b;
                self.1 += 1;
            }
        }
        Ok(())
    }
}

/// Formatting a secret, which the formatting machinery reaches through a
/// pointer stored in a stack structure.
///
/// ct-selftest: s => call to core::fmt::write
#[inline(never)]
pub fn pf_fmt(s: &[u8; 32], out: &mut [u8; 8]) {
    use core::fmt::Write;
    let mut w = Sink(out, 0);
    let _ = write!(w, "{}", s[0]);
}

/// A search of a secret, which reaches the standard library's memchr.
///
/// ct-selftest: s => variable-time
#[inline(never)]
pub fn pf_contains(s: &[u8; 32]) -> bool {
    black_box(s.contains(&0))
}

/// An ASCII check of a secret, which stops at the first byte that fails.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pf_ascii(s: &[u8; 32]) -> bool {
    black_box(s.is_ascii())
}

/// A secret given to a function through a pointer, which a strict scan
/// refuses and a plain one lists.
///
/// ct-selftest: s => plain clean; plain lists (through a pointer); strict call to (through a pointer)
#[inline(never)]
pub fn pg_dyn(s: &[u8; 32], f: &dyn Fn(u8) -> u8) -> u8 {
    f(s[0])
}

/// A structure with a public and a secret field, read back by a callee.
pub struct St {
    /// Public.
    pub n: usize,
    /// Secret.
    pub k: u8,
}

/// Branches on the secret field of `st`.
#[inline(never)]
pub fn read_back(st: &St) -> u8 {
    if st.k == 0x5a {
        black_box(1)
    } else {
        st.n as u8
    }
}

/// A secret stored in a stack structure, read back in a callee.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ph_field(s: &[u8; 32]) -> u8 {
    let st = St {
        n: black_box(3),
        k: s[0],
    };
    read_back(&st)
}

/// A structure that holds a pointer to a buffer.
pub struct Out<'a> {
    /// The buffer.
    pub buf: &'a mut [u8; 32],
    /// A public count.
    pub count: usize,
}

/// Copies a secret into the buffer `o` points to.
#[inline(never)]
pub fn fill_out(o: &mut Out<'_>, s: &[u8; 32]) {
    o.buf.copy_from_slice(s);
    o.count += 1;
}

/// A secret written into a stack buffer through a pointer a callee loads
/// from a structure, then a branch on the buffer.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ph_alias(s: &[u8; 32]) -> u8 {
    let mut b = [0u8; 32];
    let mut o = Out {
        buf: &mut b,
        count: 0,
    };
    fill_out(&mut o, s);
    black_box(o.count);
    black_box(s[31] ^ 0x11);
    if b[7] == 0x5a { black_box(1) } else { 0 }
}

/// Returns one of its arguments.
#[inline(never)]
pub fn pick<'a>(x: &'a mut [u8; 32], y: &'a mut [u8; 32], c: bool) -> &'a mut [u8; 32] {
    if c { x } else { y }
}

/// A secret written into a stack buffer through the pointer a callee
/// returns, then a branch on the buffer.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ph_returned(s: &[u8; 32], c: bool) -> u8 {
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    pick(&mut x, &mut y, c).copy_from_slice(s);
    black_box(s[31] ^ 0x11);
    black_box(&mut y);
    if x[9] == 0x5a { black_box(1) } else { 0 }
}

/// A structure that may hold a pointer to a buffer.
pub struct Holder<'a> {
    /// The buffer, once stashed.
    pub slot: Option<&'a mut [u8; 32]>,
}

/// Keeps a pointer to `b` in the memory `h` points to.
#[inline(never)]
pub fn stash<'a>(h: &mut Holder<'a>, b: &'a mut [u8; 32]) {
    h.slot = Some(b);
}

/// Copies a secret into the buffer `h` holds, if any.
#[inline(never)]
pub fn fill_stashed(h: &mut Holder<'_>, s: &[u8; 32]) {
    if let Some(b) = h.slot.as_mut() {
        b.copy_from_slice(s);
    }
}

/// A stack buffer whose address a callee keeps in the caller's memory,
/// where another callee finds it and writes a secret into it, then a branch
/// on the buffer.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ph_stashed(s: &[u8; 32]) -> u8 {
    let mut b = [0u8; 32];
    let mut h = Holder { slot: None };
    stash(&mut h, &mut b);
    fill_stashed(&mut h, s);
    black_box(s[31] ^ 0x11);
    if b[7] == 0x5a { black_box(1) } else { 0 }
}

/// A structure that holds a pointer to a secret beside a public length.
pub struct View<'a> {
    /// Secret bytes.
    pub data: &'a [u8; 32],
    /// A public length.
    pub len: usize,
}

/// Branches on the public length of `v` only.
#[inline(never)]
pub fn read_view(v: &View<'_>) -> u8 {
    if v.len > 16 { black_box(v.data[0]) } else { 0 }
}

/// A pointer to a secret stored in a stack structure beside a public
/// length, and a callee that branches on the length only.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn ph_view(s: &[u8; 32], n: usize) -> u8 {
    let v = View { data: s, len: n };
    read_view(&v)
}

static CACHE: AtomicU8 = AtomicU8::new(0);

/// Stores a secret in a static.
#[inline(never)]
pub fn ph_global_put(s: &[u8; 32]) {
    CACHE.store(s[0], Ordering::Relaxed);
}

/// Branches on the static.
#[inline(never)]
pub fn ph_global_get() -> u8 {
    if CACHE.load(Ordering::Relaxed) == 0x5a {
        black_box(1)
    } else {
        0
    }
}

/// A secret stored in a static, then a branch on the static.
///
/// ct-selftest: s => a secret stored to a static
#[inline(never)]
pub fn ph_global(s: &[u8; 32]) -> u8 {
    ph_global_put(s);
    ph_global_get()
}

static LATEST: AtomicU8 = AtomicU8::new(0);

/// Stores `v` where `to` points.
#[inline(never)]
pub fn put(to: &AtomicU8, v: u8) {
    to.store(v, Ordering::Relaxed);
}

/// A secret stored in a static by a callee given the static.
///
/// ct-selftest: s => a secret stored to a static
#[inline(never)]
pub fn ph_global_callee(s: &[u8; 32]) {
    put(&LATEST, s[0]);
}

/// A saturating subtraction of secrets, which compiles without a branch.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pi_usubsat(s: &[u8; 32]) -> u64 {
    let a = u64::from_le_bytes(s[..8].try_into().unwrap_or([0; 8]));
    let b = u64::from_le_bytes(s[8..16].try_into().unwrap_or([0; 8]));
    a.saturating_sub(b)
}

/// An overflowing 128-bit multiplication of secrets, which compiles without
/// a branch or a library call.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pi_smulo(s: &[u8; 32]) -> i128 {
    let a = i128::from_le_bytes(s[..16].try_into().unwrap_or([0; 16]));
    let b = i128::from_le_bytes(s[16..].try_into().unwrap_or([0; 16]));
    a.wrapping_mul(b) ^ (a.overflowing_mul(b).1 as i128)
}

/// A three-way comparison of secrets, which compiles without a branch.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pi_ucmp(s: &[u8; 32]) -> i8 {
    s[0].cmp(&s[1]) as i8
}

/// Branches on `x`.
#[inline(never)]
pub fn branch_on(x: u8) -> u8 {
    if x == 0x5a { black_box(1) } else { 0 }
}

/// A secret passed by value to a callee that branches on it.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pi_param(s: &[u8; 32]) -> u8 {
    branch_on(s[0])
}

/// Returns the first byte of `s`.
#[inline(never)]
pub fn first(s: &[u8; 32]) -> u8 {
    s[0]
}

/// A branch on a secret a callee returns.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pi_returned(s: &[u8; 32]) -> u8 {
    if first(s) == 0x5a { black_box(1) } else { 0 }
}

/// Writes the first byte of `s` where `out` points.
#[inline(never)]
pub fn copy_first(s: &[u8; 32], out: &mut u8) {
    *out = s[0];
}

/// A branch on a secret a callee writes into a stack slot.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pi_written(s: &[u8; 32]) -> u8 {
    let mut x = 0u8;
    copy_first(s, &mut x);
    if x == 0x5a { black_box(1) } else { 0 }
}

/// A `subtle` option unwrapped, which asserts on the secret choice in the
/// dependency's code.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pj_subtle_unwrap(s: &[u8; 32]) -> u8 {
    black_box(s[31] ^ 0x11);
    CtOption::new(5u8, s[0].ct_eq(&0x5a)).unwrap()
}

/// A `subtle` option turned into an `Option` and matched, which branches on
/// the secret choice.
///
/// ct-selftest: s => on a secret condition
#[inline(never)]
pub fn pj_subtle_from(s: &[u8; 32]) -> u8 {
    black_box(s[31] ^ 0x11);
    match Option::<u8>::from(CtOption::new(5u8, s[0].ct_eq(&0x5a))) {
        Some(v) => black_box(v),
        None => 0,
    }
}

/// A branch inlined from a function of another crate.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pj_inlined(s: &[u8; 32]) -> u8 {
    oxi_ssl_ct_outside::branch_inline(s[0])
}

/// A secret given to a generic function of another crate, compiled out of
/// line into this one, which branches on it.
///
/// ct-selftest: s => call to oxi_ssl_ct_outside::branch_outline
#[inline(never)]
pub fn pj_called(s: &[u8; 32]) -> u8 {
    oxi_ssl_ct_outside::branch_outline(s[0])
}

/// A secret given to a generic function of another crate that passes it on
/// to one that branches on it.
///
/// ct-selftest: s => call to oxi_ssl_ct_outside::forward
#[inline(never)]
pub fn pj_forwarded(s: &[u8; 32]) -> u8 {
    oxi_ssl_ct_outside::forward(s[0])
}

/// A secret given to a generic function of another crate that branches only
/// on its public argument.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pj_outside_clean(s: &[u8; 32], n: usize) -> u8 {
    oxi_ssl_ct_outside::mix(s[0], n)
}

/// A secret given to a function in another file of this crate, which
/// branches on it: that file is not in the scope, so its code is left to the
/// scans whose scope holds it.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pj_neighbor(s: &[u8; 32]) -> u8 {
    neighbor::branch_here(s[0])
}

/// A branch on what a function of another crate returns when given a
/// secret; the call itself is listed, and refused by a strict scan.
///
/// ct-selftest: s => br on a secret condition; plain lists oxi_ssl_ct_outside::echo; strict call to oxi_ssl_ct_outside::echo
#[inline(never)]
pub fn pj_echoed(s: &[u8; 32]) -> u8 {
    if oxi_ssl_ct_outside::echo(s[0]) == 0x5a {
        black_box(1)
    } else {
        0
    }
}

/// A value whose Drop impl, written here, branches on the secret it holds.
pub struct Wiped(pub u8);

impl Drop for Wiped {
    fn drop(&mut self) {
        if self.0 == 0x5a {
            black_box(1u8);
        }
        self.0 = 0;
    }
}

/// A secret dropped through a Drop impl written in scope, which branches on
/// it.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pl_dropped(s: &[u8; 32]) {
    let w = Wiped(s[0]);
    black_box(&w);
}

/// A heap buffer beside a secret byte.
pub struct Beside {
    /// The buffer, whose capacity is public.
    pub v: alloc::vec::Vec<u8>,
    /// The secret.
    pub k: u8,
}

/// A heap buffer stored beside a secret, so that the scan counts its
/// capacity as secret too, freed by the standard library's drop glue, which
/// branches on the capacity: drop glue frees memory of public size.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pl_freed(s: &[u8; 32], n: usize) -> u8 {
    let h = Beside {
        v: alloc::vec::Vec::with_capacity(n),
        k: s[0],
    };
    black_box(&h);
    h.k ^ 1
}

/// A wiped heap buffer beside a secret byte.
pub struct WipedBeside {
    /// The buffer, whose length and capacity are public.
    pub v: zeroize::Zeroizing<alloc::vec::Vec<u8>>,
    /// The secret.
    pub k: u8,
}

/// A wiped heap buffer stored beside a secret, so that the scan counts its
/// length as secret too, wiped by zeroize when it is dropped, which loops
/// over the length and fills the spare capacity: zeroize wipes memory of
/// public size.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pl_wiped(s: &[u8; 32], n: usize) -> u8 {
    let h = WipedBeside {
        v: zeroize::Zeroizing::new(alloc::vec![0u8; n]),
        k: s[0],
    };
    black_box(&h);
    h.k ^ 1
}

/// Whether `x` is odd, released as public by a scan that names this function
/// with `--declassify`.
#[inline(never)]
pub fn released_bit(x: u8) -> bool {
    x & 1 == 1
}

/// A branch on what a function of this crate returns, which the scan
/// declassifies.
///
/// ct-selftest: s --declassify released_bit => clean
#[inline(never)]
pub fn pk_declassified(s: &[u8; 32]) -> u8 {
    if released_bit(s[0]) { black_box(1) } else { 0 }
}

/// A branch on what a function of another crate returns when given a
/// secret, which the scan declassifies; a strict scan still refuses the
/// call, which no scan roots.
///
/// ct-selftest: s --declassify echo => plain clean; plain lists oxi_ssl_ct_outside::echo; strict call to oxi_ssl_ct_outside::echo
#[inline(never)]
pub fn pk_declassified_outside(s: &[u8; 32]) -> u8 {
    if oxi_ssl_ct_outside::echo(s[1]) == 0xa6 {
        black_box(2)
    } else {
        0
    }
}

/// Three words of `s` when its first byte is odd, an outcome that a scan
/// naming this function with `--declassify` releases; the value comes back
/// in memory.
#[inline(never)]
pub fn released_words(s: &[u8; 32]) -> Option<[u64; 3]> {
    if s[0] & 1 == 1 {
        Some([u64::from(s[1]), u64::from(s[2]), u64::from(s[3])])
    } else {
        None
    }
}

/// A branch on whether a declassified function returned a value, which it
/// returns in memory.
///
/// ct-selftest: s --declassify released_words => clean
#[inline(never)]
pub fn pk_released_in_memory(s: &[u8; 32]) -> u64 {
    match released_words(s) {
        Some(w) => black_box(w[0]),
        None => 0,
    }
}

/// A secret given to a function of another crate that another scan roots
/// with that parameter public: a strict scan refuses the call.
///
/// ct-selftest: s --rooted other:oxi_ssl_ct_outside:echo: => strict which its root holds public; plain lists oxi_ssl_ct_outside::echo
#[inline(never)]
pub fn pk_rooted_public(s: &[u8; 32]) -> u8 {
    if oxi_ssl_ct_outside::echo(s[2]) == 0xb1 {
        black_box(3)
    } else {
        0
    }
}

/// A secret given to a function of another crate that another scan roots
/// with that parameter secret: covered, so a strict scan takes the call.
///
/// ct-selftest: s --rooted other:oxi_ssl_ct_outside:echo:0 => strict no call to oxi_ssl_ct_outside::echo; br on a secret condition
#[inline(never)]
pub fn pk_rooted_secret(s: &[u8; 32]) -> u8 {
    if oxi_ssl_ct_outside::echo(s[3]) == 0xb2 {
        black_box(4)
    } else {
        0
    }
}

/// A secret given to a generic function of a third crate that another crate
/// compiled for the same type, whose copy this crate calls: a root of a scan
/// of the crate that compiled it covers the call, so a strict scan takes it.
///
/// ct-selftest: s --rooted other:oxi_ssl_ct_outside:7tripled:0 => strict no call to oxi_ssl_ct_farther::tripled; br on a secret condition
#[inline(never)]
pub fn pk_rooted_compiled(s: &[u8; 32]) -> u8 {
    if oxi_ssl_ct_farther::tripled(s[4]) == 0x5d {
        black_box(6)
    } else {
        0
    }
}

/// A secret's address given in a stack structure to a function of another
/// crate that another scan roots with that structure holding pointers to
/// secrets: covered, so a strict scan takes the call.
///
/// ct-selftest: s --rooted other:oxi_ssl_ct_outside:key_byte:&0 => strict no call to oxi_ssl_ct_outside::key_byte; br on a secret condition
#[inline(never)]
pub fn pk_rooted_pointers(s: &[u8; 32]) -> u8 {
    let r = oxi_ssl_ct_outside::KeyRef { key: s };
    if oxi_ssl_ct_outside::key_byte(&r) == 0xb3 {
        black_box(5)
    } else {
        0
    }
}

/// A secret given to a function of another crate that another scan roots
/// with only pointers to secrets there: a strict scan refuses the call.
///
/// ct-selftest: s --rooted other:oxi_ssl_ct_outside:store_first:0,&1 => strict which its root holds as pointers to secrets only; plain lists oxi_ssl_ct_outside::store_first
#[inline(never)]
pub fn pk_rooted_pointers_short(s: &[u8; 32]) -> u8 {
    let mut x = 0u8;
    oxi_ssl_ct_outside::store_first(&mut x, s);
    black_box(x)
}

/// A structure that holds a secret's address beside a public length, rooted
/// as holding pointers to secrets, then a branch on the length.
///
/// ct-selftest: &#0 => clean
#[inline(never)]
pub fn pk_root_pointers(v: &View<'_>) -> u8 {
    if v.len > 16 { black_box(v.data[0]) } else { 0 }
}

/// One of two functions with the same body, which the compiler merges,
/// keeping the other name as an alias that a root may name.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pk_twin_a(s: &[u8; 32]) -> u8 {
    if s[5] == 0x3c { black_box(7) } else { 0 }
}

/// The other of the two.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pk_twin_b(s: &[u8; 32]) -> u8 {
    if s[5] == 0x3c { black_box(7) } else { 0 }
}

/// Two heap buffers swapped in place by a function of another crate, given a
/// secret choice, then a branch on the length of one, which stays public:
/// the scanner reads in that crate's IR that the function writes only the
/// bytes on the heap. A strict scan still refuses the call, which no scan
/// roots.
///
/// ct-selftest: s => no br on a secret condition; plain clean; strict call to oxi_ssl_ct_outside::swap_bytes
#[inline(never)]
pub fn pm_swapped(s: &[u8; 32], n: usize) -> u8 {
    use oxi_ssl_ct_outside::Boxed;
    let mut a = Boxed(alloc::vec![0u8; n].into_boxed_slice());
    let mut b = Boxed(alloc::vec![1u8; n].into_boxed_slice());
    oxi_ssl_ct_outside::swap_bytes(&mut a, &mut b, s[0]);
    if a.0.len() > 8 { black_box(a.0[0]) } else { 0 }
}

/// A secret a function of another crate writes into a stack slot, then a
/// branch on the slot.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pm_stored(s: &[u8; 32]) -> u8 {
    let mut x = 0u8;
    oxi_ssl_ct_outside::store_first(&mut x, s);
    if x == 0x5a { black_box(1) } else { 0 }
}

/// A key's kind beside its secret bytes, which live on the heap.
pub struct Held {
    /// Public.
    pub kind: u8,
    /// Secret.
    pub key: Box<[u8; 32]>,
}

/// Runs `f`, out of line, so that its captures reach it in memory.
#[inline(never)]
fn run_env<F: FnOnce()>(f: F) {
    f();
}

/// A closure that writes a secret through one of two pointers it picks at
/// run time, which the scanner cannot tell apart, beside a key it only
/// reads, then an index chosen by the key's kind: the memory behind a
/// shared reference is never written, so the kind stays public.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pn_shared(s: &[u8; 32], h: &Held, out: &mut [u8; 32], n: usize) -> u8 {
    let mut spare = [0u8; 32];
    let targets = [out, &mut spare];
    run_env(move || targets[n % 2][0] = s[0] ^ h.key[0]);
    let picked = if h.kind == 1 { s[0] } else { s[1] };
    black_box(picked)
}

/// A closure that writes a secret through one of two pointers it picks at
/// run time, then a branch on the second: either may hold the secret.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pn_deref(s: &[u8; 32], out: &mut [u8; 32], n: usize) -> u8 {
    let mut spare = [0u8; 32];
    let targets = [out, &mut spare];
    run_env(move || targets[n % 2][0] = s[0]);
    if spare[0] == 0x5a { black_box(1) } else { 0 }
}

/// A key whose address escapes into the heap, then a branch on its kind:
/// nothing can write the memory behind a shared reference through the
/// escaped pointer either.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pn_escaped(s: &[u8; 32], h: &Held) -> u8 {
    let kept = Box::new(h);
    black_box(&kept);
    let picked = if h.kind == 1 { s[0] } else { s[1] };
    black_box(picked)
}

/// A closure given a label on the stack, the output and the secret, which
/// writes the secret through the output's pointer and a public byte through
/// the label's, then a branch on the label: the closure's captures stay
/// apart, so the label stays public.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pn_fields(s: &[u8; 32], out: &mut [u8; 32], n: u8) -> u8 {
    let mut label = [n; 16];
    let label_mut = &mut label;
    let i = usize::from(n & 7);
    run_env(move || {
        out[0] = s[0];
        label_mut[i] = n;
    });
    if label[2] == 7 { black_box(1) } else { 0 }
}

/// A closure that writes a secret two pointers away from what it is given,
/// then a branch on what it wrote.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pn_far_write(s: &[u8; 32], n: usize) -> u8 {
    let mut cell = [0u8; 8];
    let mut holder = [&mut cell];
    let holder_mut = &mut holder;
    let k = n % 8;
    run_env(move || holder_mut[0][k] = s[n % 32]);
    if cell[0] == 0x5a { black_box(1) } else { 0 }
}

/// A closure that writes a public byte two pointers away from what it is
/// given, then an index chosen by that memory: nothing secret went there,
/// and nothing escaped from there.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pn_far_public(s: &[u8; 32], n: u8) -> u8 {
    let mut cell = [n; 8];
    let mut holder = [&mut cell];
    let holder_mut = &mut holder;
    let k = usize::from(n & 7);
    run_env(move || holder_mut[0][k] = n);
    let picked = if cell[2] == 7 { s[0] } else { s[1] };
    black_box(picked)
}

/// The byte it is given.
fn echo_byte(x: u8) -> u8 {
    x
}

/// A secret given to a function through a pointer, which the scanner cannot
/// read, then a branch on what it returns.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pn_through_pointer(s: &[u8; 32]) -> u8 {
    let f: fn(u8) -> u8 = black_box(echo_byte);
    if f(s[0]) == 0x33 { black_box(1) } else { 0 }
}

/// A call given nothing secret to a function of another crate that reads
/// a buffer it allocates, then a branch on what it wrote: given no secret,
/// it wrote none.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pn_given_nothing(s: &[u8; 32], n: usize) -> u8 {
    let mut x = 0u8;
    oxi_ssl_ct_outside::heap_byte(&mut x, n);
    let picked = if x == 3 { s[0] } else { s[1] };
    black_box(picked)
}

/// An XOR fold of secrets.
///
/// ct-selftest: s => clean
#[inline(never)]
pub fn pk_clean(s: &[u8; 32]) -> u8 {
    s.iter().fold(0u8, |a, b| a ^ b)
}

/// Review probe R1.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn rv_sret_ref(s: &[u8; 32]) -> u8 {
    let r = oxi_ssl_ct_outside::KeyRef { key: s };
    let out = oxi_ssl_ct_outside::copy_key(&r);
    if out[0] == 0x5a { black_box(1) } else { 0 }
}

/// Review probe R2.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn rv_sret_boxed(s: &[u8; 32]) -> u8 {
    let b = oxi_ssl_ct_outside::Boxed(Box::new(*s));
    let out = oxi_ssl_ct_outside::copy_boxed(&b);
    if out[0] == 0x5a { black_box(1) } else { 0 }
}

/// Review probe R3.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn rv_drop_outside(s: &[u8; 32]) {
    let l = oxi_ssl_ct_outside::Leaky(s[0]);
    black_box(&l);
}

static FAR: AtomicU8 = AtomicU8::new(0);

/// Stores `v` in the atomic `p` points to, in this crate.
#[inline(never)]
fn put_far_here(p: &&AtomicU8, v: u8) {
    p.store(v, Ordering::Relaxed);
}

/// Review probe R4.
///
/// ct-selftest: s => a secret stored to a static
#[inline(never)]
pub fn rv_static_far(s: &[u8; 32]) {
    let r: &AtomicU8 = &FAR;
    put_far_here(black_box(&r), s[0]);
}

/// Review probe R5.
///
/// ct-selftest: s => a secret stored to a static
#[inline(never)]
pub fn rv_static_far_outside(s: &[u8; 32]) {
    let r: &AtomicU8 = &FAR;
    oxi_ssl_ct_outside::put_far(&r, s[0]);
}

/// Review probe R6: a secret carried through a loop's phi, then a branch.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn rv_phi_loop(s: &[u8; 32], n: usize) -> u8 {
    let mut a = 0u8;
    for b in s.iter().take(n) {
        a = a.rotate_left(1) ^ *b;
    }
    if a == 0x5a { black_box(1) } else { 0 }
}

/// Writes `v` where `to` points.
fn put_byte(to: &mut u8, v: u8) {
    *to = v;
}

/// A secret given to a function the scanner cannot read, beside a stack
/// slot the function may write the secret into, then a branch on the slot.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pp_written(s: &[u8; 32]) -> u8 {
    let f: fn(&mut u8, u8) = black_box(put_byte);
    let mut x = 0u8;
    f(&mut x, s[0]);
    if x == 0x5a { black_box(1) } else { 0 }
}

/// Writes `v` where the pointer `to` points to points.
fn put_through(to: &mut &mut u8, v: u8) {
    **to = v;
}

/// A secret given to a function the scanner cannot read, beside a stack
/// slot that holds a pointer to another, then a branch on the other: the
/// function may write the secret through the pointer it finds.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pp_near(s: &[u8; 32]) -> u8 {
    let f: fn(&mut &mut u8, u8) = black_box(put_through);
    let mut x = 0u8;
    let mut p = &mut x;
    f(&mut p, s[0]);
    if x == 0x5a { black_box(1) } else { 0 }
}

/// Writes `v` two pointers away from `to`.
fn put_far_through(to: &mut &mut &mut u8, v: u8) {
    ***to = v;
}

/// A secret given to a function the scanner cannot read, beside a stack
/// slot two pointers away from what it is given, whose address escapes
/// there, then a branch on that slot.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pp_far(s: &[u8; 32]) -> u8 {
    let f: fn(&mut &mut &mut u8, u8) = black_box(put_far_through);
    let mut x = 0u8;
    let mut p = &mut x;
    let mut q = &mut p;
    f(&mut q, s[0]);
    if x == 0x5a { black_box(1) } else { 0 }
}

/// A secret's address given to a function the scanner cannot read, then a
/// branch on what it returns.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pp_returned(s: &[u8; 32]) -> u8 {
    let f: fn(&[u8; 32]) -> u8 = black_box(first);
    if f(s) == 0x33 { black_box(1) } else { 0 }
}

static SHARED: AtomicU8 = AtomicU8::new(0);

/// A static and a secret given to a function the scanner cannot read,
/// which may store the secret in the static.
///
/// ct-selftest: s => a secret stored to a static
#[inline(never)]
pub fn pp_static(s: &[u8; 32]) {
    let f: fn(&AtomicU8, u8) = black_box(put);
    f(&SHARED, s[0]);
}

/// `a` or `b`, chosen by the low bit of `x`: a select, which a scan that
/// names this function public does not report, though what it returns
/// still carries the secret.
#[inline(never)]
pub fn choose(x: u8, a: u8, b: u8) -> u8 {
    if x & 1 == 1 { a } else { b }
}

/// A branch on what a public function chose by a secret.
///
/// ct-selftest: s --public choose => br on a secret condition
#[inline(never)]
pub fn pq_chosen(s: &[u8; 32], a: u8, b: u8) -> u8 {
    if choose(s[0], a, b) == 0x5a {
        black_box(1)
    } else {
        0
    }
}

static ZEROS: [u8; 32] = [0; 32];

/// Points `r` at `k`.
#[inline(never)]
pub fn point_at<'a>(r: &mut oxi_ssl_ct_outside::KeyRef<'a>, k: &'a [u8; 32]) {
    r.key = k;
}

/// A stack structure that a callee points at a secret, then given to a
/// function of another crate, and a branch on what it returns.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pq_pointed(s: &[u8; 32]) -> u8 {
    let mut r = oxi_ssl_ct_outside::KeyRef { key: &ZEROS };
    point_at(&mut r, s);
    if oxi_ssl_ct_outside::key_byte(&r) == 0x5a {
        black_box(1)
    } else {
        0
    }
}

/// A buffer, if any, kept on the heap.
pub struct Kept<'a>(pub Box<Option<&'a mut [u8; 8]>>);

/// Takes one of the two buffers `ps` holds, picked by `n`, and keeps it on
/// the heap.
#[inline(never)]
pub fn keep_picked<'a>(ps: &mut [Option<&'a mut [u8; 8]>; 2], n: usize) -> Kept<'a> {
    Kept(Box::new(ps[n % 2].take()))
}

/// Takes the first of the two buffers `ps` holds and keeps it on the heap.
#[inline(never)]
pub fn keep_first<'a>(ps: &mut [Option<&'a mut [u8; 8]>; 2]) -> Kept<'a> {
    Kept(Box::new(ps[0].take()))
}

/// Writes `v` into the buffer `kept` holds, if any.
#[inline(never)]
pub fn fill_held(kept: Kept<'_>, v: u8) {
    if let Some(b) = *kept.0 {
        b[0] = v;
    }
}

/// Two stack buffers, one of which a callee takes at an offset picked at
/// run time and keeps on the heap, where another callee writes a secret
/// into it, then a branch on the first.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pq_kept_picked(s: &[u8; 32], n: usize) -> u8 {
    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    let mut ps = [Some(&mut a), Some(&mut b)];
    let kept = keep_picked(&mut ps, n);
    fill_held(kept, s[0]);
    if a[0] == 0x5a { black_box(1) } else { 0 }
}

/// Two stack buffers, the first of which a callee takes and keeps on the
/// heap, where another callee writes a secret into it, then a branch on it.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pq_kept_first(s: &[u8; 32]) -> u8 {
    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    let mut ps = [Some(&mut a), Some(&mut b)];
    let kept = keep_first(&mut ps);
    fill_held(kept, s[0]);
    if a[0] == 0x5a { black_box(1) } else { 0 }
}

/// The first key byte `r` points to, read by a function of another crate.
#[inline(never)]
pub fn relay(r: &oxi_ssl_ct_outside::KeyRef<'_>) -> u8 {
    oxi_ssl_ct_outside::key_byte(r)
}

/// A stack structure that holds a pointer to a secret, given to a callee
/// that hands it to a function of another crate, then a branch on what
/// comes back.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pq_relayed(s: &[u8; 32]) -> u8 {
    let r = oxi_ssl_ct_outside::KeyRef { key: s };
    if relay(&r) == 0x5a { black_box(1) } else { 0 }
}

/// Two stack buffers given to a function of another crate that writes a
/// secret into one it picks at run time, then a branch on the first.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pr_picked(s: &[u8; 32], n: usize) -> u8 {
    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    let mut ps = [&mut a, &mut b];
    oxi_ssl_ct_outside::fill_picked(&mut ps, n, s);
    if a[0] == 0x5a { black_box(1) } else { 0 }
}

/// A stack buffer that a function of another crate keeps on the heap with
/// a secret, and another writes the secret into, then a branch on it.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pr_kept(s: &[u8; 32]) -> u8 {
    let mut a = [0u8; 8];
    let kept = oxi_ssl_ct_outside::keep_for(&mut a, s);
    oxi_ssl_ct_outside::write_kept(kept);
    if a[0] == 0x5a { black_box(1) } else { 0 }
}

/// A stack buffer two pointers away from what a function of another crate
/// is given, which it writes a secret into, then a branch on the buffer.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pr_far(s: &[u8; 32]) -> u8 {
    let mut a = [0u8; 8];
    let mut p = &mut a;
    let mut q = &mut p;
    oxi_ssl_ct_outside::fill_far(&mut q, s);
    if a[0] == 0x5a { black_box(1) } else { 0 }
}

/// A branch on a byte of a secret that a function of a third crate returns
/// in memory to a function of another, which returns the byte.
///
/// ct-selftest: #0 => br on a secret condition
#[inline(never)]
pub fn pr_farther(s: &[u8; 32]) -> u8 {
    if oxi_ssl_ct_outside::first_far(&s) == 0x5a {
        black_box(1)
    } else {
        0
    }
}

/// Pointers to stack buffers stored at an offset picked at run time, one
/// loaded back at a fixed offset and a secret written through it, then a
/// branch on a buffer it may point to.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ps_loose_loaded(s: &[u8; 32], n: usize) -> u8 {
    let mut a = [0u8; 8];
    let mut b = [0u8; 8];
    let mut c = [0u8; 8];
    let mut ps = [&mut a, &mut b];
    ps[n % 2] = &mut c;
    ps[0][0] = s[0];
    if c[0] == 0x5a { black_box(1) } else { 0 }
}

/// Structures that hold pointers to stack buffers, one stored at an offset
/// picked at run time, then the first given to a callee that copies a
/// secret through its pointer, and a branch on a buffer it may point to.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ps_loose_fields(s: &[u8; 32], n: usize) -> u8 {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut c = [0u8; 32];
    let mut outs = [
        Out {
            buf: &mut a,
            count: 0,
        },
        Out {
            buf: &mut b,
            count: 0,
        },
    ];
    outs[n % 2] = Out {
        buf: &mut c,
        count: 0,
    };
    fill_out(&mut outs[0], s);
    if c[7] == 0x5a { black_box(1) } else { 0 }
}

/// A stack buffer filled with a secret byte, then a branch on one of its
/// bytes.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ps_filled(s: &[u8; 32]) -> u8 {
    let mut buf = [0u8; 32];
    buf.fill(s[0]);
    black_box(&mut buf);
    if buf[5] == 0x5a { black_box(1) } else { 0 }
}

/// A secret mixed into a stack atomic, then swapped out of it, and a branch
/// on what comes out.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn ps_swapped(s: &[u8; 32]) -> u8 {
    let a = AtomicU8::new(0);
    black_box(a.fetch_xor(s[0], Ordering::Relaxed));
    black_box(&a);
    if a.swap(0, Ordering::Relaxed) == 0x5a {
        black_box(1)
    } else {
        0
    }
}

/// A stack buffer that a function of another crate keeps on the heap,
/// given no secret, then a secret written into it through the kept
/// pointer, and a branch on the buffer.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pt_kept_quietly(s: &[u8; 32]) -> u8 {
    let mut a = [0u8; 8];
    let kept = oxi_ssl_ct_outside::keep(&mut a);
    oxi_ssl_ct_outside::fill_kept(kept, s);
    if a[0] == 0x5a { black_box(1) } else { 0 }
}

/// A cursor over a stack buffer that a function of another crate returns
/// in memory, given no secret, then a secret written through the cursor,
/// and a branch on the buffer.
///
/// ct-selftest: s => br on a secret condition
#[inline(never)]
pub fn pt_cursor(s: &[u8; 32]) -> u8 {
    let mut a = [0u8; 8];
    let mut c = oxi_ssl_ct_outside::cursor(&mut a);
    oxi_ssl_ct_outside::put_at(&mut c, s);
    black_box(c.written);
    if a[0] == 0x5a { black_box(1) } else { 0 }
}
