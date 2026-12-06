//! The counters and flags that sit beside a secret state.

/// The value of a counter beside a secret state: how many bytes of input a
/// block buffer holds, or where in its rate a sponge absorbs or squeezes
/// next. Only the lengths of the inputs decide it, so it is public.
///
/// The constant-time scan of the hash entry points
/// (`scripts/ct-scans/hash.scan`) counts all of a state as secret once a
/// secret goes into it, so it cannot tell a counter from the rest. It names
/// this function with `declassify` and takes what it returns as public, so
/// the entry points read each counter here once and pass it on as a value.
/// Out of line, so the scan sees the call.
#[inline(never)]
pub(crate) fn public_counter(counter: &usize) -> usize {
    *counter
}

/// The value of a flag beside a secret state: whether an HMAC has taken a
/// key yet, the empty key included. Only the calls made on the state decide
/// it, so it is public. A scan that reaches a keyed state counts the flag as
/// secret with the key beside it; it names this function with `declassify`,
/// as it does [`public_counter`], and takes what it returns as public. Out
/// of line, so the scan sees the call.
#[inline(never)]
pub(crate) fn public_flag(flag: &bool) -> bool {
    *flag
}
