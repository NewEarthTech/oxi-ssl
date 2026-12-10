//! Whether two paths take the same time, by a comparison that holds on a
//! busy machine and still fails when one path does more work.
//!
//! Each measurement times a batch of calls of one side, as many as take
//! [`BATCH_TIME`] at least, so the timer's resolution and a stray interrupt
//! are small beside it; the two sides' batches alternate, so both see the
//! machine in the same states. A trial keeps each side's fastest of
//! [`BATCHES`] batches, which noise only slows, and passes when the two
//! are within [`BOUND`] of each other. A busy machine can still leave one
//! side without a quiet batch in a trial, or shift its clock under one, so
//! the comparison passes when any of [`TRIALS`] trials passes and fails
//! only when every one finds the sides [`BOUND`] or more apart, as one
//! side doing twice the other's work does in each.
//!
//! This file is the same in every crate that times paths against each
//! other, so the crates share the method without depending on one another.

use std::time::{Duration, Instant};

/// The least time one batch of calls takes.
const BATCH_TIME: Duration = Duration::from_micros(200);

/// Batches of each side in a trial.
const BATCHES: usize = 21;

/// Trials before the sides count as apart.
const TRIALS: usize = 10;

/// The ratio of the two sides' fastest batches at which a trial fails.
pub(crate) const BOUND: f64 = 1.5;

/// Panics unless calls of `first` and of `second` take the same time: a
/// trial passes when the fastest batch of each is within [`BOUND`] of the
/// other's, and the sides are apart when all [`TRIALS`] trials fail.
pub(crate) fn assert_same_time(what: &str, mut first: impl FnMut(), mut second: impl FnMut()) {
    let calls = calls_per_batch(&mut first, &mut second);
    let mut ratios = Vec::with_capacity(TRIALS);
    for _ in 0..TRIALS {
        let (mut fast_first, mut fast_second) = (Duration::MAX, Duration::MAX);
        for _ in 0..BATCHES {
            fast_first = fast_first.min(batch(calls, &mut first));
            fast_second = fast_second.min(batch(calls, &mut second));
        }
        let ratio =
            fast_first.max(fast_second).as_secs_f64() / fast_first.min(fast_second).as_secs_f64();
        std::eprintln!(
            "{what}: {fast_first:?} against {fast_second:?} for {calls} calls, ratio {ratio:.3}"
        );
        if ratio < BOUND {
            return;
        }
        ratios.push(ratio);
    }
    panic!(
        "{what}: the fastest of {BATCHES} batches of {calls} calls of each side were {ratios:.3?} apart in {TRIALS} trials"
    );
}

/// How many calls make a batch of [`BATCH_TIME`] of the faster side, from
/// the fastest of three calls of each after one untimed call.
fn calls_per_batch(first: &mut impl FnMut(), second: &mut impl FnMut()) -> u32 {
    first();
    second();
    let call = (0..3)
        .map(|_| batch(1, first).min(batch(1, second)))
        .min()
        .unwrap_or(BATCH_TIME)
        .max(Duration::from_nanos(1));
    u32::try_from(BATCH_TIME.as_nanos().div_ceil(call.as_nanos())).unwrap_or(u32::MAX)
}

/// The time `calls` calls of `side` take, one after another.
fn batch(calls: u32, side: &mut impl FnMut()) -> Duration {
    let start = Instant::now();
    for _ in 0..calls {
        side();
    }
    start.elapsed()
}
