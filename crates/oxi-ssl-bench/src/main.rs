//! The benchmark harness behind `scripts/perf.py` (docs/PERFORMANCE.md).
//!
//! Every benchmarked operation is a row in [`ops::all`]: a name, the bytes
//! it processes per call, whether the regression gate counts it, and how to
//! read OpenSSL's figure for it from `openssl speed`. The commands:
//!
//! - `list`: one tab-separated line per operation.
//! - `run OP CALLS`: calls OP that many times inside [`bench_measured`],
//!   the function the regression gate tells callgrind to count.
//! - `time SECONDS [--calls N] OP...`: calls each OP for SECONDS, and at
//!   least N times, and prints the nanoseconds per call by the wall clock,
//!   the call count, and the nanoseconds per call the thread spent on a
//!   CPU.
//! - `tls-configs`, `tls-server CONFIG PORT`, `tls-client CONFIG PORT
//!   SECONDS`: whole TLS handshakes over loopback TCP, to set beside
//!   `openssl s_server` and `openssl s_time`.

#![forbid(unsafe_code)]

mod ops;
mod rng;
mod tls;

use std::hint::black_box;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Nanoseconds spent inside [`bench_excluded`] since the process started.
static EXCLUDED_NANOS: AtomicU64 = AtomicU64::new(0);

/// Calls `body` `calls` times. The regression gate runs callgrind with
/// collection toggled on at this function's entry and off at its exit, so
/// it counts the instructions of these calls and nothing else.
#[inline(never)]
fn bench_measured(body: &mut dyn FnMut(), calls: u64) {
    for _ in 0..calls {
        body();
    }
}

/// Runs work that an operation needs but does not measure, such as the
/// peer's half of a handshake. Callgrind toggles collection off at this
/// function's entry and back on at its exit, and `time` subtracts the
/// wall time spent here.
#[inline(never)]
pub fn bench_excluded<R>(work: impl FnOnce() -> R) -> R {
    let start = Instant::now();
    let result = work();
    let nanos = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
    EXCLUDED_NANOS.fetch_add(nanos, Ordering::Relaxed);
    result
}

fn excluded_nanos() -> u64 {
    EXCLUDED_NANOS.load(Ordering::Relaxed)
}

/// The time this thread has spent on a CPU, in nanoseconds, from the
/// scheduler's own account (the first field of
/// `/proc/thread-self/schedstat`); `None` where that file does not exist.
fn on_cpu_nanos() -> Option<u64> {
    std::fs::read_to_string("/proc/thread-self/schedstat")
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// What [`time`] measured: nanoseconds per call by the wall clock and by
/// the thread's time on a CPU, each less the share spent in
/// [`bench_excluded`], and the number of calls.
struct Timing {
    wall: f64,
    cpu: Option<f64>,
    calls: u64,
}

/// Calls `body` for `budget` of wall time and at least `least` times,
/// after a warm-up of a tenth of the budget. The CPU figure leaves out the
/// time the thread waited for a CPU, which on a loaded machine is most of
/// the noise in the wall figure.
fn time(body: &mut dyn FnMut(), budget: Duration, least: u64) -> Timing {
    let warm_up = Instant::now();
    while warm_up.elapsed() < budget / 10 {
        body();
    }
    let excluded_before = excluded_nanos();
    let cpu_before = on_cpu_nanos();
    let start = Instant::now();
    let mut calls = 0u64;
    while calls < least.max(1) || start.elapsed() < budget {
        body();
        calls += 1;
    }
    let elapsed = start.elapsed().as_nanos() as f64;
    let cpu = on_cpu_nanos()
        .zip(cpu_before)
        .map(|(after, before)| (after - before) as f64);
    let excluded = (excluded_nanos() - excluded_before) as f64;
    // Excluded work is timed by the wall clock alone, so the CPU figure
    // drops the same share of its total.
    let kept = (elapsed - excluded) / elapsed;
    Timing {
        wall: (elapsed - excluded) / calls as f64,
        cpu: cpu.map(|cpu| cpu * kept / calls as f64),
        calls,
    }
}

fn find(name: &str) -> Result<ops::Op, String> {
    ops::all()
        .into_iter()
        .find(|op| op.name == name)
        .ok_or_else(|| format!("no operation named {name}; see `oxi-ssl-bench list`"))
}

fn parse<T: std::str::FromStr>(what: &str, text: Option<&String>) -> Result<T, String> {
    text.ok_or_else(|| format!("missing {what}"))?
        .parse()
        .map_err(|_| format!("bad {what}"))
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("list") => {
            for op in ops::all() {
                println!(
                    "{}\t{}\t{}\t{}",
                    op.name, op.bytes, op.gate_calls, op.openssl
                );
            }
            Ok(())
        }
        Some("run") => {
            let op = find(args.get(1).ok_or("missing operation")?)?;
            let calls: u64 = parse("call count", args.get(2))?;
            let mut body = (op.build)();
            bench_measured(&mut *body, calls);
            Ok(())
        }
        Some("time") => {
            let seconds: f64 = parse("seconds", args.get(1))?;
            let budget = Duration::from_secs_f64(seconds);
            let (least, names) = match args.get(2).map(String::as_str) {
                Some("--calls") => (parse("call count", args.get(3))?, &args[4..]),
                _ => (1, &args[2..]),
            };
            for name in names {
                let op = find(name)?;
                let mut body = (op.build)();
                let timing = time(&mut *body, budget, least);
                let cpu = timing.cpu.map_or("-".into(), |cpu| format!("{cpu:.1}"));
                println!("{}\t{:.1}\t{}\t{cpu}", op.name, timing.wall, timing.calls);
                black_box(&body);
            }
            Ok(())
        }
        Some("tls-configs") => {
            for config in tls::CONFIGS {
                println!("{}", config.describe());
            }
            Ok(())
        }
        Some("tls-server") => {
            let config = tls::config(args.get(1).ok_or("missing configuration")?)?;
            let port: u16 = parse("port", args.get(2))?;
            tls::serve(config, port)
        }
        Some("tls-client") => {
            let config = tls::config(args.get(1).ok_or("missing configuration")?)?;
            let port: u16 = parse("port", args.get(2))?;
            let seconds: f64 = parse("seconds", args.get(3))?;
            let count = tls::connect_loop(config, port, Duration::from_secs_f64(seconds))?;
            println!("{count}");
            Ok(())
        }
        _ => Err(
            "usage: oxi-ssl-bench list | run OP CALLS | time SECONDS [--calls N] OP... | tls-configs | \
             tls-server CONFIG PORT | tls-client CONFIG PORT SECONDS"
                .into(),
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("oxi-ssl-bench: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    #[test]
    fn operation_names_are_unique() {
        let ops = super::ops::all();
        let names: HashSet<&str> = ops.iter().map(|op| op.name.as_str()).collect();
        assert_eq!(names.len(), ops.len());
    }

    /// Every operation the gate counts runs, so a library change that
    /// breaks one fails here and not only under callgrind.
    #[test]
    fn every_gated_operation_runs() {
        for op in super::ops::all().into_iter().filter(|op| op.gate_calls > 0) {
            let mut body = (op.build)();
            super::bench_measured(&mut *body, 1);
        }
    }
}
