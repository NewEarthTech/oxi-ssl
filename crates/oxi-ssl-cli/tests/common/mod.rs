//! A wait with a deadline, for the tests that start a process.

use std::io::Read;
use std::process::{Child, Output};
use std::thread;
use std::time::{Duration, Instant};

/// How long one process a test starts may run before the test kills it
/// and fails.
const DEADLINE: Duration = Duration::from_secs(300);

/// Waits for `child` within [`DEADLINE`], with its stdin closed and its
/// stdout and stderr, where piped, read on threads of their own so that a
/// full pipe holds nothing up. A child still running at the deadline is
/// killed, and the test fails, naming `what`.
pub fn finish(mut child: Child, what: &str) -> Output {
    drop(child.stdin.take());
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout = thread::spawn(move || read_all(stdout));
    let stderr = thread::spawn(move || read_all(stderr));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < DEADLINE => thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{what} ran past {DEADLINE:?}");
            }
            Err(error) => panic!("{what}: waiting failed: {error}"),
        }
    };
    Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    }
}

fn read_all(stream: Option<impl Read>) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Some(mut stream) = stream {
        let _ = stream.read_to_end(&mut bytes);
    }
    bytes
}
