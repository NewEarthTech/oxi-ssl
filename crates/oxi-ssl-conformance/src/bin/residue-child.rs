//! The child process of the residue test, `tests/residue.rs`.
//!
//! `residue-child CASE` reads the case's input from stdin, runs the case,
//! drops everything it made, prints each reported secret as `secret NAME
//! HEX` and then `ready`, and blocks reading stdin. The parent reads its
//! memory meanwhile, then closes stdin, and the child exits.
//!
//! `residue-child --depth CASE` prepares the inputs of one of
//! `oxi_ssl_conformance::residue::depth::cases()`, paints the stack below,
//! runs the operation there, prints `ready`, and blocks the same way.

#![forbid(unsafe_code)]

use std::fs::File;
use std::hint::black_box;
use std::io::{Read, Write};
use std::process::ExitCode;

use oxi_ssl_conformance::residue::{self, Outcome, depth};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    // std's stdin keeps what it reads in a buffer it never wipes, so the
    // input is read unbuffered, straight into a buffer wiped on drop.
    let mut stdin = File::open("/dev/stdin").expect("stdin opens");
    let mut outcome = Outcome::default();
    if first.as_deref() == Some("--depth") {
        let Some(case) = args.next().and_then(|name| depth::find(&name)) else {
            eprintln!(
                "usage: residue-child --depth CASE, with CASE one of oxi_ssl_conformance::residue::depth::cases()"
            );
            return ExitCode::FAILURE;
        };
        depth::measure_beneath(&case);
    } else {
        let Some(case) = first.and_then(|name| residue::find(&name)) else {
            eprintln!(
                "usage: residue-child CASE, with CASE one of oxi_ssl_conformance::residue::CASES"
            );
            return ExitCode::FAILURE;
        };
        let mut input = Zeroizing::new(vec![0u8; case.input_len]);
        stdin.read_exact(&mut input).expect("the input arrives");
        residue::run_beneath(case, &input, &mut outcome);
        drop(input);
    }
    let mut stdout = std::io::stdout().lock();
    for (name, hex) in &outcome.reported {
        writeln!(stdout, "secret {name} {hex}").expect("stdout");
    }
    writeln!(stdout, "ready").expect("stdout");
    stdout.flush().expect("stdout");
    let mut end = [0u8; 1];
    let _ = stdin.read(&mut end);
    black_box(&outcome);
    ExitCode::SUCCESS
}
